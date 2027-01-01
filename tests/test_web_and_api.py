"""FastAPI integration tests (TestClient) for web routes, exports, CSRF, selection & history."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from oss_assess.db import AssessmentStore
from oss_assess.models import (
    ExecutionPhase,
    JobStatus,
    NormalizedFinding,
    ParsedRepo,
    RepoProfile,
    RiskLevel,
    RiskSummary,
    ScannerRunResult,
    ScannerStatus,
    Severity,
)
from oss_assess.scoring import calculate_risk_summary

FORBIDDEN_INDONESIAN_PHRASES = (
    "Asesmen",
    "Temuan",
    "Pemindaian",
    "Riwayat",
    "Hapus",
    "Risiko",
    "Tidak ada",
    "Belum lengkap",
)


def _get_csrf(client: TestClient) -> str:
    resp = client.get("/")
    assert resp.status_code == 200
    token = client.cookies.get("oss_csrf")
    assert token
    return token


def test_home_renders_english_minimalist_header_and_security_headers(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert '<html lang="en">' in resp.text
    assert "GitHub Repository Security Assessment" in resp.text
    assert "Scanner Availability" in resp.text
    assert "Select Scanners" in resp.text
    assert "Assessment History" in resp.text
    # Header must be clean & minimalist without old Indonesian stage/Docker badges
    assert "Tahap 1" not in resp.text
    assert "Tanpa Docker" not in resp.text
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in resp.text, f"Found Indonesian phrase {phrase!r} on home page"

    assert "Content-Security-Policy" in resp.headers
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "same-origin"


def test_submit_detail_export_and_delete_flow(client: TestClient) -> None:
    csrf = _get_csrf(client)
    submit = client.post(
        "/assessments",
        data={
            "repo_url": "https://github.com/octocat/hello-world",
            "ref": "main",
            "csrf_token": csrf,
            "scanners": ["gitleaks", "osv-scanner"],
        },
        follow_redirects=False,
    )
    assert submit.status_code == 303
    location = submit.headers["location"]
    assessment_id = location.rsplit("/", 1)[-1]

    store: AssessmentStore = client.app.state.store
    saved_initial = store.get_assessment(assessment_id)
    assert saved_initial is not None
    assert saved_initial["selected_scanners"] == ["osv-scanner", "gitleaks"]

    runs = [
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            binary_version="8.30.1",
            findings=[
                NormalizedFinding(
                    finding_id="gl-1",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title="Exposed token",
                    file_path="app.py",
                    line_number=4,
                    evidence="rule=github-pat [REDACTED]",
                )
            ],
        ),
        ScannerRunResult(
            scanner_name="scorecard",
            phase=ExecutionPhase.FETCH,
            status=ScannerStatus.NOT_SELECTED,
            reason="Not selected by user for this assessment.",
        ),
    ]
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(detected_ecosystems=["PyPI"]),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    detail = client.get(f"/assessments/{assessment_id}")
    assert detail.status_code == 200
    assert '<html lang="en">' in detail.text
    assert "octocat/hello-world" in detail.text
    assert "Exposed token" in detail.text
    assert "NOT_SELECTED" in detail.text
    assert "Selected scanners:" in detail.text
    assert "Tahap 1" not in detail.text
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in detail.text, f"Found Indonesian phrase {phrase!r} on detail page"

    api_resp = client.get(f"/api/assessments/{assessment_id}")
    assert api_resp.status_code == 200
    assert api_resp.json()["total_findings"] == 1

    json_export = client.get(f"/assessments/{assessment_id}/export/json")
    assert json_export.status_code == 200
    parsed = json.loads(json_export.text)
    assert parsed["id"] == assessment_id

    md_export = client.get(f"/assessments/{assessment_id}/export/markdown")
    assert md_export.status_code == 200
    assert "# Security Assessment Report: octocat/hello-world" in md_export.text
    assert "Exposed token" in md_export.text
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in md_export.text, f"Found Indonesian phrase {phrase!r} in Markdown"

    deleted = client.post(
        f"/assessments/{assessment_id}/delete",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert deleted.status_code == 303
    assert client.get(f"/assessments/{assessment_id}").status_code == 404


def test_selective_scanner_validation_rejects_empty_and_unknown(client: TestClient) -> None:
    csrf = _get_csrf(client)

    empty_resp = client.post(
        "/assessments",
        data={
            "repo_url": "https://github.com/octocat/hello-world",
            "ref": "v1.0.0",
            "csrf_token": csrf,
        },
    )
    assert empty_resp.status_code == 400
    assert "Please select at least one scanner before starting an assessment." in empty_resp.text
    assert "https://github.com/octocat/hello-world" in empty_resp.text
    assert "v1.0.0" in empty_resp.text

    unknown_resp = client.post(
        "/assessments",
        data={
            "repo_url": "https://github.com/octocat/hello-world",
            "csrf_token": csrf,
            "scanners": ["gitleaks", "unknown-tool"],
        },
    )
    assert unknown_resp.status_code == 400
    assert "Unknown scanner selected" in unknown_resp.text


def test_history_bulk_delete_and_delete_all_skip_active_jobs(client: TestClient) -> None:
    csrf = _get_csrf(client)
    store: AssessmentStore = client.app.state.store

    def _make_repo(name: str) -> ParsedRepo:
        return ParsedRepo(
            owner="octocat",
            repo=name,
            clone_url=f"https://github.com/octocat/{name}.git",
            display_url=f"https://github.com/octocat/{name}",
        )

    done_id_1 = store.create_assessment(_make_repo("done-1"))
    done_id_2 = store.create_assessment(_make_repo("done-2"))
    failed_id = store.create_assessment(_make_repo("failed-1"))
    queued_id = store.create_assessment(_make_repo("queued-1"))
    running_id = store.create_assessment(_make_repo("running-1"))

    sample_runs = [
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="gl-del",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title="secret",
                )
            ],
        )
    ]
    for aid in (done_id_1, done_id_2):
        store.save_results(
            aid,
            repo_profile=RepoProfile(),
            scanner_runs=sample_runs,
            risk_summary=calculate_risk_summary(sample_runs),
        )
    store.update_status(failed_id, status=JobStatus.FAILED, stage="Failed", error_message="err")
    store.update_status(running_id, status=JobStatus.RUNNING, stage="Running")

    # CSRF enforced on bulk-delete and delete-all
    bulk_no_csrf = client.post("/assessments/bulk-delete", data={"assessment_ids": [done_id_1]})
    assert bulk_no_csrf.status_code == 403
    assert client.post("/assessments/delete-all").status_code == 403

    # Bulk delete: 1 DONE + 1 QUEUED -> deletes 1, skips 1 active
    bulk_resp = client.post(
        "/assessments/bulk-delete",
        data={"csrf_token": csrf, "assessment_ids": [done_id_1, queued_id]},
        follow_redirects=False,
    )
    assert bulk_resp.status_code == 303
    assert bulk_resp.headers["location"] == "/?deleted=1&skipped=1"
    assert store.get_assessment(done_id_1) is None
    assert store.get_assessment(queued_id) is not None

    # Notice banner renders safely from integer query params and ignores arbitrary strings
    notice_page = client.get("/?deleted=1&skipped=1")
    assert notice_page.status_code == 200
    assert "Deleted 1 assessment(s); 1 active assessment(s) skipped." in notice_page.text
    bad_query_page = client.get("/?deleted=<script>alert(1)</script>&skipped=abc")
    assert "<script>alert(1)</script>" not in bad_query_page.text

    # Delete all: deletes remaining DONE + FAILED (2), skips QUEUED + RUNNING (2)
    all_resp = client.post(
        "/assessments/delete-all",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert all_resp.status_code == 303
    assert all_resp.headers["location"] == "/?deleted=2&skipped=2"
    assert store.get_assessment(done_id_2) is None
    assert store.get_assessment(failed_id) is None
    assert store.get_assessment(queued_id) is not None
    assert store.get_assessment(running_id) is not None


def test_csrf_and_host_origin_protections(client: TestClient) -> None:
    resp_no_csrf = client.post(
        "/assessments",
        data={"repo_url": "https://github.com/octocat/hello-world", "scanners": ["gitleaks"]},
    )
    assert resp_no_csrf.status_code == 403

    csrf = _get_csrf(client)
    for bad_host in ("evil.example", "127.0.0.1:badport", "127.0.0.1:80:90"):
        resp_bad_host = client.get("/", headers={"host": bad_host})
        assert resp_bad_host.status_code == 403

    resp_valid_origin = client.post(
        "/assessments",
        data={
            "repo_url": "https://github.com/octocat/hello-world",
            "csrf_token": csrf,
            "scanners": ["gitleaks"],
        },
        headers={"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:8000"},
        follow_redirects=False,
    )
    assert resp_valid_origin.status_code == 303

    for bad_origin in (
        "http://evil.example",
        "https://evil.example",
        "http://127.0.0.1:9999",
        "https://127.0.0.1:8000",
        "http://localhost:8000",
        "null",
        "",
    ):
        resp_bad_origin = client.post(
            "/assessments",
            data={
                "repo_url": "https://github.com/octocat/hello-world",
                "csrf_token": csrf,
                "scanners": ["gitleaks"],
            },
            headers={"host": "127.0.0.1:8000", "origin": bad_origin},
        )
        assert resp_bad_origin.status_code == 403, f"Origin should be rejected: {bad_origin!r}"
        assert resp_bad_origin.text == "Origin not allowed."


def test_xss_escaping_in_rendered_html(client: TestClient) -> None:
    payload = "<script>alert(1)</script>"
    store: AssessmentStore = client.app.state.store
    assessment_id = store.create_assessment(
        ParsedRepo(
            owner="octocat",
            repo="xss-check",
            clone_url="https://github.com/octocat/xss-check.git",
            display_url="https://github.com/octocat/xss-check",
        )
    )
    runs = [
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            reason=payload,
            findings=[
                NormalizedFinding(
                    finding_id="xss-1",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title=payload,
                    description=payload,
                    file_path=f"src/{payload}.py",
                    evidence=payload,
                )
            ],
        )
    ]
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    resp = client.get(f"/assessments/{assessment_id}")
    assert resp.status_code == 200
    assert payload not in resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.text


def test_invalid_url_rejected_via_form(client: TestClient) -> None:
    csrf = _get_csrf(client)
    resp = client.post(
        "/assessments",
        data={
            "repo_url": "file:///etc/passwd",
            "csrf_token": csrf,
            "scanners": ["gitleaks"],
        },
    )
    assert resp.status_code == 400
    assert "HTTPS" in resp.text


def test_detail_page_and_markdown_show_verdict_coverage_and_metadata(
    client: TestClient,
) -> None:
    store: AssessmentStore = client.app.state.store
    assessment_id = store.create_assessment(
        ParsedRepo(
            owner="octocat",
            repo="triage-ui",
            clone_url="https://github.com/octocat/triage-ui.git",
            display_url="https://github.com/octocat/triage-ui",
        )
    )
    runs = [
        ScannerRunResult(
            scanner_name="scorecard",
            phase=ExecutionPhase.FETCH,
            status=ScannerStatus.FINDINGS,
            details={
                "overall_score": 5.5,
                "checks": [{"name": "Pinned-Dependencies", "score": 2, "reason": "not pinned"}],
            },
        ),
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="gl-meta-1",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title="Potential exposed credential (generic)",
                    file_path=".env.example",
                    line_number=5,
                    evidence="rule=generic [REDACTED]",
                    metadata={
                        "possible_placeholder": True,
                        "entropy": 4.2,
                        "commit_date": "2026-02-01",
                        "fingerprint": "fp-123",
                        "tags": ["decoded"],
                        "confidence": "High",
                        "has_fix": True,
                        "aliases": ["CVE-2026-0001"],
                        "reference_url": "https://osv.dev/vulnerability/GHSA-1234",
                    },
                )
            ],
        ),
        ScannerRunResult(
            scanner_name="osv-scanner",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.SKIPPED,
            reason="binary missing",
        ),
    ]
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(
            commit_sha="deadbeef1234",
            detected_ecosystems=["PyPI"],
            has_github_workflows=True,
            workflow_files=[".github/workflows/ci.yml"],
        ),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    resp = client.get(f"/assessments/{assessment_id}")
    assert resp.status_code == 200
    assert "Assessment Verdict" in resp.text
    assert "(Partial)" in resp.text
    assert "0 = low" in resp.text
    assert "Scoring Methodology &amp; Standards" in resp.text
    assert "deadbeef1234" in resp.text
    assert "Likely placeholder / fixture" in resp.text
    assert "Confidence: High" in resp.text
    assert "Fix available" in resp.text
    assert "Tag: decoded" in resp.text
    assert "CVE-2026-0001" in resp.text
    assert "Pinned-Dependencies" in resp.text
    assert "Technical details" in resp.text

    md = client.get(f"/assessments/{assessment_id}/export/markdown")
    assert md.status_code == 200
    assert "deadbeef1234" in md.text
    assert "OpenSSF Scorecard Check Details" in md.text
    assert "Likely placeholder / fixture" in md.text
    assert "CVE-2026-0001" in md.text
    assert resp.text.count("deadbeef1234") == 1


def test_legacy_score_breakdown_rows_render_safely(client: TestClient) -> None:
    store: AssessmentStore = client.app.state.store
    assessment_id = store.create_assessment(
        ParsedRepo(
            owner="octocat",
            repo="legacy-breakdown",
            clone_url="https://github.com/octocat/legacy-breakdown.git",
            display_url="https://github.com/octocat/legacy-breakdown",
        )
    )
    legacy_summary = RiskSummary(
        risk_score=20,
        risk_level=RiskLevel.MEDIUM,
        verdict_label="Medium Risk",
        is_partial_score=False,
        coverage_complete=True,
        total_findings=10,
        severity_counts={"CRITICAL": 0, "HIGH": 10, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        status_counts={"FINDINGS": 1},
        score_breakdown=[
            {
                "severity": "CI hygiene (unpinned/artipacked)",
                "count": 10,
                "weight": 2,
                "points": 20,
                "cap": 20,
                "raw_points": 20,
                "capped": False,
            }
        ],
        summary_note="Legacy breakdown test.",
    )
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(),
        scanner_runs=[
            ScannerRunResult(
                scanner_name="zizmor",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
            )
        ],
        risk_summary=legacy_summary,
    )

    html_resp = client.get(f"/assessments/{assessment_id}")
    assert html_resp.status_code == 200
    assert "CI hygiene (unpinned/artipacked)" in html_resp.text
    assert "20</strong> pts" in html_resp.text

    md_resp = client.get(f"/assessments/{assessment_id}/export/markdown")
    assert md_resp.status_code == 200
    assert "| Category | Count | Weight | Points |" in md_resp.text
    assert "CI hygiene (unpinned/artipacked)" in md_resp.text


def test_detail_queued_running_and_failed_views_are_separated(client: TestClient) -> None:
    store: AssessmentStore = client.app.state.store
    repo = ParsedRepo(
        owner="octocat",
        repo="state-views",
        clone_url="https://github.com/octocat/state-views.git",
        display_url="https://github.com/octocat/state-views",
    )
    assessment_id = store.create_assessment(repo, selected_scanners=["gitleaks"])

    q_resp = client.get(f"/assessments/{assessment_id}")
    assert q_resp.status_code == 200
    assert "progress-steps" in q_resp.text
    assert "Selected scanners: 1 of" in q_resp.text
    assert "0/100" not in q_resp.text
    assert "Assessment Verdict" not in q_resp.text
    assert "Findings Table" not in q_resp.text
    assert "Export JSON" not in q_resp.text
    assert "Export Markdown" not in q_resp.text

    store.update_status(
        assessment_id,
        status=JobStatus.RUNNING,
        stage="Offline scan phase: running osv-scanner",
    )
    r_resp = client.get(f"/assessments/{assessment_id}")
    assert r_resp.status_code == 200
    assert "progress-steps" in r_resp.text
    assert "0/100" not in r_resp.text
    assert "Export JSON" not in r_resp.text

    store.update_status(
        assessment_id,
        status=JobStatus.FAILED,
        stage="Failed to fetch repository",
        error_message="git clone failed (exit=128)",
    )
    f_resp = client.get(f"/assessments/{assessment_id}")
    assert f_resp.status_code == 200
    assert "Assessment Failed" in f_resp.text
    assert "git clone failed (exit=128)" in f_resp.text
    assert "Delete" in f_resp.text
    assert "0/100" not in f_resp.text
    assert "Findings Table" not in f_resp.text
    assert "Export JSON" not in f_resp.text


def test_detail_top_packages_and_antiflood_controls(client: TestClient) -> None:
    store: AssessmentStore = client.app.state.store
    assessment_id = store.create_assessment(
        ParsedRepo(
            owner="octocat",
            repo="osv-flood",
            clone_url="https://github.com/octocat/osv-flood.git",
            display_url="https://github.com/octocat/osv-flood",
        )
    )
    osv_findings = [
        NormalizedFinding(
            finding_id=f"osv:GHSA-{i}:vite",
            scanner="osv-scanner",
            severity=Severity.HIGH if i % 2 == 0 else Severity.CRITICAL,
            category="dependency-vulnerability",
            title=f"GHSA-{i} in vite (2 versions)",
            metadata={
                "package_name": "vite",
                "affected_versions": ["5.4.21", "7.0.6"],
                "source_paths": ["bun.lock"],
            },
        )
        for i in range(12)
    ]
    runs = [
        ScannerRunResult(
            scanner_name="osv-scanner",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            binary_version="2.8.1",
            findings=osv_findings,
        )
    ]
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(detected_ecosystems=["npm"]),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    resp = client.get(f"/assessments/{assessment_id}")
    assert resp.status_code == 200
    assert "Top Affected Packages" in resp.text
    assert "CRITICAL + HIGH" in resp.text
    assert "Group by package" in resp.text
    assert "Show 20 more" in resp.text
    assert "5.4.21, 7.0.6" in resp.text


def test_sbom_export_endpoint_and_cleanup_on_deletes(client: TestClient, test_settings) -> None:
    csrf = _get_csrf(client)
    store: AssessmentStore = client.app.state.store

    def _make_repo(name: str) -> ParsedRepo:
        return ParsedRepo(
            owner="octocat",
            repo=name,
            clone_url=f"https://github.com/octocat/{name}.git",
            display_url=f"https://github.com/octocat/{name}",
        )

    aid_single = store.create_assessment(_make_repo("sbom-single"))
    aid_bulk = store.create_assessment(_make_repo("sbom-bulk"))
    aid_all = store.create_assessment(_make_repo("sbom-all"))
    aid_active = store.create_assessment(_make_repo("sbom-active"))

    sample_runs = [
        ScannerRunResult(
            scanner_name="syft",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.PASS,
            reason="Generated CycloneDX SBOM with 2 components.",
        )
    ]
    sbom_profile = RepoProfile(
        has_iac_files=True,
        iac_files=["Dockerfile"],
        sbom_summary={
            "bom_format": "CycloneDX",
            "spec_version": "1.5",
            "component_count": 2,
            "ecosystem_counts": {"npm": 2},
            "license_counts": {"MIT": 2},
            "sbom_available": True,
        },
    )
    for aid in (aid_single, aid_bulk, aid_all):
        store.save_results(
            aid,
            repo_profile=sbom_profile,
            scanner_runs=sample_runs,
            risk_summary=calculate_risk_summary(sample_runs),
        )

    # 404 before SBOM file exists
    assert client.get(f"/assessments/{aid_single}/export/sbom").status_code == 404

    # Write SBOM files for all four IDs
    sbom_content = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []})
    for aid in (aid_single, aid_bulk, aid_all, aid_active):
        (test_settings.sboms_dir / f"{aid}.cdx.json").write_text(sbom_content, encoding="utf-8")

    # 200 export with nosniff header + detail page shows Export SBOM button & summary block
    sbom_resp = client.get(f"/assessments/{aid_single}/export/sbom")
    assert sbom_resp.status_code == 200
    assert sbom_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert json.loads(sbom_resp.text)["bomFormat"] == "CycloneDX"

    detail_resp = client.get(f"/assessments/{aid_single}")
    assert detail_resp.status_code == 200
    assert "Export SBOM (CycloneDX)" in detail_resp.text
    assert "Software Bill of Materials (SBOM)" in detail_resp.text
    assert "IaC / Config" in detail_resp.text
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in detail_resp.text

    # Single delete removes its SBOM file
    assert (
        client.post(
            f"/assessments/{aid_single}/delete",
            data={"csrf_token": csrf},
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert not (test_settings.sboms_dir / f"{aid_single}.cdx.json").exists()

    # Bulk delete removes completed SBOM, preserves active QUEUED SBOM
    assert (
        client.post(
            "/assessments/bulk-delete",
            data={"csrf_token": csrf, "assessment_ids": [aid_bulk, aid_active]},
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert not (test_settings.sboms_dir / f"{aid_bulk}.cdx.json").exists()
    assert (test_settings.sboms_dir / f"{aid_active}.cdx.json").exists()

    # Delete all removes remaining completed SBOM, still preserves active QUEUED SBOM
    assert (
        client.post(
            "/assessments/delete-all",
            data={"csrf_token": csrf},
            follow_redirects=False,
        ).status_code
        == 303
    )
    assert not (test_settings.sboms_dir / f"{aid_all}.cdx.json").exists()
    assert (test_settings.sboms_dir / f"{aid_active}.cdx.json").exists()


def test_base_ref_validation_persistence_and_rendering(client: TestClient) -> None:
    csrf = _get_csrf(client)
    store: AssessmentStore = client.app.state.store

    # Invalid base_ref rejected with HTTP 400
    for bad_base in ("-bad", "v1..v2", "../etc"):
        bad_resp = client.post(
            "/assessments",
            data={
                "repo_url": "https://github.com/octocat/hello-world",
                "ref": "v2.0.0",
                "base_ref": bad_base,
                "csrf_token": csrf,
                "scanners": ["malcontent-diff"],
            },
        )
        assert bad_resp.status_code == 400

    # Valid base_ref accepted, persisted in SQLite, and shown in detail & Markdown
    ok_resp = client.post(
        "/assessments",
        data={
            "repo_url": "https://github.com/octocat/hello-world",
            "ref": "v2.0.0",
            "base_ref": "v1.0.0",
            "csrf_token": csrf,
            "scanners": ["malcontent-diff"],
        },
        follow_redirects=False,
    )
    assert ok_resp.status_code == 303
    aid = ok_resp.headers["location"].rsplit("/", 1)[-1]
    saved = store.get_assessment(aid)
    assert saved is not None
    assert saved["base_ref"] == "v1.0.0"

    detail = client.get(f"/assessments/{aid}")
    assert detail.status_code == 200
    assert "Base Ref:" in detail.text
    assert "v1.0.0" in detail.text

    md = client.get(f"/assessments/{aid}/export/markdown")
    assert md.status_code == 200
    assert "Base Ref (Behavioral Diff):" in md.text
    assert "v1.0.0" in md.text


def test_policy_gate_ui_api_and_sarif_html_exports(client: TestClient) -> None:
    store: AssessmentStore = client.app.state.store
    aid = store.create_assessment(
        ParsedRepo(
            owner="octocat",
            repo="policy-exports",
            clone_url="https://github.com/octocat/policy-exports.git",
            display_url="https://github.com/octocat/policy-exports",
        ),
        selected_scanners=["osv-scanner", "gitleaks"],
    )
    runs = [
        ScannerRunResult(
            scanner_name="osv-scanner",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            binary_version="2.8.1",
            findings=[
                NormalizedFinding(
                    finding_id="osv:GHSA-high-1",
                    scanner="osv-scanner",
                    severity=Severity.HIGH,
                    category="dependency-vulnerability",
                    title="High advisory in demo-lib",
                    file_path="package-lock.json",
                    line_number=15,
                    metadata={"package_name": "demo-lib"},
                )
            ],
        ),
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.PASS,
            binary_version="8.30.1",
        ),
    ]
    store.save_results(
        aid,
        repo_profile=RepoProfile(
            commit_sha="cafebabe1234",
            detected_ecosystems=["npm"],
            sbom_summary={
                "bom_format": "CycloneDX",
                "spec_version": "1.5",
                "component_count": 3,
                "ecosystem_counts": {"npm": 3},
                "license_counts": {"MIT": 3},
            },
        ),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    # Detail page renders Policy Gate switcher & Export SARIF / HTML buttons
    detail_std = client.get(f"/assessments/{aid}")
    assert detail_std.status_code == 200
    assert "Policy Gate" in detail_std.text
    assert "Export SARIF" in detail_std.text
    assert "Export HTML" in detail_std.text
    assert "badge-policy-warn" in detail_std.text
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in detail_std.text

    # Strict profile switches verdict to FAIL
    detail_strict = client.get(f"/assessments/{aid}?policy=strict")
    assert detail_strict.status_code == 200
    assert "Strict / Production" in detail_strict.text
    assert "badge-policy-fail" in detail_strict.text

    # Invalid policy profile rejected with 400 on detail, API, and HTML export
    assert client.get(f"/assessments/{aid}?policy=invalid").status_code == 400
    assert client.get(f"/api/assessments/{aid}?policy=invalid").status_code == 400
    assert client.get(f"/assessments/{aid}/export/html?policy=invalid").status_code == 400

    # API includes policy_evaluation for default and explicit profile
    api_resp = client.get(f"/api/assessments/{aid}?policy=advisory")
    assert api_resp.status_code == 200
    api_data = api_resp.json()
    assert api_data["policy_evaluation"]["profile"] == "advisory"
    assert api_data["policy_evaluation"]["verdict"] == "WARN"

    # SARIF 2.1.0 export endpoint
    sarif_resp = client.get(f"/assessments/{aid}/export/sarif")
    assert sarif_resp.status_code == 200
    assert sarif_resp.headers["content-type"].startswith("application/sarif+json")
    assert ".sarif" in sarif_resp.headers["content-disposition"]
    assert sarif_resp.headers["X-Content-Type-Options"] == "nosniff"
    sarif_doc = json.loads(sarif_resp.text)
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"]) == 2
    assert client.get(f"/assessments/{'0' * 32}/export/sarif").status_code == 404
    assert client.get("/assessments/not-valid-id/export/sarif").status_code == 400

    # Standalone HTML export endpoint
    html_resp = client.get(f"/assessments/{aid}/export/html?policy=strict")
    assert html_resp.status_code == 200
    assert html_resp.headers["content-type"].startswith("text/html")
    assert ".html" in html_resp.headers["content-disposition"]
    assert html_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "Strict / Production" in html_resp.text
    assert "<script" not in html_resp.text.lower()
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in html_resp.text
    assert client.get(f"/assessments/{'0' * 32}/export/html").status_code == 404
    assert client.get("/assessments/not-valid-id/export/html").status_code == 400


def test_compare_routes_validation_exports_xss_and_dashboard_button(
    client: TestClient, test_settings
) -> None:
    store: AssessmentStore = client.app.state.store

    def _make_repo(name: str) -> ParsedRepo:
        return ParsedRepo(
            owner="octocat",
            repo=name,
            clone_url=f"https://github.com/octocat/{name}.git",
            display_url=f"https://github.com/octocat/{name}",
        )

    base_id = store.create_assessment(_make_repo("drift-app"))
    target_id = store.create_assessment(_make_repo("drift-app"))
    active_id = store.create_assessment(_make_repo("drift-active"))
    store.update_status(active_id, status=JobStatus.RUNNING, stage="Running")

    xss = "<script>alert(1)</script>"
    base_runs = [
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.PASS,
            binary_version="8.30.1",
        )
    ]
    target_runs = [
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            binary_version="8.30.1",
            findings=[
                NormalizedFinding(
                    finding_id="gl-xss-drift",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title=f"Secret {xss}",
                    file_path="src/app.py",
                    line_number=9,
                    evidence=f"evidence {xss}",
                )
            ],
        )
    ]
    store.save_results(
        base_id,
        repo_profile=RepoProfile(commit_sha="1111aaaa"),
        scanner_runs=base_runs,
        risk_summary=calculate_risk_summary(base_runs),
    )
    store.save_results(
        target_id,
        repo_profile=RepoProfile(commit_sha="2222bbbb"),
        scanner_runs=target_runs,
        risk_summary=calculate_risk_summary(target_runs),
    )

    # Write CycloneDX SBOMs so SBOM drift renders on /compare
    (test_settings.sboms_dir / f"{base_id}.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {
                        "type": "library",
                        "name": "pkg-a",
                        "version": "1.0.0",
                        "purl": "pkg:npm/pkg-a@1.0.0",
                        "licenses": [{"license": {"id": "MIT"}}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (test_settings.sboms_dir / f"{target_id}.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {
                        "type": "library",
                        "name": "pkg-a",
                        "version": "2.0.0",
                        "purl": "pkg:npm/pkg-a@2.0.0",
                        "licenses": [{"license": {"id": "MIT"}}],
                    },
                    {
                        "type": "library",
                        "name": "pkg-gpl",
                        "version": "0.1.0",
                        "purl": "pkg:npm/pkg-gpl@0.1.0",
                        "licenses": [{"license": {"id": "GPL-3.0-only"}}],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    # Dashboard includes Compare Selected button and checkbox data attributes
    home = client.get("/")
    assert home.status_code == 200
    assert 'id="btn-compare-selected"' in home.text
    assert 'data-status="DONE"' in home.text
    assert "data-created-at=" in home.text

    # Validation errors: invalid ID (400), base == target (400), invalid policy (400),
    # missing ID (404), active QUEUED/RUNNING job (409)
    assert client.get(f"/compare?base=bad&target={target_id}").status_code == 400
    assert client.get(f"/compare?base={base_id}&target={base_id}").status_code == 400
    assert (
        client.get(f"/compare?base={base_id}&target={target_id}&policy=unknown").status_code == 400
    )
    assert client.get(f"/compare?base={'0' * 32}&target={target_id}").status_code == 404
    assert client.get(f"/compare?base={base_id}&target={active_id}").status_code == 409
    assert client.get(f"/api/compare?base={base_id}&target={active_id}").status_code == 409

    # Interactive HTML compare page (XSS escaped, 100% English, SBOM drift shown)
    page = client.get(f"/compare?base={base_id}&target={target_id}&policy=strict")
    assert page.status_code == 200
    assert "Assessment Comparison &amp; Drift" in page.text
    assert "Swap Base / Target" in page.text
    assert "Strict / Production" in page.text
    assert "GPL-3.0-only" in page.text
    assert "pkg-a" in page.text
    assert xss not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in page.text

    # Comparison JSON API
    api_resp = client.get(f"/api/compare?base={base_id}&target={target_id}&policy=standard")
    assert api_resp.status_code == 200
    api_data = api_resp.json()
    assert api_data["findings_drift"]["introduced_count"] == 1
    assert api_data["policy_drift"]["verdict_transition"] == "PASS -> FAIL"
    assert api_data["sbom_drift"]["available"] is True
    assert api_data["sbom_drift"]["license_changes"]["newly_introduced_copyleft"] == [
        "GPL-3.0-only"
    ]

    # Comparison JSON export
    exp_json = client.get(f"/compare/export/json?base={base_id}&target={target_id}")
    assert exp_json.status_code == 200
    assert exp_json.headers["X-Content-Type-Options"] == "nosniff"
    assert f"assessment-diff-{base_id[:8]}-vs-{target_id[:8]}.json" in exp_json.headers[
        "content-disposition"
    ]
    assert json.loads(exp_json.text)["findings_drift"]["introduced_count"] == 1

    # Comparison Markdown export
    exp_md = client.get(
        f"/compare/export/markdown?base={base_id}&target={target_id}&policy=advisory"
    )
    assert exp_md.status_code == 200
    assert exp_md.headers["X-Content-Type-Options"] == "nosniff"
    assert f"assessment-diff-{base_id[:8]}-vs-{target_id[:8]}.md" in exp_md.headers[
        "content-disposition"
    ]
    assert "# Assessment Comparison & Drift Report: octocat/drift-app" in exp_md.text
    assert "PASS -> WARN" in exp_md.text
    for phrase in FORBIDDEN_INDONESIAN_PHRASES:
        assert phrase not in exp_md.text
