"""Integration test FastAPI (TestClient) untuk alur web, ekspor, CSRF, dan Host/Origin."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from oss_assess.db import AssessmentStore
from oss_assess.models import (
    ExecutionPhase,
    NormalizedFinding,
    ParsedRepo,
    RepoProfile,
    ScannerRunResult,
    ScannerStatus,
    Severity,
)
from oss_assess.scoring import calculate_risk_summary


def _get_csrf(client: TestClient) -> str:
    resp = client.get("/")
    assert resp.status_code == 200
    token = client.cookies.get("oss_csrf")
    assert token
    return token


def test_home_renders_status_and_security_headers(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Asesmen Keamanan Repositori GitHub" in resp.text
    assert "Status Ketersediaan Scanner" in resp.text
    assert "Content-Security-Policy" in resp.headers
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "same-origin"


def test_submit_detail_export_and_delete_flow(client: TestClient, test_settings) -> None:
    csrf = _get_csrf(client)
    submit = client.post(
        "/assessments",
        data={
            "repo_url": "https://github.com/octocat/hello-world",
            "ref": "main",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert submit.status_code == 303
    location = submit.headers["location"]
    assessment_id = location.rsplit("/", 1)[-1]

    # Simpan hasil mock ke SQLite untuk menguji detail & ekspor
    store: AssessmentStore = client.app.state.store
    runs = [
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            binary_version="8.20.0",
            findings=[
                NormalizedFinding(
                    finding_id="gl-1",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title="Token bocor",
                    file_path="app.py",
                    line_number=4,
                    evidence="rule=github-pat [REDACTED]",
                )
            ],
        ),
        ScannerRunResult(
            scanner_name="scorecard",
            phase=ExecutionPhase.FETCH,
            status=ScannerStatus.SKIPPED,
            reason="GITHUB_TOKEN belum diset.",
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
    assert "octocat/hello-world" in detail.text
    assert "Token bocor" in detail.text
    assert "SKIPPED" in detail.text

    api_resp = client.get(f"/api/assessments/{assessment_id}")
    assert api_resp.status_code == 200
    assert api_resp.json()["total_findings"] == 1

    json_export = client.get(f"/assessments/{assessment_id}/export/json")
    assert json_export.status_code == 200
    parsed = json.loads(json_export.text)
    assert parsed["id"] == assessment_id

    md_export = client.get(f"/assessments/{assessment_id}/export/markdown")
    assert md_export.status_code == 200
    assert "# Laporan Asesmen Keamanan: octocat/hello-world" in md_export.text
    assert "Token bocor" in md_export.text

    deleted = client.post(
        f"/assessments/{assessment_id}/delete",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert deleted.status_code == 303
    assert client.get(f"/assessments/{assessment_id}").status_code == 404


def test_csrf_and_host_origin_protections(client: TestClient) -> None:
    # POST tanpa token CSRF ditolak
    resp_no_csrf = client.post(
        "/assessments",
        data={"repo_url": "https://github.com/octocat/hello-world"},
    )
    assert resp_no_csrf.status_code == 403

    csrf = _get_csrf(client)
    # Host non-lokal / malformed (DNS rebinding) ditolak
    for bad_host in ("evil.example", "127.0.0.1:badport", "127.0.0.1:80:90"):
        resp_bad_host = client.get("/", headers={"host": bad_host})
        assert resp_bad_host.status_code == 403

    # POST dengan Origin == scheme http + Host (hostname & port persis sama) diizinkan
    resp_valid_origin = client.post(
        "/assessments",
        data={"repo_url": "https://github.com/octocat/hello-world", "csrf_token": csrf},
        headers={"host": "127.0.0.1:8000", "origin": "http://127.0.0.1:8000"},
        follow_redirects=False,
    )
    assert resp_valid_origin.status_code == 303

    # Origin asing, beda port, beda scheme, beda host, null, atau kosong ditolak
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
            data={"repo_url": "https://github.com/octocat/hello-world", "csrf_token": csrf},
            headers={"host": "127.0.0.1:8000", "origin": bad_origin},
        )
        assert resp_bad_origin.status_code == 403, f"Origin seharusnya ditolak: {bad_origin!r}"
        assert resp_bad_origin.text == "Origin tidak diizinkan."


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
        data={"repo_url": "file:///etc/passwd", "csrf_token": csrf},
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
                    title="Potensi kredensial bocor (generic)",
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
    assert "Verdict" in resp.text
    assert "(Parsial)" in resp.text
    assert "0 = rendah" in resp.text
    assert "Lihat cara hitung skor" in resp.text
    assert "deadbeef1234" in resp.text
    assert "Kemungkinan placeholder" in resp.text
    assert "Confidence: High" in resp.text
    assert "Fix tersedia" in resp.text
    assert "Tag: decoded" in resp.text
    assert "CVE-2026-0001" in resp.text
    assert "Pinned-Dependencies" in resp.text
    assert "Detail teknis" in resp.text

    md = client.get(f"/assessments/{assessment_id}/export/markdown")
    assert md.status_code == 200
    assert "deadbeef1234" in md.text
    assert "Rincian Check OpenSSF Scorecard" in md.text
    assert "Kemungkinan placeholder" in md.text
    assert "CVE-2026-0001" in md.text
    assert resp.text.count("deadbeef1234") == 1


def test_detail_queued_running_and_failed_views_are_separated(client: TestClient) -> None:
    from oss_assess.models import JobStatus

    store: AssessmentStore = client.app.state.store
    repo = ParsedRepo(
        owner="octocat",
        repo="state-views",
        clone_url="https://github.com/octocat/state-views.git",
        display_url="https://github.com/octocat/state-views",
    )
    assessment_id = store.create_assessment(repo)

    # QUEUED view: hanya panel progres, tanpa 0/100, verdict, temuan, atau ekspor
    q_resp = client.get(f"/assessments/{assessment_id}")
    assert q_resp.status_code == 200
    assert "progress-steps" in q_resp.text
    assert "0/100" not in q_resp.text
    assert "Verdict" not in q_resp.text
    assert "Tabel Temuan" not in q_resp.text
    assert "Ekspor JSON" not in q_resp.text
    assert "Ekspor Markdown" not in q_resp.text

    # RUNNING view
    store.update_status(
        assessment_id,
        status=JobStatus.RUNNING,
        stage="Fase scan (offline): menjalankan osv-scanner",
    )
    r_resp = client.get(f"/assessments/{assessment_id}")
    assert r_resp.status_code == 200
    assert "progress-steps" in r_resp.text
    assert "0/100" not in r_resp.text
    assert "Ekspor JSON" not in r_resp.text

    # FAILED view: tampilkan pesan gagal & Hapus, tanpa 0/100 atau tabel kosong
    store.update_status(
        assessment_id,
        status=JobStatus.FAILED,
        stage="Gagal mengambil repositori",
        error_message="git clone gagal (exit=128)",
    )
    f_resp = client.get(f"/assessments/{assessment_id}")
    assert f_resp.status_code == 200
    assert "Pemindaian Gagal" in f_resp.text
    assert "git clone gagal (exit=128)" in f_resp.text
    assert "Hapus" in f_resp.text
    assert "0/100" not in f_resp.text
    assert "Tabel Temuan" not in f_resp.text
    assert "Ekspor JSON" not in f_resp.text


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
            title=f"GHSA-{i} pada vite (2 versi)",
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
    assert "Top Paket Terdampak" in resp.text
    assert "CRITICAL + HIGH" in resp.text
    assert "Kelompokkan per paket" in resp.text
    assert "Tampilkan 50 lagi" in resp.text
    assert "5.4.21, 7.0.6" in resp.text
