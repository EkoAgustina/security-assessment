"""Unit and integration tests for the deterministic English Executive Summary."""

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
    ScannerRunResult,
    ScannerStatus,
    Severity,
)
from oss_assess.scoring import calculate_risk_summary
from oss_assess.summary import build_executive_summary


def _assert_four_facets(key_findings: list[dict[str, str]]) -> None:
    assert key_findings
    for kf in key_findings:
        for field in (
            "domain",
            "severity_badge",
            "what_found",
            "significance",
            "potential_impact",
            "why_it_matters",
        ):
            assert kf.get(field), f"Missing or empty field '{field}' in key finding: {kf}"


def test_executive_summary_critical_osv_contextual_facets() -> None:
    assessment = {
        "owner": "hunght",
        "repo_name": "CanCut",
        "coverage_complete": True,
        "risk_level": "CRITICAL",
        "severity_counts": {"CRITICAL": 2, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "scanner_runs": [
            {"scanner_name": "osv-scanner", "status": "FINDINGS"},
            {"scanner_name": "gitleaks", "status": "PASS"},
        ],
        "findings": [
            {
                "scanner": "osv-scanner",
                "severity": "CRITICAL",
                "title": "GHSA-1 in vite",
                "description": "Remote code execution via path traversal",
                "metadata": {"package_name": "vite", "fixed_version": "7.3.0"},
            },
            {
                "scanner": "osv-scanner",
                "severity": "CRITICAL",
                "title": "GHSA-2 in vite",
                "description": "Arbitrary file read",
                "metadata": {"package_name": "vite", "fixed_version": "7.3.1"},
            },
            {
                "scanner": "osv-scanner",
                "severity": "HIGH",
                "title": "GHSA-3 in next",
                "description": "Authentication bypass",
                "metadata": {"package_name": "next", "fixed_version": "15.5.0"},
            },
            {
                "scanner": "osv-scanner",
                "severity": "HIGH",
                "title": "GHSA-4 in lodash",
                "description": "Denial of service",
                "metadata": {"package_name": "lodash"},
            },
        ],
    }
    summary = build_executive_summary(assessment)
    _assert_four_facets(summary["key_findings"])
    dep_kf = next(k for k in summary["key_findings"] if k["domain"] == "Third-Party Dependencies")
    assert "vite (2)" in dep_kf["what_found"]
    assert "next (1)" in dep_kf["what_found"]
    assert "3 of 4 have a known fixed version" in dep_kf["what_found"]
    assert "not automatic proof of intentional malware" in dep_kf["what_found"]
    assert "remote code execution" in dep_kf["potential_impact"].lower()
    assert len(summary["recommended_actions"]) <= 3
    assert "never built or executed" in " ".join(summary["limitations"])
    combined = json.dumps(summary)
    assert "Non-Technical" not in combined
    assert "Non-Teknis" not in combined


def test_executive_summary_separates_actionable_placeholder_and_keymap_secrets() -> None:
    assessment = {
        "owner": "octocat",
        "repo_name": "demo",
        "coverage_complete": True,
        "risk_level": "HIGH",
        "severity_counts": {"CRITICAL": 0, "HIGH": 3, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "scanner_runs": [{"scanner_name": "gitleaks", "status": "FINDINGS"}],
        "findings": [
            {
                "scanner": "gitleaks",
                "severity": "HIGH",
                "metadata": {"possible_placeholder": True, "low_signal_hint": False},
            },
            {
                "scanner": "gitleaks",
                "severity": "HIGH",
                "metadata": {"possible_placeholder": False, "low_signal_hint": True},
            },
            {
                "scanner": "gitleaks",
                "severity": "HIGH",
                "metadata": {"possible_placeholder": False, "low_signal_hint": False},
            },
        ],
    }
    summary = build_executive_summary(assessment)
    _assert_four_facets(summary["key_findings"])
    sec_kf = next(
        k for k in summary["key_findings"] if k["domain"] == "Exposed Secrets & Credentials"
    )
    assert "1 actionable (non-example)" in sec_kf["what_found"]
    assert "1 likely placeholder/fixture" in sec_kf["what_found"]
    assert "1 low-signal keymap config" in sec_kf["what_found"]
    assert "revoke" in " ".join(summary["recommended_actions"]).lower()


def test_executive_summary_incomplete_never_claims_clean_and_lists_limitations() -> None:
    assessment = {
        "owner": "octocat",
        "repo_name": "partial",
        "coverage_complete": False,
        "risk_level": "INCOMPLETE",
        "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "scanner_runs": [
            {"scanner_name": "gitleaks", "status": "PASS"},
            {"scanner_name": "scorecard", "status": "NOT_SELECTED"},
            {"scanner_name": "osv-scanner", "status": "ERROR"},
        ],
        "findings": [],
    }
    summary = build_executive_summary(assessment)
    _assert_four_facets(summary["key_findings"])
    combined = " ".join(
        [
            summary["headline"],
            summary["overview"],
            *summary["limitations"],
        ]
    ).lower()
    assert "do not treat this repository as clean" in combined
    assert "scorecard (not_selected)" in combined
    assert "osv-scanner (error)" in combined
    assert "static" in combined


def test_executive_summary_xss_safety_json_markdown_and_state_visibility(
    client: TestClient,
) -> None:
    xss_pkg = "<script>alert(1)</script>"
    store: AssessmentStore = client.app.state.store
    repo = ParsedRepo(
        owner="octocat",
        repo="safe-summary",
        clone_url="https://github.com/octocat/safe-summary.git",
        display_url="https://github.com/octocat/safe-summary",
    )
    assessment_id = store.create_assessment(repo)

    # QUEUED, RUNNING, FAILED must not show Executive Summary card
    q_resp = client.get(f"/assessments/{assessment_id}")
    assert q_resp.status_code == 200
    assert "Executive Summary" not in q_resp.text

    store.update_status(
        assessment_id, status=JobStatus.RUNNING, stage="Offline scan phase: running gitleaks"
    )
    r_resp = client.get(f"/assessments/{assessment_id}")
    assert r_resp.status_code == 200
    assert "Executive Summary" not in r_resp.text

    store.update_status(assessment_id, status=JobStatus.FAILED, stage="Failed", error_message="err")
    f_resp = client.get(f"/assessments/{assessment_id}")
    assert f_resp.status_code == 200
    assert "Executive Summary" not in f_resp.text

    runs = [
        ScannerRunResult(
            scanner_name="osv-scanner",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="osv:GHSA-1:xss",
                    scanner="osv-scanner",
                    severity=Severity.CRITICAL,
                    category="dependency-vulnerability",
                    title="vuln",
                    metadata={"package_name": xss_pkg, "fixed_version": "2.0.0"},
                )
            ],
        ),
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="gl-1",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title="secret",
                    metadata={"possible_placeholder": True},
                )
            ],
        ),
        ScannerRunResult(
            scanner_name="zizmor",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="zm-1",
                    scanner="zizmor",
                    severity=Severity.LOW,
                    category="ci-workflow-security",
                    title="unpinned-uses: not pinned",
                    metadata={"ident": "unpinned-uses", "confidence": "Low"},
                )
            ],
        ),
    ]
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(detected_ecosystems=["npm"]),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    d_resp = client.get(f"/assessments/{assessment_id}")
    assert d_resp.status_code == 200
    assert "Executive Summary" in d_resp.text
    assert "Non-Technical" not in d_resp.text
    assert "Non-Teknis" not in d_resp.text
    assert "What Was Found" in d_resp.text
    assert "Significance" in d_resp.text
    assert "Potential Impact" in d_resp.text
    assert "Why It Matters" in d_resp.text
    assert xss_pkg not in d_resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in d_resp.text
    assert "All (3)" in d_resp.text
    assert "CRITICAL + HIGH (2)" in d_resp.text
    assert "Secrets (1)" in d_resp.text
    assert "CI Security (1)" in d_resp.text
    assert "Dependencies (1)" in d_resp.text

    json_resp = client.get(f"/assessments/{assessment_id}/export/json")
    assert json_resp.status_code == 200
    data = json.loads(json_resp.text)
    assert "executive_summary" in data
    _assert_four_facets(data["executive_summary"]["key_findings"])

    md_resp = client.get(f"/assessments/{assessment_id}/export/markdown")
    assert md_resp.status_code == 200
    assert md_resp.text.index("## Executive Summary") < md_resp.text.index("## Technical Summary")
    assert "Non-Technical" not in md_resp.text


def test_summary_and_detail_include_opengrep_malcontent_and_keymap(client: TestClient) -> None:
    store: AssessmentStore = client.app.state.store
    assessment_id = store.create_assessment(
        ParsedRepo(
            owner="octocat",
            repo="stage2a-demo",
            clone_url="https://github.com/octocat/stage2a-demo.git",
            display_url="https://github.com/octocat/stage2a-demo",
        )
    )
    runs = [
        ScannerRunResult(
            scanner_name="gitleaks",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="gl-fixture",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title="fixture",
                    file_path="tests/fixtures/secret.json",
                    metadata={"possible_placeholder": True, "low_signal_hint": False},
                ),
                NormalizedFinding(
                    finding_id="gl-keymap",
                    scanner="gitleaks",
                    severity=Severity.HIGH,
                    category="secret-leak",
                    title="keymap",
                    file_path="assets/keymaps/default.json",
                    metadata={"possible_placeholder": False, "low_signal_hint": True},
                ),
            ],
        ),
        ScannerRunResult(
            scanner_name="opengrep",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="opengrep:supply-chain-curl-pipe-shell:install.sh:4",
                    scanner="opengrep",
                    severity=Severity.CRITICAL,
                    category="supply-chain-backdoor",
                    title="Risky code pattern (supply-chain-curl-pipe-shell)",
                    file_path="install.sh",
                    line_number=4,
                    metadata={"rule_id": "supply-chain-curl-pipe-shell", "confidence": "High"},
                )
            ],
        ),
        ScannerRunResult(
            scanner_name="malcontent",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="malcontent:net/download:tool.sh",
                    scanner="malcontent",
                    severity=Severity.HIGH,
                    category="behavior-capability",
                    title="Risky capability/behavior signal (net/download)",
                    file_path="tool.sh",
                    metadata={"risk_score": 3, "file_sha256": "deadbeef"},
                )
            ],
        ),
    ]
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(detected_ecosystems=["crates.io", "npm"]),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    resp = client.get(f"/assessments/{assessment_id}")
    assert resp.status_code == 200
    assert "Likely placeholder / fixture" in resp.text
    assert "Likely non-secret (keymap)" in resp.text
    assert "Source Code Security (SAST)" in resp.text
    assert "Behavioral &amp; Capability Signals" in resp.text
    assert "Code &amp; Behavior (2)" in resp.text
    assert "Risk Score:" in resp.text


def test_executive_summary_iac_four_facets_and_dedup_deps() -> None:
    assessment = {
        "owner": "octocat",
        "repo_name": "iac-sbom",
        "coverage_complete": True,
        "risk_level": "HIGH",
        "severity_counts": {"CRITICAL": 0, "HIGH": 3, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "repo_profile": {
            "sbom_summary": {
                "bom_format": "CycloneDX",
                "component_count": 42,
                "license_counts": {"MIT": 30, "Apache-2.0": 12},
            }
        },
        "scanner_runs": [
            {"scanner_name": "osv-scanner", "status": "FINDINGS"},
            {"scanner_name": "syft", "status": "PASS"},
            {"scanner_name": "grype", "status": "FINDINGS"},
            {"scanner_name": "trivy", "status": "FINDINGS"},
        ],
        "findings": [
            {
                "finding_id": "osv:GHSA-1111:express",
                "scanner": "osv-scanner",
                "severity": "HIGH",
                "title": "GHSA-1111 in express@4.18.0",
                "description": "XSS vulnerability",
                "metadata": {
                    "package_name": "express",
                    "aliases": ["CVE-2026-9999"],
                    "fixed_version": "4.19.0",
                },
            },
            {
                "finding_id": "grype:CVE-2026-9999:express",
                "scanner": "grype",
                "severity": "HIGH",
                "title": "CVE-2026-9999 in express@4.18.0",
                "description": "XSS vulnerability",
                "metadata": {
                    "vuln_id": "CVE-2026-9999",
                    "package_name": "express",
                    "aliases": ["GHSA-1111"],
                    "fixed_version": "4.19.0",
                },
            },
            {
                "finding_id": "trivy:AVD-DS-0002:Dockerfile:10",
                "scanner": "trivy",
                "severity": "HIGH",
                "file_path": "Dockerfile",
                "title": "AVD-DS-0002: Image user should not be 'root'",
                "description": "Container runs as root user",
                "metadata": {
                    "rule_id": "AVD-DS-0002",
                    "has_fix": True,
                    "resolution": "Use non-root USER",
                },
            },
        ],
    }
    summary = build_executive_summary(assessment)
    _assert_four_facets(summary["key_findings"])
    dep_kf = next(k for k in summary["key_findings"] if k["domain"] == "Third-Party Dependencies")
    assert "1 unique dependency advisory(ies)" in dep_kf["what_found"]
    assert "deduplicated from 2 raw OSV/Grype matches" in dep_kf["what_found"]
    assert "42 component(s)" in dep_kf["what_found"]

    iac_kf = next(
        k for k in summary["key_findings"] if k["domain"] == "IaC & Container Configuration"
    )
    assert "Dockerfile" in iac_kf["what_found"]
    assert "AVD-DS-0002" in iac_kf["what_found"]
    assert "root" in iac_kf["potential_impact"].lower()


def test_executive_summary_malcontent_diff_guarddog_and_provenance() -> None:
    assessment = {
        "owner": "octocat",
        "repo_name": "batch2-demo",
        "coverage_complete": True,
        "risk_level": "HIGH",
        "severity_counts": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 1, "INFO": 0},
        "scanner_runs": [
            {
                "scanner_name": "provenance",
                "status": "FINDINGS",
                "details": {"artifact_name": "demo-v2.tar.gz"},
            },
            {"scanner_name": "malcontent-diff", "status": "FINDINGS"},
            {"scanner_name": "guarddog", "status": "FINDINGS"},
        ],
        "findings": [
            {
                "finding_id": "malcontent-diff:install.sh:added",
                "scanner": "malcontent-diff",
                "severity": "HIGH",
                "metadata": {"change_type": "added"},
            },
            {
                "finding_id": "guarddog:npm:exec-base64:index.js:5",
                "scanner": "guarddog",
                "severity": "HIGH",
                "metadata": {"rule_id": "exec-base64", "ecosystem": "npm"},
            },
            {
                "finding_id": "provenance:unverified:demo-v2.tar.gz",
                "scanner": "provenance",
                "severity": "LOW",
                "metadata": {"artifact_name": "demo-v2.tar.gz", "provenance_verified": False},
            },
        ],
    }
    summary = build_executive_summary(assessment)
    _assert_four_facets(summary["key_findings"])
    beh_kf = next(
        k for k in summary["key_findings"] if k["domain"] == "Behavioral & Capability Signals"
    )
    assert "behavioral capability diff" in beh_kf["what_found"].lower()
    assert "guarddog" in beh_kf["what_found"].lower()

    posture_kf = next(
        k for k in summary["key_findings"] if k["domain"] == "Project Maintenance & Provenance"
    )
    assert "demo-v2.tar.gz" in posture_kf["what_found"]
    assert "not proof of malware" in posture_kf["what_found"].lower()
