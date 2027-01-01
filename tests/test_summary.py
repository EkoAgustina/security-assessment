"""Unit dan integration test untuk Ringkasan untuk Non-Teknis (deterministik, Rp 0)."""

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


def test_summary_with_critical_osv_avoids_jargon_and_notes_not_malware() -> None:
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
                "metadata": {"package_name": "vite", "fixed_version": "7.3.0"},
            },
            {
                "scanner": "osv-scanner",
                "severity": "CRITICAL",
                "metadata": {"package_name": "vite", "fixed_version": "7.3.1"},
            },
            {
                "scanner": "osv-scanner",
                "severity": "HIGH",
                "metadata": {"package_name": "next", "fixed_version": "15.5.0"},
            },
            {
                "scanner": "osv-scanner",
                "severity": "HIGH",
                "metadata": {"package_name": "lodash"},
            },
            {
                "scanner": "osv-scanner",
                "severity": "LOW",
                "metadata": {"package_name": "ignored-fourth"},
            },
        ],
    }
    summary = build_executive_summary(assessment)
    combined = " ".join(
        [
            summary["headline"],
            summary["overview"],
            *summary["highlights"],
            *summary["next_steps"],
            *summary["limitations"],
        ]
    )
    assert "bukan otomatis tanda program berbahaya" in combined
    assert "vite (2)" in combined
    assert "next (1)" in combined
    assert "3 catatan sudah memiliki versi perbaikan" in combined
    for jargon in ("GHSA", "CVSS", "CWE", "lockfile", "unpinned-uses"):
        assert jargon not in summary["overview"]
        assert jargon not in summary["headline"]
    assert len(summary["next_steps"]) <= 2
    assert "tidak menjalankan kode" in combined


def test_summary_separates_placeholder_vs_active_gitleaks() -> None:
    assessment = {
        "owner": "octocat",
        "repo_name": "demo",
        "coverage_complete": True,
        "risk_level": "HIGH",
        "severity_counts": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "scanner_runs": [{"scanner_name": "gitleaks", "status": "FINDINGS"}],
        "findings": [
            {
                "scanner": "gitleaks",
                "severity": "HIGH",
                "metadata": {"possible_placeholder": True},
            },
            {
                "scanner": "gitleaks",
                "severity": "HIGH",
                "metadata": {"possible_placeholder": False},
            },
        ],
    }
    summary = build_executive_summary(assessment)
    highlights_text = " ".join(summary["highlights"])
    assert "1 perlu dicek serius / bukan contoh" in highlights_text
    assert "1 kemungkinan hanya contoh atau placeholder" in highlights_text
    assert "ganti atau cabut aksesnya" in " ".join(summary["next_steps"])


def test_summary_and_detail_show_low_signal_keymap_and_cap(client: TestClient) -> None:
    assessment = {
        "owner": "octocat",
        "repo_name": "rust-node",
        "coverage_complete": True,
        "risk_level": "MEDIUM",
        "severity_counts": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "INFO": 0},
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
        ],
    }
    summary = build_executive_summary(assessment)
    highlights_text = " ".join(summary["highlights"])
    assert "0 perlu dicek serius / bukan contoh" in highlights_text
    assert "1 kemungkinan hanya contoh atau placeholder" in highlights_text
    assert "1 kemungkinan bukan rahasia (konfigurasi keymap)" in highlights_text
    assert "ganti atau cabut aksesnya" not in " ".join(summary["next_steps"])

    store: AssessmentStore = client.app.state.store
    assessment_id = store.create_assessment(
        ParsedRepo(
            owner="octocat",
            repo="rust-node",
            clone_url="https://github.com/octocat/rust-node.git",
            display_url="https://github.com/octocat/rust-node",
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
            scanner_name="zizmor",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id=f"zm-{i}",
                    scanner="zizmor",
                    severity=Severity.HIGH,
                    category="ci-workflow-security",
                    title="unpinned-uses",
                    metadata={"ident": "unpinned-uses", "confidence": "Medium"},
                )
                for i in range(15)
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
    assert "Kemungkinan placeholder / fixture" in resp.text
    assert "Kemungkinan bukan rahasia (keymap)" in resp.text
    assert "maks 20" in resp.text
    assert "dari 30" in resp.text


def test_summary_and_detail_include_opengrep_and_malcontent(client: TestClient) -> None:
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
            scanner_name="opengrep",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.FINDINGS,
            findings=[
                NormalizedFinding(
                    finding_id="opengrep:supply-chain-curl-pipe-shell:install.sh:4",
                    scanner="opengrep",
                    severity=Severity.CRITICAL,
                    category="supply-chain-backdoor",
                    title="Pola kode berisiko (supply-chain-curl-pipe-shell)",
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
                    title="Indikasi perilaku/kapabilitas berisiko (net/download)",
                    file_path="tool.sh",
                    metadata={"risk_score": 3, "file_sha256": "deadbeef"},
                )
            ],
        ),
    ]
    store.save_results(
        assessment_id,
        repo_profile=RepoProfile(),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )

    resp = client.get(f"/assessments/{assessment_id}")
    assert resp.status_code == 200
    assert "Pola kode mencurigakan" in resp.text
    assert "Indikasi kapabilitas/perilaku berkas" in resp.text
    assert "Kode &amp; Perilaku (2)" in resp.text
    assert "Risk Score:" in resp.text


def test_summary_incomplete_never_claims_clean_and_lists_limitations() -> None:
    assessment = {
        "owner": "octocat",
        "repo_name": "partial",
        "coverage_complete": False,
        "risk_level": "INCOMPLETE",
        "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "scanner_runs": [
            {"scanner_name": "gitleaks", "status": "PASS"},
            {"scanner_name": "scorecard", "status": "SKIPPED"},
            {"scanner_name": "osv-scanner", "status": "ERROR"},
        ],
        "findings": [],
    }
    summary = build_executive_summary(assessment)
    combined = " ".join(
        [
            summary["headline"],
            summary["overview"],
            *summary["highlights"],
            *summary["limitations"],
        ]
    ).lower()
    assert "clean" not in combined
    assert "bersih" not in combined
    assert "scorecard" in combined
    assert "osv-scanner" in combined
    assert "statis" in combined
    assert "100%" in combined


def test_summary_xss_safety_json_markdown_and_state_visibility(client: TestClient) -> None:
    xss_pkg = "<script>alert(1)</script>"
    store: AssessmentStore = client.app.state.store
    repo = ParsedRepo(
        owner="octocat",
        repo="safe-summary",
        clone_url="https://github.com/octocat/safe-summary.git",
        display_url="https://github.com/octocat/safe-summary",
    )
    assessment_id = store.create_assessment(repo)

    # QUEUED & RUNNING tidak boleh menampilkan kartu Ringkasan untuk Non-Teknis
    q_resp = client.get(f"/assessments/{assessment_id}")
    assert q_resp.status_code == 200
    assert "Ringkasan untuk Non-Teknis" not in q_resp.text

    store.update_status(
        assessment_id, status=JobStatus.RUNNING, stage="Fase scan (offline): menjalankan gitleaks"
    )
    r_resp = client.get(f"/assessments/{assessment_id}")
    assert r_resp.status_code == 200
    assert "Ringkasan untuk Non-Teknis" not in r_resp.text

    store.update_status(assessment_id, status=JobStatus.FAILED, stage="Gagal", error_message="err")
    f_resp = client.get(f"/assessments/{assessment_id}")
    assert f_resp.status_code == 200
    assert "Ringkasan untuk Non-Teknis" not in f_resp.text

    # Simpan hasil DONE dengan payload XSS pada nama paket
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
    assert "Ringkasan untuk Non-Teknis" in d_resp.text
    assert xss_pkg not in d_resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in d_resp.text
    assert "Semua (3)" in d_resp.text
    assert "CRITICAL + HIGH (2)" in d_resp.text
    assert "Kunci Rahasia (1)" in d_resp.text
    assert "Keamanan CI (1)" in d_resp.text
    assert "Komponen Usang (1)" in d_resp.text

    json_resp = client.get(f"/assessments/{assessment_id}/export/json")
    assert json_resp.status_code == 200
    data = json.loads(json_resp.text)
    assert "executive_summary" in data
    assert data["executive_summary"]["headline"]

    md_resp = client.get(f"/assessments/{assessment_id}/export/markdown")
    assert md_resp.status_code == 200
    assert md_resp.text.index("## Ringkasan untuk Non-Teknis") < md_resp.text.index(
        "## Ringkasan Teknis"
    )
