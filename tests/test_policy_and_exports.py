"""Offline unit tests for Policy Gate, SARIF 2.1.0 export, and standalone HTML report."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from oss_assess.config import AppSettings
from oss_assess.policy import evaluate_policy, normalize_policy_profile
from oss_assess.report import render_html_report, render_markdown_report, render_sarif_report


def _base_assessment(
    *,
    findings: list[dict[str, Any]] | None = None,
    scanner_runs: list[dict[str, Any]] | None = None,
    coverage_complete: bool = True,
    is_partial_score: bool = False,
    license_counts: dict[str, int] | None = None,
    owner: str = "octocat",
    repo_name: str = "demo-repo",
) -> dict[str, Any]:
    runs = scanner_runs if scanner_runs is not None else [
        {
            "scanner_name": "osv-scanner",
            "phase": "SCAN",
            "status": "PASS",
            "binary_version": "2.8.1",
            "finding_count": 0,
            "duration_ms": 120,
            "reason": "No vulnerabilities detected.",
        },
        {
            "scanner_name": "gitleaks",
            "phase": "SCAN",
            "status": "PASS",
            "binary_version": "8.30.1",
            "finding_count": 0,
            "duration_ms": 80,
            "reason": "No secrets detected.",
        },
    ]
    finding_list = findings if findings is not None else []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in finding_list:
        sev = str(f.get("severity") or "INFO").upper()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    sbom_summary: dict[str, Any] = {}
    if license_counts is not None:
        sbom_summary = {
            "bom_format": "CycloneDX",
            "spec_version": "1.5",
            "component_count": sum(license_counts.values()),
            "ecosystem_counts": {"npm": sum(license_counts.values())},
            "license_counts": license_counts,
        }

    return {
        "id": "a" * 32,
        "owner": owner,
        "repo_name": repo_name,
        "display_url": f"https://github.com/{owner}/{repo_name}",
        "ref": "main",
        "base_ref": None,
        "status": "DONE",
        "stage": "Completed",
        "risk_score": 0 if not finding_list else 48,
        "risk_level": "NONE" if not finding_list and coverage_complete else "HIGH",
        "verdict_label": "No Findings (Full Coverage)" if not finding_list else "High Risk",
        "is_partial_score": is_partial_score,
        "coverage_complete": coverage_complete,
        "total_findings": len(finding_list),
        "severity_counts": sev_counts,
        "score_breakdown": [
            {
                "domain": "dependencies",
                "label": "Third-Party Dependencies",
                "severity": "Third-Party Dependencies",
                "count": len(finding_list),
                "top_severity": "HIGH" if finding_list else "INFO",
                "peak_risk_pct": 55.0 if finding_list else 0.0,
                "domain_risk_pct": 55.0 if finding_list else 0.0,
                "ceiling_pct": 95,
                "confidence_range": "0.85",
                "cvss_source": "CVSS qualitative band midpoint",
            }
        ]
        if finding_list
        else [],
        "summary_note": "Test assessment.",
        "created_at": "2026-03-01T00:00:00Z",
        "finished_at": "2026-03-01T00:01:00Z",
        "selected_scanners": ["osv-scanner", "gitleaks"],
        "repo_profile": {
            "commit_sha": "deadbeef1234",
            "detected_ecosystems": ["npm"],
            "has_github_workflows": False,
            "workflow_files": [],
            "has_iac_files": False,
            "iac_files": [],
            "sbom_summary": sbom_summary,
        },
        "scanner_runs": runs,
        "findings": finding_list,
    }


def test_normalize_policy_profile_and_config_from_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert normalize_policy_profile(None) == "standard"
    assert normalize_policy_profile("") == "standard"
    assert normalize_policy_profile("  STRICT ") == "strict"
    assert normalize_policy_profile("Advisory") == "advisory"
    with pytest.raises(ValueError, match="Invalid policy profile"):
        normalize_policy_profile("unknown")

    monkeypatch.setenv("OSS_ASSESS_DEFAULT_POLICY", "strict")
    assert AppSettings.from_env().default_policy == "strict"

    monkeypatch.setenv("OSS_ASSESS_DEFAULT_POLICY", "not-a-valid-profile")
    assert AppSettings.from_env().default_policy == "standard"


def test_policy_gate_clean_complete_assessment_passes_all_profiles() -> None:
    assessment = _base_assessment(license_counts={"MIT": 5, "Apache-2.0": 3})
    for profile in ("standard", "strict", "advisory"):
        res = evaluate_policy(assessment, profile_name=profile)
        assert res.verdict == "PASS"
        assert res.failed_count == 0
        assert res.warned_count == 0
        assert res.passed_count == len(res.rules)


@pytest.mark.parametrize("bad_status", ["ERROR", "TIMEOUT", "NOT_SELECTED"])
def test_policy_gate_incomplete_coverage_never_passes(bad_status: str) -> None:
    assessment = _base_assessment(
        scanner_runs=[
            {
                "scanner_name": "osv-scanner",
                "phase": "SCAN",
                "status": "PASS",
                "finding_count": 0,
                "duration_ms": 50,
            },
            {
                "scanner_name": "trivy",
                "phase": "SCAN",
                "status": bad_status,
                "finding_count": 0,
                "duration_ms": 0,
                "reason": f"Scanner status {bad_status}",
            },
        ],
        coverage_complete=False,
        is_partial_score=True,
    )
    assert evaluate_policy(assessment, profile_name="standard").verdict == "WARN"
    assert evaluate_policy(assessment, profile_name="strict").verdict == "FAIL"
    assert evaluate_policy(assessment, profile_name="advisory").verdict == "WARN"


def test_policy_gate_critical_finding_profiles() -> None:
    assessment = _base_assessment(
        findings=[
            {
                "finding_id": "osv:GHSA-crit",
                "scanner": "osv-scanner",
                "severity": "CRITICAL",
                "category": "dependency-vulnerability",
                "title": "Critical RCE in demo-pkg",
                "file_path": "package-lock.json",
                "line_number": 12,
                "metadata": {"cvss_score": 9.8},
            }
        ]
    )
    assert evaluate_policy(assessment, profile_name="standard").verdict == "FAIL"
    assert evaluate_policy(assessment, profile_name="strict").verdict == "FAIL"
    advisory = evaluate_policy(assessment, profile_name="advisory")
    assert advisory.verdict == "WARN"
    assert advisory.failed_count == 0
    assert advisory.warned_count >= 1


def test_policy_gate_actionable_vs_low_signal_secrets() -> None:
    # Low-signal placeholder secret (is_low_signal=True) does NOT trigger secret-leak FAIL
    low_signal_assessment = _base_assessment(
        findings=[
            {
                "finding_id": "gl-placeholder",
                "scanner": "gitleaks",
                "severity": "LOW",
                "category": "secret-leak",
                "title": "Example token",
                "file_path": ".env.example",
                "line_number": 3,
                "metadata": {"is_low_signal": True},
            }
        ]
    )
    std_low = evaluate_policy(low_signal_assessment, profile_name="standard")
    assert std_low.verdict == "PASS"
    assert any(r.rule_id == "no-actionable-secrets" and r.status == "PASS" for r in std_low.rules)

    # Real actionable secret triggers FAIL in standard and strict, WARN in advisory
    actionable_assessment = _base_assessment(
        findings=[
            {
                "finding_id": "gl-real",
                "scanner": "gitleaks",
                "severity": "HIGH",
                "category": "secret-leak",
                "title": "Exposed API token",
                "file_path": "src/config.py",
                "line_number": 10,
                "metadata": {"is_low_signal": False},
            }
        ]
    )
    assert evaluate_policy(actionable_assessment, profile_name="standard").verdict == "FAIL"
    assert evaluate_policy(actionable_assessment, profile_name="strict").verdict == "FAIL"
    assert evaluate_policy(actionable_assessment, profile_name="advisory").verdict == "WARN"


def test_policy_gate_sbom_copyleft_licenses() -> None:
    gpl_assessment = _base_assessment(license_counts={"MIT": 10, "GPL-3.0-only": 1})
    assert evaluate_policy(gpl_assessment, profile_name="standard").verdict == "WARN"
    assert evaluate_policy(gpl_assessment, profile_name="strict").verdict == "FAIL"
    assert evaluate_policy(gpl_assessment, profile_name="advisory").verdict == "WARN"

    # LGPL is excluded in standard, but blocked in strict
    lgpl_assessment = _base_assessment(license_counts={"MIT": 10, "LGPL-2.1-only": 2})
    assert evaluate_policy(lgpl_assessment, profile_name="standard").verdict == "PASS"
    assert evaluate_policy(lgpl_assessment, profile_name="strict").verdict == "FAIL"


def test_policy_gate_malcontent_diff_escalations_and_strict_warnings() -> None:
    high_diff = _base_assessment(
        findings=[
            {
                "finding_id": "malcontent-diff:bin/run.sh:modified",
                "scanner": "malcontent-diff",
                "severity": "HIGH",
                "category": "behavioral-diff",
                "title": "Escalated capability",
                "file_path": "bin/run.sh",
            }
        ]
    )
    assert evaluate_policy(high_diff, profile_name="standard").verdict == "WARN"
    assert evaluate_policy(high_diff, profile_name="strict").verdict == "FAIL"

    crit_diff = _base_assessment(
        findings=[
            {
                "finding_id": "malcontent-diff:bin/run.sh:added",
                "scanner": "malcontent-diff",
                "severity": "CRITICAL",
                "category": "behavioral-diff",
                "title": "Critical new capability",
                "file_path": "bin/run.sh",
            }
        ]
    )
    assert evaluate_policy(crit_diff, profile_name="standard").verdict == "FAIL"
    assert evaluate_policy(crit_diff, profile_name="strict").verdict == "FAIL"
    assert evaluate_policy(crit_diff, profile_name="advisory").verdict == "WARN"

    # Strict warns on MEDIUM findings and missing provenance
    prov_only = _base_assessment(
        findings=[
            {
                "finding_id": "provenance:unverified:app.tar.gz",
                "scanner": "provenance",
                "severity": "LOW",
                "category": "supply-chain-provenance",
                "title": "Missing attestation",
            }
        ]
    )
    assert evaluate_policy(prov_only, profile_name="standard").verdict == "PASS"
    assert evaluate_policy(prov_only, profile_name="strict").verdict == "WARN"


def test_sarif_2_1_0_export_structure_mapping_and_sanitization() -> None:
    assessment = _base_assessment(
        scanner_runs=[
            {
                "scanner_name": "opengrep",
                "phase": "SCAN",
                "status": "FINDINGS",
                "binary_version": "2.3.0",
                "finding_count": 3,
                "duration_ms": 210,
                "reason": "Found 3 findings.",
            },
            {
                "scanner_name": "trivy",
                "phase": "SCAN",
                "status": "ERROR",
                "binary_version": "0.77.0",
                "finding_count": 0,
                "duration_ms": 15,
                "reason": "Failed to scan /Users/secretuser/clones/abc/Dockerfile",
            },
            {
                "scanner_name": "actionlint",
                "phase": "SCAN",
                "status": "TIMEOUT",
                "binary_version": "1.7.12",
                "finding_count": 0,
                "duration_ms": 120000,
                "reason": "Timed out after 120s.",
            },
        ],
        findings=[
            {
                "finding_id": "og:backdoor:1",
                "scanner": "opengrep",
                "severity": "CRITICAL",
                "category": "sast",
                "title": "Remote pipe-to-shell pattern",
                "description": "Detected shell download-and-execute in /Users/alice/tmp/install.sh",
                "file_path": "/scripts/install.sh",
                "line_number": 14,
                "evidence": "sample_pipe_to_shell_evidence",
                "metadata": {
                    "rule_id": "remote-pipe-shell",
                    "cvss_score": 9.1,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                },
            },
            {
                "finding_id": "og:warn:2",
                "scanner": "opengrep",
                "severity": "MEDIUM",
                "category": "sast",
                "title": "Dynamic eval usage",
                "file_path": "./src/app.js",
                "line_number": 22,
                "metadata": {"rule_id": "dynamic-eval"},
            },
            {
                "finding_id": "og:info:3",
                "scanner": "opengrep",
                "severity": "LOW",
                "category": "sast",
                "title": "Minor note",
                "file_path": "/Users/alice/clones/xyz/notes.txt",
                "line_number": 1,
                "metadata": {"rule_id": "minor-note", "is_low_signal": True},
            },
        ],
        coverage_complete=False,
        is_partial_score=True,
    )

    sarif_str = render_sarif_report(assessment)
    sarif_str_2 = render_sarif_report(assessment)
    assert sarif_str == sarif_str_2  # Deterministic output & fingerprints

    doc = json.loads(sarif_str)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(doc["runs"]) == 3

    og_run = doc["runs"][0]
    assert og_run["tool"]["driver"]["name"] == "opengrep"
    assert og_run["tool"]["driver"]["version"] == "2.3.0"
    assert og_run["invocations"][0]["executionSuccessful"] is True
    assert len(og_run["results"]) == 3

    levels = [r["level"] for r in og_run["results"]]
    assert levels == ["error", "warning", "note"]

    # Normalized relative URIs & no host path leakage
    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in og_run["results"]
    ]
    assert uris == ["scripts/install.sh", "src/app.js", "notes.txt"]
    assert all(not u.startswith("/") for u in uris)
    assert "/Users/alice" not in sarif_str
    assert "/Users/secretuser" not in sarif_str
    assert og_run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 14
    assert og_run["results"][0]["properties"]["cvss_score"] == 9.1
    assert og_run["results"][2]["properties"]["is_low_signal"] is True
    assert len(og_run["results"][0]["partialFingerprints"]["primaryLocationLineHash"]) == 64

    # ERROR & TIMEOUT runs MUST report executionSuccessful=False with notifications
    trivy_run = doc["runs"][1]
    assert trivy_run["invocations"][0]["executionSuccessful"] is False
    assert trivy_run["invocations"][0]["toolExecutionNotifications"][0]["level"] == "error"

    actionlint_run = doc["runs"][2]
    assert actionlint_run["invocations"][0]["executionSuccessful"] is False
    actionlint_notif = actionlint_run["invocations"][0]["toolExecutionNotifications"][0]
    assert actionlint_notif["descriptor"]["id"] == "status/timeout"


def test_standalone_html_report_self_contained_and_xss_safe() -> None:
    xss = "<script>alert(1)</script>"
    assessment = _base_assessment(
        owner="octocat",
        repo_name=f"xss-{xss}",
        license_counts={"MIT": 4, "GPL-3.0-only": 1},
        findings=[
            {
                "finding_id": "gl-xss",
                "scanner": "gitleaks",
                "severity": "HIGH",
                "category": "secret-leak",
                "title": f"Leaked secret {xss}",
                "description": f"Details {xss}",
                "file_path": f"src/{xss}.py",
                "line_number": 9,
                "evidence": f"match={xss}",
            }
        ],
    )

    html = render_html_report(assessment, policy_profile="strict")
    assert "<!DOCTYPE html>" in html
    assert "Policy Gate" in html
    assert "Strict / Production" in html
    assert "FAIL" in html
    assert "Risk Score Summary &amp; Multi-Domain Breakdown" in html
    assert "Multi-Domain Probabilistic Risk Model" in html
    assert "Executive Summary" in html
    assert "What Was Found" in html
    assert "Significance" in html
    assert "Potential Impact" in html
    assert "Why It Matters" in html
    assert "Software Bill of Materials (SBOM)" in html
    assert "Scanner Execution Matrix" in html
    assert "Prioritized Security Findings" in html

    # Strictly self-contained: zero <script> tags and zero external CDN stylesheet/script links
    assert "<script" not in html.lower()
    assert not re.search(r'(?:href|src)\s*=\s*["\']https?://', html, flags=re.IGNORECASE)

    # Strict XSS escaping
    assert xss not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

    # Markdown export also includes Policy Gate section
    md = render_markdown_report(assessment, policy_profile="strict")
    assert "## Policy Gate" in md
    assert "Strict / Production" in md
