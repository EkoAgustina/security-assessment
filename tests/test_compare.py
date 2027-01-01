"""Offline unit tests for assessment comparison, historical drift, SBOM diff, and exports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from oss_assess.compare import compare_assessments
from oss_assess.report import render_comparison_json, render_comparison_markdown


def _make_assessment(
    aid: str,
    *,
    risk_score: int = 0,
    risk_level: str = "NONE",
    coverage_complete: bool = True,
    is_partial_score: bool = False,
    scanner_runs: list[dict[str, Any]] | None = None,
    findings: list[dict[str, Any]] | None = None,
    score_breakdown: list[dict[str, Any]] | None = None,
    ref: str = "main",
    commit_sha: str = "abc1234",
    created_at: str = "2026-03-01T00:00:00Z",
) -> dict[str, Any]:
    runs = (
        scanner_runs
        if scanner_runs is not None
        else [
            {
                "scanner_name": "osv-scanner",
                "phase": "SCAN",
                "status": "PASS",
                "binary_version": "2.8.1",
                "finding_count": 0,
                "reason": "No vulnerabilities found.",
            },
            {
                "scanner_name": "gitleaks",
                "phase": "SCAN",
                "status": "PASS",
                "binary_version": "8.30.1",
                "finding_count": 0,
                "reason": "No secrets found.",
            },
        ]
    )
    flist = findings if findings is not None else []
    return {
        "id": aid,
        "owner": "octocat",
        "repo_name": "drift-demo",
        "display_url": "https://github.com/octocat/drift-demo",
        "ref": ref,
        "base_ref": None,
        "status": "DONE",
        "stage": "Completed",
        "risk_score": risk_score,
        "risk_level": risk_level,
        "verdict_label": f"{risk_level} Risk",
        "is_partial_score": is_partial_score,
        "coverage_complete": coverage_complete,
        "total_findings": len(flist),
        "severity_counts": {},
        "score_breakdown": score_breakdown or [],
        "repo_profile": {
            "commit_sha": commit_sha,
            "detected_ecosystems": ["npm"],
            "sbom_summary": {},
        },
        "scanner_runs": runs,
        "findings": flist,
        "created_at": created_at,
        "finished_at": created_at,
    }


def test_risk_score_domain_deltas_and_policy_transitions() -> None:
    base = _make_assessment(
        "a" * 32,
        risk_score=0,
        risk_level="NONE",
        score_breakdown=[],
    )
    target = _make_assessment(
        "b" * 32,
        risk_score=74,
        risk_level="CRITICAL",
        scanner_runs=[
            {
                "scanner_name": "osv-scanner",
                "phase": "SCAN",
                "status": "FINDINGS",
                "binary_version": "2.8.1",
                "finding_count": 1,
                "reason": "1 advisory.",
            },
            {
                "scanner_name": "gitleaks",
                "phase": "SCAN",
                "status": "PASS",
                "binary_version": "8.30.1",
                "finding_count": 0,
                "reason": "Clean.",
            },
        ],
        findings=[
            {
                "finding_id": "osv:GHSA-crit-1",
                "scanner": "osv-scanner",
                "severity": "CRITICAL",
                "category": "dependency-vulnerability",
                "title": "Critical RCE in demo",
                "file_path": "package-lock.json",
                "line_number": 5,
                "metadata": {"vuln_id": "GHSA-crit-1"},
            }
        ],
        score_breakdown=[
            {
                "domain": "dependencies",
                "label": "Third-Party Dependencies",
                "domain_risk_pct": 74.0,
            }
        ],
    )

    std = compare_assessments(base, target, policy_profile="standard")
    assert std["risk_drift"]["score_delta"] == 74
    assert std["risk_drift"]["direction"] == "worsened"
    assert std["risk_drift"]["domain_deltas"] == [
        {
            "domain": "dependencies",
            "label": "Third-Party Dependencies",
            "base_risk_pct": 0.0,
            "target_risk_pct": 74.0,
            "delta_pct": 74.0,
        }
    ]
    assert std["policy_drift"]["verdict_transition"] == "PASS -> FAIL"
    assert std["policy_drift"]["verdict_changed"] is True

    strict = compare_assessments(base, target, policy_profile="strict")
    assert strict["policy_drift"]["verdict_transition"] == "PASS -> FAIL"

    advisory = compare_assessments(base, target, policy_profile="advisory")
    assert advisory["policy_drift"]["verdict_transition"] == "PASS -> WARN"

    # Reverse direction -> improved
    improved = compare_assessments(target, base, policy_profile="standard")
    assert improved["risk_drift"]["score_delta"] == -74
    assert improved["risk_drift"]["direction"] == "improved"
    assert improved["policy_drift"]["verdict_transition"] == "FAIL -> PASS"

    # Same score -> unchanged
    unchanged = compare_assessments(base, _make_assessment("c" * 32), policy_profile="standard")
    assert unchanged["risk_drift"]["score_delta"] == 0
    assert unchanged["risk_drift"]["direction"] == "unchanged"


def test_finding_drift_line_shift_tolerance_and_multiset_preservation() -> None:
    base = _make_assessment(
        "1" * 32,
        findings=[
            # Same rule/file whose line shifts from 10 -> 42 and severity changes MEDIUM -> HIGH
            {
                "finding_id": "trivy:AVD-DS-0002:Dockerfile:10",
                "scanner": "trivy",
                "severity": "MEDIUM",
                "category": "iac-misconfiguration",
                "title": "Container runs as root",
                "file_path": "./Dockerfile",
                "line_number": 10,
            },
            # Two duplicates in Base (1 remains in Target -> 1 persistent, 1 resolved)
            {
                "finding_id": "opengrep:eval-b64:src/app.py:20#1",
                "scanner": "opengrep",
                "severity": "HIGH",
                "category": "sast",
                "title": "Obfuscated eval",
                "file_path": "src/app.py",
                "line_number": 20,
                "metadata": {"rule_id": "eval-b64"},
            },
            {
                "finding_id": "opengrep:eval-b64:src/app.py:35#2",
                "scanner": "opengrep",
                "severity": "HIGH",
                "category": "sast",
                "title": "Obfuscated eval",
                "file_path": "src/app.py",
                "line_number": 35,
                "metadata": {"rule_id": "eval-b64"},
            },
            # Duplicate group that grows: 1 in Base -> 2 in Target (1 persistent, 1 introduced)
            {
                "finding_id": "zizmor:unpinned-uses:.github/workflows/ci.yml:11#1",
                "scanner": "zizmor",
                "severity": "LOW",
                "category": "ci-security",
                "title": "Unpinned action",
                "file_path": ".github/workflows/ci.yml",
                "line_number": 11,
                "metadata": {"rule_id": "unpinned-uses"},
            },
        ],
    )
    target = _make_assessment(
        "2" * 32,
        findings=[
            {
                "finding_id": "trivy:AVD-DS-0002:Dockerfile:42",
                "scanner": "trivy",
                "severity": "HIGH",
                "category": "iac-misconfiguration",
                "title": "Container runs as root",
                "file_path": "Dockerfile",
                "line_number": 42,
            },
            {
                "finding_id": "opengrep:eval-b64:src/app.py:28#1",
                "scanner": "opengrep",
                "severity": "HIGH",
                "category": "sast",
                "title": "Obfuscated eval",
                "file_path": "src/app.py",
                "line_number": 28,
                "metadata": {"rule_id": "eval-b64"},
            },
            {
                "finding_id": "zizmor:unpinned-uses:.github/workflows/ci.yml:12#1",
                "scanner": "zizmor",
                "severity": "LOW",
                "category": "ci-security",
                "title": "Unpinned action",
                "file_path": ".github/workflows/ci.yml",
                "line_number": 12,
                "metadata": {"rule_id": "unpinned-uses"},
            },
            {
                "finding_id": "zizmor:unpinned-uses:.github/workflows/ci.yml:19#2",
                "scanner": "zizmor",
                "severity": "LOW",
                "category": "ci-security",
                "title": "Unpinned action",
                "file_path": ".github/workflows/ci.yml",
                "line_number": 19,
                "metadata": {"rule_id": "unpinned-uses"},
            },
            {
                "finding_id": "gitleaks:aws-key:src/creds.py:3",
                "scanner": "gitleaks",
                "severity": "CRITICAL",
                "category": "secret-leak",
                "title": "Exposed AWS key",
                "file_path": "src/creds.py",
                "line_number": 3,
                "metadata": {"rule_id": "aws-key"},
            },
        ],
    )

    comp = compare_assessments(base, target)
    drift = comp["findings_drift"]

    assert drift["persistent_count"] == 3
    assert drift["resolved_count"] == 1
    assert drift["introduced_count"] == 2

    # Check severity-changed persistent finding survived line shift
    trivy_persistent = [f for f in drift["persistent"] if f["scanner"] == "trivy"]
    assert len(trivy_persistent) == 1
    assert trivy_persistent[0]["base_severity"] == "MEDIUM"
    assert trivy_persistent[0]["target_severity"] == "HIGH"
    assert trivy_persistent[0]["severity_changed"] is True

    # Introduced sorted CRITICAL before LOW
    assert [f["severity"] for f in drift["introduced"]] == ["CRITICAL", "LOW"]
    assert drift["introduced_severity_counts"]["CRITICAL"] == 1
    assert drift["introduced_severity_counts"]["LOW"] == 1
    assert drift["resolved"][0]["scanner"] == "opengrep"


def test_fail_safe_scanner_coverage_mismatch_flags_uncertain_findings() -> None:
    base = _make_assessment(
        "3" * 32,
        coverage_complete=False,
        is_partial_score=True,
        scanner_runs=[
            {
                "scanner_name": "gitleaks",
                "phase": "SCAN",
                "status": "FINDINGS",
                "binary_version": "8.30.1",
                "finding_count": 1,
                "reason": "1 secret.",
            },
            {
                "scanner_name": "trivy",
                "phase": "SCAN",
                "status": "NOT_SELECTED",
                "finding_count": 0,
                "reason": "Not selected.",
            },
        ],
        findings=[
            {
                "finding_id": "gl-1",
                "scanner": "gitleaks",
                "severity": "HIGH",
                "category": "secret-leak",
                "title": "Token in base",
                "file_path": "config.py",
            }
        ],
    )
    target = _make_assessment(
        "4" * 32,
        coverage_complete=False,
        is_partial_score=True,
        scanner_runs=[
            {
                "scanner_name": "gitleaks",
                "phase": "SCAN",
                "status": "TIMEOUT",
                "binary_version": "8.30.1",
                "finding_count": 0,
                "reason": "Timed out after 120s.",
            },
            {
                "scanner_name": "trivy",
                "phase": "SCAN",
                "status": "FINDINGS",
                "binary_version": "0.77.0",
                "finding_count": 1,
                "reason": "1 IaC issue.",
            },
        ],
        findings=[
            {
                "finding_id": "trivy:AVD-1:Dockerfile:1",
                "scanner": "trivy",
                "severity": "MEDIUM",
                "category": "iac-misconfiguration",
                "title": "Root user",
                "file_path": "Dockerfile",
            }
        ],
    )

    comp = compare_assessments(base, target)
    assert comp["coverage_changed"] is True
    assert comp["scanners_only_in_base"] == ["gitleaks"]
    assert comp["scanners_only_in_target"] == ["trivy"]
    assert "gitleaks" in comp["coverage_warning"]
    assert "trivy" in comp["coverage_warning"]
    assert "must not be assumed fixed" in comp["coverage_warning"]

    drift = comp["findings_drift"]
    assert drift["resolved_count"] == 1
    assert drift["resolved"][0]["coverage_uncertain"] is True
    assert drift["introduced_count"] == 1
    assert drift["introduced"][0]["coverage_uncertain"] is True
    assert drift["uncertain_resolved_count"] == 1
    assert drift["uncertain_introduced_count"] == 1


def test_sbom_and_license_drift_and_honest_missing_sbom(tmp_path: Path) -> None:
    base_id = "a" * 32
    target_id = "b" * 32
    base = _make_assessment(base_id)
    target = _make_assessment(target_id)

    # 1. Missing both SBOM files -> honest available=False
    missing_both = compare_assessments(base, target, sboms_dir=tmp_path)
    assert missing_both["sbom_drift"]["available"] is False
    assert "unavailable" in missing_both["sbom_drift"]["reason"].lower()

    # 2. Only Base SBOM exists -> still honest available=False
    base_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "lodash",
                "version": "4.17.20",
                "purl": "pkg:npm/lodash@4.17.20",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "type": "library",
                "name": "old-lib",
                "version": "1.0.0",
                "purl": "pkg:npm/old-lib@1.0.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        ],
    }
    (tmp_path / f"{base_id}.cdx.json").write_text(json.dumps(base_sbom), encoding="utf-8")
    missing_target = compare_assessments(base, target, sboms_dir=tmp_path)
    assert missing_target["sbom_drift"]["available"] is False
    assert "Target" in missing_target["sbom_drift"]["reason"]

    # 3. Both SBOMs exist -> added, removed, updated, and newly introduced GPL copyleft
    target_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "type": "library",
                "name": "copyleft-pkg",
                "version": "2.0.0",
                "purl": "pkg:npm/copyleft-pkg@2.0.0",
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
            },
        ],
    }
    (tmp_path / f"{target_id}.cdx.json").write_text(json.dumps(target_sbom), encoding="utf-8")

    comp = compare_assessments(base, target, sboms_dir=tmp_path)
    sbom = comp["sbom_drift"]
    assert sbom["available"] is True
    assert sbom["base_component_count"] == 2
    assert sbom["target_component_count"] == 2
    assert [c["name"] for c in sbom["added_components"]] == ["copyleft-pkg"]
    assert [c["name"] for c in sbom["removed_components"]] == ["old-lib"]
    assert sbom["updated_components"] == [
        {
            "name": "lodash",
            "type": "library",
            "base_version": "4.17.20",
            "target_version": "4.17.21",
        }
    ]
    lic = sbom["license_changes"]
    assert lic["added_licenses"] == ["GPL-3.0-only"]
    assert lic["removed_licenses"] == ["Apache-2.0"]
    assert lic["newly_introduced_copyleft"] == ["GPL-3.0-only"]


def test_comparison_markdown_and_json_exports_escape_and_sanitize(tmp_path: Path) -> None:
    base = _make_assessment(
        "c" * 32,
        scanner_runs=[
            {
                "scanner_name": "opengrep",
                "phase": "SCAN",
                "status": "NOT_SELECTED",
                "finding_count": 0,
                "reason": "Not selected.",
            }
        ],
    )
    target = _make_assessment(
        "d" * 32,
        risk_score=60,
        risk_level="HIGH",
        scanner_runs=[
            {
                "scanner_name": "opengrep",
                "phase": "SCAN",
                "status": "FINDINGS",
                "binary_version": "2.3.0",
                "finding_count": 1,
                "reason": "Found 1 finding.",
            }
        ],
        findings=[
            {
                "finding_id": "og-1",
                "scanner": "opengrep",
                "severity": "HIGH",
                "category": "sast",
                "title": "Shell pipe | /Users/alice/secret-clone/run.sh",
                "file_path": "/Users/alice/secret-clone/run.sh",
                "line_number": 7,
            }
        ],
    )

    comp = compare_assessments(base, target, sboms_dir=tmp_path)
    json_out = render_comparison_json(comp)
    assert json.loads(json_out)["findings_drift"]["introduced_count"] == 1

    md_out = render_comparison_markdown(comp)
    assert "# Assessment Comparison & Drift Report: octocat/drift-demo" in md_out
    assert "## Coverage Warning" in md_out
    assert "Coverage Changed" in md_out
    assert r"Shell pipe \|" in md_out
    assert "/Users/alice" not in md_out
    assert "SBOM artifact is unavailable" in md_out
