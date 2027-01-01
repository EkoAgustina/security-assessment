"""Deterministic, fail-safe Policy Gate evaluator for security assessments.

Evaluates assessment results against built-in compliance profiles (`standard`, `strict`,
`advisory`) without ever mutating the Multi-Domain Probabilistic Risk Score in `scoring.py`.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

POLICY_PROFILES: tuple[str, ...] = ("standard", "strict", "advisory")
PROFILE_LABELS: dict[str, str] = {
    "standard": "Standard",
    "strict": "Strict / Production",
    "advisory": "Advisory / Research",
}

_STRONG_COPYLEFT_TOKENS = frozenset({"GPL", "AGPL", "SSPL", "EUPL"})
_STRONG_COPYLEFT_PREFIXES = ("GPLV", "AGPLV", "SSPLV", "EUPLV")
_LGPL_TOKENS = frozenset({"LGPL"})
_LGPL_PREFIXES = ("LGPLV",)
_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")


class PolicyRuleResult(BaseModel):
    rule_id: str
    label: str
    status: str  # "PASS" | "WARN" | "FAIL"
    detail: str


class PolicyEvaluation(BaseModel):
    profile: str
    profile_label: str
    verdict: str  # "PASS" | "WARN" | "FAIL"
    summary: str
    failed_count: int = 0
    warned_count: int = 0
    passed_count: int = 0
    rules: list[PolicyRuleResult] = Field(default_factory=list)


def normalize_policy_profile(raw: str | None, *, default: str = "standard") -> str:
    """Validate and normalize a policy profile name; raise ValueError if invalid."""
    if raw is None or not str(raw).strip():
        return default
    candidate = str(raw).strip().lower()
    if candidate not in POLICY_PROFILES:
        allowed = ", ".join(POLICY_PROFILES)
        raise ValueError(f"Invalid policy profile {raw!r}. Allowed profiles: {allowed}.")
    return candidate


def _is_low_signal_secret(finding: dict[str, Any]) -> bool:
    meta = finding.get("metadata") or {}
    return bool(
        meta.get("is_low_signal")
        or meta.get("possible_placeholder")
        or meta.get("low_signal_hint")
    )


def _detect_copyleft_licenses(
    license_counts: dict[str, Any], *, include_lgpl: bool
) -> list[str]:
    """Return sorted list of matching copyleft license labels from SBOM license_counts."""
    matched: list[str] = []
    for raw_license, count in license_counts.items():
        if not raw_license or (isinstance(count, (int, float)) and count <= 0):
            continue
        lic_str = str(raw_license).strip()
        tokens = [tok.upper() for tok in _TOKEN_SPLIT_RE.split(lic_str) if tok]
        is_strong = any(
            tok in _STRONG_COPYLEFT_TOKENS or tok.startswith(_STRONG_COPYLEFT_PREFIXES)
            for tok in tokens
        )
        is_lgpl = any(
            tok in _LGPL_TOKENS or tok.startswith(_LGPL_PREFIXES) for tok in tokens
        )
        if is_strong or (include_lgpl and is_lgpl):
            matched.append(lic_str)
    return sorted(set(matched))


def _is_incomplete_coverage(assessment: dict[str, Any]) -> tuple[bool, list[str]]:
    runs: list[dict[str, Any]] = list(assessment.get("scanner_runs") or [])
    incomplete_scanners: list[str] = []
    for run in runs:
        status = str(run.get("status") or "").upper()
        if status in {"ERROR", "TIMEOUT", "NOT_SELECTED", "SKIPPED"}:
            name = str(run.get("scanner_name") or "scanner")
            incomplete_scanners.append(f"{name} ({status})")

    is_partial = bool(assessment.get("is_partial_score"))
    coverage_flag = assessment.get("coverage_complete")
    has_no_runs = len(runs) == 0
    incomplete = (
        bool(incomplete_scanners)
        or is_partial
        or (coverage_flag is False)
        or has_no_runs
    )
    return incomplete, incomplete_scanners


def evaluate_policy(
    assessment: dict[str, Any],
    *,
    profile_name: str | None = None,
) -> PolicyEvaluation:
    """Evaluate an assessment deterministically against a built-in compliance profile."""
    profile = normalize_policy_profile(profile_name, default="standard")
    profile_label = PROFILE_LABELS[profile]

    findings: list[dict[str, Any]] = list(assessment.get("findings") or [])
    profile_data = assessment.get("repo_profile") or {}
    sbom_summary = profile_data.get("sbom_summary") or {}
    license_counts = (
        sbom_summary.get("license_counts")
        if isinstance(sbom_summary, dict) and isinstance(sbom_summary.get("license_counts"), dict)
        else {}
    )

    critical_findings = [
        f for f in findings if str(f.get("severity") or "").upper() == "CRITICAL"
    ]
    high_findings = [
        f for f in findings if str(f.get("severity") or "").upper() == "HIGH"
    ]
    medium_findings = [
        f for f in findings if str(f.get("severity") or "").upper() == "MEDIUM"
    ]
    actionable_secrets = [
        f
        for f in findings
        if f.get("scanner") == "gitleaks" and not _is_low_signal_secret(f)
    ]
    crit_diff_findings = [
        f
        for f in findings
        if f.get("scanner") == "malcontent-diff"
        and str(f.get("severity") or "").upper() == "CRITICAL"
    ]
    high_diff_findings = [
        f
        for f in findings
        if f.get("scanner") == "malcontent-diff"
        and str(f.get("severity") or "").upper() == "HIGH"
    ]
    provenance_warnings = [f for f in findings if f.get("scanner") == "provenance"]

    incomplete_coverage, incomplete_scanners = _is_incomplete_coverage(assessment)
    strong_copyleft = _detect_copyleft_licenses(license_counts, include_lgpl=False)
    all_copyleft = _detect_copyleft_licenses(license_counts, include_lgpl=True)

    rules: list[PolicyRuleResult] = []

    if profile == "strict":
        rules.append(
            PolicyRuleResult(
                rule_id="complete-scanner-coverage",
                label="Complete Scanner Coverage",
                status="FAIL" if incomplete_coverage else "PASS",
                detail=(
                    "Incomplete coverage blocks release under strict policy: "
                    + (", ".join(incomplete_scanners[:6]) or "partial score recorded")
                    + "."
                    if incomplete_coverage
                    else "All registered scanners completed successfully."
                ),
            )
        )
        crit_high_total = len(critical_findings) + len(high_findings)
        rules.append(
            PolicyRuleResult(
                rule_id="no-critical-or-high-findings",
                label="Zero Critical or High Findings",
                status="FAIL" if crit_high_total > 0 else "PASS",
                detail=(
                    f"Found {len(critical_findings)} CRITICAL and {len(high_findings)} HIGH "
                    "finding(s)."
                    if crit_high_total > 0
                    else "No CRITICAL or HIGH findings detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="no-actionable-secrets",
                label="No Actionable Exposed Secrets",
                status="FAIL" if actionable_secrets else "PASS",
                detail=(
                    f"{len(actionable_secrets)} actionable secret finding(s) detected by Gitleaks."
                    if actionable_secrets
                    else "No actionable exposed secrets detected."
                ),
            )
        )
        diff_total = len(crit_diff_findings) + len(high_diff_findings)
        rules.append(
            PolicyRuleResult(
                rule_id="no-behavioral-diff-escalation",
                label="No High/Critical Behavioral Diff Escalation",
                status="FAIL" if diff_total > 0 else "PASS",
                detail=(
                    f"{len(crit_diff_findings)} CRITICAL and {len(high_diff_findings)} HIGH "
                    "malcontent-diff escalation(s) detected."
                    if diff_total > 0
                    else "No High or Critical behavioral capability escalations detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="sbom-copyleft-license",
                label="No Copyleft / LGPL Licenses in SBOM",
                status="FAIL" if all_copyleft else "PASS",
                detail=(
                    "Restricted copyleft license(s) detected in SBOM: "
                    f"{', '.join(all_copyleft[:5])}."
                    if all_copyleft
                    else "No GPL, AGPL, SSPL, EUPL, or LGPL licenses detected in SBOM."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="no-medium-findings",
                label="No Medium Findings",
                status="WARN" if medium_findings else "PASS",
                detail=(
                    f"{len(medium_findings)} MEDIUM finding(s) require review."
                    if medium_findings
                    else "No MEDIUM findings detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="release-provenance-verified",
                label="Release Provenance Verified",
                status="WARN" if provenance_warnings else "PASS",
                detail=(
                    "Latest release artifact lacks verified attestation or Cosign signature."
                    if provenance_warnings
                    else "No missing provenance warnings recorded."
                ),
            )
        )
    else:
        # Both "standard" and "advisory" share the same rule set; "advisory" downgrades FAIL -> WARN
        def _status(triggered: bool, severity_status: str) -> str:
            if not triggered:
                return "PASS"
            if profile == "advisory" and severity_status == "FAIL":
                return "WARN"
            return severity_status

        advisory_note = " (advisory mode: downgraded to WARN)" if profile == "advisory" else ""

        rules.append(
            PolicyRuleResult(
                rule_id="no-critical-findings",
                label="No Critical Findings",
                status=_status(bool(critical_findings), "FAIL"),
                detail=(
                    f"{len(critical_findings)} CRITICAL finding(s) detected{advisory_note}."
                    if critical_findings
                    else "No CRITICAL findings detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="no-actionable-secrets",
                label="No Actionable Exposed Secrets",
                status=_status(bool(actionable_secrets), "FAIL"),
                detail=(
                    f"{len(actionable_secrets)} actionable secret finding(s) detected by "
                    f"Gitleaks{advisory_note}."
                    if actionable_secrets
                    else "No actionable exposed secrets detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="no-critical-behavioral-diff",
                label="No Critical Behavioral Diff Escalation",
                status=_status(bool(crit_diff_findings), "FAIL"),
                detail=(
                    f"{len(crit_diff_findings)} CRITICAL malcontent-diff escalation(s) "
                    f"detected{advisory_note}."
                    if crit_diff_findings
                    else "No CRITICAL behavioral capability escalations detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="complete-scanner-coverage",
                label="Complete Scanner Coverage",
                status="WARN" if incomplete_coverage else "PASS",
                detail=(
                    "Partial scanner coverage prevents a PASS verdict: "
                    + (", ".join(incomplete_scanners[:6]) or "partial score recorded")
                    + "."
                    if incomplete_coverage
                    else "All registered scanners completed successfully."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="no-high-findings",
                label="No High Findings",
                status="WARN" if high_findings else "PASS",
                detail=(
                    f"{len(high_findings)} HIGH finding(s) require triage."
                    if high_findings
                    else "No HIGH findings detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="no-high-behavioral-diff",
                label="No High Behavioral Diff Escalation",
                status="WARN" if high_diff_findings else "PASS",
                detail=(
                    f"{len(high_diff_findings)} HIGH malcontent-diff escalation(s) detected."
                    if high_diff_findings
                    else "No HIGH behavioral capability escalations detected."
                ),
            )
        )
        rules.append(
            PolicyRuleResult(
                rule_id="sbom-strong-copyleft-license",
                label="No Strong-Copyleft Licenses in SBOM",
                status="WARN" if strong_copyleft else "PASS",
                detail=(
                    "Strong-copyleft license(s) detected in SBOM: "
                    f"{', '.join(strong_copyleft[:5])}."
                    if strong_copyleft
                    else "No strong-copyleft (GPL/AGPL/SSPL/EUPL) licenses detected in SBOM."
                ),
            )
        )

    failed_count = sum(1 for r in rules if r.status == "FAIL")
    warned_count = sum(1 for r in rules if r.status == "WARN")
    passed_count = sum(1 for r in rules if r.status == "PASS")

    if failed_count > 0:
        verdict = "FAIL"
        summary = (
            f"Policy gate FAILED under {profile_label}: {failed_count} blocking rule(s) failed "
            f"and {warned_count} warning(s) triggered."
        )
    elif warned_count > 0:
        verdict = "WARN"
        summary = (
            f"Policy gate WARN under {profile_label}: {warned_count} rule(s) require review "
            "before approval."
        )
    else:
        verdict = "PASS"
        summary = (
            f"Policy gate PASSED under {profile_label}: all {passed_count} policy checks passed "
            "with complete scanner coverage."
        )

    return PolicyEvaluation(
        profile=profile,
        profile_label=profile_label,
        verdict=verdict,
        summary=summary,
        failed_count=failed_count,
        warned_count=warned_count,
        passed_count=passed_count,
        rules=rules,
    )
