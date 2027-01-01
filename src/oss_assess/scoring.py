"""Academically defensible Multi-Domain Probabilistic Risk Scoring model.

Standards & references:
- FIRST CVSS v3.1 (2019) & v4.0 (2023) Specifications (impact normalization & exact v3.x Base Score)
- OWASP Risk Rating Methodology (likelihood / static-analysis confidence weighting)
- Judea Pearl (1988), Probabilistic Reasoning in Intelligent Systems (Noisy-OR aggregation)
- NIST SP 800-218 SSDF v1.1 (2022) (security domain taxonomy)
- NIST SP 800-30 Rev. 1 (2012) (qualitative risk bands & transparent uncertainty reporting)
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from oss_assess.models import (
    NormalizedFinding,
    RiskLevel,
    RiskSummary,
    ScannerRunResult,
    ScannerStatus,
    Severity,
)

# FIRST CVSS qualitative band midpoints (0.0-10.0) used when no valid CVSS v3.x vector exists
SEVERITY_CVSS_MIDPOINTS: dict[Severity, float] = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 2.5,
    Severity.INFO: 0.0,
}

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

CI_HYGIENE_IDENTS = frozenset({"unpinned-uses", "artipacked"})
VOLUME_DECAY_LAMBDA = 0.35

# FIRST CVSS v3.1 Base Metric numerical weights
_CVSS3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS3_AC = {"L": 0.77, "H": 0.44}
_CVSS3_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS3_UI = {"N": 0.85, "R": 0.62}
_CVSS3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


@dataclass(frozen=True)
class DomainConfig:
    domain_id: str
    label: str
    ceiling: float
    delta: float


DOMAIN_CONFIGS: dict[str, DomainConfig] = {
    "dependencies": DomainConfig("dependencies", "Third-Party Dependencies", 0.95, 0.15),
    "source_code": DomainConfig("source_code", "Source Code Security (SAST)", 0.95, 0.15),
    "secrets": DomainConfig("secrets", "Exposed Secrets & Credentials", 0.90, 0.15),
    "ci_cd": DomainConfig("ci_cd", "CI/CD Workflow Security", 0.70, 0.15),
    "behavior": DomainConfig("behavior", "Behavioral & Capability Signals", 0.85, 0.12),
    "posture": DomainConfig("posture", "Project Maintenance Posture", 0.45, 0.10),
}

SCANNER_TO_DOMAIN: dict[str, str] = {
    "osv-scanner": "dependencies",
    "opengrep": "source_code",
    "gitleaks": "secrets",
    "zizmor": "ci_cd",
    "actionlint": "ci_cd",
    "malcontent": "behavior",
    "scorecard": "posture",
}


def _cvss_roundup(value: float) -> float:
    """Official FIRST CVSS v3.1 Roundup function (Appendix A)."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def compute_cvss3_base_score(vector: str | None) -> float | None:
    """Compute exact FIRST CVSS v3.1 / v3.0 Base Score (0.0-10.0) from a vector string."""
    if not isinstance(vector, str):
        return None
    stripped = vector.strip()
    if not (stripped.startswith("CVSS:3.1/") or stripped.startswith("CVSS:3.0/")):
        return None

    metrics: dict[str, str] = {}
    for segment in stripped.split("/")[1:]:
        if ":" not in segment:
            return None
        key, val = segment.split(":", 1)
        metrics[key.strip().upper()] = val.strip().upper()

    scope = metrics.get("S")
    if scope not in {"U", "C"}:
        return None

    av = _CVSS3_AV.get(metrics.get("AV", ""))
    ac = _CVSS3_AC.get(metrics.get("AC", ""))
    pr_map = _CVSS3_PR_CHANGED if scope == "C" else _CVSS3_PR_UNCHANGED
    pr = pr_map.get(metrics.get("PR", ""))
    ui = _CVSS3_UI.get(metrics.get("UI", ""))
    conf = _CVSS3_CIA.get(metrics.get("C", ""))
    integ = _CVSS3_CIA.get(metrics.get("I", ""))
    avail = _CVSS3_CIA.get(metrics.get("A", ""))

    if None in (av, ac, pr, ui, conf, integ, avail):
        return None

    assert av is not None and ac is not None and pr is not None and ui is not None
    assert conf is not None and integ is not None and avail is not None

    iss = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0.0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw_score = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
    return _cvss_roundup(min(raw_score, 10.0))


def _compute_finding_impact(finding: NormalizedFinding) -> tuple[float, str]:
    """Return normalized impact I_i in [0.0, 1.0] and source label."""
    meta = finding.metadata or {}
    cvss_vector = meta.get("cvss_vector")
    if isinstance(cvss_vector, str) and cvss_vector.strip():
        base_score = compute_cvss3_base_score(cvss_vector)
        if base_score is not None:
            return max(0.0, min(1.0, base_score / 10.0)), "CVSS v3.x vector"

    midpoint = SEVERITY_CVSS_MIDPOINTS.get(finding.severity, 0.0)
    return midpoint / 10.0, "CVSS qualitative band"


def _compute_finding_likelihood(finding: NormalizedFinding) -> float:
    """Return OWASP-aligned static-analysis likelihood/confidence factor L_i in [0.0, 1.0]."""
    meta = finding.metadata or {}
    scanner = finding.scanner

    if scanner == "osv-scanner":
        return 0.80

    if scanner == "opengrep":
        conf = str(meta.get("confidence") or "").strip().upper()
        if conf == "HIGH":
            return 0.90
        if conf == "LOW":
            return 0.45
        return 0.70

    if scanner == "gitleaks":
        if meta.get("possible_placeholder") is True:
            return 0.15
        if meta.get("low_signal_hint") is True:
            return 0.10
        return 0.90

    if scanner == "zizmor":
        ident = str(meta.get("ident") or "").strip().lower()
        conf = str(meta.get("confidence") or "").strip().lower()
        if conf == "low":
            return 0.20
        if ident in CI_HYGIENE_IDENTS:
            return 0.25
        if conf == "high":
            return 0.80
        return 0.55

    if scanner == "actionlint":
        return 0.25

    if scanner == "malcontent":
        if finding.severity == Severity.CRITICAL:
            return 0.75
        if finding.severity == Severity.HIGH:
            return 0.35
        return 0.10

    if scanner == "scorecard":
        return 0.50

    return 0.70


def _domain_for_finding(finding: NormalizedFinding) -> DomainConfig:
    domain_id = SCANNER_TO_DOMAIN.get(finding.scanner, "source_code")
    return DOMAIN_CONFIGS[domain_id]


def calculate_risk_summary(runs: Sequence[ScannerRunResult]) -> RiskSummary:
    """Compute Multi-Domain Probabilistic Risk Score with honest coverage and evidence gates."""
    severity_counts = {sev.value: 0 for sev in Severity}
    status_counts = {status.value: 0 for status in ScannerStatus}
    domain_entries: dict[str, list[tuple[NormalizedFinding, float, float, float, str]]] = {}

    total_findings = 0
    has_serious_signal = False
    has_critical_finding = False

    seen_finding_keys: set[tuple[str, str]] = set()
    for run in runs:
        status_counts[run.status.value] = status_counts.get(run.status.value, 0) + 1
        for finding in run.findings:
            dedup_key = (finding.scanner, finding.finding_id)
            if dedup_key in seen_finding_keys:
                continue
            seen_finding_keys.add(dedup_key)

            total_findings += 1
            severity_counts[finding.severity.value] = (
                severity_counts.get(finding.severity.value, 0) + 1
            )

            impact, impact_source = _compute_finding_impact(finding)
            likelihood = _compute_finding_likelihood(finding)
            risk_i = impact * likelihood

            if finding.severity in {Severity.CRITICAL, Severity.HIGH} and likelihood >= 0.35:
                has_serious_signal = True
            if finding.severity == Severity.CRITICAL and likelihood >= 0.50:
                has_critical_finding = True

            domain_cfg = _domain_for_finding(finding)
            domain_entries.setdefault(domain_cfg.domain_id, []).append(
                (finding, risk_i, impact, likelihood, impact_source)
            )

    domain_risks: list[float] = []
    score_breakdown: list[dict[str, object]] = []

    for domain_id, entries in domain_entries.items():
        cfg = DOMAIN_CONFIGS[domain_id]
        # Behavioral domain ceiling is capped at 0.18 when only MEDIUM signals are present
        if domain_id == "behavior":
            has_high_or_crit = any(
                f.severity in {Severity.CRITICAL, Severity.HIGH} for f, *_ in entries
            )
            ceiling = cfg.ceiling if has_high_or_crit else 0.18
        else:
            ceiling = cfg.ceiling

        sorted_risks = sorted((risk_i for _, risk_i, *_ in entries), reverse=True)
        peak_risk = sorted_risks[0]
        effective_cap = min(ceiling, peak_risk + cfg.delta)
        if len(sorted_risks) > 1:
            amplification = 1.0 - math.prod(
                1.0 - VOLUME_DECAY_LAMBDA * r_k for r_k in sorted_risks[1:]
            )
        else:
            amplification = 0.0
        domain_risk = min(ceiling, peak_risk + max(0.0, effective_cap - peak_risk) * amplification)
        domain_risks.append(domain_risk)

        top_finding = max(entries, key=lambda item: (SEVERITY_RANK[item[0].severity], item[1]))[0]
        likelihoods = [item[3] for item in entries]
        min_l, max_l = min(likelihoods), max(likelihoods)
        conf_range = f"{min_l:.2f}" if math.isclose(min_l, max_l) else f"{min_l:.2f}-{max_l:.2f}"

        sources = {item[4] for item in entries}
        if sources == {"CVSS v3.x vector"}:
            cvss_source = "Exact CVSS v3.x vector"
        elif "CVSS v3.x vector" in sources:
            cvss_source = "CVSS v3.x vector + band midpoint"
        else:
            cvss_source = "CVSS qualitative band midpoint"

        peak_pct = round(peak_risk * 100.0, 1)
        domain_pct = round(domain_risk * 100.0, 1)
        ceiling_pct = round(ceiling * 100.0)
        explanation = (
            f"{len(entries)} finding(s), top severity {top_finding.severity.value}, "
            f"peak single-finding risk {peak_pct:.1f}%, Noisy-OR domain risk {domain_pct:.1f}% "
            f"(domain ceiling {ceiling_pct}%)."
        )

        score_breakdown.append(
            {
                "domain": domain_id,
                "label": cfg.label,
                "severity": cfg.label,
                "count": len(entries),
                "top_severity": top_finding.severity.value,
                "peak_risk_pct": peak_pct,
                "domain_risk_pct": domain_pct,
                "ceiling_pct": ceiling_pct,
                "cvss_source": cvss_source,
                "confidence_range": conf_range,
                "explanation": explanation,
            }
        )

    score_breakdown.sort(
        key=lambda row: (-float(row["domain_risk_pct"]), str(row["label"]))
    )

    if domain_risks:
        total_risk_prob = 1.0 - math.prod(1.0 - r_d for r_d in domain_risks)
        raw_score = round(100.0 * total_risk_prob)
    else:
        raw_score = 0

    # Evidence gates (NIST SP 800-30 aligned): prevent non-critical volume from reaching CRITICAL
    if not has_critical_finding and not has_serious_signal:
        capped_score = min(44, raw_score)
    elif not has_critical_finding and has_serious_signal:
        capped_score = min(69, raw_score)
    else:
        capped_score = min(100, raw_score)

    coverage_complete = bool(runs) and all(
        run.status in {ScannerStatus.PASS, ScannerStatus.FINDINGS} for run in runs
    )

    if capped_score >= 70:
        risk_level = RiskLevel.CRITICAL
        base_verdict = "Critical Risk"
    elif capped_score >= 45:
        risk_level = RiskLevel.HIGH
        base_verdict = "High Risk"
    elif capped_score >= 20:
        risk_level = RiskLevel.MEDIUM
        base_verdict = "Medium Risk"
    elif capped_score > 0:
        risk_level = RiskLevel.LOW
        base_verdict = "Low Risk"
    elif coverage_complete:
        risk_level = RiskLevel.NONE
        base_verdict = "No Findings (Full Coverage)"
    else:
        risk_level = RiskLevel.INCOMPLETE
        base_verdict = "Incomplete — Manual Review Required"

    is_partial_score = not coverage_complete
    if is_partial_score and risk_level != RiskLevel.INCOMPLETE:
        verdict_label = f"{base_verdict} (Partial — Manual Review Required)"
    else:
        verdict_label = base_verdict

    if not runs:
        note = "No scanners were executed."
    elif not coverage_complete:
        parts = []
        if status_counts[ScannerStatus.ERROR.value]:
            parts.append(f"{status_counts[ScannerStatus.ERROR.value]} ERROR")
        if status_counts[ScannerStatus.TIMEOUT.value]:
            parts.append(f"{status_counts[ScannerStatus.TIMEOUT.value]} TIMEOUT")
        if status_counts[ScannerStatus.SKIPPED.value]:
            parts.append(f"{status_counts[ScannerStatus.SKIPPED.value]} SKIPPED")
        if status_counts[ScannerStatus.NOT_SELECTED.value]:
            parts.append(f"{status_counts[ScannerStatus.NOT_SELECTED.value]} NOT_SELECTED")
        note = (
            f"Incomplete scanner coverage ({', '.join(parts)}). "
            "Failed, skipped, timed-out, or unselected scanners are never treated as CLEAN."
        )
    elif total_findings == 0:
        note = "All selected scanners completed with full coverage and zero findings."
    else:
        note = f"All scanners completed with {total_findings} unique finding(s)."

    return RiskSummary(
        risk_score=capped_score,
        risk_level=risk_level,
        verdict_label=verdict_label,
        is_partial_score=is_partial_score,
        coverage_complete=coverage_complete,
        total_findings=total_findings,
        severity_counts=severity_counts,
        status_counts=status_counts,
        score_breakdown=score_breakdown,
        summary_note=note,
    )
