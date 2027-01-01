"""Kalkulator skor risiko yang jujur, terkalibrasi, dan fail-safe."""

from __future__ import annotations

from collections.abc import Sequence

from oss_assess.models import (
    NormalizedFinding,
    RiskLevel,
    RiskSummary,
    ScannerRunResult,
    ScannerStatus,
    Severity,
)

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

CI_HYGIENE_IDENTS = frozenset({"unpinned-uses", "artipacked"})

CATEGORY_POINT_CAPS: dict[str, int] = {
    "HIGH": 55,
    "MEDIUM": 35,
    "LOW": 10,
    "CI hygiene (unpinned/artipacked)": 20,
    "CI hygiene (confidence Low)": 8,
    "HIGH (CI confidence Low)": 10,
    "MEDIUM (CI confidence Low)": 8,
    "Secret (kemungkinan placeholder / fixture)": 8,
    "Secret (kemungkinan bukan rahasia / keymap)": 6,
    "Sinyal perilaku/kapabilitas (malcontent HIGH)": 18,
    "Sinyal perilaku/kapabilitas (malcontent MEDIUM)": 10,
}


def _classify_finding_weight(finding: NormalizedFinding) -> tuple[str, int, bool]:
    """Kembalikan (label_kategori, bobot_poin, apakah_sinyal_serius)."""
    meta = finding.metadata or {}

    if finding.scanner == "gitleaks":
        if meta.get("possible_placeholder") is True:
            return "Secret (kemungkinan placeholder / fixture)", 2, False
        if meta.get("low_signal_hint") is True:
            return "Secret (kemungkinan bukan rahasia / keymap)", 1, False

    if finding.scanner == "malcontent":
        if finding.severity == Severity.CRITICAL:
            return "Sinyal perilaku/kapabilitas (malcontent CRITICAL)", 25, True
        if finding.severity == Severity.HIGH:
            return "Sinyal perilaku/kapabilitas (malcontent HIGH)", 6, True
        if finding.severity == Severity.MEDIUM:
            return "Sinyal perilaku/kapabilitas (malcontent MEDIUM)", 1, False

    if finding.scanner == "zizmor":
        ident = str(meta.get("ident") or "").lower()
        confidence = str(meta.get("confidence") or "").lower()
        if ident in CI_HYGIENE_IDENTS:
            if confidence == "low":
                return "CI hygiene (confidence Low)", 1, False
            return "CI hygiene (unpinned/artipacked)", 2, False
        if confidence == "low":
            return f"{finding.severity.value} (CI confidence Low)", 2, False

    if finding.scanner == "actionlint":
        return (
            f"CI lint ({finding.severity.value})",
            min(3, SEVERITY_WEIGHTS[finding.severity]),
            False,
        )

    weight = SEVERITY_WEIGHTS.get(finding.severity, 0)
    is_serious = finding.severity in {Severity.CRITICAL, Severity.HIGH}
    return finding.severity.value, weight, is_serious


def calculate_risk_summary(runs: Sequence[ScannerRunResult]) -> RiskSummary:
    """Hitung skor risiko dari temuan terdeduplikasi; ERROR/SKIPPED/TIMEOUT bukan CLEAN."""
    severity_counts = {sev.value: 0 for sev in Severity}
    status_counts = {status.value: 0 for status in ScannerStatus}
    bucket_counts: dict[str, dict[str, int]] = {}
    raw_score = 0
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
            if finding.severity == Severity.CRITICAL:
                has_critical_finding = True

            label, weight, is_serious = _classify_finding_weight(finding)
            if is_serious:
                has_serious_signal = True
            if weight > 0 or finding.severity == Severity.INFO:
                entry = bucket_counts.setdefault(label, {"count": 0, "weight": weight, "points": 0})
                entry["count"] += 1
                entry["points"] += weight

    score_breakdown: list[dict[str, object]] = []
    for label, info in bucket_counts.items():
        if info["count"] <= 0:
            continue
        raw_points = info["points"]
        cap = CATEGORY_POINT_CAPS.get(label)
        effective_points = min(raw_points, cap) if cap is not None else raw_points
        raw_score += effective_points
        row: dict[str, object] = {
            "severity": label,
            "count": info["count"],
            "weight": info["weight"],
            "points": effective_points,
        }
        if cap is not None:
            row["cap"] = cap
            row["raw_points"] = raw_points
            row["capped"] = raw_points > cap
        score_breakdown.append(row)

    capped_score = min(100, raw_score)
    # Gate verdict CRITICAL yang jujur:
    # - Tanpa CRITICAL & tanpa sinyal serius -> maks 44 (MEDIUM)
    # - Tanpa CRITICAL tetapi ada sinyal serius -> maks 69 (HIGH, bukan CRITICAL)
    if not has_critical_finding and not has_serious_signal and capped_score > 44:
        capped_score = 44
    elif not has_critical_finding and has_serious_signal and capped_score > 69:
        capped_score = 69

    incomplete_count = (
        status_counts.get(ScannerStatus.ERROR.value, 0)
        + status_counts.get(ScannerStatus.TIMEOUT.value, 0)
        + status_counts.get(ScannerStatus.SKIPPED.value, 0)
    )
    coverage_complete = bool(runs) and incomplete_count == 0

    if capped_score >= 70:
        risk_level = RiskLevel.CRITICAL
        base_verdict = "Risiko Kritis"
    elif capped_score >= 45:
        risk_level = RiskLevel.HIGH
        base_verdict = "Risiko Tinggi"
    elif capped_score >= 20:
        risk_level = RiskLevel.MEDIUM
        base_verdict = "Risiko Sedang"
    elif capped_score > 0:
        risk_level = RiskLevel.LOW
        base_verdict = "Risiko Rendah"
    elif coverage_complete:
        risk_level = RiskLevel.NONE
        base_verdict = "Tidak Ada Temuan (Cakupan Lengkap)"
    else:
        risk_level = RiskLevel.INCOMPLETE
        base_verdict = "Belum Lengkap — Perlu Pengecekan Manual"

    is_partial_score = not coverage_complete
    if is_partial_score and risk_level != RiskLevel.INCOMPLETE:
        verdict_label = f"{base_verdict} (Parsial — Perlu Pengecekan Manual)"
    else:
        verdict_label = base_verdict

    score_breakdown.sort(key=lambda row: (-int(row["points"]), str(row["severity"])))

    if not runs:
        note = "Tidak ada scanner yang dijalankan."
    elif not coverage_complete:
        parts = []
        if status_counts[ScannerStatus.ERROR.value]:
            parts.append(f"{status_counts[ScannerStatus.ERROR.value]} ERROR")
        if status_counts[ScannerStatus.TIMEOUT.value]:
            parts.append(f"{status_counts[ScannerStatus.TIMEOUT.value]} TIMEOUT")
        if status_counts[ScannerStatus.SKIPPED.value]:
            parts.append(f"{status_counts[ScannerStatus.SKIPPED.value]} SKIPPED")
        note = (
            f"Cakupan tidak lengkap ({', '.join(parts)}). "
            "Scanner yang dilewati atau gagal tidak boleh dianggap CLEAN."
        )
    elif total_findings == 0:
        note = "Seluruh scanner selesai tanpa temuan."
    else:
        note = f"Seluruh scanner selesai dengan {total_findings} temuan unik."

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
