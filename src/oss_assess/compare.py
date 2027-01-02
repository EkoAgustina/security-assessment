"""Deterministic assessment comparison & historical drift engine.

Compares two stored assessments (Base vs. Target) across risk scores, Policy Gate verdicts,
scanner execution coverage, normalized findings (multiset drift tolerant of line-number
shifts), and optional CycloneDX SBOM component/license inventories.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from oss_assess.policy import evaluate_policy, normalize_policy_profile
from oss_assess.security import SecurityError, ensure_within_base

COMPLETED_SCANNER_STATUSES = frozenset({"PASS", "FINDINGS"})
SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
    "INFO": 5,
}
SEVERITY_KEYS: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
MAX_SBOM_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap per CycloneDX file

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_OCCURRENCE_SUFFIX_RE = re.compile(r"#\d+$")
_LINE_SUFFIX_RE = re.compile(r":\d+$")
_STRONG_COPYLEFT_TOKENS = frozenset({"GPL", "AGPL", "SSPL", "EUPL"})
_STRONG_COPYLEFT_PREFIXES = ("GPLV", "AGPLV", "SSPLV", "EUPLV")
_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")


def _normalize_path(raw_path: str | None) -> str:
    value = (raw_path or "").strip().replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value


def _stable_rule_id(finding: dict[str, Any]) -> str:
    meta = finding.get("metadata") or {}
    for key in ("vuln_id", "rule_id"):
        val = str(meta.get(key) or "").strip()
        if val:
            return val
    fid = str(finding.get("finding_id") or "").strip()
    if not fid:
        return str(finding.get("title") or "unknown").strip()
    cleaned = _OCCURRENCE_SUFFIX_RE.sub("", fid)
    cleaned = _LINE_SUFFIX_RE.sub("", cleaned)
    return cleaned or fid


def _finding_match_key(finding: dict[str, Any]) -> tuple[str, str, str, str]:
    scanner = str(finding.get("scanner") or "").strip()
    rule_id = _stable_rule_id(finding)
    file_path = _normalize_path(finding.get("file_path"))
    category = str(finding.get("category") or "").strip()
    return (scanner, rule_id, file_path, category)


def _severity_rank(severity: str | None) -> int:
    return SEVERITY_ORDER.get(str(severity or "INFO").upper(), 9)


def _finding_sort_key(item: dict[str, Any]) -> tuple[int, str, str, str, int, str]:
    sev = str(item.get("target_severity") or item.get("severity") or "INFO").upper()
    line = item.get("line_number")
    line_num = line if isinstance(line, int) else 0
    return (
        _severity_rank(sev),
        str(item.get("scanner") or ""),
        _normalize_path(item.get("file_path")),
        str(item.get("title") or ""),
        line_num,
        str(item.get("finding_id") or ""),
    )


def _count_severities(items: list[dict[str, Any]], *, field: str = "severity") -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_KEYS}
    for item in items:
        sev = str(item.get(field) or item.get("severity") or "INFO").upper()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["INFO"] += 1
    return counts


def _compute_domain_deltas(
    base_assessment: dict[str, Any], target_assessment: dict[str, Any]
) -> list[dict[str, Any]]:
    base_rows: dict[str, tuple[str, float]] = {}
    target_rows: dict[str, tuple[str, float]] = {}

    for row in base_assessment.get("score_breakdown") or []:
        if "domain_risk_pct" in row and row["domain_risk_pct"] is not None:
            dom = str(row.get("domain") or row.get("label") or row.get("severity") or "")
            label = str(row.get("label") or row.get("severity") or dom)
            base_rows[dom] = (label, float(row["domain_risk_pct"]))

    for row in target_assessment.get("score_breakdown") or []:
        if "domain_risk_pct" in row and row["domain_risk_pct"] is not None:
            dom = str(row.get("domain") or row.get("label") or row.get("severity") or "")
            label = str(row.get("label") or row.get("severity") or dom)
            target_rows[dom] = (label, float(row["domain_risk_pct"]))

    all_domains = sorted(set(base_rows) | set(target_rows))
    deltas: list[dict[str, Any]] = []
    for dom in all_domains:
        label = (target_rows.get(dom) or base_rows[dom])[0]
        base_pct = base_rows[dom][1] if dom in base_rows else 0.0
        target_pct = target_rows[dom][1] if dom in target_rows else 0.0
        delta_pct = round(target_pct - base_pct, 1)
        deltas.append(
            {
                "domain": dom,
                "label": label,
                "base_risk_pct": round(base_pct, 1),
                "target_risk_pct": round(target_pct, 1),
                "delta_pct": delta_pct,
            }
        )
    deltas.sort(key=lambda r: (-abs(r["delta_pct"]), -r["target_risk_pct"], r["label"]))
    return deltas


def _extract_runs(assessment: dict[str, Any]) -> list[dict[str, Any]]:
    runs = assessment.get("scanner_runs")
    if runs is None:
        runs = assessment.get("scanner_results")
    return list(runs or [])


def _compare_scanner_coverage(
    base_assessment: dict[str, Any], target_assessment: dict[str, Any]
) -> dict[str, Any]:
    base_runs = _extract_runs(base_assessment)
    target_runs = _extract_runs(target_assessment)

    base_map: dict[str, dict[str, Any]] = {}
    target_map: dict[str, dict[str, Any]] = {}
    ordered_names: list[str] = []

    for run in base_runs:
        name = str(run.get("scanner_name") or "").strip()
        if name:
            base_map[name] = run
            if name not in ordered_names:
                ordered_names.append(name)

    for run in target_runs:
        name = str(run.get("scanner_name") or "").strip()
        if name:
            target_map[name] = run
            if name not in ordered_names:
                ordered_names.append(name)

    rows: list[dict[str, Any]] = []
    scanners_only_in_base: list[str] = []
    scanners_only_in_target: list[str] = []

    for name in ordered_names:
        b_run = base_map.get(name)
        t_run = target_map.get(name)
        b_status = str(b_run.get("status") or "ABSENT").upper() if b_run else "ABSENT"
        t_status = str(t_run.get("status") or "ABSENT").upper() if t_run else "ABSENT"
        b_completed = b_status in COMPLETED_SCANNER_STATUSES
        t_completed = t_status in COMPLETED_SCANNER_STATUSES

        if b_completed and not t_completed:
            scanners_only_in_base.append(name)
        elif t_completed and not b_completed:
            scanners_only_in_target.append(name)

        b_count = int(b_run.get("finding_count") or 0) if b_run else 0
        t_count = int(t_run.get("finding_count") or 0) if t_run else 0
        rows.append(
            {
                "scanner_name": name,
                "phase": str((t_run or b_run or {}).get("phase") or ""),
                "base_status": b_status,
                "target_status": t_status,
                "base_findings": b_count,
                "target_findings": t_count,
                "findings_delta": t_count - b_count,
                "base_version": (b_run or {}).get("binary_version") or None,
                "target_version": (t_run or {}).get("binary_version") or None,
                "base_reason": str((b_run or {}).get("reason") or ""),
                "target_reason": str((t_run or {}).get("reason") or ""),
                "status_changed": b_status != t_status,
                "coverage_mismatch": b_completed != t_completed,
            }
        )

    scanners_only_in_base.sort()
    scanners_only_in_target.sort()
    coverage_changed = bool(scanners_only_in_base or scanners_only_in_target)

    warning_parts: list[str] = []
    if scanners_only_in_base:
        warning_parts.append("completed only in Base: " + ", ".join(scanners_only_in_base))
    if scanners_only_in_target:
        warning_parts.append("completed only in Target: " + ", ".join(scanners_only_in_target))

    coverage_warning = (
        "Scanner coverage differs between Base and Target ("
        + "; ".join(warning_parts)
        + "). Findings from scanners that did not complete on one side must not be assumed "
        "fixed or newly introduced."
        if coverage_changed
        else ""
    )

    return {
        "rows": rows,
        "scanners_only_in_base": scanners_only_in_base,
        "scanners_only_in_target": scanners_only_in_target,
        "coverage_changed": coverage_changed,
        "coverage_warning": coverage_warning,
    }


def _compare_findings(
    base_assessment: dict[str, Any],
    target_assessment: dict[str, Any],
    *,
    scanners_only_in_base: list[str],
    scanners_only_in_target: list[str],
) -> dict[str, Any]:
    only_base_set = set(scanners_only_in_base)
    only_target_set = set(scanners_only_in_target)

    base_buckets: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    target_buckets: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}

    for finding in base_assessment.get("findings") or []:
        base_buckets.setdefault(_finding_match_key(finding), []).append(finding)
    for finding in target_assessment.get("findings") or []:
        target_buckets.setdefault(_finding_match_key(finding), []).append(finding)

    introduced: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    persistent: list[dict[str, Any]] = []

    all_keys = sorted(set(base_buckets) | set(target_buckets))
    for key in all_keys:
        b_list = sorted(base_buckets.get(key, []), key=_finding_sort_key)
        t_list = sorted(target_buckets.get(key, []), key=_finding_sort_key)
        paired = min(len(b_list), len(t_list))

        for idx in range(paired):
            b_item = b_list[idx]
            t_item = t_list[idx]
            b_sev = str(b_item.get("severity") or "INFO").upper()
            t_sev = str(t_item.get("severity") or "INFO").upper()
            merged = dict(t_item)
            merged["base_severity"] = b_sev
            merged["target_severity"] = t_sev
            merged["severity_changed"] = b_sev != t_sev
            merged["base_line_number"] = b_item.get("line_number")
            merged["target_line_number"] = t_item.get("line_number")
            persistent.append(merged)

        for t_item in t_list[paired:]:
            entry = dict(t_item)
            entry["coverage_uncertain"] = str(t_item.get("scanner") or "") in only_target_set
            introduced.append(entry)

        for b_item in b_list[paired:]:
            entry = dict(b_item)
            entry["coverage_uncertain"] = str(b_item.get("scanner") or "") in only_base_set
            resolved.append(entry)

    introduced.sort(key=_finding_sort_key)
    resolved.sort(key=_finding_sort_key)
    persistent.sort(key=_finding_sort_key)

    return {
        "introduced": introduced,
        "resolved": resolved,
        "persistent": persistent,
        "introduced_count": len(introduced),
        "resolved_count": len(resolved),
        "persistent_count": len(persistent),
        "introduced_severity_counts": _count_severities(introduced),
        "resolved_severity_counts": _count_severities(resolved),
        "persistent_severity_counts": _count_severities(persistent, field="target_severity"),
        "uncertain_introduced_count": sum(1 for f in introduced if f.get("coverage_uncertain")),
        "uncertain_resolved_count": sum(1 for f in resolved if f.get("coverage_uncertain")),
    }


def _strip_purl_version(purl: str) -> str:
    raw = (purl or "").strip()
    if not raw:
        return ""
    no_frag = raw.split("#", 1)[0]
    no_query = no_frag.split("?", 1)[0]
    if "@" in no_query:
        return no_query.rsplit("@", 1)[0].lower()
    return no_query.lower()


def _extract_component_licenses(component: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for entry in component.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        expr = str(entry.get("expression") or "").strip()
        if expr:
            found.append(expr)
            continue
        lic = entry.get("license")
        if isinstance(lic, dict):
            lic_id = str(lic.get("id") or lic.get("name") or "").strip()
            if lic_id:
                found.append(lic_id)
    return sorted(set(found))


def _is_strong_copyleft(license_label: str) -> bool:
    tokens = [tok.upper() for tok in _TOKEN_SPLIT_RE.split(license_label) if tok]
    return any(
        tok in _STRONG_COPYLEFT_TOKENS or tok.startswith(_STRONG_COPYLEFT_PREFIXES)
        for tok in tokens
    )


def _load_sbom_json(
    assessment_id: str, sboms_dir: Path | None, *, max_bytes: int = MAX_SBOM_BYTES
) -> tuple[dict[str, Any] | None, str | None]:
    if sboms_dir is None:
        return None, "SBOM storage directory is not configured."
    safe_id = str(assessment_id or "").strip()
    if not safe_id or not _SAFE_ID_RE.fullmatch(safe_id):
        return None, "Invalid assessment identifier for SBOM lookup."
    try:
        sbom_path = ensure_within_base(sboms_dir / f"{safe_id}.cdx.json", sboms_dir)
    except SecurityError:
        return None, "SBOM path validation failed."
    if not sbom_path.is_file():
        return None, "SBOM file missing."
    try:
        size = sbom_path.stat().st_size
    except OSError:
        return None, "SBOM file could not be inspected."
    if size > max_bytes:
        return None, f"SBOM file exceeds size limit ({max_bytes} bytes)."
    try:
        raw = sbom_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "SBOM JSON could not be parsed."
    if not isinstance(data, dict) or not isinstance(data.get("components"), list):
        return None, "SBOM JSON does not contain a valid CycloneDX components list."
    return data, None


def _index_sbom_components(
    sbom_data: dict[str, Any],
) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, int]]:
    indexed: dict[tuple[str, str], dict[str, Any]] = {}
    license_counts: dict[str, int] = {}

    for comp in sbom_data.get("components") or []:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        comp_type = str(comp.get("type") or "library").strip().lower()
        group = str(comp.get("group") or "").strip()
        version = str(comp.get("version") or "").strip() or "unknown"
        purl_base = _strip_purl_version(str(comp.get("purl") or ""))
        licenses = _extract_component_licenses(comp)
        for lic in licenses:
            license_counts[lic] = license_counts.get(lic, 0) + 1

        if purl_base:
            key = (name.lower(), purl_base)
        else:
            qualifier = f"{comp_type}:{group.lower()}" if group else comp_type
            key = (name.lower(), qualifier)

        existing = indexed.get(key)
        if existing is None:
            indexed[key] = {
                "name": f"{group}/{name}" if group and not name.startswith(f"{group}/") else name,
                "type": comp_type,
                "versions": {version},
                "licenses": set(licenses),
            }
        else:
            existing["versions"].add(version)
            existing["licenses"].update(licenses)

    normalized: dict[tuple[str, str], dict[str, Any]] = {}
    for key, entry in indexed.items():
        versions_sorted = sorted(entry["versions"])
        normalized[key] = {
            "name": entry["name"],
            "type": entry["type"],
            "version": ", ".join(versions_sorted),
            "licenses": sorted(entry["licenses"]),
        }
    return normalized, license_counts


def _compare_sboms(base_id: str, target_id: str, sboms_dir: Path | None) -> dict[str, Any]:
    base_sbom, base_err = _load_sbom_json(base_id, sboms_dir)
    target_sbom, target_err = _load_sbom_json(target_id, sboms_dir)

    if base_sbom is None or target_sbom is None:
        if sboms_dir is None:
            reason = (
                "SBOM directory was not provided; component and license drift cannot be computed."
            )
        elif base_sbom is None and target_sbom is None:
            reason = (
                "SBOM artifact is unavailable for both Base and Target assessments; "
                "component drift cannot be computed."
            )
        elif base_sbom is None:
            reason = (
                f"SBOM artifact is unavailable for Base assessment ({base_err}); "
                "component drift cannot be computed."
            )
        else:
            reason = (
                f"SBOM artifact is unavailable for Target assessment ({target_err}); "
                "component drift cannot be computed."
            )
        return {
            "available": False,
            "reason": reason,
            "base_component_count": 0,
            "target_component_count": 0,
            "added_components": [],
            "removed_components": [],
            "updated_components": [],
            "license_changes": {
                "added_licenses": [],
                "removed_licenses": [],
                "license_deltas": [],
                "newly_introduced_copyleft": [],
            },
        }

    base_comps, base_licenses = _index_sbom_components(base_sbom)
    target_comps, target_licenses = _index_sbom_components(target_sbom)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    updated: list[dict[str, Any]] = []

    for key in sorted(set(base_comps) | set(target_comps)):
        b_comp = base_comps.get(key)
        t_comp = target_comps.get(key)
        if b_comp is None and t_comp is not None:
            added.append(
                {
                    "name": t_comp["name"],
                    "type": t_comp["type"],
                    "version": t_comp["version"],
                    "licenses": t_comp["licenses"],
                }
            )
        elif t_comp is None and b_comp is not None:
            removed.append(
                {
                    "name": b_comp["name"],
                    "type": b_comp["type"],
                    "version": b_comp["version"],
                    "licenses": b_comp["licenses"],
                }
            )
        elif b_comp is not None and t_comp is not None:
            if b_comp["version"] != t_comp["version"]:
                updated.append(
                    {
                        "name": t_comp["name"],
                        "type": t_comp["type"],
                        "base_version": b_comp["version"],
                        "target_version": t_comp["version"],
                    }
                )

    added.sort(key=lambda c: (c["name"].lower(), c["type"]))
    removed.sort(key=lambda c: (c["name"].lower(), c["type"]))
    updated.sort(key=lambda c: (c["name"].lower(), c["type"]))

    added_licenses = sorted(
        lic for lic, cnt in target_licenses.items() if cnt > 0 and base_licenses.get(lic, 0) == 0
    )
    removed_licenses = sorted(
        lic for lic, cnt in base_licenses.items() if cnt > 0 and target_licenses.get(lic, 0) == 0
    )
    license_deltas: list[dict[str, Any]] = []
    for lic in sorted(set(base_licenses) | set(target_licenses)):
        b_cnt = base_licenses.get(lic, 0)
        t_cnt = target_licenses.get(lic, 0)
        if b_cnt != t_cnt:
            license_deltas.append(
                {
                    "license": lic,
                    "base_count": b_cnt,
                    "target_count": t_cnt,
                    "delta": t_cnt - b_cnt,
                }
            )

    newly_introduced_copyleft = sorted(lic for lic in added_licenses if _is_strong_copyleft(lic))

    return {
        "available": True,
        "reason": "",
        "base_component_count": len(base_comps),
        "target_component_count": len(target_comps),
        "added_components": added,
        "removed_components": removed,
        "updated_components": updated,
        "license_changes": {
            "added_licenses": added_licenses,
            "removed_licenses": removed_licenses,
            "license_deltas": license_deltas,
            "newly_introduced_copyleft": newly_introduced_copyleft,
        },
    }


def _assessment_meta_summary(assessment: dict[str, Any]) -> dict[str, Any]:
    profile = assessment.get("repo_profile") or {}
    return {
        "id": str(assessment.get("id") or ""),
        "owner": str(assessment.get("owner") or ""),
        "repo_name": str(assessment.get("repo_name") or ""),
        "display_url": str(assessment.get("display_url") or ""),
        "ref": assessment.get("ref") or None,
        "base_ref": assessment.get("base_ref") or None,
        "commit_sha": profile.get("commit_sha") or None,
        "status": str(assessment.get("status") or ""),
        "risk_score": int(assessment.get("risk_score") or 0),
        "risk_level": str(assessment.get("risk_level") or "INCOMPLETE"),
        "verdict_label": str(assessment.get("verdict_label") or ""),
        "is_partial_score": bool(assessment.get("is_partial_score")),
        "coverage_complete": bool(assessment.get("coverage_complete")),
        "total_findings": int(assessment.get("total_findings") or 0),
        "created_at": str(assessment.get("created_at") or ""),
        "finished_at": assessment.get("finished_at") or None,
    }


def compare_assessments(
    base_assessment: dict[str, Any],
    target_assessment: dict[str, Any],
    *,
    policy_profile: str = "standard",
    sboms_dir: Path | None = None,
) -> dict[str, Any]:
    """Compare two stored assessments deterministically and return a structured drift report."""
    active_policy = normalize_policy_profile(policy_profile, default="standard")

    base_score = int(base_assessment.get("risk_score") or 0)
    target_score = int(target_assessment.get("risk_score") or 0)
    score_delta = target_score - base_score
    if score_delta > 0:
        direction = "worsened"
    elif score_delta < 0:
        direction = "improved"
    else:
        direction = "unchanged"

    base_policy = evaluate_policy(base_assessment, profile_name=active_policy).model_dump()
    target_policy = evaluate_policy(target_assessment, profile_name=active_policy).model_dump()

    coverage = _compare_scanner_coverage(base_assessment, target_assessment)
    findings_drift = _compare_findings(
        base_assessment,
        target_assessment,
        scanners_only_in_base=coverage["scanners_only_in_base"],
        scanners_only_in_target=coverage["scanners_only_in_target"],
    )
    sbom_drift = _compare_sboms(
        str(base_assessment.get("id") or ""),
        str(target_assessment.get("id") or ""),
        sboms_dir,
    )

    base_ctx = base_assessment.get("contextual", {})
    target_ctx = target_assessment.get("contextual", {})
    changes = [
        key
        for key in (
            "usage_profile",
            "config_version",
            "model_version",
            "ruleset_version",
            "policy_version",
            "coverage",
        )
        if base_ctx.get(key) != target_ctx.get(key)
    ]
    observations = [
        (a.get("repo_profile") or {}).get("observations", {})
        for a in (base_assessment, target_assessment)
    ]
    for field in ("requested_distribution", "age_limit_days", "rule_matrix"):
        if observations[0].get(field) != observations[1].get(field):
            changes.append(field)
    histories = [obs.get("history", {}) for obs in observations]
    if any(histories[0].get(k) != histories[1].get(k) for k in ("requested", "shallow")):
        changes.append("history_scope")
    if not base_ctx or not target_ctx:
        changes.append("context unavailable")
    if base_assessment.get("review_events") or target_assessment.get("review_events"):
        changes.append("review history")
    return {
        "method_changes": changes,
        "adoption": [c.get("decision", "UNKNOWN") for c in [base_ctx, target_ctx]],
        "policy_profile": active_policy,
        "base": _assessment_meta_summary(base_assessment),
        "target": _assessment_meta_summary(target_assessment),
        "risk_drift": {
            "base_score": base_score,
            "target_score": target_score,
            "score_delta": score_delta,
            "base_level": str(base_assessment.get("risk_level") or "INCOMPLETE"),
            "target_level": str(target_assessment.get("risk_level") or "INCOMPLETE"),
            "direction": direction,
            "domain_deltas": _compute_domain_deltas(base_assessment, target_assessment),
        },
        "policy_drift": {
            "profile": active_policy,
            "profile_label": target_policy["profile_label"],
            "base_policy": base_policy,
            "target_policy": target_policy,
            "base_verdict": base_policy["verdict"],
            "target_verdict": target_policy["verdict"],
            "verdict_changed": base_policy["verdict"] != target_policy["verdict"],
            "verdict_transition": f"{base_policy['verdict']} -> {target_policy['verdict']}",
        },
        "scanner_coverage": coverage["rows"],
        "scanners_only_in_base": coverage["scanners_only_in_base"],
        "scanners_only_in_target": coverage["scanners_only_in_target"],
        "coverage_changed": coverage["coverage_changed"],
        "coverage_warning": coverage["coverage_warning"],
        "findings_drift": findings_drift,
        "sbom_drift": sbom_drift,
    }
