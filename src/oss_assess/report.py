"""JSON, Markdown, SARIF 2.1.0, and standalone HTML report exporters (100% English)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from oss_assess.policy import evaluate_policy
from oss_assess.security import redact_secrets
from oss_assess.summary import build_executive_summary

_TEMPLATES_DIR = Path(__file__).resolve().parent / "frontend" / "templates"
_EXPORT_JINJA_ENV = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=True,
)
_SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
_HOST_PATH_RE = re.compile(r"(?:/Users/|/home/|/private/|/var/|/tmp/|[A-Za-z]:\\)[^\s,;\"']+")
_SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def public_record(value, key=""):
    """Return a detached export view, leaving the immutable assessment intact."""
    if isinstance(value, dict):
        return {k: None if k == "binary_path" else public_record(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [public_record(item, key) for item in value]
    if isinstance(value, str):
        text = redact_secrets(value)
        if key in {"file_path", "source_paths"} and _HOST_PATH_RE.match(text):
            return Path(text.replace("\\", "/")).name
        return _HOST_PATH_RE.sub("[local-path]", text)
    return value


def safe_markdown(lines):
    # No raw HTML or remotely loaded inline images from untrusted scanner text.
    text = "\n".join(lines).replace("<", "&lt;")
    return text.replace("![", r"\![").replace("](", r"\]\(")


def _md_escape(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_json_report(assessment: dict[str, Any], *, policy_profile: str | None = None) -> str:
    """Serialize full assessment results to JSON including the Executive Summary."""
    assessment = public_record(assessment)
    payload = dict(assessment)
    payload["scanner_runs"] = [
        {k: v for k, v in r.items() if k != "binary_path"} | {"binary_path": None}
        for r in assessment.get("scanner_runs", [])
    ]
    payload["executive_summary"] = build_executive_summary(assessment)
    payload["policy_evaluation"] = evaluate_policy(
        assessment, profile_name=policy_profile
    ).model_dump()
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown_report(assessment: dict[str, Any], *, policy_profile: str | None = None) -> str:
    """Generate a structured English Markdown report from assessment data."""
    assessment = public_record(assessment)
    summary = build_executive_summary(assessment)
    policy = evaluate_policy(assessment, profile_name=policy_profile)
    profile = assessment.get("repo_profile") or {}
    sev_counts = assessment.get("severity_counts") or {}
    partial_suffix = " (Partial)" if assessment.get("is_partial_score") else ""
    ecosystems = ", ".join(profile.get("detected_ecosystems") or []) or "-"
    wf_count = len(profile.get("workflow_files") or [])
    iac_count = len(profile.get("iac_files") or [])
    sbom_summary = profile.get("sbom_summary") or {}
    commit_sha = profile.get("commit_sha") or "-"
    verdict = assessment.get("verdict_label") or assessment.get("risk_level")
    selected_scanners = assessment.get("selected_scanners") or []
    scanner_runs = assessment.get("scanner_runs") or []
    if selected_scanners:
        total_cnt = max(len(scanner_runs), len(selected_scanners))
        scope_text = f"{len(selected_scanners)} of {total_cnt} ({', '.join(selected_scanners)})"
    elif scanner_runs:
        active_count = sum(1 for r in scanner_runs if r.get("status") != "NOT_SELECTED")
        scope_text = f"{active_count} of {len(scanner_runs)}"
    else:
        scope_text = "-"

    lines = [
        f"# Security Assessment Report: {assessment['owner']}/{assessment['repo_name']}",
        "",
        "## Executive Summary",
        "",
        f"**{summary['headline']}**",
        "",
        summary["overview"],
        "",
        "### Key Findings",
        "",
    ]

    for kf in summary["key_findings"]:
        lines.extend(
            [
                f"#### {kf['domain']} (`{kf['severity_badge']}`)",
                f"- **What Was Found:** {kf['what_found']}",
                f"- **Significance:** {kf['significance']}",
                f"- **Potential Impact:** {kf['potential_impact']}",
                f"- **Why It Matters:** {kf['why_it_matters']}",
                "",
            ]
        )

    lines.extend(
        [
            "### Recommended Actions",
            "",
            *[f"- {item}" for item in summary["recommended_actions"]],
            "",
            "### Assessment Limitations",
            "",
            *[f"- {item}" for item in summary["limitations"]],
            "",
            "## Policy Gate",
            "",
            f"- **Profile:** {policy.profile_label} (`{policy.profile}`)",
            f"- **Verdict:** **`{policy.verdict}`** — {policy.summary}",
            "",
            "| Rule | Status | Details |",
            "| --- | --- | --- |",
            *[
                f"| {_md_escape(r.label)} | `{_md_escape(r.status)}` | {_md_escape(r.detail)} |"
                for r in policy.rules
            ],
            "",
            "## Technical Summary",
            "",
            f"- **Assessment ID:** `{assessment['id']}`",
            f"- **Repository URL:** {assessment['display_url']}",
            f"- **Ref / Tag:** {assessment.get('ref') or 'default'}",
            *(
                [f"- **Base Ref (Behavioral Diff):** `{assessment['base_ref']}`"]
                if assessment.get("base_ref")
                else []
            ),
            f"- **Scanned Commit SHA:** `{commit_sha}`",
            f"- **Job Status:** `{assessment['status']}`",
            f"- **Selected Scanners:** {scope_text}",
            f"- **Verdict:** **{verdict}**",
            f"- **Risk Score:** **{assessment['risk_score']}/100{partial_suffix}** "
            f"(`{assessment['risk_level']}`, 0 = low, 100 = high)",
            f"- **Full Coverage:** {'Yes' if assessment.get('coverage_complete') else 'No'}",
            f"- **Detected Ecosystems:** {ecosystems}",
            f"- **GitHub Workflow Files:** {wf_count}",
            f"- **IaC / Container Config Files:** {iac_count}",
            f"- **Total Findings:** {assessment['total_findings']}",
            "- **Severity Breakdown:** "
            f"CRITICAL={sev_counts.get('CRITICAL', 0)}, "
            f"HIGH={sev_counts.get('HIGH', 0)}, "
            f"MEDIUM={sev_counts.get('MEDIUM', 0)}, "
            f"LOW={sev_counts.get('LOW', 0)}, "
            f"INFO={sev_counts.get('INFO', 0)}",
            f"- **Coverage Note:** {assessment.get('summary_note', '')}",
            f"- **Created:** {assessment.get('created_at', '')}",
            f"- **Finished:** {assessment.get('finished_at') or '-'}",
            "",
            "## Scoring Methodology & Domain Breakdown",
            "",
            "Risk scores use a Multi-Domain Probabilistic Risk Model aligned with "
            "FIRST CVSS v3.1/v4.0 impact scoring, OWASP static-analysis confidence weighting, "
            "Noisy-OR diminishing-returns aggregation (Pearl 1988) across NIST SP 800-218 (SSDF) "
            "domains, and NIST SP 800-30 Rev. 1 qualitative bands with evidence gates.",
            "",
        ]
    )

    breakdown = assessment.get("score_breakdown") or []
    if breakdown:
        if any("domain_risk_pct" in row for row in breakdown):
            lines.extend(
                [
                    "| Security Domain | Findings | Top Severity | Peak Risk | "
                    "Domain Risk | Ceiling | Confidence |",
                    "| --- | ---: | --- | ---: | ---: | ---: | --- |",
                ]
            )
            for row in breakdown:
                if "domain_risk_pct" in row:
                    lines.append(
                        "| "
                        + " | ".join(
                            [
                                _md_escape(row.get("label") or row.get("severity")),
                                str(row.get("count", 0)),
                                f"`{_md_escape(row.get('top_severity', '-'))}`",
                                f"{row.get('peak_risk_pct', 0)}%",
                                f"**{row.get('domain_risk_pct', 0)}%**",
                                f"{row.get('ceiling_pct', 100)}%",
                                _md_escape(row.get("confidence_range", "-")),
                            ]
                        )
                        + " |"
                    )
                else:
                    lines.append(
                        "| "
                        + " | ".join(
                            [
                                _md_escape(row.get("severity", "-")),
                                str(row.get("count", 0)),
                                "-",
                                "-",
                                f"{row.get('points', 0)} pts",
                                "-",
                                "-",
                            ]
                        )
                        + " |"
                    )
        else:
            # Backward-compatible rendering for legacy SQLite score_breakdown rows
            lines.extend(
                [
                    "| Category | Count | Weight | Points |",
                    "| --- | ---: | ---: | ---: |",
                ]
            )
            for row in breakdown:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            _md_escape(row.get("severity", "-")),
                            str(row.get("count", 0)),
                            str(row.get("weight", "-")),
                            str(row.get("points", 0)),
                        ]
                    )
                    + " |"
                )
        lines.append("")

    if isinstance(sbom_summary, dict) and sbom_summary.get("component_count") is not None:
        eco_map = sbom_summary.get("ecosystem_counts") or {}
        lic_map = sbom_summary.get("license_counts") or {}
        eco_str = ", ".join(f"{k} ({v})" for k, v in list(eco_map.items())[:8]) or "-"
        lic_str = ", ".join(f"{k} ({v})" for k, v in list(lic_map.items())[:8]) or "-"
        lines.extend(
            [
                "## Software Bill of Materials (SBOM)",
                "",
                f"- **Format:** {sbom_summary.get('bom_format', 'CycloneDX')} "
                f"{sbom_summary.get('spec_version', '')}".rstrip(),
                f"- **Total Components:** {sbom_summary.get('component_count', 0)}",
                f"- **Ecosystem Breakdown:** {eco_str}",
                f"- **Top Licenses:** {lic_str}",
                "",
            ]
        )

    lines.extend(
        [
            "## Scanner Execution Summary",
            "",
            "| Scanner | Phase | Status | Version | Findings | Notes |",
            "| --- | --- | --- | --- | ---: | --- |",
        ]
    )

    scorecard_checks: list[dict[str, Any]] = []
    for run in scanner_runs:
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_escape(run.get("scanner_name")),
                    _md_escape(run.get("phase")),
                    f"`{_md_escape(run.get('status'))}`",
                    _md_escape(run.get("binary_version") or "-"),
                    str(run.get("finding_count", 0)),
                    _md_escape(run.get("reason") or "-"),
                ]
            )
            + " |"
        )
        details = run.get("details") or {}
        if run.get("scanner_name") == "scorecard" and isinstance(details.get("checks"), list):
            scorecard_checks = details["checks"]

    if scorecard_checks:
        lines.extend(
            [
                "",
                "### OpenSSF Scorecard Check Details",
                "",
                "| Check | Score | Reason |",
                "| --- | ---: | --- |",
            ]
        )
        for chk in scorecard_checks:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_escape(chk.get("name")),
                        _md_escape(f"{chk.get('score')}/10"),
                        _md_escape(chk.get("reason") or "-"),
                    ]
                )
                + " |"
            )

    findings = assessment.get("findings", [])
    lines.extend(["", "## Findings", ""])
    if not findings:
        if assessment.get("coverage_complete"):
            lines.append("No findings reported by any executed scanner.")
        else:
            lines.append(
                "No findings recorded, but **scanner coverage is incomplete** "
                "(never treat as CLEAN)."
            )
    else:
        lines.extend(
            [
                "| Severity | Scanner | Category | File:Line | Title & Context |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in findings:
            loc = item.get("file_path") or "-"
            if item.get("line_number"):
                loc = f"{loc}:{item['line_number']}"
            meta = item.get("metadata") or {}
            notes: list[str] = []
            if meta.get("possible_placeholder"):
                notes.append("Likely placeholder / fixture")
            if meta.get("low_signal_hint"):
                notes.append("Likely non-secret (keymap)")
            if meta.get("confidence"):
                notes.append(f"Confidence: {meta['confidence']}")
            if meta.get("risk_score") is not None:
                notes.append(f"RiskScore: {meta['risk_score']}")
            if meta.get("has_fix") or meta.get("fixed_version"):
                fixed = meta.get("fixed_version")
                fix_txt = f"Fix: {fixed}" if fixed else "Fix available"
                notes.append(fix_txt)
            elif meta.get("resolution"):
                notes.append(f"Resolution: {str(meta['resolution'])[:100]}")
            if meta.get("aliases"):
                notes.append("Aliases: " + ", ".join(str(a) for a in meta["aliases"][:5]))
            if meta.get("affected_versions"):
                vers = [str(v) for v in meta["affected_versions"]]
                notes.append("Versions: " + ", ".join(vers[:5]))
            if meta.get("source_paths"):
                srcs = [str(s) for s in meta["source_paths"]]
                notes.append("Sources: " + ", ".join(srcs[:3]))
            if meta.get("context"):
                e = meta["context"]
                notes.append(
                    f"{e['classification']} / {e['effective_severity']} / {e['points']} pts"
                )
                notes.append(", ".join(e["reason_codes"]))
                if item.get("notification_suppressed"):
                    notes.append("Reminder muted")
            if meta.get("cvss_score") is not None:
                notes.append(f"CVSS: {meta['cvss_score']}")
            if meta.get("tags"):
                notes.append("Tags: " + ", ".join(str(t) for t in meta["tags"][:3]))
            title_cell = _md_escape(item.get("title"))
            if notes:
                title_cell += " (" + _md_escape("; ".join(notes)) + ")"
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_md_escape(item.get('severity'))}`",
                        _md_escape(item.get("scanner")),
                        _md_escape(item.get("category")),
                        _md_escape(loc),
                        title_cell,
                    ]
                )
                + " |"
            )

    lines.append("")
    if ctx := assessment.get("contextual"):
        lines[2:2] = [
            "## Experimental adoption review",
            "",
            f"Decision **{ctx['decision']}** · index {ctx['index']['score']}"
            f" · confidence {ctx['assessment_confidence']}",
            "Coverage gaps " + ", ".join(ctx["coverage"]["gaps"]),
            f"Groups {ctx['clusters']} from {ctx['occurrences']} occurrences.",
            f"Model {ctx['model_version']} · profile {ctx['usage_profile']}",
            f"Blockers {len(ctx['blockers'])} · pending groups {len(ctx['pending'])}",
            "Active policy remains separate.",
            "",
        ]
    return safe_markdown(lines)


def _sanitize_sarif_text(value: Any, *, max_chars: int = 1000) -> str:
    raw = str(value if value is not None else "")
    cleaned = redact_secrets(raw)
    cleaned = _HOST_PATH_RE.sub("<path>", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def _normalize_sarif_uri(raw_path: str) -> str:
    value = (raw_path or "").strip().replace("\\", "/")
    if not value:
        return ""
    if _HOST_PATH_RE.match(raw_path or ""):
        return Path(value).name
    while value.startswith("./"):
        value = value[2:]
    value = value.lstrip("/")
    if ":" in value.split("/", 1)[0]:
        return Path(value).name
    return value


def _sarif_rule_id(finding: dict[str, Any]) -> str:
    meta = finding.get("metadata") or {}
    for key in ("rule_id", "ident", "vuln_id", "kind", "check_name"):
        val = str(meta.get(key) or "").strip()
        if val:
            return val[:120]
    fid = str(finding.get("finding_id") or "finding").strip()
    return fid[:120]


def render_sarif_report(assessment: dict[str, Any]) -> str:
    """Serialize assessment results to OASIS SARIF 2.1.0 JSON format."""
    assessment = public_record(assessment)
    scanner_runs: list[dict[str, Any]] = list(assessment.get("scanner_runs") or [])
    all_findings: list[dict[str, Any]] = list(assessment.get("findings") or [])

    findings_by_scanner: dict[str, list[dict[str, Any]]] = {}
    for finding in all_findings:
        scanner_name = str(finding.get("scanner") or "unknown")
        findings_by_scanner.setdefault(scanner_name, []).append(finding)

    # Preserve scanner_runs order and also include any scanner present only in findings
    run_records: list[dict[str, Any]] = list(scanner_runs)
    known_names = {str(r.get("scanner_name") or "") for r in run_records}
    for scanner_name in sorted(findings_by_scanner):
        if scanner_name not in known_names:
            run_records.append(
                {
                    "scanner_name": scanner_name,
                    "phase": "SCAN",
                    "status": "FINDINGS",
                    "binary_version": None,
                    "reason": "",
                }
            )

    sarif_runs: list[dict[str, Any]] = []
    for run in run_records:
        scanner_name = str(run.get("scanner_name") or "unknown")
        status = str(run.get("status") or "ERROR").upper()
        reason = _sanitize_sarif_text(run.get("reason") or "")
        version = str(run.get("binary_version") or "").strip()
        execution_successful = status in {"PASS", "FINDINGS"}

        rules_map: dict[str, dict[str, Any]] = {}
        results_list: list[dict[str, Any]] = []

        for finding in findings_by_scanner.get(scanner_name, []):
            meta = finding.get("metadata") or {}
            rule_id = _sarif_rule_id(finding)
            category = str(finding.get("category") or "security")
            title = _sanitize_sarif_text(finding.get("title") or rule_id, max_chars=300)
            description = _sanitize_sarif_text(finding.get("description") or "", max_chars=600)
            evidence = _sanitize_sarif_text(finding.get("evidence") or "", max_chars=300)
            severity = str(finding.get("severity") or "INFO").upper()
            level = _SARIF_LEVEL_MAP.get(severity, "note")

            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "shortDescription": {"text": title},
                    "properties": {"category": category},
                }

            msg_parts = [title]
            if description and not title.endswith(description):
                msg_parts.append(description)
            if evidence:
                msg_parts.append(f"Evidence: {evidence}")
            message_text = " — ".join(msg_parts)

            rel_uri = _normalize_sarif_uri(str(finding.get("file_path") or ""))
            line_num = finding.get("line_number")
            valid_line = line_num if isinstance(line_num, int) and line_num >= 1 else None

            locations: list[dict[str, Any]] = []
            if rel_uri:
                phys_loc: dict[str, Any] = {"artifactLocation": {"uri": rel_uri}}
                if valid_line is not None:
                    phys_loc["region"] = {"startLine": valid_line}
                locations.append({"physicalLocation": phys_loc})

            fp_seed = f"{scanner_name}|{finding.get('finding_id', '')}|{rel_uri}|{valid_line or 0}"
            fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()

            props: dict[str, Any] = {
                "finding_id": str(finding.get("finding_id") or ""),
                "severity": severity,
                "category": category,
            }
            if meta.get("cvss_score") is not None:
                props["cvss_score"] = meta["cvss_score"]
            if meta.get("context"):
                props["contextual"] = meta["context"]
                props["notificationSuppressed"] = bool(finding.get("notification_suppressed"))
            if meta.get("cvss_vector"):
                props["cvss_vector"] = str(meta["cvss_vector"])
            if (
                meta.get("is_low_signal")
                or meta.get("possible_placeholder")
                or meta.get("low_signal_hint")
            ):
                props["is_low_signal"] = True

            result_entry: dict[str, Any] = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message_text},
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "properties": props,
            }
            if locations:
                result_entry["locations"] = locations
            results_list.append(result_entry)

        driver: dict[str, Any] = {
            "name": scanner_name,
            "rules": list(rules_map.values()),
        }
        if version:
            driver["version"] = version

        invocation: dict[str, Any] = {
            "executionSuccessful": execution_successful,
            "properties": {
                "adoptionDecision": assessment.get("contextual", {}).get("decision", "UNKNOWN"),
                "scannerStatus": status,
                "phase": str(run.get("phase") or ""),
            },
        }
        if not execution_successful:
            notif_level = "error" if status in {"ERROR", "TIMEOUT"} else "note"
            invocation["toolExecutionNotifications"] = [
                {
                    "descriptor": {"id": f"status/{status.lower()}"},
                    "level": notif_level,
                    "message": {"text": reason or f"Scanner finished with status {status}."},
                }
            ]

        sarif_runs.append(
            {
                "tool": {"driver": driver},
                "invocations": [invocation],
                "results": results_list,
            }
        )

    sarif_doc = {
        "$schema": _SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": sarif_runs,
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def render_html_report(
    assessment: dict[str, Any],
    *,
    policy_evaluation: dict[str, Any] | None = None,
    policy_profile: str | None = None,
) -> str:
    """Render a self-contained, autoescaped HTML executive report (zero scripts/CDNs)."""
    assessment = public_record(assessment)
    executive_summary = build_executive_summary(assessment)
    if policy_evaluation is None:
        policy_data = evaluate_policy(assessment, profile_name=policy_profile).model_dump()
    else:
        policy_data = policy_evaluation
    template = _EXPORT_JINJA_ENV.get_template("export_report.html")
    return template.render(
        assessment=assessment,
        executive_summary=executive_summary,
        policy=policy_data,
    )


def render_comparison_json(comparison: dict[str, Any]) -> str:
    """Serialize an assessment comparison report to indented JSON."""
    return json.dumps(comparison, indent=2, ensure_ascii=False)


def _format_signed_int(value: int) -> str:
    if value > 0:
        return f"+{value}"
    return str(value)


def render_comparison_markdown(comparison: dict[str, Any]) -> str:
    """Render a structured English Markdown drift report for Base vs. Target assessments."""
    base = comparison["base"]
    target = comparison["target"]
    risk = comparison["risk_drift"]
    policy = comparison["policy_drift"]
    findings = comparison["findings_drift"]
    sbom = comparison["sbom_drift"]

    base_repo = f"{base['owner']}/{base['repo_name']}"
    target_repo = f"{target['owner']}/{target['repo_name']}"
    title_repo = base_repo if base_repo == target_repo else f"{base_repo} vs {target_repo}"

    lines = [
        f"# Assessment Comparison & Drift Report: {title_repo}",
        "",
        "## Assessment Metadata",
        "",
        "| Field | Base Assessment | Target Assessment |",
        "| --- | --- | --- |",
        f"| Assessment ID | `{_md_escape(base['id'])}` | `{_md_escape(target['id'])}` |",
        f"| Repository | {_md_escape(base_repo)} | {_md_escape(target_repo)} |",
        f"| Ref / Tag | `{_md_escape(base.get('ref') or 'default')}` | "
        f"`{_md_escape(target.get('ref') or 'default')}` |",
        f"| Commit SHA | `{_md_escape(base.get('commit_sha') or '-')}` | "
        f"`{_md_escape(target.get('commit_sha') or '-')}` |",
        f"| Created | {_md_escape(base.get('created_at') or '-')} | "
        f"{_md_escape(target.get('created_at') or '-')} |",
        f"| Risk Score | **{risk['base_score']}/100** (`{risk['base_level']}`) | "
        f"**{risk['target_score']}/100** (`{risk['target_level']}`) |",
        f"| Policy Verdict ({_md_escape(policy['profile_label'])}) | "
        f"`{policy['base_verdict']}` | `{policy['target_verdict']}` |",
        "",
        "## Risk Score & Policy Gate Drift",
        "",
        f"- **Risk Score Delta:** **{_format_signed_int(risk['score_delta'])}** "
        f"({risk['base_score']}/100 -> {risk['target_score']}/100, status: `{risk['direction']}`)",
        f"- **Policy Profile:** {policy['profile_label']} (`{policy['profile']}`)",
        f"- **Policy Gate Transition:** **`{policy['verdict_transition']}`**",
        f"- **Findings Drift:** `+{findings['introduced_count']}` introduced, "
        f"`-{findings['resolved_count']}` resolved, "
        f"`={findings['persistent_count']}` persistent",
        "",
    ]

    if risk.get("domain_deltas"):
        lines.extend(
            [
                "### Domain Risk Deltas",
                "",
                "| Security Domain | Base Risk | Target Risk | Delta |",
                "| --- | ---: | ---: | ---: |",
            ]
        )
        for dom in risk["domain_deltas"]:
            delta_val = float(dom["delta_pct"])
            delta_str = f"+{delta_val:.1f}%" if delta_val > 0 else f"{delta_val:.1f}%"
            lines.append(
                f"| {_md_escape(dom['label'])} | {dom['base_risk_pct']:.1f}% | "
                f"{dom['target_risk_pct']:.1f}% | `{delta_str}` |"
            )
        lines.append("")

    if comparison.get("method_changes"):
        lines.extend(["Method or scope warning · " + ", ".join(comparison["method_changes"]), ""])
    if comparison.get("coverage_changed") and comparison.get("coverage_warning"):
        lines.extend(
            [
                "## Coverage Warning",
                "",
                f"> **Warning:** {_sanitize_sarif_text(comparison['coverage_warning'])}",
                "",
            ]
        )

    lines.extend(
        [
            "## Scanner Execution Comparison",
            "",
            "| Scanner | Base Status | Target Status | Base Version | Target Version | "
            "Base Findings | Target Findings | Delta |",
            "| --- | --- | --- | --- | --- | ---: | ---: | ---: |",
        ]
    )
    for row in comparison.get("scanner_coverage") or []:
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_escape(row["scanner_name"]),
                    f"`{_md_escape(row['base_status'])}`",
                    f"`{_md_escape(row['target_status'])}`",
                    _md_escape(row.get("base_version") or "-"),
                    _md_escape(row.get("target_version") or "-"),
                    str(row["base_findings"]),
                    str(row["target_findings"]),
                    f"`{_format_signed_int(int(row['findings_delta']))}`",
                ]
            )
            + " |"
        )
    lines.append("")

    lines.extend(["## Findings Drift", ""])
    for heading, items, empty_msg in (
        (
            f"### Introduced Findings ({findings['introduced_count']})",
            findings["introduced"],
            "No newly introduced findings detected in Target.",
        ),
        (
            f"### Resolved Findings ({findings['resolved_count']})",
            findings["resolved"],
            "No resolved findings detected between Base and Target.",
        ),
    ):
        lines.extend([heading, ""])
        if not items:
            lines.extend([empty_msg, ""])
            continue
        lines.extend(
            [
                "| Severity | Scanner | File:Line | Title | Coverage Note |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in items:
            raw_fp = _normalize_sarif_uri(str(item.get("file_path") or "")) or "-"
            line_num = item.get("line_number")
            loc = f"{raw_fp}:{line_num}" if raw_fp != "-" and line_num else raw_fp
            note = "Coverage Changed" if item.get("coverage_uncertain") else "-"
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_md_escape(item.get('severity'))}`",
                        _md_escape(item.get("scanner")),
                        _md_escape(loc),
                        _md_escape(_sanitize_sarif_text(item.get("title"), max_chars=200)),
                        _md_escape(note),
                    ]
                )
                + " |"
            )
        lines.append("")

    lines.extend(["## SBOM & License Drift", ""])
    if not sbom.get("available"):
        lines.extend([_sanitize_sarif_text(sbom.get("reason") or "SBOM unavailable."), ""])
    else:
        lic = sbom["license_changes"]
        lines.extend(
            [
                f"- **Components:** Base `{sbom['base_component_count']}` -> "
                f"Target `{sbom['target_component_count']}` "
                f"(`+{len(sbom['added_components'])}` added, "
                f"`~{len(sbom['updated_components'])}` updated, "
                f"`-{len(sbom['removed_components'])}` removed)",
                f"- **Added Licenses:** "
                f"{', '.join(lic['added_licenses']) if lic['added_licenses'] else 'None'}",
                f"- **Removed Licenses:** "
                f"{', '.join(lic['removed_licenses']) if lic['removed_licenses'] else 'None'}",
            ]
        )
        if lic.get("newly_introduced_copyleft"):
            lines.append(
                "- **Newly Introduced Strong-Copyleft Licenses:** "
                + ", ".join(f"`{_md_escape(x)}`" for x in lic["newly_introduced_copyleft"])
            )
        lines.append("")

        if sbom["added_components"]:
            lines.extend(
                [
                    "### Added Components",
                    "",
                    "| Component | Type | Version | Licenses |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for comp in sbom["added_components"]:
                lic_str = ", ".join(comp.get("licenses") or []) or "-"
                lines.append(
                    f"| {_md_escape(comp['name'])} | {_md_escape(comp['type'])} | "
                    f"`{_md_escape(comp['version'])}` | {_md_escape(lic_str)} |"
                )
            lines.append("")

        if sbom["updated_components"]:
            lines.extend(
                [
                    "### Updated Components",
                    "",
                    "| Component | Type | Base Version | Target Version |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for comp in sbom["updated_components"]:
                lines.append(
                    f"| {_md_escape(comp['name'])} | {_md_escape(comp['type'])} | "
                    f"`{_md_escape(comp['base_version'])}` | "
                    f"`{_md_escape(comp['target_version'])}` |"
                )
            lines.append("")

        if sbom["removed_components"]:
            lines.extend(
                [
                    "### Removed Components",
                    "",
                    "| Component | Type | Previous Version | Licenses |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for comp in sbom["removed_components"]:
                lic_str = ", ".join(comp.get("licenses") or []) or "-"
                lines.append(
                    f"| {_md_escape(comp['name'])} | {_md_escape(comp['type'])} | "
                    f"`{_md_escape(comp['version'])}` | {_md_escape(lic_str)} |"
                )
            lines.append("")

    return safe_markdown(lines)
