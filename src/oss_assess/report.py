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
_HOST_PATH_RE = re.compile(r"(?:/Users/|/private/|/var/|/tmp/|[A-Za-z]:\\)[^\s,;\"']+")
_SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def _md_escape(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_json_report(assessment: dict[str, Any]) -> str:
    """Serialize full assessment results to JSON including the Executive Summary."""
    payload = dict(assessment)
    payload["executive_summary"] = build_executive_summary(assessment)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown_report(
    assessment: dict[str, Any], *, policy_profile: str | None = None
) -> str:
    """Generate a structured English Markdown report from assessment data."""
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
    return "\n".join(lines)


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
