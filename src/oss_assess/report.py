"""Generator ekspor laporan JSON dan Markdown."""

from __future__ import annotations

import json
from typing import Any

from oss_assess.summary import build_executive_summary


def _md_escape(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_json_report(assessment: dict[str, Any]) -> str:
    """Serialisasi hasil asesmen ke format JSON lengkap dengan executive_summary."""
    payload = dict(assessment)
    payload["executive_summary"] = build_executive_summary(assessment)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown_report(assessment: dict[str, Any]) -> str:
    """Buat laporan ringkas Markdown dari data asesmen."""
    summary = build_executive_summary(assessment)
    profile = assessment.get("repo_profile") or {}
    sev_counts = assessment.get("severity_counts") or {}
    partial_suffix = " (Parsial)" if assessment.get("is_partial_score") else ""
    ecosystems = ", ".join(profile.get("detected_ecosystems") or []) or "-"
    wf_count = len(profile.get("workflow_files") or [])
    commit_sha = profile.get("commit_sha") or "-"
    verdict = assessment.get("verdict_label") or assessment.get("risk_level")

    lines = [
        f"# Laporan Asesmen Keamanan: {assessment['owner']}/{assessment['repo_name']}",
        "",
        "## Ringkasan untuk Non-Teknis",
        "",
        f"**{summary['headline']}**",
        "",
        summary["overview"],
        "",
        "### Poin Utama",
        "",
        *[f"- {item}" for item in summary["highlights"]],
        "",
        "### Langkah yang Disarankan",
        "",
        *[f"- {item}" for item in summary["next_steps"]],
        "",
        "### Keterbatasan Pemeriksaan",
        "",
        *[f"- {item}" for item in summary["limitations"]],
        "",
        "## Ringkasan Teknis",
        "",
        f"- **ID Asesmen:** `{assessment['id']}`",
        f"- **URL:** {assessment['display_url']}",
        f"- **Ref/Tag:** {assessment.get('ref') or 'default'}",
        f"- **Commit SHA Dipindai:** `{commit_sha}`",
        f"- **Status Job:** `{assessment['status']}`",
        f"- **Verdict:** **{verdict}**",
        f"- **Skor Risiko:** **{assessment['risk_score']}/100{partial_suffix}** "
        f"(`{assessment['risk_level']}`, 0 = rendah, 100 = tinggi)",
        f"- **Cakupan Lengkap:** {'Ya' if assessment.get('coverage_complete') else 'Tidak'}",
        f"- **Ekosistem Terdeteksi:** {ecosystems}",
        f"- **File Workflow GitHub:** {wf_count}",
        f"- **Total Temuan:** {assessment['total_findings']}",
        "- **Ringkasan Severity:** "
        f"CRITICAL={sev_counts.get('CRITICAL', 0)}, "
        f"HIGH={sev_counts.get('HIGH', 0)}, "
        f"MEDIUM={sev_counts.get('MEDIUM', 0)}, "
        f"LOW={sev_counts.get('LOW', 0)}, "
        f"INFO={sev_counts.get('INFO', 0)}",
        f"- **Catatan:** {assessment.get('summary_note', '')}",
        f"- **Dibuat:** {assessment.get('created_at', '')}",
        f"- **Selesai:** {assessment.get('finished_at') or '-'}",
        "",
        "## Status Scanner",
        "",
        "| Scanner | Fase | Status | Versi | Temuan | Catatan |",
        "| --- | --- | --- | --- | ---: | --- |",
    ]

    scorecard_checks: list[dict[str, Any]] = []
    for run in assessment.get("scanner_runs", []):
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
                "### Rincian Check OpenSSF Scorecard",
                "",
                "| Check | Skor | Alasan |",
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
    lines.extend(["", "## Daftar Temuan", ""])
    if not findings:
        if assessment.get("coverage_complete"):
            lines.append("Tidak ada temuan dari scanner yang dijalankan.")
        else:
            lines.append(
                "Tidak ada temuan tercatat, tetapi **cakupan pemindaian tidak lengkap** "
                "(jangan dianggap CLEAN)."
            )
    else:
        lines.extend(
            [
                "| Severity | Scanner | Kategori | File:Baris | Judul & Konteks |",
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
                notes.append("Kemungkinan placeholder")
            if meta.get("low_signal_hint"):
                notes.append("Kemungkinan bukan rahasia (keymap)")
            if meta.get("confidence"):
                notes.append(f"Confidence: {meta['confidence']}")
            if meta.get("risk_score") is not None:
                notes.append(f"RiskScore: {meta['risk_score']}")
            if meta.get("has_fix") or meta.get("fixed_version"):
                fix_txt = (
                    f"Fix: {meta['fixed_version']}" if meta.get("fixed_version") else "Fix tersedia"
                )
                notes.append(fix_txt)
            if meta.get("aliases"):
                notes.append("Aliases: " + ", ".join(str(a) for a in meta["aliases"][:5]))
            if meta.get("affected_versions"):
                vers = [str(v) for v in meta["affected_versions"]]
                notes.append("Versi: " + ", ".join(vers[:5]))
            if meta.get("source_paths"):
                srcs = [str(s) for s in meta["source_paths"]]
                notes.append("Sumber: " + ", ".join(srcs[:3]))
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
