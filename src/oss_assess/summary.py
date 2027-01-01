"""Deterministic Executive Summary generator in clear professional English (100% local, $0)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

LOCAL_PATH_RE = re.compile(r"(?:/Users/|/private/|/var/|/tmp/|[A-Za-z]:\\)[^\s,;\"']+")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")
SEVERITY_ORDER = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}


def _clean_text(value: Any, max_len: int = 80) -> str:
    raw = str(value if value is not None else "")
    cleaned = CONTROL_CHAR_RE.sub(" ", raw)
    cleaned = LOCAL_PATH_RE.sub("[local-path]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _format_counted_list(items: list[tuple[str, int]], limit: int = 3) -> str:
    parts = [f"{_clean_text(name, 60)} ({count})" for name, count in items[:limit]]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return f"{parts[0]} and {parts[1]}"
    return f"{', '.join(parts[:-1])}, and {parts[-1]}"


def _highest_severity(findings: list[dict[str, Any]]) -> str:
    best = "INFO"
    best_rank = 99
    for item in findings:
        sev = str(item.get("severity") or "INFO").upper()
        rank = SEVERITY_ORDER.get(sev, 99)
        if rank < best_rank:
            best_rank = rank
            best = sev
    return best


def _severity_distribution(findings: list[dict[str, Any]]) -> str:
    counts = Counter(str(f.get("severity") or "INFO").upper() for f in findings)
    parts = [
        f"{counts[sev]} {sev}"
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        if counts.get(sev, 0) > 0
    ]
    return ", ".join(parts) if parts else "0 findings"


def _infer_dependency_impacts(osv_findings: list[dict[str, Any]]) -> str:
    corpus = " ".join(
        f"{f.get('title', '')} {f.get('description', '')}" for f in osv_findings
    ).lower()
    impacts: list[str] = []
    rce_terms = ("remote code execution", "rce", "arbitrary code", "command injection")
    if any(k in corpus for k in rce_terms):
        impacts.append("remote code execution (RCE)")
    if any(k in corpus for k in ("auth", "bypass", "privilege escalation", "unauthorized")):
        impacts.append("authentication bypass or privilege escalation")
    if any(k in corpus for k in ("path traversal", "directory traversal", "arbitrary file")):
        impacts.append("arbitrary file read/write via path traversal")
    inj_terms = ("xss", "cross-site scripting", "injection", "prototype pollution", "ssrf")
    if any(k in corpus for k in inj_terms):
        impacts.append("injection, XSS, SSRF, or data tampering")
    dos_terms = ("denial of service", "dos", "redos", "infinite loop", "crash", "memory")
    if any(k in corpus for k in dos_terms):
        impacts.append("service disruption or denial of service (DoS)")

    if impacts:
        joined = ", ".join(impacts[:3])
        return (
            f"If vulnerable code paths are reachable at runtime, attackers could exploit these "
            f"dependencies to cause {joined}."
        )
    return (
        "If affected library functions are reachable in production, attackers may exploit known "
        "weaknesses to compromise application integrity, confidentiality, or availability."
    )


def _infer_sast_impacts(sast_findings: list[dict[str, Any]]) -> str:
    categories = {
        str((f.get("metadata") or {}).get("sast_category") or f.get("category") or "").lower()
        for f in sast_findings
    }
    impacts: list[str] = []
    if any("backdoor" in c for c in categories):
        impacts.append(
            "arbitrary command execution or remote payload installation during build/run"
        )
    if any("obfuscat" in c for c in categories):
        impacts.append(
            "hidden execution of encoded/obfuscated payloads that evade casual code review"
        )
    if any("exfiltrat" in c or "credential" in c for c in categories):
        impacts.append("silent theft of host credentials, SSH keys, or environment secrets")
    if impacts:
        return (
            "If these patterns are malicious or unsafe, running this code could lead to "
            + "; ".join(impacts)
            + "."
        )
    return (
        "Unsafe code patterns could allow arbitrary host execution, credential theft, or "
        "unexpected behavior when the project is built or executed."
    )


def build_executive_summary(assessment: dict[str, Any]) -> dict[str, Any]:
    """Build a structured English Executive Summary for UI rendering and report exports."""
    owner = _clean_text(assessment.get("owner") or "", 40)
    repo_name = _clean_text(assessment.get("repo_name") or "", 60)
    repo_label = f"{owner}/{repo_name}".strip("/") or "this repository"

    findings: list[dict[str, Any]] = list(assessment.get("findings") or [])
    runs: list[dict[str, Any]] = list(assessment.get("scanner_runs") or [])
    sev_counts: dict[str, int] = dict(assessment.get("severity_counts") or {})
    coverage_complete = bool(assessment.get("coverage_complete"))
    risk_level = str(assessment.get("risk_level") or "INCOMPLETE").upper()

    osv_findings = [f for f in findings if f.get("scanner") == "osv-scanner"]
    secret_findings = [f for f in findings if f.get("scanner") == "gitleaks"]
    ci_findings = [f for f in findings if f.get("scanner") in {"zizmor", "actionlint"}]
    sast_findings = [f for f in findings if f.get("scanner") == "opengrep"]
    behavior_findings = [f for f in findings if f.get("scanner") == "malcontent"]
    scorecard_findings = [f for f in findings if f.get("scanner") == "scorecard"]
    scorecard_run = next((r for r in runs if r.get("scanner_name") == "scorecard"), None)

    placeholder_secrets = [
        f for f in secret_findings if (f.get("metadata") or {}).get("possible_placeholder") is True
    ]
    low_signal_secrets = [
        f
        for f in secret_findings
        if (f.get("metadata") or {}).get("possible_placeholder") is not True
        and (f.get("metadata") or {}).get("low_signal_hint") is True
    ]
    active_secrets = [
        f
        for f in secret_findings
        if (f.get("metadata") or {}).get("possible_placeholder") is not True
        and (f.get("metadata") or {}).get("low_signal_hint") is not True
    ]

    osv_with_fix = sum(1 for f in osv_findings if (f.get("metadata") or {}).get("fixed_version"))
    osv_pkg_counter: Counter[str] = Counter()
    for f in osv_findings:
        meta = f.get("metadata") or {}
        pkg_name = str(meta.get("package_name") or "").strip() or "unnamed package"
        osv_pkg_counter[pkg_name] += 1
    top_osv_pkgs = osv_pkg_counter.most_common(3)

    ci_with_fix = sum(1 for f in ci_findings if (f.get("metadata") or {}).get("has_fix"))

    incomplete_runs = [
        f"{_clean_text(r.get('scanner_name') or 'scanner', 40)} "
        f"({str(r.get('status') or '').upper()})"
        for r in runs
        if str(r.get("status") or "").upper() in {"ERROR", "TIMEOUT", "SKIPPED", "NOT_SELECTED"}
    ]

    critical_count = int(sev_counts.get("CRITICAL", 0))
    high_count = int(sev_counts.get("HIGH", 0))
    has_serious_risk = (
        critical_count > 0 or len(active_secrets) > 0 or risk_level in {"CRITICAL", "HIGH"}
    )

    if not coverage_complete and has_serious_risk:
        headline = "High-priority security risks detected (partial scanner coverage)."
        overview = (
            f"The assessment of {repo_label} identified elevated security findings that require "
            "review before running or adopting this project. Because scanner coverage is partial, "
            "additional risks may exist in domains that were skipped, failed, or unselected."
        )
    elif not coverage_complete and not findings:
        headline = "Incomplete assessment — do not treat this repository as clean."
        overview = (
            f"Completed scanners recorded no findings for {repo_label}, but one or more scanners "
            "were skipped, failed, timed out, or not selected. Full verification is required "
            "before drawing a safety conclusion."
        )
    elif not coverage_complete:
        headline = "Moderate or low-priority findings identified (partial scanner coverage)."
        overview = (
            f"The partial assessment of {repo_label} recorded {len(findings)} finding(s) worth "
            "reviewing. Re-run with full scanner coverage before trusting this project in "
            "sensitive environments."
        )
    elif risk_level == "CRITICAL" or critical_count > 0:
        headline = "Immediate attention required — critical security risks identified."
        overview = (
            f"The full static assessment of {repo_label} recorded {len(findings)} finding(s), "
            f"including {critical_count} critical issue(s). Review and remediate the highlighted "
            "domains before installing, executing, or deploying this repository."
        )
    elif risk_level == "HIGH" or len(active_secrets) > 0:
        headline = "Review recommended — high-severity security risks identified."
        overview = (
            f"The full static assessment of {repo_label} recorded {len(findings)} finding(s) "
            f"({high_count} HIGH). Focus triage on the high-impact domains detailed below before "
            "broad adoption."
        )
    elif findings:
        headline = "Low-to-moderate security hygiene findings identified."
        overview = (
            f"The full static assessment of {repo_label} found no critical issues, recording "
            f"{len(findings)} lower-severity or hardening item(s) that can be addressed "
            "incrementally."
        )
    else:
        headline = "No issues detected by the completed static security checks."
        overview = (
            f"All scanners completed on {repo_label} with zero findings. Because static analysis "
            "does not execute repository code, continue monitoring upstream releases and runtime "
            "behavior when adopting this project."
        )

    key_findings: list[dict[str, str]] = []

    if osv_findings:
        pkg_text = _format_counted_list(top_osv_pkgs)
        fix_ratio = f"{osv_with_fix} of {len(osv_findings)} have a known fixed version"
        key_findings.append(
            {
                "domain": "Third-Party Dependencies",
                "severity_badge": _highest_severity(osv_findings),
                "what_found": (
                    f"{len(osv_findings)} known dependency advisory(ies) across lockfiles "
                    f"(top packages: {pkg_text}; {fix_ratio}). Known package CVEs are not "
                    "automatic proof of intentional malware."
                ),
                "significance": (
                    f"Severity breakdown: {_severity_distribution(osv_findings)}. "
                    f"{osv_with_fix} finding(s) can be mitigated directly via version upgrades."
                ),
                "potential_impact": _infer_dependency_impacts(osv_findings),
                "why_it_matters": (
                    "Vulnerable transitive or direct dependencies expand the attack surface as "
                    "soon as the project is built or exposed to untrusted input."
                ),
            }
        )

    if secret_findings:
        secret_badge = "HIGH" if active_secrets else "LOW"
        parts = [f"{len(active_secrets)} actionable (non-example)"]
        if placeholder_secrets:
            parts.append(f"{len(placeholder_secrets)} likely placeholder/fixture")
        if low_signal_secrets:
            parts.append(f"{len(low_signal_secrets)} low-signal keymap config")
        if active_secrets:
            secret_impact = (
                "If any exposed credential is still live, attackers can gain unauthorized "
                "account, repository, cloud, or API access and move laterally across systems."
            )
            secret_why = (
                "Committed credentials persist in Git history and are routinely harvested by "
                "automated scanners within minutes of publication."
            )
        else:
            secret_impact = (
                "Low direct impact if confirmed to be synthetic fixtures or keybinding configs; "
                "however, any real key accidentally mixed into test or config files would still "
                "expose the associated service."
            )
            secret_why = (
                "Quickly confirming these locations are non-production placeholders prevents "
                "accidental secret leaks and keeps security alerts high-signal."
            )
        key_findings.append(
            {
                "domain": "Exposed Secrets & Credentials",
                "severity_badge": secret_badge,
                "what_found": (
                    f"{len(secret_findings)} potential credential location(s) flagged by Gitleaks "
                    f"({', '.join(parts)}). Raw secret values are always redacted and never stored."
                ),
                "significance": (
                    f"{len(active_secrets)} high-priority location(s) require immediate manual "
                    f"verification; {len(placeholder_secrets) + len(low_signal_secrets)} "
                    "lower-signal match(es) carry reduced risk weight."
                ),
                "potential_impact": secret_impact,
                "why_it_matters": secret_why,
            }
        )

    if sast_findings:
        rule_counter: Counter[str] = Counter(
            str((f.get("metadata") or {}).get("rule_id") or f.get("title") or "rule")
            for f in sast_findings
        )
        top_rules = _format_counted_list(rule_counter.most_common(3))
        high_sast = sum(
            1
            for f in sast_findings
            if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
        )
        key_findings.append(
            {
                "domain": "Source Code Security (SAST)",
                "severity_badge": _highest_severity(sast_findings),
                "what_found": (
                    f"{len(sast_findings)} risky source-code pattern(s) matched local offline "
                    f"Opengrep rules (top rules: {top_rules})."
                ),
                "significance": (
                    f"Severity breakdown: {_severity_distribution(sast_findings)} "
                    f"({high_sast} Critical/High pattern(s) requiring direct code inspection)."
                ),
                "potential_impact": _infer_sast_impacts(sast_findings),
                "why_it_matters": (
                    "Supply-chain backdoors, obfuscated loaders, and environment exfiltrators "
                    "frequently hide in install scripts or helper modules and trigger on first run."
                ),
            }
        )

    if ci_findings:
        ci_rule_counter: Counter[str] = Counter(
            str(
                (f.get("metadata") or {}).get("ident")
                or (f.get("metadata") or {}).get("kind")
                or f.get("scanner")
            )
            for f in ci_findings
        )
        top_ci = _format_counted_list(ci_rule_counter.most_common(3))
        key_findings.append(
            {
                "domain": "CI/CD Workflow Security",
                "severity_badge": _highest_severity(ci_findings),
                "what_found": (
                    f"{len(ci_findings)} GitHub Actions workflow finding(s) across zizmor and "
                    f"actionlint (top checks: {top_ci}; {ci_with_fix} with suggested fixes)."
                ),
                "significance": (
                    f"Severity breakdown: {_severity_distribution(ci_findings)}. "
                    "Unpinned action references and lint hygiene issues are weight-capped to "
                    "separate hardening items from critical injection flaws."
                ),
                "potential_impact": (
                    "Weak CI/CD workflows can allow supply-chain tampering, unauthorized release "
                    "modification, or leakage of CI runner tokens and secrets."
                ),
                "why_it_matters": (
                    "Compromising build and release automation lets an attacker distribute "
                    "backdoored artifacts even when source code appears clean."
                ),
            }
        )

    if behavior_findings:
        beh_counter: Counter[str] = Counter(
            str((f.get("metadata") or {}).get("rule_id") or "capability")
            for f in behavior_findings
        )
        top_beh = _format_counted_list(beh_counter.most_common(3))
        high_beh = sum(
            1
            for f in behavior_findings
            if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
        )
        key_findings.append(
            {
                "domain": "Behavioral & Capability Signals",
                "severity_badge": _highest_severity(behavior_findings),
                "what_found": (
                    f"{len(behavior_findings)} file capability/behavior signal(s) detected by "
                    f"Malcontent (top signals: {top_beh}). Capability signals highlight what files "
                    "can do and are not automatic proof of malware."
                ),
                "significance": (
                    f"Severity breakdown: {_severity_distribution(behavior_findings)} "
                    f"({high_beh} Critical/High capability indicator(s))."
                ),
                "potential_impact": (
                    "Unexpected covert execution, persistence, or network exfiltration "
                    "capabilities could compromise the host machine if triggered unexpectedly."
                ),
                "why_it_matters": (
                    "Auditing whether flagged capabilities align with the project's documented "
                    "purpose helps catch trojanized binaries or hidden scripts before execution."
                ),
            }
        )

    if scorecard_run is not None:
        sc_status = str(scorecard_run.get("status") or "").upper()
        sc_details = scorecard_run.get("details") or {}
        overall = sc_details.get("overall_score")
        if sc_status in {"PASS", "FINDINGS"} and overall is not None:
            sc_badge = _highest_severity(scorecard_findings) if scorecard_findings else "PASS"
            key_findings.append(
                {
                    "domain": "Project Maintenance Hygiene",
                    "severity_badge": sc_badge,
                    "what_found": (
                        f"OpenSSF Scorecard rated this repository {overall}/10 across "
                        f"{len(sc_details.get('checks') or [])} supply-chain posture checks."
                    ),
                    "significance": (
                        f"{len(scorecard_findings)} check(s) scored below 10/10 "
                        f"({_severity_distribution(scorecard_findings)})."
                        if scorecard_findings
                        else "All evaluated Scorecard posture checks achieved full marks."
                    ),
                    "potential_impact": (
                        "Weak repository governance (such as missing branch protection, code "
                        "review, or pinned dependencies) increases the risk of unauthorized "
                        "commits or unreviewed supply-chain changes."
                    ),
                    "why_it_matters": (
                        "Maintenance hygiene indicates how resilient the upstream project is "
                        "against account takeover and silent regressions."
                    ),
                }
            )
        elif sc_status in {"SKIPPED", "ERROR", "TIMEOUT", "NOT_SELECTED"}:
            key_findings.append(
                {
                    "domain": "Project Maintenance Hygiene",
                    "severity_badge": "SKIPPED",
                    "what_found": (
                        f"OpenSSF Scorecard did not produce a rating (status: {sc_status})."
                    ),
                    "significance": (
                        "Upstream governance posture (branch protection, signed releases, review "
                        "practices) was not verified automatically."
                    ),
                    "potential_impact": (
                        "Unverified repository governance can mask weak release controls or "
                        "unmaintained upstream dependencies."
                    ),
                    "why_it_matters": (
                        "Checking commit activity, maintainers, and release practices manually "
                        "fills this gap when Scorecard is unavailable or unselected."
                    ),
                }
            )

    if not key_findings:
        key_findings.append(
            {
                "domain": "Overall Static Assessment",
                "severity_badge": "PASS" if coverage_complete else "SKIPPED",
                "what_found": (
                    "No security findings were recorded by the scanners that completed."
                ),
                "significance": (
                    "All executed static checks passed cleanly."
                    if coverage_complete
                    else "Coverage is incomplete; unexecuted scanners were not checked."
                ),
                "potential_impact": (
                    "Residual runtime or logic vulnerabilities cannot be ruled out by static "
                    "scanning alone."
                ),
                "why_it_matters": (
                    "Maintaining regular re-scans and reviewing new releases helps catch newly "
                    "disclosed CVEs or upstream supply-chain changes."
                ),
            }
        )

    recommended_actions: list[str] = []
    if active_secrets:
        recommended_actions.append(
            "Verify every actionable secret finding first; if any credential is active, revoke "
            "and rotate it immediately."
        )
    serious_code = [
        f
        for f in (*sast_findings, *behavior_findings)
        if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
    ]
    if serious_code:
        recommended_actions.append(
            "Inspect the flagged source-code patterns and high-risk behavioral signals before "
            "building or executing this repository."
        )
    if osv_findings and osv_with_fix > 0:
        top_names = ", ".join(_clean_text(name, 40) for name, _ in top_osv_pkgs[:3])
        recommended_actions.append(
            f"Upgrade third-party dependencies with available fixes, prioritizing {top_names}."
        )
    elif osv_findings:
        recommended_actions.append(
            "Assess whether affected third-party packages are reachable in your runtime context "
            "and monitor upstream security patches."
        )
    if ci_findings and len(recommended_actions) < 3:
        recommended_actions.append(
            "Harden GitHub Actions workflows by applying suggested zizmor/actionlint fixes "
            "(such as pinning actions to commit SHAs and restricting permissions)."
        )
    if incomplete_runs and len(recommended_actions) < 3:
        recommended_actions.append(
            "Re-run with any skipped, failed, or unselected scanners enabled before making a "
            "final adoption decision."
        )
    if not recommended_actions:
        recommended_actions.append(
            "Re-scan periodically on major releases and verify upstream maintainer reputation "
            "before deploying to production."
        )

    limitations: list[str] = [
        "This assessment is strictly static (target code is never built or executed), so it "
        "cannot guarantee the absence of runtime-only malware or environment-specific exploits."
    ]
    if incomplete_runs:
        limitations.append(
            "Coverage is partial because the following scanners did not complete: "
            + ", ".join(incomplete_runs)
            + "."
        )

    return {
        "headline": headline,
        "overview": overview,
        "key_findings": key_findings,
        "recommended_actions": recommended_actions[:3],
        "limitations": limitations,
    }


build_nontechnical_summary = build_executive_summary
