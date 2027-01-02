"""Deterministic Executive Summary generator in clear professional English (100% local, $0)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from oss_assess.scoring import extract_dependency_advisory_keys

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


def _deduplicate_dependency_dicts(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate osv-scanner & grype finding dicts by package + overlapping advisory IDs."""
    if len(findings) <= 1:
        return findings

    by_pkg: dict[str, list[tuple[int, set[str]]]] = {}
    unmerged: list[int] = []
    for idx, item in enumerate(findings):
        pkg, adv_ids = extract_dependency_advisory_keys(
            str(item.get("finding_id") or ""),
            str(item.get("title") or ""),
            item.get("metadata") if isinstance(item.get("metadata"), dict) else None,
        )
        if pkg and adv_ids:
            by_pkg.setdefault(pkg, []).append((idx, adv_ids))
        else:
            unmerged.append(idx)

    selected: list[int] = list(unmerged)
    for items in by_pkg.values():
        clusters: list[tuple[set[str], list[int]]] = []
        for idx, adv_ids in items:
            matched = [pos for pos, (c_ids, _) in enumerate(clusters) if c_ids & adv_ids]
            if not matched:
                clusters.append((set(adv_ids), [idx]))
            else:
                merged_ids = set(adv_ids)
                merged_idxs = [idx]
                for pos in reversed(matched):
                    old_ids, old_idxs = clusters.pop(pos)
                    merged_ids.update(old_ids)
                    merged_idxs.extend(old_idxs)
                clusters.append((merged_ids, merged_idxs))
        for _, cluster_idxs in clusters:
            best = min(
                cluster_idxs,
                key=lambda i: (
                    SEVERITY_ORDER.get(str(findings[i].get("severity") or "INFO").upper(), 99),
                    0 if (findings[i].get("metadata") or {}).get("fixed_version") else 1,
                ),
            )
            selected.append(best)

    selected.sort()
    return [findings[i] for i in selected]


def _infer_iac_impacts(trivy_findings: list[dict[str, Any]]) -> str:
    corpus = " ".join(
        f"{f.get('title', '')} {f.get('description', '')} {f.get('file_path', '')}"
        for f in trivy_findings
    ).lower()
    impacts: list[str] = []
    if any(k in corpus for k in ("root", "privileged", "user", "cap_", "capability")):
        impacts.append("container breakout or host privilege escalation via root/privileged setups")
    if any(k in corpus for k in ("secret", "password", "token", "key", "env")):
        impacts.append("exposure of embedded secrets or sensitive configuration values")
    if any(k in corpus for k in ("port", "0.0.0.0", "ingress", "public", "network")):
        impacts.append("unintended network exposure of internal services or ports")
    if any(k in corpus for k in ("terraform", ".tf", "iam", "s3", "bucket", "rbac", "kubernetes")):
        impacts.append("overly permissive cloud IAM, storage, or Kubernetes cluster access")
    if impacts:
        return (
            "If deployed as configured, these misconfigurations could lead to "
            + "; ".join(impacts[:3])
            + "."
        )
    return (
        "Misconfigured container or infrastructure definitions weaken runtime isolation and "
        "increase the blast radius if an application component is compromised."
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

    raw_dep_findings = [f for f in findings if f.get("scanner") in {"osv-scanner", "grype"}]
    dep_findings = _deduplicate_dependency_dicts(raw_dep_findings)
    secret_findings = [f for f in findings if f.get("scanner") == "gitleaks"]
    ci_findings = [f for f in findings if f.get("scanner") in {"zizmor", "actionlint"}]
    iac_findings = [f for f in findings if f.get("scanner") == "trivy"]
    sast_findings = [f for f in findings if f.get("scanner") == "opengrep"]
    behavior_findings = [
        f for f in findings if f.get("scanner") in {"malcontent", "malcontent-diff", "guarddog"}
    ]
    diff_findings = [f for f in findings if f.get("scanner") == "malcontent-diff"]
    guarddog_findings = [f for f in findings if f.get("scanner") == "guarddog"]
    scorecard_findings = [f for f in findings if f.get("scanner") == "scorecard"]
    provenance_findings = [f for f in findings if f.get("scanner") == "provenance"]
    scorecard_run = next((r for r in runs if r.get("scanner_name") == "scorecard"), None)
    provenance_run = next((r for r in runs if r.get("scanner_name") == "provenance"), None)
    syft_run = next((r for r in runs if r.get("scanner_name") == "syft"), None)
    profile = assessment.get("repo_profile") or {}
    sbom_summary = profile.get("sbom_summary") or (
        (syft_run.get("details") or {}) if syft_run else {}
    )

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

    dep_with_fix = sum(1 for f in dep_findings if (f.get("metadata") or {}).get("fixed_version"))
    dep_pkg_counter: Counter[str] = Counter()
    for f in dep_findings:
        meta = f.get("metadata") or {}
        pkg_name = str(meta.get("package_name") or "").strip() or "unnamed package"
        dep_pkg_counter[pkg_name] += 1
    top_dep_pkgs = dep_pkg_counter.most_common(3)

    ci_with_fix = sum(1 for f in ci_findings if (f.get("metadata") or {}).get("has_fix"))
    iac_with_fix = sum(
        1
        for f in iac_findings
        if (f.get("metadata") or {}).get("has_fix") or (f.get("metadata") or {}).get("resolution")
    )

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

    sbom_note = ""
    if isinstance(sbom_summary, dict) and sbom_summary.get("component_count") is not None:
        comp_cnt = int(sbom_summary.get("component_count") or 0)
        lic_counts = sbom_summary.get("license_counts") or {}
        top_lics = [f"{lic} ({cnt})" for lic, cnt in list(lic_counts.items())[:3] if lic and cnt]
        lic_suffix = f"; top licenses: {', '.join(top_lics)}" if top_lics else ""
        sbom_note = f" CycloneDX SBOM cataloged {comp_cnt} component(s){lic_suffix}."

    if dep_findings:
        pkg_text = _format_counted_list(top_dep_pkgs)
        fix_ratio = f"{dep_with_fix} of {len(dep_findings)} have a known fixed version"
        dedup_suffix = (
            f" (deduplicated from {len(raw_dep_findings)} raw OSV/Grype matches)"
            if len(raw_dep_findings) > len(dep_findings)
            else ""
        )
        key_findings.append(
            {
                "domain": "Third-Party Dependencies",
                "severity_badge": _highest_severity(dep_findings),
                "what_found": (
                    f"{len(dep_findings)} unique dependency advisory(ies){dedup_suffix} "
                    f"(top packages: {pkg_text}; {fix_ratio}).{sbom_note} Known package CVEs are "
                    "not automatic proof of intentional malware."
                ),
                "significance": (
                    f"Severity breakdown: {_severity_distribution(dep_findings)}. "
                    f"{dep_with_fix} finding(s) can be mitigated directly via version upgrades."
                ),
                "potential_impact": _infer_dependency_impacts(dep_findings),
                "why_it_matters": (
                    "Vulnerable transitive or direct dependencies expand the attack surface as "
                    "soon as the project is built or exposed to untrusted input."
                ),
            }
        )
    elif sbom_note:
        key_findings.append(
            {
                "domain": "Third-Party Dependencies",
                "severity_badge": "PASS",
                "what_found": (f"No dependency vulnerabilities were reported.{sbom_note}"),
                "significance": (
                    "An offline CycloneDX SBOM inventory is available for downstream license and "
                    "supply-chain auditing."
                ),
                "potential_impact": (
                    "Maintained SBOM visibility helps respond rapidly when newly disclosed CVEs "
                    "affect third-party packages."
                ),
                "why_it_matters": (
                    "Tracking exact component versions and licenses before adoption reduces "
                    "legal and supply-chain surprises."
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
            1 for f in sast_findings if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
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

    if iac_findings:
        iac_rule_counter: Counter[str] = Counter(
            str((f.get("metadata") or {}).get("rule_id") or f.get("title") or "misconfig")
            for f in iac_findings
        )
        top_iac_rules = _format_counted_list(iac_rule_counter.most_common(3))
        iac_files_set = sorted(
            {str(f.get("file_path") or "") for f in iac_findings if f.get("file_path")}
        )
        files_preview = ", ".join(iac_files_set[:3]) if iac_files_set else "IaC manifests"
        key_findings.append(
            {
                "domain": "IaC & Container Configuration",
                "severity_badge": _highest_severity(iac_findings),
                "what_found": (
                    f"{len(iac_findings)} infrastructure/container misconfiguration(s) detected "
                    f"by Trivy across {files_preview} (top rules: {top_iac_rules}; "
                    f"{iac_with_fix} with remediation guidance)."
                ),
                "significance": (
                    f"Severity breakdown: {_severity_distribution(iac_findings)}. "
                    "Configuration flaws affect deployment security posture independently of "
                    "application-level bugs."
                ),
                "potential_impact": _infer_iac_impacts(iac_findings),
                "why_it_matters": (
                    "Hardening Dockerfiles, Compose stacks, Terraform modules, and Kubernetes "
                    "manifests before deployment prevents privilege escalation and over-exposure."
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
            str(
                (f.get("metadata") or {}).get("rule_id")
                or (f.get("metadata") or {}).get("change_type")
                or f.get("scanner")
                or "capability"
            )
            for f in behavior_findings
        )
        top_beh = _format_counted_list(beh_counter.most_common(3))
        high_beh = sum(
            1
            for f in behavior_findings
            if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"}
        )
        extra_sources: list[str] = []
        if diff_findings:
            extra_sources.append(f"{len(diff_findings)} behavioral capability diff(s) vs base ref")
        if guarddog_findings:
            extra_sources.append(f"{len(guarddog_findings)} GuardDog supply-chain heuristic(s)")
        source_detail = f" Including {', '.join(extra_sources)}." if extra_sources else ""
        key_findings.append(
            {
                "domain": "Behavioral & Capability Signals",
                "severity_badge": _highest_severity(behavior_findings),
                "what_found": (
                    f"{len(behavior_findings)} behavioral/supply-chain signal(s) detected "
                    f"(top signals: {top_beh}).{source_detail} Capability and heuristic signals "
                    "highlight what files can do and are not automatic proof of malware."
                ),
                "significance": (
                    f"Severity breakdown: {_severity_distribution(behavior_findings)} "
                    f"({high_beh} Critical/High indicator(s)). Newly added capabilities between "
                    "releases and supply-chain heuristics receive higher confidence weighting."
                ),
                "potential_impact": (
                    "Unexpected covert execution, newly introduced persistence, or network "
                    "exfiltration capabilities could compromise the host machine if triggered."
                ),
                "why_it_matters": (
                    "Auditing whether flagged capabilities and release-over-release diffs align "
                    "with the project's documented purpose helps catch trojanized updates early."
                ),
            }
        )

    posture_findings = [*scorecard_findings, *provenance_findings]
    if scorecard_run is not None or provenance_run is not None:
        what_parts: list[str] = []
        sig_parts: list[str] = []
        posture_badge = "PASS"

        if scorecard_run is not None:
            sc_status = str(scorecard_run.get("status") or "").upper()
            sc_details = scorecard_run.get("details") or {}
            overall = sc_details.get("overall_score")
            if sc_status in {"PASS", "FINDINGS"} and overall is not None:
                what_parts.append(
                    f"OpenSSF Scorecard rated this repository {overall}/10 across "
                    f"{len(sc_details.get('checks') or [])} supply-chain posture checks."
                )
                if scorecard_findings:
                    sig_parts.append(
                        f"{len(scorecard_findings)} Scorecard check(s) scored below 10/10 "
                        f"({_severity_distribution(scorecard_findings)})."
                    )
                else:
                    sig_parts.append("All evaluated Scorecard posture checks achieved full marks.")
            elif sc_status in {"SKIPPED", "ERROR", "TIMEOUT", "NOT_SELECTED"}:
                what_parts.append(
                    f"OpenSSF Scorecard did not produce a rating (status: {sc_status})."
                )
                sig_parts.append("Upstream Scorecard governance checks were not evaluated.")
                posture_badge = "SKIPPED"

        if provenance_run is not None:
            pv_status = str(provenance_run.get("status") or "").upper()
            pv_details = provenance_run.get("details") or {}
            artifact_name = str(pv_details.get("artifact_name") or "latest release artifact")
            if pv_status == "PASS":
                verified_via = ", ".join(pv_details.get("verified_by") or ["attestation"])
                what_parts.append(
                    f"Release artifact '{artifact_name}' passed provenance verification "
                    f"({verified_via})."
                )
                sig_parts.append("Cryptographic release provenance was verified.")
            elif provenance_findings:
                what_parts.append(
                    f"Release artifact '{artifact_name}' lacks a verified GitHub Artifact "
                    "Attestation or Cosign signature (supply-chain warning, not proof of malware)."
                )
                sig_parts.append(
                    "Missing provenance is recorded as a LOW supply-chain hygiene signal."
                )
            elif pv_status in {"SKIPPED", "ERROR", "TIMEOUT", "NOT_SELECTED"}:
                what_parts.append(
                    f"Release provenance verification did not complete (status: {pv_status})."
                )
                sig_parts.append("Release artifact signatures/attestations were not verified.")
                if not what_parts or posture_badge == "PASS":
                    posture_badge = "SKIPPED"

        if posture_findings:
            posture_badge = _highest_severity(posture_findings)

        if what_parts:
            key_findings.append(
                {
                    "domain": "Project Maintenance & Provenance",
                    "severity_badge": posture_badge,
                    "what_found": " ".join(what_parts),
                    "significance": " ".join(sig_parts)
                    or "Supply-chain governance and provenance posture reviewed.",
                    "potential_impact": (
                        "Weak repository governance or unsigned release artifacts make it harder "
                        "to verify that published binaries match reviewed source code, increasing "
                        "tampering risk (though missing signatures alone do not prove malware)."
                    ),
                    "why_it_matters": (
                        "Combining maintenance hygiene with cryptographic release provenance helps "
                        "validate upstream trust before consuming releases or dependencies."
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
    if dep_findings and dep_with_fix > 0:
        top_names = ", ".join(_clean_text(name, 40) for name, _ in top_dep_pkgs[:3])
        recommended_actions.append(
            f"Upgrade third-party dependencies with available fixes, prioritizing {top_names}."
        )
    elif dep_findings:
        recommended_actions.append(
            "Assess whether affected third-party packages are reachable in your runtime context "
            "and monitor upstream security patches."
        )
    if iac_findings and len(recommended_actions) < 3:
        recommended_actions.append(
            "Remediate flagged Trivy IaC/container misconfigurations (such as non-root users, "
            "least-privilege IAM, and restricted network exposure) before deploying."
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

    if ctx := assessment.get("contextual"):
        if ctx["decision"] != "ELIGIBLE_FOR_NEXT_STEP":
            headline = {
                "BLOCK": "Resolve confirmed blockers before integration.",
                "INSUFFICIENT_EVIDENCE": "Required evidence is incomplete.",
                "REVIEW_REQUIRED": "Manual assessment required before integration.",
            }.get(ctx["decision"], "Review the adoption decision.")
            overview = (
                f"The experimental assessment of {repo_label} found {len(ctx['blockers'])}"
                f" blocking groups, {len(ctx['pending'])} unresolved review groups and"
                f" {len(ctx['coverage']['gaps'])} evidence gaps. Check the active policy."
            )
        recommended_actions = ctx.get("actions", []) + recommended_actions
        limitations.append(
            "Experimental adoption review: "
            + ctx["decision"]
            + ". This static review cannot certify runtime safety."
        )
        limitations.extend(ctx["coverage"]["gaps"])
    return {
        "headline": headline,
        "overview": overview,
        "key_findings": key_findings,
        "recommended_actions": recommended_actions[:3],
        "limitations": limitations,
    }


build_nontechnical_summary = build_executive_summary
