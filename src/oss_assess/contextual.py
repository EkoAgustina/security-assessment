"""Experimental contextual analysis. No execution, model training or network access."""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import PurePosixPath

from oss_assess.models import Evidence, NormalizedFinding, Severity
from oss_assess.scoring import (
    DOMAIN_CONFIGS,
    SCANNER_TO_DOMAIN,
    _compute_finding_impact,
    _compute_finding_likelihood,
)

MODEL = "contextual_v2.0-experimental"
POLICY = "adoption_v2.0-shadow"
BEHAVIOR = {"malcontent", "guarddog", "malcontent-diff"}
ROLES = {
    "test": "TEST",
    "tests": "TEST",
    "fixtures": "FIXTURE",
    "mocks": "FIXTURE",
    "docs": "DOC",
    "examples": "EXAMPLE",
    "vendor": "VENDOR",
    "third_party": "VENDOR",
    "generated": "GENERATED",
    "tools": "TOOLING",
}
BUILD = {
    "setup.py",
    "build.rs",
    "makefile",
    "install.sh",
    "setup.sh",
    "dockerfile",
    "package.json",
    "pyproject.toml",
    "cmakelists.txt",
}


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def role(path):
    p = PurePosixPath(path.lower().replace("\\", "/"))
    if p.parts[:2] == (".github", "workflows"):
        return "CI"
    if p.name in BUILD:
        return "BUILD"
    if p.suffix in {".md", ".rst"}:
        return "DOC"
    return next((ROLES[a] for a in p.parts[:-1] if a in ROLES), "SOURCE" if p.name else "UNKNOWN")


def enrich(f: NormalizedFinding, usage="unspecified", review="", *, ruleset=""):
    m = f.metadata
    facts = m.get("local_facts", {})
    path = PurePosixPath(f.file_path.replace("\\", "/")).as_posix() if f.file_path else ""
    file_role = role(path)
    vendor = facts.get("vendor", "UNKNOWN")
    syn = facts.get("syntax", "UNKNOWN")
    entry = bool(facts.get("entry_reference")) or file_role in {"CI", "BUILD"}
    sev = f.severity
    high = sev in {Severity.HIGH, Severity.CRITICAL}
    rule = str(m.get("rule_id") or m.get("ident") or m.get("vuln_id") or f.finding_id.split(":")[0])
    # Do not hash raw credential values. The Gitleaks adapter supplies redacted locations.
    identity = [
        f.scanner,
        rule,
        path,
        f.line_number,
        m.get("commit"),
        m.get("fingerprint"),
        m.get("commit_date") if f.scanner == "gitleaks" else None,
        m.get("ecosystem"),
        m.get("package_name"),
        m.get("package_version"),
        sorted(m.get("source_paths") or []),
        m.get("package_root"),
        m.get("vuln_id"),
        m.get("feature") if f.scanner in BEHAVIOR else None,
        f.title if f.scanner != "gitleaks" else None,
        f.evidence if f.scanner != "gitleaks" else None,
        facts.get("sha256"),
        ruleset,
        f.severity,
    ]
    fp = digest(identity)
    cls = "CANDIDATE"
    strength = "MODERATE"
    confidence = _compute_finding_likelihood(f)
    exposure = 1.0
    reasons = []
    effective = sev
    if f.scanner in BEHAVIOR:
        cls = "CAPABILITY"
        strength = "WEAK"
        confidence = min(confidence, 0.25)
        reasons.append("HEURISTIC_ONLY")
        if entry:
            reasons.append("ENTRY_REFERENCE")
            confidence = max(confidence, 0.35)
        elif syn == "COMMENT" or file_role == "DOC":
            cls = "LIKELY_FALSE_POSITIVE"
            confidence *= 0.10
            reasons.append("NON_EXECUTABLE_CONTEXT")
        elif file_role in {"TEST", "FIXTURE", "EXAMPLE"} and usage not in {
            "ci_execution",
            "build_from_source",
        }:
            exposure = 0.35
            reasons.append("TEST_OR_SAMPLE")
        if (
            vendor == "VERIFIED_UNMODIFIED"
            and not entry
            and (syn == "COMMENT" or rule.startswith("sus/"))
        ):
            exposure *= 0.25
            reasons.append("KNOWN_VENDOR_TEXT")
        if high:
            effective = Severity.HIGH if entry else Severity.MEDIUM
        if cls == "LIKELY_FALSE_POSITIVE":
            effective = Severity.LOW
    elif f.scanner == "gitleaks":
        if rule == "generic-api-key":
            strength = "WEAK"
            cls = "POTENTIAL_CREDENTIAL"
            confidence = 0.30
            effective = Severity.MEDIUM
            if m.get("possible_placeholder") or m.get("low_signal_hint"):
                confidence = 0.15
                cls = "POSSIBLE_PLACEHOLDER"
        else:
            cls = "PROVIDER_CANDIDATE"
            confidence = 0.75
        reasons.append("NO_LIVE_VALIDATION")
    elif f.scanner in {"osv-scanner", "grype"}:
        cls = "ADVISORY_MATCH"
        reasons.append("REACHABILITY_UNVERIFIED")
    elif f.scanner in {"zizmor", "actionlint"} and usage == "source_review":
        exposure = 0.5
        reasons.append("SOURCE_ONLY")
    if review == "CONFIRMED":
        cls = "CONFIRMED"
        strength = "STRONG"
        confidence = exposure = 1
        effective = sev
    if review == "FALSE_POSITIVE":
        cls = "FALSE_POSITIVE"
        strength = "STRONG"
        effective = Severity.INFO
        confidence = 0
    if review:
        reasons.append(review)
    gate = effective == Severity.CRITICAL and strength == "STRONG"
    impact, _ = _compute_finding_impact(f)
    needs = review not in {"CONFIRMED", "FALSE_POSITIVE"} and (
        high or f.scanner == "gitleaks" or (entry and sev == Severity.MEDIUM)
    )
    return Evidence(
        original_severity=sev,
        effective_severity=effective,
        evidence_strength=strength,
        classification=cls,
        file_role=file_role,
        syntax_context=syn,
        vendor_status=vendor,
        reachability="ENTRY_REFERENCE" if entry else "UNKNOWN",
        exposure="PUBLIC_SOURCE"
        if f.scanner == "gitleaks"
        else "INDIRECT"
        if exposure < 1
        else "UNKNOWN",
        fingerprint=fp,
        cluster_id=fp,
        requires_review=needs,
        eligible_for_critical_gate=gate,
        reason_codes=reasons or ["SCANNER_DEFAULT"],
        points=round(100 * impact * confidence * exposure, 4),
    )


def clusters(rows):
    # Join advisory aliases only for identical ecosystem, version and source scope.
    parent = {}
    seen = {}

    def find(key):
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    for f, e in rows:
        key = e.fingerprint
        parent.setdefault(key, key)
        m = f.metadata
        if f.scanner not in {"osv-scanner", "grype"} or not all(
            m.get(k) for k in ("package_name", "package_version", "ecosystem")
        ):
            continue
        scope = (
            m["ecosystem"].casefold(),
            m["package_name"],
            m["package_version"],
            tuple(sorted(m.get("source_paths") or [f.file_path])),
        )
        for alias in [m.get("vuln_id"), *(m.get("aliases") or []), *(m.get("group_ids") or [])]:
            if not isinstance(alias, str) or not alias.strip():
                continue
            a = find(seen.setdefault((scope, alias.strip().upper()), key))
            b = find(key)
            parent[max(a, b)] = min(a, b)
    counts = Counter(find(e.fingerprint) for _, e in rows)
    sources = defaultdict(set)
    for f, e in rows:
        e.cluster_id = find(e.fingerprint)
        sources[e.cluster_id].add(f.scanner)
    for _, e in rows:
        e.occurrence_count = counts[e.cluster_id]
        e.sources = sorted(sources[e.cluster_id])


def aggregate(rows, *, context=True, legacy=False):
    grouped = defaultdict(dict)
    for f, e in rows:
        domain = SCANNER_TO_DOMAIN.get(f.scanner, "source_code")
        risk = (
            e.points
            if context
            else 100 * _compute_finding_impact(f)[0] * _compute_finding_likelihood(f)
        )
        grouped[domain][e.cluster_id] = max(risk, grouped[domain].get(e.cluster_id, 0))
    scores = {}
    leaders = {}
    for domain, group in sorted(grouped.items()):
        ranked = sorted(group.items(), key=lambda pair: (-pair[1], pair[0]))
        leaders[domain] = [list(row) for row in ranked[:3]]
        vals = [x[1] for x in ranked]
        if legacy:
            cfg = DOMAIN_CONFIGS[domain]
            peak = vals[0] / 100
            amp = 1 - math.prod(1 - 0.35 * x / 100 for x in vals[1:])
            ceiling = cfg.ceiling
            if domain == "behavior" and not any(
                e.effective_severity in {"HIGH", "CRITICAL"} and f.scanner in BEHAVIOR
                for f, e in rows
            ):
                ceiling = 0.18
            scores[domain] = 100 * min(
                ceiling, peak + max(0, min(ceiling, peak + cfg.delta) - peak) * amp
            )
        else:
            scores[domain] = min(
                100, sum(a * b for a, b in zip(vals, [1, 0.20, 0.10], strict=False))
            )
    top = sorted(scores.values(), reverse=True)
    raw = (
        100 * (1 - math.prod(1 - x / 100 for x in top))
        if legacy
        else sum(a * b for a, b in zip(top, [1, 0.15, 0.05], strict=False))
    )
    if not context:
        cap = (
            100
            if any(
                f.severity == "CRITICAL" and _compute_finding_likelihood(f) >= 0.50 for f, e in rows
            )
            else 69
            if any(
                f.severity in {"HIGH", "CRITICAL"} and _compute_finding_likelihood(f) >= 0.35
                for f, e in rows
            )
            else 44
        )
    else:
        cap = 100 if any(e.eligible_for_critical_gate for _, e in rows) else 69
    return {
        "score": round(min(cap, raw), 2),
        "before_cap": round(raw, 2),
        "cap": cap,
        "domains": {k: round(v, 2) for k, v in scores.items()},
        "leaders": leaders,
    }


def evaluate(findings, coverage, usage, *, reviews=None, ruleset=""):
    rows = []
    for f in findings:
        e = enrich(f, usage, ruleset=ruleset)
        review = (reviews or {}).get(e.fingerprint)
        if review:
            e = enrich(f, usage, review, ruleset=ruleset)
        rows.append((f, e))
    clusters(rows)
    block = set()
    pending = set()
    unreviewed = set()
    for f, e in rows:
        f.metadata["context"] = e.model_dump(mode="json")
        if e.classification == "CONFIRMED" and e.effective_severity in {"HIGH", "CRITICAL"}:
            block.add(e.cluster_id)
        if e.requires_review:
            pending.add(e.cluster_id)
        if e.effective_severity in {"HIGH", "CRITICAL"}:
            unreviewed.add(e.cluster_id)
    gaps = coverage["gaps"]
    decision = (
        "BLOCK"
        if block
        else "INSUFFICIENT_EVIDENCE"
        if gaps
        else "REVIEW_REQUIRED"
        if pending or unreviewed
        else "ELIGIBLE_FOR_NEXT_STEP"
    )
    warn = bool(gaps or pending or unreviewed or block)
    return {
        "model_version": MODEL,
        "policy_version": POLICY,
        "usage_profile": usage,
        "ruleset_version": ruleset,
        "assessment_confidence": "LIMITED" if gaps else "STATIC_ONLY",
        "decision": decision,
        "blockers": sorted(block),
        "pending": sorted(pending),
        "coverage": coverage,
        "shadow_policy": {
            "standard": "FAIL" if block else "WARN" if warn else "PASS",
            "strict": "FAIL" if block or gaps or unreviewed else "WARN" if pending else "PASS",
            "advisory": "WARN" if warn else "PASS",
        },
        "occurrences": len(rows),
        "unique": len({e.fingerprint for _, e in rows}),
        "clusters": len({e.cluster_id for _, e in rows}),
        "index": aggregate(rows),
    }
