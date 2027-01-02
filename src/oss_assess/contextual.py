"""Experimental contextual analysis. No execution, model training or network access."""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import tokenize
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath

from oss_assess.models import Evidence, NormalizedFinding, Severity
from oss_assess.scoring import (
    DOMAIN_CONFIGS,
    SCANNER_TO_DOMAIN,
    _compute_finding_impact,
    _compute_finding_likelihood,
)

MODEL = "contextual_v2.1-experimental"


@dataclass(frozen=True)
class Weights:
    """Offline experiments may override these. Production always uses the frozen defaults."""

    test: float = 0.35
    comment: float = 0.10
    vendor: float = 0.25
    group_tail: tuple[float, float] = (0.20, 0.10)
    domain_tail: tuple[float, float] = (0.15, 0.05)

    def __post_init__(self):
        if any(
            not 0 <= w <= 1
            for w in (self.test, self.comment, self.vendor, *self.group_tail, *self.domain_tail)
        ):
            raise ValueError("Weights must be finite fractions")
        if any(len(pair) != 2 or pair[0] < pair[1] for pair in (self.group_tail, self.domain_tail)):
            raise ValueError("Expected two descending tail weights")


DEFAULT_WEIGHTS = Weights()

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


def python_context(text, requested):
    """Classify selected lines once. Only whole-line comments can reduce severity."""
    result = {}
    if not requested:
        return result
    lines = text.splitlines()
    try:
        previous = None
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            line = token.start[0]
            if line not in requested or line > len(lines):
                previous = None
                continue
            if (
                token.string == "("
                and previous
                and previous.type == tokenize.NAME
                and previous.start[0] == line
            ):
                result[line] = "CALL_CANDIDATE"
            previous = token
            if token.string == lines[line - 1].strip():
                if token.type == tokenize.COMMENT:
                    result[line] = "COMMENT"
                elif token.type == tokenize.STRING:
                    result[line] = "STRING_LITERAL"
                elif token.type == tokenize.NAME:
                    result[line] = "IDENTIFIER"
    except (ValueError, tokenize.TokenError, SyntaxError, RecursionError, OverflowError):
        return {}
    return result


def syntax(path, text, line):
    if not line or line < 1:
        return "UNKNOWN"
    lines = text.splitlines()
    if line > len(lines):
        return "UNKNOWN"
    s = lines[line - 1].strip()
    if path.endswith(".py"):
        return python_context(text, {line}).get(line, "UNKNOWN")
    if path.endswith((".sh", ".bash")) and s.startswith("#") and not s.startswith("#!"):
        return "COMMENT"
    if path.endswith((".c", ".cpp", ".h", ".java", ".rs", ".js", ".ts")):
        if s.startswith("//") or (s.startswith("/*") and s.find("*/") == len(s) - 2):
            return "COMMENT"
    if re.fullmatch(r"""(["']).*\1;?""", s):
        return "STRING_LITERAL"
    return "UNKNOWN"


def local_catalog(folder, root):
    # No target-controlled allowlists. Only use a local operator-managed catalog.
    p = folder / "vendor-catalog.json"
    try:
        if (
            p.is_symlink()
            or p.resolve().is_relative_to(root.resolve())
            or p.stat().st_size > 1_000_000
        ):
            return {}
        rows = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            return {}
        required = (
            "repository",
            "path",
            "component",
            "version",
            "sha256",
            "source",
            "catalog_version",
        )
        refs = {}
        for row in rows:
            if not isinstance(row, dict) or not all(
                isinstance(row.get(k), str) and 0 < len(row[k]) <= 512 and row[k].strip()
                for k in required
            ):
                continue
            if not re.fullmatch("[0-9a-f]{64}", row["sha256"]):
                continue
            key = (row["repository"], row["path"])
            # An ambiguous version or conflicting hash never confers trust.
            refs[key] = None if key in refs else row
        return refs
    except (OSError, ValueError, RuntimeError, RecursionError):
        return {}


def safe_file(root, path):
    p = PurePosixPath(path)
    if (
        len(path) > 4096
        or len(p.parts) > 128
        or p.is_absolute()
        or ".." in p.parts
        or not p.parts
        or ":" in path
        or "\0" in path
        or any((root / parent).is_symlink() for parent in p.parents)
    ):
        return None
    f = root / path
    try:
        if not f.is_symlink() and f.resolve().is_relative_to(root) and f.is_file():
            return f
    except (OSError, RuntimeError):
        pass
    return None


def c_comment_locations(data, items, identity):
    """Locate exact, unique Malcontent matches in C comments without storing source."""
    if not data or b"\0" in data or b"??/" in data:
        return {}
    # Splicing can change comment delimiters. Do not infer locations across them.
    if re.search(rb"[/\*]\\\r?\n[/\*]|\\\r?\n\\\r?\n", data):
        return {}
    wanted = {}
    budget = 128
    for f in items:
        m = f.metadata
        if f.scanner != "malcontent" or f.line_number or m.get("file_sha256") != identity:
            continue
        feature = m.get("feature", "")
        sizes = m.get("literal_lengths")
        if not sizes or len(sizes) > budget:
            continue
        budget -= len(sizes)
        start = 0
        offsets = []
        for length in sizes:
            part = feature[start : start + length].encode()
            pos = data.find(part)
            if pos == -1 or data.find(part, pos + 1) != -1:
                break
            offsets.append((pos, pos + len(part)))
            start += length + 2
        else:
            if start == len(feature) + 2:
                wanted[id(f)] = offsets
    if not wanted:
        return {}
    targets = sorted({pair for group in wanted.values() for pair in group}, reverse=True)
    comment_lines = {}
    tokens = re.compile(rb"""//|/\*|["']""")
    pos = last = 0
    line = 1
    for _ in range(500_000):
        if not targets:
            break
        match = tokens.search(data, pos)
        if not match:
            break
        tag = match.group()
        pos = match.end()
        if tag == b"/*":
            end = data.find(b"*/", pos)
            if end < 0:
                break
            pos = end + 2
        elif tag == b"//":
            end = data.find(b"\n", pos)
            if end < 0:
                end = len(data)
            if data[max(0, end - 2) : end].rstrip(b"\r").endswith(b"\\"):
                return {}
            pos = end
        else:
            while True:
                end = data.find(tag, pos)
                if end < 0:
                    return {}
                pos = end + 1
                back = end
                while back and data[back - 1] == 92:
                    back -= 1
                if (end - back) % 2 == 0:
                    break
            continue
        while targets and targets[-1][0] < pos:
            a, b = targets.pop()
            if match.end() <= a and b <= end:
                line += data.count(b"\n", last, a)
                last = a
                comment_lines[a, b] = line
    return {
        key: sorted({comment_lines[p] for p in pairs})
        for key, pairs in wanted.items()
        if all(p in comment_lines for p in pairs)
    }


def annotate(root, repo, profile, findings, folder):
    """Collect local facts before the temporary clone is removed. Do not store file text."""
    root = root.resolve()
    refs = local_catalog(folder, root)
    by_file = defaultdict(list)
    for f in findings:
        by_file[f.file_path.replace("\\", "/")].append(f)
    launch = set()
    entry_files = sorted(set(profile.observations.get("entry_files", []) + profile.workflow_files))
    targets = set(by_file)
    for name in entry_files[:128]:
        path = safe_file(root, name)
        if not path or path.stat().st_size > 262144:
            continue
        parent = PurePosixPath(name).parent
        for match in re.finditer(
            r"[a-zA-Z0-9_./-]+", path.read_text(errors="replace", encoding="utf8")
        ):
            ref = match[0]
            for candidate in (ref.removeprefix("./"), str(parent / ref)):
                if candidate in targets:
                    launch.add(candidate)
    budget = 64 * 1024 * 1024
    for name, items in sorted(by_file.items()):
        path = safe_file(root, name)
        vendor = "VENDOR_UNVERIFIED" if role(name) == "VENDOR" else "UNKNOWN"
        ref = refs.get((repo.display_url, name))
        text = ""
        locations = {}
        identity = None
        if path and path.stat().st_size <= min(budget, 16 * 1024 * 1024):
            data = path.read_bytes()
            budget -= len(data)
            identity = hashlib.sha256(data).hexdigest()
            if ref:
                # Generic C library version declaration. The operator hash remains mandatory.
                component = re.sub(r"[^A-Za-z0-9_]", "_", ref["component"]).upper().encode()
                match = re.search(
                    rb"(?m)^#define\s+" + re.escape(component) + rb'_VERSION\s+"([0-9.]+)"', data
                )
                if match and match[1].decode() != ref["version"]:
                    ref = None
            if ref:
                vendor = "VERIFIED_UNMODIFIED" if identity == ref["sha256"] else "VENDOR_UNVERIFIED"
            if name.endswith(".c"):
                locations = c_comment_locations(data, items, identity)
            if len(data) <= 1_000_000:
                text = data.decode("utf8", errors="replace")
        python_lines = (
            python_context(text, {f.line_number for f in items if f.line_number})
            if name.endswith(".py")
            else {}
        )
        for f in items:
            line = f.line_number
            feature = str(f.metadata.get("feature") or "")
            if (
                not line
                and not name.endswith((".c", ".py"))
                and identity
                and f.metadata.get("file_sha256") == identity
                and f.metadata.get("literal_lengths") == [len(feature)]
                and len(feature) >= 5
                and len(items) <= 80
                and "..." not in feature
                and "redact" not in feature.lower()
                and text.count(feature) == 1
            ):
                line = 1 + text.count("\n", 0, text.index(feature))
            f.metadata["local_facts"] = {
                "vendor": vendor,
                "sha256": identity,
                "matched_comment_lines": locations.get(id(f), []),
                "located_line": line,
                "syntax": "UNKNOWN"
                if f.scanner == "gitleaks"
                else python_lines.get(line, "UNKNOWN")
                if name.endswith(".py")
                else "COMMENT"
                if id(f) in locations
                else syntax(name, text, line)
                if len(items) <= 80 and f.scanner != "gitleaks"
                else "UNKNOWN",
                "entry_reference": name in launch or "./" + name in launch,
                "catalog": ref["catalog_version"] if ref else None,
                "reference": {k: ref[k] for k in ("component", "version", "source", "sha256")}
                if ref
                else None,
            }


def enrich(
    f: NormalizedFinding, usage="unspecified", review="", *, ruleset="", weights=DEFAULT_WEIGHTS
):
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
        sorted(x.replace("\\", "/") for x in m.get("source_paths") or []),
        m.get("package_root"),
        m.get("vuln_id"),
        m.get("feature") if f.scanner in BEHAVIOR else None,
        f.title if f.scanner != "gitleaks" else None,
        f.evidence if f.scanner != "gitleaks" else None,
        facts.get("sha256"),
        facts.get("catalog"),
        facts.get("reference"),
        facts.get("entry_reference"),
        facts.get("syntax"),
        ruleset,
        MODEL,
        asdict(weights),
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
        if entry or syn == "CALL_CANDIDATE":
            reasons.append("ENTRY_REFERENCE" if entry else "CALL_SITE")
            confidence = max(confidence, 0.35)
        elif syn == "COMMENT" or file_role == "DOC":
            cls = "LIKELY_FALSE_POSITIVE"
            confidence *= weights.comment
            reasons.append("NON_EXECUTABLE_CONTEXT")
        elif file_role in {"TEST", "FIXTURE", "EXAMPLE"} and usage not in {
            "ci_execution",
            "build_from_source",
        }:
            exposure = weights.test
            reasons.append("TEST_OR_SAMPLE")
        if (
            vendor == "VERIFIED_UNMODIFIED"
            and not entry
            and syn != "CALL_CANDIDATE"
            and (syn == "COMMENT" or rule.startswith("sus/"))
        ):
            exposure *= weights.vendor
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
    impact, impact_source = _compute_finding_impact(f)
    needs = review not in {"CONFIRMED", "FALSE_POSITIVE"} and (
        high
        or f.scanner == "gitleaks"
        or (entry and sev == Severity.MEDIUM)
        or (f.scanner in {"osv-scanner", "grype"} and sev in {Severity.INFO, Severity.MEDIUM})
        or (f.scanner == "opengrep" and sev == Severity.MEDIUM)
        or (syn == "CALL_CANDIDATE" and sev == Severity.MEDIUM)
    )
    return Evidence(
        usage_profile=usage,
        impact=impact,
        impact_source=impact_source,
        confidence_weight=confidence,
        exposure_weight=exposure,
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
        paths = tuple(sorted(p.replace("\\", "/") for p in m.get("source_paths") or [f.file_path]))
        if not paths or any(not p or p == "<external-path>" for p in paths):
            continue
        eco = m["ecosystem"].casefold()
        scope = (
            {"python": "pypi", "javascript": "npm", "go-module": "go"}.get(eco, eco),
            m["package_name"],
            m["package_version"],
            paths,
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


def aggregate(rows, *, context=True, legacy=False, weights=DEFAULT_WEIGHTS, path_only=False):
    grouped = defaultdict(dict)
    for f, e in rows:
        domain = SCANNER_TO_DOMAIN.get(f.scanner, "source_code")
        risk = (
            e.points
            if context
            else 100 * _compute_finding_impact(f)[0] * _compute_finding_likelihood(f)
        )
        if path_only and f.scanner in BEHAVIOR and e.file_role in {"TEST", "FIXTURE", "EXAMPLE"}:
            risk *= weights.test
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
                100, sum(a * b for a, b in zip(vals, [1, *weights.group_tail], strict=False))
            )
    top = sorted(scores.values(), reverse=True)
    raw = (
        100 * (1 - math.prod(1 - x / 100 for x in top))
        if legacy
        else sum(a * b for a, b in zip(top, [1, *weights.domain_tail], strict=False))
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
        "excluded_by_top_k": 0 if legacy else sum(max(0, len(v) - 3) for v in grouped.values()),
        "domains_outside_top_k": 0 if legacy else max(0, len(top) - 3),
        "limited": raw > cap,
        "gate": "strong_critical"
        if context and cap == 100
        else "unconfirmed"
        if context
        else "legacy",
    }


def evaluate(findings, coverage, usage, *, reviews=None, ruleset="", weights=DEFAULT_WEIGHTS):
    rows = []
    for f in findings:
        e = enrich(f, usage, ruleset=ruleset, weights=weights)
        review = (reviews or {}).get(e.fingerprint)
        if review:
            e = enrich(f, usage, review, ruleset=ruleset, weights=weights)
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
        "config_version": digest([MODEL, POLICY, asdict(weights)]),
        "calibration": "UNVALIDATED_HEURISTIC",
        "active_policy": "legacy_v1",
        "policy_version": POLICY,
        "usage_profile": usage,
        "ruleset_version": ruleset,
        "assessment_confidence": "LIMITED" if gaps else "STATIC_ONLY",
        "decision": decision,
        "blockers": sorted(block),
        "actions": (
            (["Resolve confirmed blockers before integration."] if block else [])
            + (["Complete required checks or document the remaining uncertainty."] if gaps else [])
            + (["Inspect unresolved groups in the intended execution context."] if pending else [])
            + (["Continue to the next review step."] if not warn else [])
        ),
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
        "index": aggregate(rows, weights=weights),
    }
