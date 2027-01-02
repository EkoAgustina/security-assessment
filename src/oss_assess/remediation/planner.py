"""Offline rule registry. Build content-addressed, indivisible file patches."""

import difflib
import json
import os
import re
import time
from collections import defaultdict

from .findings import counts, sensitive, skipped, targets
from .workspace import Unsafe, digest, require, safe_name

REVISION = "local-v1"
MISSING = "MISSING_TRUSTED_METADATA"
AMBIGUOUS = "AMBIGUOUS_CONTEXT"
LOCK = "LOCKFILE_CONFLICT"
PIN = re.compile(r"([a-zA-Z0-9][A-Za-z0-9_.-]*)==([0-9.]+)(?: +#.*)? *")
USE = re.compile(
    r" +(?:- +)?uses: +([A-Za-z0-9_.-]+/"
    r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@([A-Za-z0-9_.-]+))(?: +#.*)? *"
)


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), MISSING)
    return dict(pairs)


def trust(settings):
    """Operator pins the entire catalog independently, never trust target metadata."""
    path = settings.data_dir / "remediation-trust.json"
    try:
        require(not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1, MISSING)
        with path.open("rb") as stream:
            raw = stream.read(262145)
        require(len(raw) <= 262144 and digest(raw) == os.getenv("OSS_ASSESS_TRUST_SHA256"), MISSING)
        data = json.loads(raw, object_pairs_hook=unique)
        require(
            data["schema"] == 1 and type(data["expires"]) is int and time.time() < data["expires"],
            MISSING,
        )
        require(isinstance(data["source"], str) and data["source"].strip(), MISSING)
        return data, digest(raw)
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        return {}, "unavailable"


def version(s):
    require(re.fullmatch(r"(?:0|[1-9]\d{0,6})(?:\.(?:0|[1-9]\d{0,6})){2}", s, re.ASCII), MISSING)
    return tuple(map(int, s.split(".")))


def pins(lines):
    result = {}
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = PIN.fullmatch(line)
        require(match, LOCK)
        name = re.sub("[-_.]+", "-", match[1]).lower()
        require(name not in result, LOCK)
        version(match[2])
        result[name] = (i, match)
    return result


def pypi(f, lines, files, policy):
    meta = f["metadata"]
    require(
        f["file_path"] == "requirements.txt" and meta.get("source_paths") == ["requirements.txt"],
        LOCK,
    )
    require(meta["ecosystem"] == "PyPI" and len(meta["affected_versions"]) == 1, LOCK)
    for path in files:
        leaf = path.split("/")[-1].lower()
        if path != "requirements.txt":
            require(
                not (
                    leaf.endswith((".lock", ".in"))
                    or leaf.startswith(
                        (
                            "requirements",
                            "constraints",
                            "pipfile",
                            "pyproject.toml",
                            "setup.py",
                            "setup.cfg",
                            "poetry.",
                            "pdm.",
                            "pylock.",
                            "uv.",
                        )
                    )
                ),
                LOCK,
            )
    name = re.sub("[-_.]+", "-", meta["package_name"]).lower()
    entries = pins(lines)
    require(name in entries, LOCK)
    i, match = entries[name]
    current = match[2]
    require(
        meta["affected_versions"] == [current] and meta["package_version"] == current, AMBIGUOUS
    )
    info = policy["pypi"][name]
    require(
        info["from"] == current and info["manifest_sha256"] == digest(files["requirements.txt"]),
        MISSING,
    )
    require(info["direct"] is True and info["complete"] is True, MISSING)
    # The operator attests to compatibility with this exact dependency set.
    affected = info["advisories"]
    require(isinstance(affected, dict) and meta["vuln_id"] in affected, MISSING)
    current_v = version(current)
    bounds = []
    for advisory, interval in affected.items():
        low, high = map(version, interval)
        require(low < high and (advisory != meta["vuln_id"] or low <= current_v < high), MISSING)
        bounds.append((low, high))
    candidates = []
    for candidate in info["compatible"]:
        number = version(candidate)
        if (
            number > current_v
            and number[:2] == current_v[:2]
            and not any(lo <= number < hi for lo, hi in bounds)
        ):
            candidates.append((number, candidate))
    require(candidates, MISSING)
    return i, match.span(2), min(candidates)[1]


def action(f, lines, files, policy):
    path = f["file_path"]
    require(re.fullmatch(r"\.github/workflows/[a-zA-Z0-9_.-]+\.ya?ml", path), AMBIGUOUS)
    i = f["line_number"] - 1
    require(0 <= i < len(lines), AMBIGUOUS)
    match = USE.fullmatch(lines[i])
    require(match and not re.fullmatch("[a-fA-F0-9]{40}", match[2]), AMBIGUOUS)
    safe_name(match[1])
    require(f["metadata"].get("feature", "").strip() in {match[1], "uses: " + match[1]}, AMBIGUOUS)
    require(
        not any(
            re.search(r"[\t]|(?:^| +)(?:[&*!]|<<:)|^---|^ *[^#]+: *[>|]", line) for line in lines
        ),
        AMBIGUOUS,
    )
    # Narrow mapping subset. Reject duplicate keys within an indentation scope.
    stack = []
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key = re.fullmatch(r"( *)(- +)?([a-zA-Z0-9_.-]+):(?: +.*)?", line)
        require(key, AMBIGUOUS)
        depth = len(key[1]) + len(key[2] or "")
        while stack and stack[-1][0] >= (len(key[1]) if key[2] else depth + 1):
            stack.pop()
        if not stack or stack[-1][0] != depth:
            stack.append((depth, set()))
        keys = stack[-1][1]
        require(key[3] not in keys, AMBIGUOUS)
        keys.add(key[3])
    sha = policy["actions"][match[1]]
    require(re.fullmatch("[0-9a-f]{40}", sha) and int(sha, 16) > 0, MISSING)
    return i, match.span(2), sha


REGISTRY = {
    ("zizmor", "unpinned-uses"): (
        action,
        "action-pin/v1",
        "Pin the exact action revision. Future tag updates require review.",
    ),
    ("osv-scanner", "PyPI"): (
        pypi,
        "pypi-pin/v1",
        "Apply a compatible patch release. Check application behavior before adoption.",
    ),
}


def difference(path, before, after):
    old = before.decode().splitlines(keepends=True)
    new = after.decode().splitlines(keepends=True)
    diff = "".join(difflib.unified_diff(old, new, "a/" + path, "b/" + path, n=3))
    require(len(diff.encode()) <= 64000, "LIMIT_EXCEEDED")
    require(not sensitive(diff), "SENSITIVE_CONTENT")
    return diff


def source(data):
    require(len(data) <= 65536, "LIMIT_EXCEEDED")
    text = data.decode("utf-8-sig")
    require(not sensitive(text), "SENSITIVE_CONTENT")
    ending = "\r\n" if "\r\n" in text else "\n"
    require(
        text.endswith(ending)
        and not any(c in text.replace(ending, "") for c in "\r\n\v\f\x85\u2028\u2029"),
        AMBIGUOUS,
    )
    return text.split(ending), ending


def plan(report, files, policy):
    rows = targets(report)
    groups = defaultdict(dict)
    cache = {}
    members = defaultdict(list)
    blocked = {}
    patches = []
    outputs = {}
    for row in rows:
        if row["skip_reason_code"] != "NO_SAFE_FIXER":
            continue
        f = report["findings"][row["occurrence"]]
        meta = f.get("metadata") or {}
        rule = REGISTRY.get((f["scanner"], meta.get("ident") or meta.get("ecosystem")))
        if not rule:
            continue
        path = f["file_path"]
        try:
            require(row["path"] == path and path in files, "UNSAFE_PATH")
            require(not row["suppressed"] and not f.get("risk_accepted"), AMBIGUOUS)
            require(len(groups) < 64 or path in groups, "LIMIT_EXCEEDED")
            key = (
                path,
                f["scanner"],
                f.get("line_number"),
                digest(json.dumps(meta, sort_keys=True).encode()),
            )
            if key in cache:
                members[path].append((row, *cache[key]))
                continue
            require(len(cache) < 256, "LIMIT_EXCEEDED")
            lines, _ = source(files[path])
            fixer, kind, impact = rule
            i, (a, b), new = fixer(f, lines, files, policy)
            change = lines[i][:a] + new + lines[i][b:]
            edits = groups[path]
            if i in edits and edits[i] != change:
                blocked[path] = "PATCH_CONFLICT"
            edits[i] = change
            cache[key] = (kind, impact)
            members[path].append((row, kind, impact))
        except Unsafe as exc:
            skipped(row, str(exc), "ASSISTED")
        except (KeyError, ValueError, IndexError, TypeError, AttributeError):
            skipped(row, MISSING, "ASSISTED")
    for path, edits in sorted(groups.items()):
        linked = members[path]
        try:
            require(path not in blocked, "PATCH_CONFLICT")
            before = files[path]
            lines, ending = source(before)
            for i, new in sorted(edits.items()):
                lines[i] = new
            if path == "requirements.txt":
                pins(lines)
            after = ending.join(lines).encode(
                "utf-8-sig" if before.startswith(b"\xef\xbb\xbf") else "utf8"
            )
            require(after != before, AMBIGUOUS)
            diff = difference(path, before, after)
            pid = digest((REVISION + path + digest(before) + digest(after)).encode())
            outputs[pid] = after
            patches.append(
                dict(
                    id=pid,
                    path=path,
                    fixer=linked[0][1],
                    impact=linked[0][2],
                    before=digest(before),
                    after=digest(after),
                    diff_hash=digest(diff.encode()),
                    review="PENDING_REVIEW",
                    occurrences=[r["occurrence"] for r, _, _ in linked],
                    lines=sorted(i + 1 for i in edits),
                    additions=len(edits),
                    deletions=len(edits),
                )
            )
            for row, _, _ in linked:
                for key in ("skip_reason_code", "reason", "next_action"):
                    row.pop(key, None)
                row.update(status="PROPOSED", eligibility="AUTO_FIXABLE", patch=pid)
        except Unsafe as exc:
            for row, _, _ in linked:
                skipped(row, str(exc))
    return dict(
        rows=rows, patches=patches, counts=counts(rows), publication="NOT_EXPORTED"
    ), outputs
