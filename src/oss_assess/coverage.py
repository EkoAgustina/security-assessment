"""Measure observed scope without guessing what an offline scanner inspected."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

from oss_assess.contextual import digest
from oss_assess.scanners.opengrep import DEFAULT_OPENGREP_RULES_DIR
from oss_assess.security import sanitize_env
from oss_assess.subprocess_runner import resolve_binary

LANG = {
    ".py": "python",
    ".sh": "bash",
    ".bash": "bash",
    ".ts": "typescript",
    ".js": "javascript",
    ".mjs": "javascript",
    ".jsx": "javascript",
    ".tsx": "typescript",
    ".rs": "rust",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".swift": "swift",
    ".ps1": "powershell",
}


def rule_matrix():
    docs = {}
    matrix = {}
    for p in sorted(DEFAULT_OPENGREP_RULES_DIR.glob("*.y*ml")):
        docs[p.name] = p.read_text(encoding="utf8")
        for entry in re.split(r"(?m)^  - id:\s*", docs[p.name])[1:]:
            name = entry.splitlines()[0].strip()
            group = re.search(r"(?m)^    languages:\s*\[([^\]]+)\]", entry)
            if group and name not in matrix:
                matrix[name] = sorted({lang.strip() for lang in group[1].split(",")})
            else:
                matrix[name] = []
    return matrix, digest(docs)


def rules():
    from collections import Counter

    matrix, version = rule_matrix()
    return dict(Counter(lang for langs in matrix.values() for lang in langs)), version


def freshness(folder: Path, now, limit_days=7, ecosystem=None):
    try:
        if folder.is_symlink() or not folder.is_dir():
            return {"state": "MISSING"}
        files = [
            p
            for p in folder.rglob("*")
            if p.is_file()
            and not p.is_symlink()
            and p.name not in {"metadata.json", "latest.json", "status.json"}
            and not p.name.endswith((".lock", ".tmp", ".log"))
            and p.stat().st_size
            and (
                not ecosystem
                or ecosystem.lower() in [v.lower() for v in p.relative_to(folder).parts]
                or p.stem.lower() == ecosystem.lower()
            )
        ]
        if not files:
            return {"state": "MISSING"}
        # Accept only an unambiguous local database manifest with a zoned build timestamp.
        parents = {p.parent for p in files}
        if len(parents) == 1:
            manifest = next(iter(parents)) / "metadata.json"
            if (
                manifest.is_file()
                and not manifest.is_symlink()
                and manifest.stat().st_size <= 65536
            ):
                meta = json.loads(manifest.read_text(encoding="utf8"))
                if isinstance(meta, dict) and meta.get("built"):
                    published = datetime.fromisoformat(str(meta["built"]))
                    if published.tzinfo is None or published > now:
                        return {"state": "UNKNOWN"}
                    age = (now - published).total_seconds() / 86400
                    version = str(meta.get("version", ""))
                    return {
                        "state": "STALE" if age > limit_days else "RECENT",
                        "version": version
                        if re.fullmatch(r"[0-9A-Za-z_.-]{1,48}", version)
                        else None,
                        "built_utc": published.astimezone(UTC).isoformat(),
                        "basis": "LOCAL_MANIFEST",
                        "age_days": round(age, 2),
                    }
        # A recent mtime is not evidence that upstream advisories are up to date.
        stamp = datetime.fromtimestamp(min(p.stat().st_mtime for p in files), UTC)
        days = (now - stamp).total_seconds() / 86400
        return {
            "state": "STALE_ESTIMATE"
            if days > limit_days
            else "RECENT_ESTIMATE"
            if days >= 0
            else "UNKNOWN",
            "mtime_utc": stamp.isoformat(),
            "basis": "OLDEST_LOCAL_FILE_ESTIMATE",
            "version": None,
            "age_days_estimate": round(days, 2),
        }
    except (OSError, OverflowError, ValueError, RecursionError):
        return {"state": "UNKNOWN"}


def history(root, settings, runner, repo):
    result = {
        "requested": repo.history,
        "ref": repo.ref or "HEAD",
        "branch_scope": "single",
        "available_commits": None,
        "shallow": None,
    }
    binary = resolve_binary("git")
    if not binary or not (root / ".git").is_dir():
        return result
    env = sanitize_env(
        cache_dir=settings.cache_dir, include_github_token=False, is_git_command=True
    )
    for field, cmd in (
        ("available_commits", ["rev-list", "--count", "HEAD"]),
        ("shallow", ["rev-parse", "--is-shallow-repository"]),
        ("head", ["rev-parse", "HEAD"]),
    ):
        response = runner.run(
            [binary, "-C", str(root), *cmd],
            env=env,
            cwd=root,
            timeout=settings.version_timeout_seconds,
        )
        if response.returncode != 0 or response.truncated:
            continue
        s = response.stdout.strip()
        if field == "available_commits" and re.fullmatch(r"[0-9]{1,12}", s):
            result[field] = int(s)
        if field == "shallow" and s in ("true", "false"):
            result[field] = s == "true"
        if field == "head" and re.fullmatch("[0-9a-f]{40,64}", s):
            result[field] = s
    return result


def scope(profile, repo, runs):
    obs = profile.observations
    gaps = set()
    if repo.usage == "unspecified":
        gaps.add("usage_unknown")
    if obs.get("inventory_truncated", True):
        gaps.add("inventory_incomplete")
    if not obs.get("rule_matrix") or not all(obs.get("rule_matrix", {}).values()):
        gaps.add("unparsed_rules")
    if obs.get("entry_inventory_truncated"):
        gaps.add("entry_inventory_incomplete")
    if not profile.commit_sha or not obs.get("history", {}).get("head"):
        gaps.add("revision_unknown")
    required = {"gitleaks", "opengrep", "malcontent"}
    na = set()
    if profile.has_github_workflows:
        required.add("zizmor")
        if repo.usage == "ci_execution":
            required.add("actionlint")
    else:
        na.update({"zizmor", "actionlint"})
    if profile.has_iac_files:
        required.add("trivy")
    else:
        na.add("trivy")
    if profile.detected_ecosystems:
        required.update({"osv-scanner", "grype", "syft"})
    if repo.usage in {"build_from_source", "ci_execution", "library_integration"} and any(
        e.lower() in {"npm", "pypi", "go"} for e in profile.detected_ecosystems
    ):
        required.add("guarddog")
    if not profile.detected_ecosystems and not obs.get("inventory_truncated", True):
        na.add("guarddog")
    if repo.base_ref:
        required.add("malcontent-diff")
        if not obs.get("base_history", {}).get("head"):
            gaps.add("base_revision_unknown")
    else:
        na.add("malcontent-diff")
    if repo.usage == "release_binary":
        required.add("provenance")
    if repo.usage == "ci_execution" and not profile.has_github_workflows:
        gaps.add("ci_scope_unknown")
    if obs.get("inventory_truncated", True):
        na -= {"zizmor", "actionlint", "trivy"}
    states = {}
    for r in runs:
        name = r.scanner_name
        state = str(r.status)
        if state in ("SKIPPED", "NOT_SELECTED") and name in na:
            state = "NOT_APPLICABLE"
        if r.truncated_output or r.details.get("partial"):
            state = "PARTIAL"
        if (
            name == "opengrep"
            and state in {"PASS", "FINDINGS"}
            and not r.details.get("file_count_scanned")
        ):
            state = "PARTIAL"
        if name == "provenance" and repo.usage == "release_binary":
            if r.details.get("verification") != "VERIFIED" or not r.details.get("explicit_target"):
                gaps.add("artifact_not_verified")
            if r.details.get("source_binding") != "MATCH":
                gaps.add("source_binding_unknown")
        if state in {"PARTIAL", "ERROR", "TIMEOUT"} and name not in na:
            gaps.add(name + ":" + state)
        states[name] = state
    for name in required:
        if states.get(name) not in {"PASS", "FINDINGS"}:
            gaps.add(name + ":" + states.get(name, "UNKNOWN"))
    unsupported = sorted(set(obs.get("languages", {})) - set(obs.get("rules", {})))
    if unsupported:
        gaps.add("language_gap")
    if not obs.get("languages"):
        gaps.add("language_scope_unknown")
    if obs.get("oversized"):
        gaps.add("oversized_targets")
    h = obs.get("history", {})
    if (
        not h.get("available_commits")
        or h.get("shallow") is None
        or (repo.history == "full" and h.get("shallow"))
    ):
        gaps.add("history_unknown_or_incomplete")
    for k, d in obs.get("databases", {}).items():
        if d["state"] not in {"RECENT", "RECENT_ESTIMATE"}:
            gaps.add(k + ":" + d["state"])
    return {
        "states": states,
        "mode": "upgrade" if repo.base_ref else "snapshot",
        "execution_status": {r.scanner_name: str(r.status) for r in runs},
        "scope_status": {
            k: "COMPLETE"
            if v in {"PASS", "FINDINGS"}
            else "FAILED"
            if v in {"ERROR", "TIMEOUT"}
            else "UNKNOWN"
            if v == "SKIPPED"
            else v
            for k, v in states.items()
        },
        "required": sorted(required),
        "unsupported": unsupported,
        "gaps": sorted(gaps),
    }


def collect(root, profile, repo, runs, settings, runner):
    obs = profile.observations
    now = datetime.now(UTC)
    days = os.environ.get("OSS_ASSESS_DB_MAX_DAYS", "7")
    days = int(days) if re.fullmatch(r"[1-9][0-9]{0,2}", days) else 7
    obs.update(
        checked_utc=now.isoformat(),
        requested_distribution=repo.model_dump(
            include={"artifact", "ref", "target_arch", "target_platform", "target_format"}
        ),
        age_limit_days=days,
        history=obs.get("history") or history(root, settings, runner, repo),
    )
    obs["rules"], rule_hash = rules()
    obs["rule_matrix"] = rule_matrix()[0]
    obs["target_counts"] = {
        r.scanner_name: {
            "scanned": r.details.get("file_count_scanned"),
            "skipped": r.details.get("file_count_skipped"),
        }
        for r in runs
    }
    obs["scanner_versions"] = {r.scanner_name: r.binary_version for r in runs}
    obs["ruleset_version"] = digest([rule_hash, obs["scanner_versions"]])
    obs["databases"] = {
        "osv/" + eco: freshness(settings.osv_db_dir, now, days, eco)
        for eco in profile.detected_ecosystems
    }
    if profile.detected_ecosystems:
        obs["databases"]["grype"] = freshness(settings.grype_db_dir, now, days)
    return scope(profile, repo, runs)
