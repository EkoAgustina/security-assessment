"""Repository Collector: clone aman tanpa hooks/submodule & deteksi ekosistem."""

from __future__ import annotations

import json
import re
import shutil
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from oss_assess.config import AppSettings
from oss_assess.models import ParsedRepo, RepoProfile
from oss_assess.security import (
    ensure_within_base,
    redact_secrets,
    sanitize_env,
)
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

LOCKFILE_ECOSYSTEMS: dict[str, str] = {
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "bun.lock": "npm",
    "bun.lockb": "npm",
    "package.json": "npm",
    "requirements.txt": "PyPI",
    "pyproject.toml": "PyPI",
    "poetry.lock": "PyPI",
    "uv.lock": "PyPI",
    "Pipfile.lock": "PyPI",
    "go.mod": "Go",
    "go.sum": "Go",
    "Cargo.toml": "crates.io",
    "Cargo.lock": "crates.io",
    "Gemfile.lock": "RubyGems",
    "composer.lock": "Packagist",
    "pom.xml": "Maven",
    "build.gradle": "Maven",
}


class CollectionError(RuntimeError):
    """Gagal mengunduh repositori target secara aman."""


def build_git_clone_args(git_binary: str, repo: ParsedRepo, dest_dir: Path) -> list[str]:
    """Bangun daftar argumen git clone aman tanpa hooks dan submodule."""
    args = [
        git_binary,
        "clone",
        *(
            []
            if repo.history == "full"
            else ["--depth", "100" if repo.history == "recent" else "1"]
        ),
        "--single-branch",
        "--no-recurse-submodules",
        "--config",
        "core.hooksPath=/dev/null",
        "--config",
        "submodule.recurse=false",
    ]
    if repo.ref:
        args.extend(["--branch", repo.ref])
    args.extend(["--", repo.clone_url, str(dest_dir)])
    return args


def clone_repository(
    repo: ParsedRepo,
    dest_dir: Path,
    *,
    settings: AppSettings,
    runner: SafeSubprocessRunner,
) -> Path:
    """Clone repositori target ke dalam clones_dir tanpa meneruskan GITHUB_TOKEN."""
    safe_dest = ensure_within_base(dest_dir, settings.clones_dir)
    if safe_dest.exists():
        shutil.rmtree(safe_dest)
    safe_dest.parent.mkdir(parents=True, exist_ok=True)

    git_binary = resolve_binary("git")
    if not git_binary:
        raise CollectionError("Binary 'git' was not found in PATH.")

    # GITHUB_TOKEN is intentionally NOT forwarded to git clone
    clean_env = sanitize_env(
        cache_dir=settings.cache_dir,
        include_github_token=False,
        is_git_command=True,
    )
    args = build_git_clone_args(git_binary, repo, safe_dest)
    result = runner.run(
        args,
        env=clean_env,
        timeout=settings.clone_timeout_seconds,
        cwd=settings.clones_dir,
    )
    if result.timed_out:
        cleanup_clone_dir(safe_dest, settings.clones_dir)
        raise CollectionError(f"git clone exceeded timeout ({settings.clone_timeout_seconds}s).")
    if result.not_found or result.error_message:
        cleanup_clone_dir(safe_dest, settings.clones_dir)
        raise CollectionError(result.error_message or "Failed to execute git clone.")
    if result.returncode != 0:
        cleanup_clone_dir(safe_dest, settings.clones_dir)
        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        raise CollectionError(f"git clone failed: {detail[:500]}")

    return safe_dest


def cleanup_clone_dir(target: Path, clones_base: Path) -> None:
    """Hapus direktori clone sementara setelah memvalidasi batas Path.resolve()."""
    safe_target = ensure_within_base(target, clones_base)
    if safe_target.exists():
        shutil.rmtree(safe_target, ignore_errors=True)


def fetch_github_metadata(
    repo: ParsedRepo, settings: AppSettings
) -> tuple[dict[str, Any], str, str]:
    """Ambil metadata publik GitHub API (boleh memakai GITHUB_TOKEN read-only)."""
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.repo}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "oss-security-assessment/0.1.0",
    }
    extra_secrets: tuple[str, ...] = ()
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
        extra_secrets = (settings.github_token,)

    req = urllib.request.Request(api_url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=settings.api_timeout_seconds) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
            payload = json.loads(raw)
    except urllib.error.HTTPError as exc:
        msg = redact_secrets(f"GitHub API HTTP {exc.code}", extra_secrets)
        return {}, "ERROR", msg
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        msg = redact_secrets(f"Failed to fetch GitHub metadata: {exc}", extra_secrets)
        return {}, "ERROR", msg

    metadata = {
        "full_name": payload.get("full_name"),
        "description": payload.get("description"),
        "default_branch": payload.get("default_branch"),
        "stargazers_count": payload.get("stargazers_count"),
        "forks_count": payload.get("forks_count"),
        "open_issues_count": payload.get("open_issues_count"),
        "archived": payload.get("archived"),
        "license": (payload.get("license") or {}).get("spdx_id"),
        "pushed_at": payload.get("pushed_at"),
    }
    return metadata, "OK", "Public GitHub metadata fetched successfully."


MAX_IAC_FILES_RECORDED = 50
YAML_PEEK_BYTES = 2048
_COMPOSE_NAME_RE = re.compile(r"^(?:docker[-]compose.*|compose)\.ya?ml$", re.IGNORECASE)
_K8S_APIVERSION_RE = re.compile(r"(?m)^\s*apiVersion\s*:\s*\S+")
_K8S_KIND_RE = re.compile(r"(?m)^\s*kind\s*:\s*\S+")


def _is_iac_file(rel_path: str, filename: str, full_path: Path) -> bool:
    """Detect IaC/container configuration files safely without executing repository code."""
    lower_name = filename.lower()
    if lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
        return True
    if lower_name.endswith(".dockerfile"):
        return True
    if _COMPOSE_NAME_RE.fullmatch(filename):
        return True
    if lower_name.endswith((".tf", ".tfvars")):
        return True
    if filename == "Chart.yaml":
        return True
    if lower_name.endswith((".yml", ".yaml")) and not rel_path.startswith(".github/workflows/"):
        try:
            with full_path.open("rb") as fh:
                head = fh.read(YAML_PEEK_BYTES).decode("utf-8", errors="ignore")
        except OSError:
            return False
        if _K8S_APIVERSION_RE.search(head) and _K8S_KIND_RE.search(head):
            return True
    return False


def inspect_repository(repo_dir: Path, *, max_files_scanned: int = 50000) -> RepoProfile:
    """Detect ecosystems, workflows, and IaC files without executing target code."""
    resolved_root = repo_dir.resolve()
    ecosystems: set[str] = set()
    workflow_files: list[str] = []
    iac_files: list[str] = []
    from oss_assess.contextual import BUILD
    from oss_assess.coverage import LANG

    languages = {}
    oversized = 0
    roots = {}
    entries = []
    file_count = 0

    for current_dir, dirnames, filenames in os_walk_safe(resolved_root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules"}]
        current_path = Path(current_dir)
        dirnames.sort()
        for filename in sorted(filenames):
            file_count += 1
            if file_count > max_files_scanned:
                break
            ecosystem = LOCKFILE_ECOSYSTEMS.get(filename)
            full_path = current_path / filename
            rel_path = full_path.relative_to(resolved_root).as_posix()
            if full_path.is_symlink():
                continue
            if ecosystem:
                ecosystems.add(ecosystem)
                roots.setdefault(ecosystem.lower(), set()).add(
                    current_path.relative_to(resolved_root).as_posix()
                )
            if filename.lower() in BUILD:
                entries.append(rel_path)
            lang = LANG.get(full_path.suffix.lower())
            if lang:
                languages[lang] = languages.get(lang, 0) + 1
                if full_path.stat().st_size > 1000000:
                    oversized += 1
            if rel_path.startswith(".github/workflows/") and rel_path.endswith((".yml", ".yaml")):
                workflow_files.append(rel_path)
            elif _is_iac_file(rel_path, filename, full_path):
                iac_files.append(rel_path)
        if file_count > max_files_scanned:
            break

    workflow_files.sort()
    iac_files.sort()
    return RepoProfile(
        observations={
            "inventory_truncated": file_count > max_files_scanned,
            "languages": languages,
            "oversized": oversized,
            "package_roots": {k: sorted(v) for k, v in roots.items()},
            "entry_files": entries[:128],
            "entry_inventory_truncated": len(set(entries + workflow_files)) > 128,
        },
        has_git_dir=(resolved_root / ".git").is_dir(),
        has_github_workflows=bool(workflow_files),
        workflow_files=workflow_files,
        has_iac_files=bool(iac_files),
        iac_files=iac_files[:MAX_IAC_FILES_RECORDED],
        detected_ecosystems=sorted(ecosystems),
        file_count=min(file_count, max_files_scanned),
    )


def get_repo_commit_sha(
    repo_dir: Path,
    *,
    settings: AppSettings,
    runner: SafeSubprocessRunner,
) -> str | None:
    """Ambil commit SHA pendek dari repo hasil clone tanpa token rahasia."""
    git_binary = resolve_binary("git")
    if not git_binary or not (repo_dir / ".git").exists():
        return None
    safe_dir = ensure_within_base(repo_dir, settings.clones_dir)
    clean_env = sanitize_env(
        cache_dir=settings.cache_dir,
        include_github_token=False,
        is_git_command=True,
    )
    result = runner.run(
        [git_binary, "-C", str(safe_dir), "rev-parse", "--short=12", "HEAD"],
        env=clean_env,
        timeout=settings.version_timeout_seconds,
        cwd=safe_dir,
    )
    if result.returncode != 0 or result.timed_out or result.error_message:
        return None
    sha = result.stdout.strip()
    if not sha or not all(ch in "0123456789abcdefABCDEF" for ch in sha):
        return None
    return sha[:12].lower()


def os_walk_safe(root: Path):
    """Walk direktori tanpa mengikuti symlink agar tidak keluar dari folder clone."""
    import os

    return os.walk(root, followlinks=False)
