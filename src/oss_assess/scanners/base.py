"""Base contract and shared utilities for modular scanner adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from oss_assess.config import AppSettings
from oss_assess.models import (
    ExecutionPhase,
    NormalizedFinding,
    ParsedRepo,
    RepoProfile,
    ScannerAvailability,
    ScannerRunResult,
    ScannerStatus,
    utc_now_iso,
)
from oss_assess.security import sanitize_env
from oss_assess.subprocess_runner import CommandResult, SafeSubprocessRunner, resolve_binary


def redact_clone_path(text: str, clone_dir: Path | None) -> str:
    """Replace local clone directory paths with <repo> to prevent host path leakage."""
    cleaned = text
    if clone_dir is not None:
        for candidate in (str(clone_dir.resolve()), str(clone_dir)):
            if candidate:
                cleaned = cleaned.replace(candidate, "<repo>")
    return cleaned


def sanitize_error_tail(
    stderr: str,
    stdout: str,
    *,
    clone_dir: Path | None,
    returncode: int | None,
    max_chars: int = 400,
) -> str:
    """Format a concise error message with exit code and redacted stderr tail."""
    raw = (stderr or "").strip() or (stdout or "").strip()
    if not raw:
        return f"exit={returncode}"
    redacted = redact_clone_path(raw, clone_dir)
    if len(redacted) > max_chars:
        redacted = "..." + redacted[-max_chars:]
    return f"exit={returncode}: {redacted}"


def relativize_repo_path(raw_path: str, repo_dir: Path | None) -> str:
    """Convert an absolute path inside the cloned repository into a clean relative path."""
    value = (raw_path or "").strip()
    if not value:
        return ""
    if repo_dir is not None:
        resolved_repo = repo_dir.resolve()
        prefixes = [str(resolved_repo), str(repo_dir)]
        # Normalize macOS symlink aliases between /var and /private/var
        for base in list(prefixes):
            if base.startswith("/private/var/"):
                prefixes.append(base[len("/private") :])
            elif base.startswith("/var/"):
                prefixes.append("/private" + base)
        for prefix in dict.fromkeys(prefixes):
            if prefix and value.startswith(prefix):
                rest = value[len(prefix) :]
                if not rest or rest[0] in ("/", "\\"):
                    rel = rest.lstrip("/\\")
                    normalized = rel.replace("\\", "/")
                    return "<external-path>" if ".." in normalized.split("/") else normalized or "."
        candidate = Path(value)
        if candidate.is_absolute():
            try:
                return candidate.resolve().relative_to(resolved_repo).as_posix()
            except (OSError, ValueError):
                pass
    normalized = value.replace("\\", "/")
    if normalized.startswith("/") or normalized[1:3] == ":/" or ".." in normalized.split("/"):
        return "<external-path>"
    return normalized


def sanitize_reference_url(raw_url: Any) -> str:
    """Allow only safe https:// reference URLs for HTML rendering."""
    if not isinstance(raw_url, str):
        return ""
    url = raw_url.strip()
    if not url or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url):
        return ""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        return ""
    return url[:500]


class ScannerAdapter(ABC):
    """Modular scanner adapter interface."""

    name: str
    binary_name: str
    phase: ExecutionPhase
    ecosystem_requirement: str
    description: str = ""
    requires_github_token: bool = False
    version_args: Sequence[str] = ("--version",)

    def check_availability(
        self,
        settings: AppSettings,
        runner: SafeSubprocessRunner | None = None,
    ) -> ScannerAvailability:
        binary_path = resolve_binary(self.binary_name)
        if not binary_path:
            return ScannerAvailability(
                name=self.name,
                binary_name=self.binary_name,
                phase=self.phase,
                ecosystem_requirement=self.ecosystem_requirement,
                description=self.description,
                requires_github_token=self.requires_github_token,
                available=False,
                ready=False,
                note=f"Binary '{self.binary_name}' is not installed in PATH or data_dir/bin.",
            )

        active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = active_runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )
        if self.requires_github_token and not settings.github_token:
            return ScannerAvailability(
                name=self.name,
                binary_name=self.binary_name,
                phase=self.phase,
                ecosystem_requirement=self.ecosystem_requirement,
                description=self.description,
                requires_github_token=True,
                available=True,
                binary_path=binary_path,
                version=version,
                ready=False,
                note="GITHUB_TOKEN is not set; scanner will be marked SKIPPED.",
            )

        return ScannerAvailability(
            name=self.name,
            binary_name=self.binary_name,
            phase=self.phase,
            ecosystem_requirement=self.ecosystem_requirement,
            description=self.description,
            requires_github_token=self.requires_github_token,
            available=True,
            binary_path=binary_path,
            version=version,
            ready=True,
            note="Ready to run.",
        )

    def skip_reason(self, profile: RepoProfile, settings: AppSettings) -> str | None:
        """Override for ecosystem or token prerequisites."""
        if self.requires_github_token and not settings.github_token:
            return "GITHUB_TOKEN is not set."
        return None

    def make_result(
        self,
        *,
        status: ScannerStatus,
        reason: str = "",
        binary_path: str | None = None,
        binary_version: str | None = None,
        findings: list[NormalizedFinding] | None = None,
        duration_ms: int = 0,
        truncated_output: bool = False,
        details: dict[str, Any] | None = None,
        started_at: str | None = None,
    ) -> ScannerRunResult:
        return ScannerRunResult(
            scanner_name=self.name,
            phase=self.phase,
            status=status,
            binary_path=binary_path,
            binary_version=binary_version,
            reason=reason,
            findings=findings or [],
            duration_ms=duration_ms,
            truncated_output=truncated_output,
            details=details or {},
            started_at=started_at or utc_now_iso(),
            finished_at=utc_now_iso(),
        )

    def handle_common_failure(
        self,
        cmd_result: CommandResult,
        *,
        binary_path: str,
        binary_version: str | None,
        started_at: str,
    ) -> ScannerRunResult | None:
        """Convert timeout/not_found/OSError to honest fail-safe scanner statuses."""
        if cmd_result.timed_out:
            return self.make_result(
                status=ScannerStatus.TIMEOUT,
                reason=cmd_result.error_message or "Scanner exceeded execution timeout.",
                binary_path=binary_path,
                binary_version=binary_version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )
        if cmd_result.not_found:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason=cmd_result.error_message or f"Binary '{self.binary_name}' not found.",
                binary_path=binary_path,
                binary_version=binary_version,
                duration_ms=cmd_result.duration_ms,
                started_at=started_at,
            )
        if cmd_result.error_message:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=cmd_result.error_message,
                binary_path=binary_path,
                binary_version=binary_version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )
        return None

    @abstractmethod
    def run(
        self,
        repo_dir: Path,
        repo: ParsedRepo,
        profile: RepoProfile,
        runner: SafeSubprocessRunner,
        settings: AppSettings,
    ) -> ScannerRunResult:
        """Execute the scanner and return normalized results."""
