"""Adapter actionlint (adaptif: hanya bila ada .github/workflows, fase SCAN offline).

Catatan: Flag CLI dan format JSON asli perlu diverifikasi ulang saat biner `actionlint`
sudah terpasang di host.
"""

from __future__ import annotations

import json
from pathlib import Path

from oss_assess.config import AppSettings
from oss_assess.models import (
    ExecutionPhase,
    NormalizedFinding,
    ParsedRepo,
    RepoProfile,
    ScannerRunResult,
    ScannerStatus,
    Severity,
    utc_now_iso,
)
from oss_assess.scanners.base import (
    ScannerAdapter,
    relativize_repo_path,
    sanitize_error_tail,
)
from oss_assess.scanners.integrity import incomplete
from oss_assess.security import ensure_within_base, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary


def parse_actionlint_json(
    raw_output: str, *, repo_dir: Path | None = None
) -> list[NormalizedFinding]:
    """Parse output JSON actionlint ke skema temuan tunggal."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty actionlint report")
    payload = json.loads(stripped)
    if payload is None:
        return []
    if not isinstance(payload, list):
        raise ValueError("actionlint JSON output must be an array.")

    findings: list[NormalizedFinding] = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "workflow-lint")
        message = str(item.get("message") or "")
        filepath = relativize_repo_path(str(item.get("filepath") or ""), repo_dir)
        line = item.get("line")
        line_number = line if isinstance(line, int) and line > 0 else None
        raw_col = item.get("column")
        column = raw_col if isinstance(raw_col, int) and raw_col > 0 else None
        severity = Severity.MEDIUM if kind in {"shellcheck", "expression"} else Severity.LOW
        evidence = f"kind={kind}" + (f" col={column}" if column is not None else "")
        findings.append(
            NormalizedFinding(
                finding_id=f"actionlint:{kind}:{filepath}:{line_number or index}",
                scanner="actionlint",
                severity=severity,
                category="ci-workflow-lint",
                title=f"{kind}: {message[:120]}" if message else kind,
                description=message,
                file_path=filepath,
                line_number=line_number,
                evidence=evidence,
                metadata={
                    "kind": kind,
                    "line": line_number,
                    "column": column,
                    "message": message,
                },
            )
        )
    return findings


class ActionlintAdapter(ScannerAdapter):
    name = "actionlint"
    binary_name = "actionlint"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "Repositories with .github/workflows/*.yml"
    description = "Static syntax and shellcheck linter for GitHub Actions workflows"
    requires_github_token = False

    def skip_reason(self, profile: RepoProfile, settings: AppSettings) -> str | None:
        if not profile.has_github_workflows:
            return "Repository has no .github/workflows files."
        return None

    def run(
        self,
        repo_dir: Path,
        repo: ParsedRepo,
        profile: RepoProfile,
        runner: SafeSubprocessRunner,
        settings: AppSettings,
    ) -> ScannerRunResult:
        started_at = utc_now_iso()
        skip = self.skip_reason(profile, settings)
        if skip:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason=skip,
                started_at=started_at,
            )

        binary_path = resolve_binary(self.binary_name)
        if not binary_path:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Binary 'actionlint' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        workflow_paths: list[str] = []
        for rel_path in profile.workflow_files:
            safe_file = ensure_within_base(safe_repo_dir / rel_path, settings.clones_dir)
            workflow_paths.append(str(safe_file))

        if not workflow_paths:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="No valid workflow files found.",
                binary_path=binary_path,
                started_at=started_at,
            )

        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
        )

        args = [
            binary_path,
            "-format",
            "{{json .}}",
            "--",
            *workflow_paths,
        ]
        cmd_result = runner.run(
            args,
            env=clean_env,
            timeout=settings.scanner_timeout_seconds,
            cwd=safe_repo_dir,
        )
        failure = self.handle_common_failure(
            cmd_result,
            binary_path=binary_path,
            binary_version=version,
            started_at=started_at,
        )
        if failure is not None:
            return failure

        if cmd_result.returncode not in (0, 1) and not cmd_result.stdout.strip():
            detail = sanitize_error_tail(
                cmd_result.stderr,
                cmd_result.stdout,
                clone_dir=safe_repo_dir,
                returncode=cmd_result.returncode,
            )
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"actionlint failed ({detail})",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        try:
            findings = parse_actionlint_json(cmd_result.stdout, repo_dir=safe_repo_dir)
        except (json.JSONDecodeError, ValueError) as exc:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"Failed to parse actionlint JSON output: {exc}",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        if (
            cmd_result.returncode not in (0, 1)
            or (cmd_result.returncode == 1 and not findings)
            or incomplete(self.name, json.loads(cmd_result.stdout))
        ):
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason="Incomplete or inconsistent scanner report",
                findings=findings,
                details={"partial": True},
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )
        status = ScannerStatus.FINDINGS if findings else ScannerStatus.PASS
        return self.make_result(
            status=status,
            reason=f"{len(findings)} workflow lint issues detected."
            if findings
            else "No workflow syntax issues found.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            started_at=started_at,
        )
