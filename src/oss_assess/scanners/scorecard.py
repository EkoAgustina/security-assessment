"""Adapter OpenSSF Scorecard (fase FETCH; boleh memakai GITHUB_TOKEN read-only).

Catatan: Flag CLI dan format JSON asli perlu diverifikasi ulang saat biner `scorecard`
sudah terpasang di host.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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
from oss_assess.scanners.base import ScannerAdapter, sanitize_error_tail
from oss_assess.scanners.integrity import incomplete
from oss_assess.security import sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary


def _score_to_severity(score: int) -> Severity:
    if score <= 2:
        return Severity.HIGH
    if score <= 5:
        return Severity.MEDIUM
    return Severity.LOW


def parse_scorecard_json(
    raw_output: str,
) -> tuple[list[NormalizedFinding], float | None, list[dict[str, Any]]]:
    """Parse output JSON OpenSSF Scorecard ke skema temuan tunggal + rincian per-check."""
    payload = json.loads(raw_output)
    if not isinstance(payload, dict):
        raise ValueError("Scorecard JSON output must be an object.")

    overall_score = payload.get("score")
    checks = payload.get("checks") or []
    findings: list[NormalizedFinding] = []
    checks_summary: list[dict[str, Any]] = []

    for index, check in enumerate(checks):
        if not isinstance(check, dict):
            continue
        raw_score = check.get("score")
        if not isinstance(raw_score, int):
            continue
        name = str(check.get("name") or f"check-{index}")
        reason = str(check.get("reason") or "")
        checks_summary.append({"name": name, "score": raw_score, "reason": reason})
        if raw_score >= 10:
            continue
        details = check.get("details") or []
        evidence = "; ".join(str(d) for d in details[:5]) if isinstance(details, list) else ""
        if raw_score < 0:
            severity = Severity.INFO
            title = f"{name}: unable to evaluate (score {raw_score})"
        else:
            severity = _score_to_severity(raw_score)
            title = f"{name}: score {raw_score}/10"
        findings.append(
            NormalizedFinding(
                finding_id=f"scorecard:{name}",
                scanner="scorecard",
                severity=severity,
                category="supply-chain-posture",
                title=title,
                description=reason,
                file_path="",
                line_number=None,
                evidence=evidence[:500],
                metadata={
                    "check_name": name,
                    "check_score": raw_score,
                    "reason": reason,
                },
            )
        )
    overall = float(overall_score) if isinstance(overall_score, (int, float)) else None
    return findings, overall, checks_summary


class ScorecardAdapter(ScannerAdapter):
    name = "scorecard"
    binary_name = "scorecard"
    phase = ExecutionPhase.FETCH
    ecosystem_requirement = "Public GitHub repositories (requires GITHUB_TOKEN)"
    description = "OpenSSF supply-chain maintenance and security posture checks"
    requires_github_token = True
    version_args = ("version",)

    def skip_reason(self, profile: RepoProfile, settings: AppSettings) -> str | None:
        if not settings.github_token:
            return "GITHUB_TOKEN is not set; OpenSSF Scorecard marked SKIPPED."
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
        binary_path = resolve_binary(self.binary_name)
        if not binary_path:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Binary 'scorecard' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        skip = self.skip_reason(profile, settings)
        if skip:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason=skip,
                binary_path=binary_path,
                started_at=started_at,
            )

        base_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = runner.get_version(
            binary_path,
            env=base_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )

        # Hanya OpenSSF Scorecard (dan GitHub API metadata) yang boleh menerima GITHUB_TOKEN
        token_env = sanitize_env(
            cache_dir=settings.cache_dir,
            include_github_token=True,
            github_token=settings.github_token,
        )
        args = [
            binary_path,
            f"--repo={repo.display_url}",
            "--format=json",
            "--show-details",
            "--",
        ]
        cmd_result = runner.run(
            args,
            env=token_env,
            timeout=settings.scanner_timeout_seconds,
            extra_secrets=(settings.github_token,) if settings.github_token else (),
        )
        failure = self.handle_common_failure(
            cmd_result,
            binary_path=binary_path,
            binary_version=version,
            started_at=started_at,
        )
        if failure is not None:
            return failure

        if cmd_result.returncode != 0 and not cmd_result.stdout.strip():
            detail = sanitize_error_tail(
                cmd_result.stderr,
                cmd_result.stdout,
                clone_dir=None,
                returncode=cmd_result.returncode,
            )
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"Scorecard failed ({detail})",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        try:
            findings, overall_score, checks_summary = parse_scorecard_json(cmd_result.stdout)
        except (json.JSONDecodeError, ValueError) as exc:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"Failed to parse Scorecard JSON output: {exc}",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        score_note = f"Overall score: {overall_score}/10." if overall_score is not None else ""
        if cmd_result.returncode != 0 or incomplete(self.name, json.loads(cmd_result.stdout)):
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
            reason=score_note or "Scorecard completed.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            details={"overall_score": overall_score, "checks": checks_summary},
            started_at=started_at,
        )
