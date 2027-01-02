"""Adapter for Trivy IaC and container misconfiguration scanning (strictly offline)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from oss_assess.config import AppSettings
from oss_assess.models import (
    ExecutionPhase,
    NormalizedFinding,
    ParsedRepo,
    RepoProfile,
    ScannerAvailability,
    ScannerRunResult,
    ScannerStatus,
    Severity,
    utc_now_iso,
)
from oss_assess.scanners.base import (
    ScannerAdapter,
    redact_clone_path,
    relativize_repo_path,
    sanitize_error_tail,
    sanitize_reference_url,
)
from oss_assess.scanners.integrity import incomplete
from oss_assess.security import ensure_within_base, redact_secrets, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

BLOCKED_TRIVY_VERSION = "0.69.4"
_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
    "INFO": Severity.INFO,
}


def _is_dot_git_path(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return ".git" in normalized.lstrip("/").split("/")


def _compact(text: str, repo_dir: Path | None, limit: int = 320) -> str:
    cleaned = redact_clone_path(text or "", repo_dir)
    cleaned = redact_secrets(cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def parse_trivy_json(raw_output: str, *, repo_dir: Path | None = None) -> list[NormalizedFinding]:
    """Parse Trivy `fs --scanners misconfig` JSON output into normalized findings."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Missing Trivy output")
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("Trivy JSON output must be an object.")

    results = payload.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy JSON 'Results' field must be an array.")

    findings: list[NormalizedFinding] = []
    seen_ids: dict[str, int] = {}

    for res in results:
        if not isinstance(res, dict):
            continue
        raw_target = str(res.get("Target") or "")
        file_path = relativize_repo_path(raw_target, repo_dir)
        if _is_dot_git_path(file_path):
            continue
        target_type = str(res.get("Type") or "").strip()

        misconfigs = res.get("Misconfigurations")
        if not isinstance(misconfigs, list):
            continue

        for idx, item in enumerate(misconfigs):
            if not isinstance(item, dict):
                continue
            raw_status = str(item.get("Status") or "").strip().upper()
            if raw_status and raw_status != "FAIL":
                continue

            rule_id = str(item.get("AVDID") or item.get("ID") or f"misconfig-{idx}").strip()
            raw_sev = str(item.get("Severity") or "UNKNOWN").strip().upper()
            severity = _SEVERITY_MAP.get(raw_sev, Severity.INFO)

            raw_title = _compact(str(item.get("Title") or ""), repo_dir, limit=180)
            description = _compact(
                str(item.get("Description") or item.get("Message") or ""), repo_dir, limit=360
            )
            resolution = _compact(str(item.get("Resolution") or ""), repo_dir, limit=280)
            reference_url = sanitize_reference_url(item.get("PrimaryURL"))

            cause = item.get("CauseMetadata") if isinstance(item.get("CauseMetadata"), dict) else {}
            raw_line = cause.get("StartLine")
            line_number = raw_line if isinstance(raw_line, int) and raw_line > 0 else None

            base_id = f"trivy:{rule_id}:{file_path}:{line_number or 0}"
            occ = seen_ids.get(base_id, 0) + 1
            seen_ids[base_id] = occ
            finding_id = base_id if occ == 1 else f"{base_id}#{occ}"

            title = f"{rule_id}: {raw_title}" if raw_title else f"IaC misconfiguration ({rule_id})"
            evidence_parts = [f"rule={rule_id}"]
            if target_type:
                evidence_parts.append(f"type={target_type}")
            if resolution:
                evidence_parts.append(f"fix={resolution[:160]}")
            evidence = " | ".join(evidence_parts)

            metadata: dict[str, Any] = {
                "rule_id": rule_id,
                "has_fix": bool(resolution),
            }
            if target_type:
                metadata["misconfig_type"] = target_type
            if resolution:
                metadata["resolution"] = resolution
            if reference_url:
                metadata["reference_url"] = reference_url

            findings.append(
                NormalizedFinding(
                    finding_id=finding_id,
                    scanner="trivy",
                    severity=severity,
                    category="iac-misconfiguration",
                    title=title,
                    description=description,
                    file_path=file_path,
                    line_number=line_number,
                    evidence=evidence,
                    metadata=metadata,
                )
            )
    return findings


class TrivyAdapter(ScannerAdapter):
    name = "trivy"
    binary_name = "trivy"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = (
        "Repositories with IaC/container files (Dockerfile, Compose, Terraform, Kubernetes, Helm)"
    )
    description = "Offline IaC and container configuration misconfiguration scanner"
    requires_github_token = False
    version_args = ("--version",)

    def skip_reason(self, profile: RepoProfile, settings: AppSettings) -> str | None:
        if not profile.has_iac_files:
            return "No IaC or container configuration files detected in repository."
        return None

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
                requires_github_token=False,
                available=False,
                ready=False,
                note=f"Binary '{self.binary_name}' is not installed in PATH or data_dir/bin.",
            )

        active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
        clean_env = sanitize_env(
            cache_dir=settings.cache_dir,
            include_github_token=False,
            extra={"TRIVY_DISABLE_TELEMETRY": "true"},
        )
        version = active_runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )
        if version and BLOCKED_TRIVY_VERSION in version:
            return ScannerAvailability(
                name=self.name,
                binary_name=self.binary_name,
                phase=self.phase,
                ecosystem_requirement=self.ecosystem_requirement,
                description=self.description,
                requires_github_token=False,
                available=True,
                binary_path=binary_path,
                version=version,
                ready=False,
                note=(
                    f"Trivy {BLOCKED_TRIVY_VERSION} is blocked due to CVE-2026-33634; "
                    "upgrade to v0.77.0 or newer."
                ),
            )
        return ScannerAvailability(
            name=self.name,
            binary_name=self.binary_name,
            phase=self.phase,
            ecosystem_requirement=self.ecosystem_requirement,
            description=self.description,
            requires_github_token=False,
            available=True,
            binary_path=binary_path,
            version=version,
            ready=True,
            note="Ready to run (offline IaC misconfiguration scan).",
        )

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
                reason="Binary 'trivy' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        settings.ensure_dirs()
        clean_env = sanitize_env(
            cache_dir=settings.cache_dir,
            include_github_token=False,
            extra={"TRIVY_DISABLE_TELEMETRY": "true"},
        )
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )
        if version and BLOCKED_TRIVY_VERSION in version:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=(
                    f"Refused to execute Trivy {version}: version {BLOCKED_TRIVY_VERSION} "
                    "is impacted by CVE-2026-33634. Upgrade to v0.77.0 or newer."
                ),
                binary_path=binary_path,
                binary_version=version,
                started_at=started_at,
            )

        with tempfile.TemporaryDirectory(dir=settings.cache_dir, prefix="trivy-out-") as tmp_dir:
            tmp_root = Path(tmp_dir)
            report_file = ensure_within_base(tmp_root / "trivy.json", settings.cache_dir)
            trivy_cache_dir = ensure_within_base(tmp_root / "trivy-cache", settings.cache_dir)
            trivy_cache_dir.mkdir(parents=True, exist_ok=True)

            args = [
                binary_path,
                "fs",
                "--scanners",
                "misconfig",
                "--skip-dirs",
                ".git",
                "--offline-scan",
                "--skip-check-update",
                "--cache-dir",
                str(trivy_cache_dir),
                "--format",
                "json",
                "--output",
                str(report_file),
                "--",
                str(safe_repo_dir),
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

            if (
                cmd_result.returncode != 0
                and not report_file.is_file()
                and not cmd_result.stdout.strip()
            ):
                detail = sanitize_error_tail(
                    cmd_result.stderr,
                    cmd_result.stdout,
                    clone_dir=safe_repo_dir,
                    returncode=cmd_result.returncode,
                )
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Trivy failed ({detail})",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

            raw_json = ""
            if report_file.is_file():
                file_size = report_file.stat().st_size
                if file_size > settings.max_report_bytes:
                    return self.make_result(
                        status=ScannerStatus.ERROR,
                        reason=(
                            f"Trivy JSON report ({file_size} bytes) exceeded the "
                            f"{settings.max_report_bytes}-byte limit."
                        ),
                        binary_path=binary_path,
                        binary_version=version,
                        duration_ms=cmd_result.duration_ms,
                        truncated_output=True,
                        started_at=started_at,
                    )
                raw_json = report_file.read_text(encoding="utf-8", errors="replace")
            elif cmd_result.truncated:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason="Trivy output was truncated due to memory limits.",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=True,
                    started_at=started_at,
                )
            else:
                raw_json = cmd_result.stdout

            try:
                findings = parse_trivy_json(raw_json, repo_dir=safe_repo_dir)
            except (json.JSONDecodeError, ValueError) as exc:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Failed to parse Trivy JSON output: {exc}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

        if cmd_result.returncode != 0 or incomplete(self.name, json.loads(raw_json)):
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
            reason=f"{len(findings)} IaC/container misconfiguration(s) detected."
            if findings
            else "No IaC or container misconfigurations detected.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            started_at=started_at,
        )
