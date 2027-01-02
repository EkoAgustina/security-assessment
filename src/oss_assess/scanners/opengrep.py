"""Adapter Opengrep SAST (fase SCAN 100% offline dengan rule YAML lokal)."""

from __future__ import annotations

import json
import re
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
)
from oss_assess.security import ensure_within_base, redact_secrets, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

DEFAULT_OPENGREP_RULES_DIR = Path(__file__).resolve().parent.parent / "rules" / "opengrep"
_LOCAL_PATH_RE = re.compile(r"(?:/Users/|/private/|/var/|/tmp/|[A-Za-z]:\\)[^\s,;\"']+")


def _has_yaml_rules(rules_dir: Path) -> bool:
    if not rules_dir.is_dir():
        return False
    return any(
        path.is_file() and path.suffix.lower() in {".yaml", ".yml"} for path in rules_dir.rglob("*")
    )


def _normalize_rule_id(raw_check_id: str, fallback: str) -> str:
    """Potong prefix path direktori lokal dari check_id Opengrep."""
    cleaned = (raw_check_id or "").strip()
    if not cleaned:
        return fallback
    tail = cleaned.rsplit(".", 1)[-1].strip()
    tail = tail.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].strip()
    return tail or fallback


def _map_opengrep_severity(raw_severity: str, category: str, confidence: str) -> Severity:
    sev = (raw_severity or "").strip().upper()
    cat = (category or "").strip().lower()
    conf = (confidence or "").strip().upper()
    if sev == "ERROR":
        if conf == "HIGH" and ("backdoor" in cat or "exfiltration" in cat):
            return Severity.CRITICAL
        return Severity.HIGH
    if sev == "WARNING":
        return Severity.MEDIUM
    if sev == "INFO":
        return Severity.LOW
    return Severity.MEDIUM


def _sanitize_snippet(text: str, repo_dir: Path | None, *, max_chars: int = 240) -> str:
    cleaned = redact_clone_path(text or "", repo_dir)
    cleaned = redact_secrets(cleaned)
    cleaned = _LOCAL_PATH_RE.sub("<path>", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def parse_opengrep_json(
    raw_output: str, *, repo_dir: Path | None = None
) -> list[NormalizedFinding]:
    """Parse output JSON Opengrep ke skema temuan tunggal tanpa membocorkan path host."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty scanner output")
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("Opengrep JSON output must be an object.")

    if "results" not in payload or payload["results"] is None:
        raise ValueError("Missing required results")
    results = payload.get("results")
    if not isinstance(results, list):
        raise ValueError("Opengrep JSON 'results' field must be an array.")

    findings: list[NormalizedFinding] = []
    seen_ids: dict[str, int] = {}
    for index, item in enumerate(results):
        if not isinstance(item, dict):
            continue
        raw_check_id = str(item.get("check_id") or "")
        rule_id = _normalize_rule_id(raw_check_id, f"rule-{index}")
        file_path = relativize_repo_path(str(item.get("path") or ""), repo_dir)
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        raw_line = start.get("line")
        line_number = raw_line if isinstance(raw_line, int) and raw_line > 0 else None

        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        raw_meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        category = str(raw_meta.get("category") or "sast").strip().lower() or "sast"
        confidence = str(raw_meta.get("confidence") or "").strip().upper()
        raw_sev = str(extra.get("severity") or "WARNING")
        severity = _map_opengrep_severity(raw_sev, category, confidence)

        message = _sanitize_snippet(str(extra.get("message") or ""), repo_dir, max_chars=400)
        raw_lines = str(extra.get("lines") or "")
        snippet = _sanitize_snippet(raw_lines, repo_dir, max_chars=240)
        if snippet.lower() == "requires login":
            snippet = ""
        evidence = f"rule={rule_id}" + (f" | {snippet}" if snippet else "")

        base_id = f"opengrep:{rule_id}:{file_path}:{line_number or 0}"
        occ = seen_ids.get(base_id, 0) + 1
        seen_ids[base_id] = occ
        finding_id = base_id if occ == 1 else f"{base_id}#{occ}"

        metadata: dict[str, Any] = {
            "rule_id": rule_id,
            "sast_category": category,
        }
        if confidence:
            metadata["confidence"] = confidence.title()
        if snippet:
            metadata["feature"] = snippet

        findings.append(
            NormalizedFinding(
                finding_id=finding_id,
                scanner="opengrep",
                severity=severity,
                category=category,
                title=f"Risky code pattern ({rule_id})",
                description=message,
                file_path=file_path,
                line_number=line_number,
                evidence=evidence,
                metadata=metadata,
            )
        )
    return findings


class OpengrepAdapter(ScannerAdapter):
    name = "opengrep"
    binary_name = "opengrep"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "All repositories (local YAML rules)"
    description = "Offline SAST rules for supply-chain backdoors, obfuscation, and exfiltration"
    requires_github_token = False
    version_args = ("--version",)

    def __init__(self, rules_dir: Path | None = None) -> None:
        self.rules_dir = rules_dir or DEFAULT_OPENGREP_RULES_DIR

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
        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = active_runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )
        if not _has_yaml_rules(self.rules_dir):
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
                    "Local Opengrep YAML rules directory is missing or empty; "
                    "scanner will be marked SKIPPED."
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
            note="Ready to run (local YAML rules).",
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
        binary_path = resolve_binary(self.binary_name)
        if not binary_path:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Binary 'opengrep' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        resolved_rules_dir = self.rules_dir.resolve()
        if not _has_yaml_rules(resolved_rules_dir):
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Local Opengrep YAML rules directory is missing or empty.",
                binary_path=binary_path,
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        settings.ensure_dirs()
        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )

        with tempfile.TemporaryDirectory(dir=settings.cache_dir, prefix="opengrep-out-") as tmp_dir:
            report_file = ensure_within_base(Path(tmp_dir) / "opengrep.json", settings.cache_dir)
            args = [
                binary_path,
                "scan",
                "--json",
                "--output",
                str(report_file),
                "--config",
                str(resolved_rules_dir),
                "--exclude=.git",
                "--max-target-bytes=1000000",
                "--timeout=30",
                "--timeout-threshold=3",
                "--jobs=4",
                "--quiet",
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

            raw_json = ""
            if report_file.is_file():
                file_size = report_file.stat().st_size
                if file_size > settings.max_report_bytes:
                    return self.make_result(
                        status=ScannerStatus.ERROR,
                        reason=(
                            f"Opengrep JSON report ({file_size} bytes) exceeded the "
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
                    reason="Opengrep output was truncated due to memory limits.",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=True,
                    started_at=started_at,
                )
            elif cmd_result.returncode == 0 and cmd_result.stdout.strip():
                raw_json = cmd_result.stdout

            if cmd_result.returncode != 0 and not raw_json.strip():
                detail = sanitize_error_tail(
                    cmd_result.stderr,
                    cmd_result.stdout,
                    clone_dir=safe_repo_dir,
                    returncode=cmd_result.returncode,
                )
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Opengrep failed ({detail})",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

            try:
                findings = parse_opengrep_json(raw_json, repo_dir=safe_repo_dir)
                data = json.loads(raw_json)
                paths = data.get("paths") or {}
                scanned = paths.get("scanned") if isinstance(paths, dict) else None
                skipped = paths.get("skipped") if isinstance(paths, dict) else None
                partial = bool(
                    cmd_result.returncode != 0
                    or data.get("errors")
                    or skipped
                    or ("skipped" in paths and not isinstance(skipped, list))
                    or (
                        "paths" in data
                        and (
                            not isinstance(scanned, list)
                            or not scanned
                            or not all(isinstance(x, str) and x for x in scanned)
                        )
                    )
                    or not isinstance(data.get("errors", []), list)
                    or any(
                        not isinstance(row, dict)
                        or not row.get("check_id")
                        or not row.get("path")
                        or not isinstance(row.get("extra"), dict)
                        for row in data["results"]
                    )
                )
                if partial and not findings:
                    raise ValueError("Partial or invalid Opengrep scan, see scanner diagnostics.")
            except (json.JSONDecodeError, ValueError) as exc:
                if cmd_result.returncode != 0:
                    detail = sanitize_error_tail(
                        cmd_result.stderr,
                        cmd_result.stdout,
                        clone_dir=safe_repo_dir,
                        returncode=cmd_result.returncode,
                    )
                    return self.make_result(
                        status=ScannerStatus.ERROR,
                        reason=f"Opengrep failed ({detail})",
                        binary_path=binary_path,
                        binary_version=version,
                        duration_ms=cmd_result.duration_ms,
                        truncated_output=cmd_result.truncated,
                        started_at=started_at,
                    )
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Failed to parse Opengrep JSON output: {exc}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

        status = ScannerStatus.FINDINGS if findings else ScannerStatus.PASS
        return self.make_result(
            status=status,
            reason=f"{len(findings)} risky code patterns detected."
            if findings
            else "No risky code patterns detected by local rules.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            details={
                "file_count_scanned": len(scanned) if isinstance(scanned, list) else None,
                "file_count_skipped": len(skipped) if isinstance(skipped, list) else None,
                "partial": partial,
                "max_target_bytes": 1000000,
            },
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            started_at=started_at,
        )
