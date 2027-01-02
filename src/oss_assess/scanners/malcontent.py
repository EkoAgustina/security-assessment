"""Adapter Malcontent (fase SCAN 100% offline, opsional via biner 'mal')."""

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
    sanitize_reference_url,
)
from oss_assess.scanners.integrity import incomplete
from oss_assess.security import ensure_within_base, redact_secrets, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

_LOCAL_PATH_RE = re.compile(r"(?:/Users/|/private/|/var/|/tmp/|[A-Za-z]:\\)[^\s,;\"']+")
_RISK_LEVEL_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
}


def _clean_behavior_text(text: str, repo_dir: Path | None, *, max_chars: int = 240) -> str:
    cleaned = redact_clone_path(text or "", repo_dir)
    cleaned = redact_secrets(cleaned)
    cleaned = _LOCAL_PATH_RE.sub("<path>", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def parse_malcontent_json(
    raw_output: str, *, repo_dir: Path | None = None
) -> list[NormalizedFinding]:
    """Parse output JSON Malcontent (`{}` saat bersih atau `{"Files": {...}}`)."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty scanner output")
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("Malcontent JSON output must be an object.")

    files_map = payload.get("Files")
    if not payload:
        return []
    if not isinstance(files_map, dict):
        raise ValueError("Malcontent JSON 'Files' field must be an object.")

    findings: list[NormalizedFinding] = []
    seen_ids: dict[str, int] = {}

    for raw_key in sorted(files_map):
        entry = files_map[raw_key]
        if not isinstance(entry, dict):
            continue
        raw_path = str(entry.get("Path") or raw_key or "")
        file_path = relativize_repo_path(raw_path, repo_dir)
        normalized_path = file_path.replace("\\", "/")
        while normalized_path.startswith("./"):
            normalized_path = normalized_path[2:]
        if ".git" in normalized_path.lstrip("/").split("/"):
            continue
        file_sha256 = str(entry.get("SHA256") or "").strip()
        behaviors = entry.get("Behaviors")
        if not isinstance(behaviors, list):
            continue

        for idx, behavior in enumerate(behaviors):
            if not isinstance(behavior, dict):
                continue
            risk_level = str(behavior.get("RiskLevel") or "").strip().upper()
            severity = _RISK_LEVEL_MAP.get(risk_level)
            if severity is None:
                continue

            behavior_id = str(
                behavior.get("ID") or behavior.get("RuleName") or f"behavior-{idx}"
            ).strip()
            rule_name = str(behavior.get("RuleName") or "").strip()
            raw_desc = str(behavior.get("Description") or "").strip()
            clean_desc = _clean_behavior_text(raw_desc, repo_dir, max_chars=320)

            raw_matches = behavior.get("MatchStrings")
            match_strings: list[str] = []
            if isinstance(raw_matches, list):
                for item in raw_matches[:5]:
                    cleaned_match = _clean_behavior_text(str(item), repo_dir, max_chars=80)
                    if cleaned_match:
                        match_strings.append(cleaned_match)

            risk_score = behavior.get("RiskScore")
            ref_url = sanitize_reference_url(behavior.get("ReferenceURL"))
            rule_url = sanitize_reference_url(behavior.get("RuleURL"))
            chosen_ref = ref_url or rule_url

            base_id = f"malcontent:{behavior_id}:{file_path}"
            occ = seen_ids.get(base_id, 0) + 1
            seen_ids[base_id] = occ
            finding_id = base_id if occ == 1 else f"{base_id}#{occ}"

            title = (
                f"Risky capability/behavior signal ({behavior_id}): {clean_desc}"
                if clean_desc
                else f"Risky capability/behavior signal ({behavior_id})"
            )
            description = (
                "File capability/behavior signal requiring contextual review "
                "(not automatic proof of malware)."
            )
            evidence_parts = [f"behavior={behavior_id}"]
            if isinstance(risk_score, int):
                evidence_parts.append(f"risk_score={risk_score}")
            if match_strings:
                evidence_parts.append("matches=" + ", ".join(match_strings))
            evidence = " | ".join(evidence_parts)

            metadata: dict[str, Any] = {
                "rule_id": behavior_id,
                "risk_level": risk_level,
            }
            if rule_name:
                metadata["rule_name"] = rule_name
            if isinstance(risk_score, int):
                metadata["risk_score"] = risk_score
            if file_sha256:
                metadata["file_sha256"] = file_sha256[:128]
            if match_strings:
                metadata["feature"] = ", ".join(match_strings)
                if (
                    isinstance(raw_matches, list)
                    and 1 <= len(raw_matches) <= 5
                    and match_strings == raw_matches
                    and all(
                        4 <= len(x) <= 80 and "..." not in x and "redact" not in x.lower()
                        for x in match_strings
                    )
                ):
                    metadata["literal_lengths"] = [len(x) for x in match_strings]
            if chosen_ref:
                metadata["reference_url"] = chosen_ref
            if rule_url and rule_url != chosen_ref:
                metadata["rule_url"] = rule_url

            findings.append(
                NormalizedFinding(
                    finding_id=finding_id,
                    scanner="malcontent",
                    severity=severity,
                    category="behavior-capability",
                    title=title,
                    description=description,
                    file_path=file_path,
                    line_number=None,
                    evidence=evidence,
                    metadata=metadata,
                )
            )
    return findings


class MalcontentAdapter(ScannerAdapter):
    name = "malcontent"
    binary_name = "mal"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "Optional (macOS/Linux; requires 'mal' binary)"
    description = "File capability and behavioral signal analysis (optional, offline)"
    requires_github_token = False
    version_args = ("--version",)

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
                note=(
                    "Optional binary 'mal' (malcontent) is not installed; see README for "
                    "Homebrew installation instructions. Scanner will be marked SKIPPED."
                ),
            )
        return super().check_availability(settings, runner)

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
                reason=(
                    "Optional binary 'mal' (malcontent) is not installed; see README for "
                    "Homebrew installation instructions."
                ),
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

        with tempfile.TemporaryDirectory(
            dir=settings.cache_dir, prefix="malcontent-out-"
        ) as tmp_dir:
            report_file = ensure_within_base(Path(tmp_dir) / "malcontent.json", settings.cache_dir)
            args = [
                binary_path,
                "--format",
                "json",
                "--min-risk",
                "medium",
                "--min-file-risk",
                "medium",
                "--max-depth",
                "8",
                "--max-files",
                "50000",
                "--max-archive-bytes",
                "268435456",
                "--output",
                str(report_file),
                "analyze",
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
                    reason=f"Malcontent failed ({detail})",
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
                            f"Malcontent JSON report ({file_size} bytes) exceeded the "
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
                    reason="Malcontent output was truncated due to memory limits.",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=True,
                    started_at=started_at,
                )
            else:
                raw_json = cmd_result.stdout

            try:
                findings = parse_malcontent_json(raw_json, repo_dir=safe_repo_dir)
            except (json.JSONDecodeError, ValueError) as exc:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Failed to parse Malcontent JSON output: {exc}",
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
            reason=f"{len(findings)} risky capability/behavior signals detected."
            if findings
            else "No medium+ risky behavior signals detected.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            started_at=started_at,
        )
