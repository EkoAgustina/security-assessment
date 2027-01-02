"""Adapter Gitleaks (fase SCAN offline pada repo lokal).

Catatan: Flag CLI dan format JSON asli perlu diverifikasi ulang saat biner `gitleaks`
sudah terpasang di host.
"""

from __future__ import annotations

import fnmatch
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
from oss_assess.scanners.base import (
    ScannerAdapter,
    relativize_repo_path,
    sanitize_error_tail,
)
from oss_assess.security import ensure_within_base, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

PLACEHOLDER_DIR_SEGMENTS = ("docs", "tests", "test", "fixtures", "mocks")
KEYMAP_KEYWORDS = ("keymap", "keymaps", "keybinding", "keybindings")


def _is_possible_placeholder_path(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/").lstrip("./").lower()
    if not normalized:
        return False
    parts = normalized.split("/")
    basename = parts[-1]
    dir_parts = parts[:-1]
    if basename.startswith("readme") and basename.endswith(".md"):
        return True
    if basename.endswith(".example") or basename == ".env.example":
        return True
    if fnmatch.fnmatch(basename, "*.test.*") or fnmatch.fnmatch(basename, "*.spec.*"):
        return True
    return any(segment in PLACEHOLDER_DIR_SEGMENTS for segment in dir_parts)


def _is_low_signal_keymap(file_path: str, rule_id: str, entropy: float | None) -> bool:
    if rule_id != "generic-api-key":
        return False
    if entropy is None or entropy >= 3.8:
        return False
    normalized = file_path.replace("\\", "/").lstrip("./").lower()
    if not normalized.endswith(".json"):
        return False
    parts = normalized.split("/")
    basename = parts[-1]
    stem = basename[:-5]
    if any(keyword in part for part in parts[:-1] for keyword in KEYMAP_KEYWORDS):
        return True
    return any(keyword in stem for keyword in KEYMAP_KEYWORDS)


def parse_gitleaks_json(
    raw_output: str, *, repo_dir: Path | None = None
) -> list[NormalizedFinding]:
    """Parse output JSON Gitleaks ke skema temuan tunggal (bukti tetap disamarkan)."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty scanner output")
    payload = json.loads(stripped)
    if not isinstance(payload, list):
        raise ValueError("Gitleaks JSON output must be an array.")

    findings: list[NormalizedFinding] = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or item.get("ruleID") or f"rule-{index}")
        description = str(item.get("Description") or item.get("description") or "")
        file_path = relativize_repo_path(str(item.get("File") or item.get("file") or ""), repo_dir)
        line_num = item.get("StartLine") or item.get("startLine")
        line_number = line_num if isinstance(line_num, int) and line_num > 0 else None
        commit = str(item.get("Commit") or "")[:12]
        raw_entropy = item.get("Entropy")
        entropy = round(float(raw_entropy), 2) if isinstance(raw_entropy, (int, float)) else None
        commit_date = str(item.get("Date") or "").strip()
        fingerprint = str(item.get("Fingerprint") or "").strip()
        raw_tags = item.get("Tags")
        tags = (
            [str(t).strip() for t in raw_tags if isinstance(t, str) and str(t).strip()][:5]
            if isinstance(raw_tags, list)
            else []
        )
        possible_placeholder = _is_possible_placeholder_path(file_path)
        low_signal_hint = _is_low_signal_keymap(file_path, rule_id, entropy)

        evidence = f"rule={rule_id}" + (f" commit={commit}" if commit else "") + " [REDACTED]"
        metadata: dict[str, Any] = {
            "rule_id": rule_id,
            "possible_placeholder": possible_placeholder,
            "low_signal_hint": low_signal_hint,
        }
        full_commit = str(item.get("Commit") or "").lower()
        if len(full_commit) in (40, 64) and all(ch in "0123456789abcdef" for ch in full_commit):
            metadata["commit"] = full_commit
        if entropy is not None:
            metadata["entropy"] = entropy
        if commit_date:
            metadata["commit_date"] = commit_date
        if fingerprint:
            metadata["fingerprint"] = fingerprint[:300]
        if tags:
            metadata["tags"] = tags

        findings.append(
            NormalizedFinding(
                finding_id=f"gitleaks:{rule_id}:{file_path}:{line_number or 0}",
                scanner="gitleaks",
                severity=Severity.HIGH,
                category="secret-leak",
                title=f"Potential exposed credential ({rule_id})",
                description=description,
                file_path=file_path,
                line_number=line_number,
                evidence=evidence,
                metadata=metadata,
            )
        )
    return findings


class GitleaksAdapter(ScannerAdapter):
    name = "gitleaks"
    binary_name = "gitleaks"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "All Git repositories"
    description = "Redacted secret and credential leak detection across repository history"
    requires_github_token = False
    version_args = ("version",)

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
                reason="Binary 'gitleaks' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )

        # Output ke stdout dengan --redact agar rahasia tidak pernah disimpan plaintext
        args = [
            binary_path,
            "detect",
            "--no-banner",
            "--redact",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--source",
            str(safe_repo_dir),
            "--",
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
                reason=f"Gitleaks failed ({detail})",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        try:
            findings = parse_gitleaks_json(cmd_result.stdout, repo_dir=safe_repo_dir)
            if cmd_result.returncode not in (0, 1) or any(
                not isinstance(row, dict) or not (row.get("RuleID") or row.get("ruleID"))
                for row in json.loads(cmd_result.stdout)
            ):
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    findings=findings,
                    reason="Malformed Gitleaks entries",
                    details={"partial": True},
                    started_at=started_at,
                )
            if cmd_result.returncode == 1 and not findings:
                raise ValueError("Findings exit code without findings")
        except (json.JSONDecodeError, ValueError) as exc:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"Failed to parse Gitleaks JSON output: {exc}",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        status = ScannerStatus.FINDINGS if findings else ScannerStatus.PASS
        return self.make_result(
            status=status,
            reason=f"{len(findings)} potential secrets detected."
            if findings
            else "No secrets detected.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            started_at=started_at,
        )
