"""Adapter for Malcontent behavioral capability diff between two refs (100% offline)."""

from __future__ import annotations

import json
import re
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
_RISK_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
}
_RISK_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 3,
    Severity.HIGH: 2,
    Severity.MEDIUM: 1,
}


def _is_dot_git_path(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return ".git" in normalized.lstrip("/").split("/")


def _relativize_diff_path(raw_path: str, repo_dir: Path | None, base_dir: Path | None) -> str:
    rel = relativize_repo_path(raw_path, repo_dir)
    if rel == (raw_path or "").strip() and base_dir is not None:
        rel = relativize_repo_path(raw_path, base_dir)
    return rel


def _clean_text(
    text: str, repo_dir: Path | None, base_dir: Path | None, *, max_chars: int = 240
) -> str:
    cleaned = redact_clone_path(text or "", repo_dir)
    cleaned = redact_clone_path(cleaned, base_dir)
    cleaned = redact_secrets(cleaned)
    cleaned = _LOCAL_PATH_RE.sub("<path>", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def _iter_diff_items(container: Any) -> list[tuple[str, dict[str, Any]]]:
    """Normalize Malcontent diff Added/Modified section (dict or list) into (key, entry) pairs."""
    items: list[tuple[str, dict[str, Any]]] = []
    if isinstance(container, dict):
        for key in sorted(container):
            val = container[key]
            if isinstance(val, dict):
                items.append((str(key), val))
    elif isinstance(container, list):
        for idx, val in enumerate(container):
            if isinstance(val, dict):
                key = str(val.get("Path") or val.get("PreviousRelPath") or f"item-{idx}")
                items.append((key, val))
    return items


def parse_malcontent_diff_json(
    raw_output: str,
    *,
    repo_dir: Path | None = None,
    base_dir: Path | None = None,
) -> list[NormalizedFinding]:
    """Parse `mal diff --format json` output (`Diff.Added` & `Diff.Modified`)."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty scanner output")
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("Malcontent diff JSON output must be an object.")

    diff_obj = payload.get("Diff")
    if not payload:
        return []
    if not isinstance(diff_obj, dict):
        raise ValueError("Malcontent diff JSON 'Diff' field must be an object.")

    findings: list[NormalizedFinding] = []
    seen_ids: dict[str, int] = {}

    for section_name, change_type in (("Added", "added"), ("Modified", "modified")):
        section = diff_obj.get(section_name)
        for raw_key, entry in _iter_diff_items(section):
            raw_path = str(entry.get("Path") or raw_key or "")
            file_path = _relativize_diff_path(raw_path, repo_dir, base_dir)
            if not file_path or _is_dot_git_path(file_path):
                continue

            raw_behaviors = entry.get("Behaviors")
            behaviors = (
                [b for b in raw_behaviors if isinstance(b, dict)]
                if isinstance(raw_behaviors, list)
                else []
            )

            # Determine highest severity from file-level RiskLevel or behaviors
            file_sev = _RISK_MAP.get(str(entry.get("RiskLevel") or "").strip().upper())
            best_sev = file_sev
            behavior_ids: list[str] = []
            behavior_descs: list[str] = []
            ref_url = ""

            for beh in behaviors:
                beh_sev = _RISK_MAP.get(str(beh.get("RiskLevel") or "").strip().upper())
                if beh_sev is not None and (
                    best_sev is None or _RISK_RANK[beh_sev] > _RISK_RANK[best_sev]
                ):
                    best_sev = beh_sev
                if beh_sev is None and file_sev is None:
                    continue
                beh_id = str(beh.get("ID") or beh.get("RuleName") or "").strip()
                if beh_id and beh_id not in behavior_ids:
                    behavior_ids.append(beh_id)
                desc = _clean_text(
                    str(beh.get("Description") or ""), repo_dir, base_dir, max_chars=120
                )
                if desc and desc not in behavior_descs:
                    behavior_descs.append(desc)
                if not ref_url:
                    ref_url = sanitize_reference_url(beh.get("ReferenceURL") or beh.get("RuleURL"))

            if best_sev is None:
                continue

            prev_risk = str(entry.get("PreviousRiskLevel") or "").strip().upper()
            risk_score = entry.get("RiskScore")
            prev_risk_score = entry.get("PreviousRiskScore")

            base_id = f"malcontent-diff:{file_path}:{change_type}"
            occ = seen_ids.get(base_id, 0) + 1
            seen_ids[base_id] = occ
            finding_id = base_id if occ == 1 else f"{base_id}#{occ}"

            action_label = (
                "New risky capability added"
                if change_type == "added"
                else "Escalated risky capability"
            )
            top_beh_label = ", ".join(behavior_ids[:3])
            title = (
                f"{action_label} in {file_path} ({top_beh_label})"
                if top_beh_label
                else f"{action_label} in {file_path}"
            )

            if change_type == "modified" and prev_risk:
                desc_prefix = f"Risk increased from {prev_risk} to {best_sev.value}."
            else:
                desc_prefix = f"File {change_type} with {best_sev.value} capability risk."
            if behavior_descs:
                description = f"{desc_prefix} Key signals: {'; '.join(behavior_descs[:3])}."
            else:
                description = (
                    f"{desc_prefix} Review newly introduced capabilities to verify they are "
                    "intentional."
                )

            ev_parts = [f"change={change_type}"]
            if prev_risk:
                ev_parts.append(f"risk={prev_risk}->{best_sev.value}")
            if behavior_ids:
                ev_parts.append("behaviors=" + ", ".join(behavior_ids[:5]))
            evidence = " | ".join(ev_parts)

            metadata: dict[str, Any] = {
                "change_type": change_type,
                "behaviors": behavior_ids[:10],
            }
            if prev_risk:
                metadata["previous_risk_level"] = prev_risk
            if isinstance(risk_score, int):
                metadata["risk_score"] = risk_score
            if isinstance(prev_risk_score, int):
                metadata["previous_risk_score"] = prev_risk_score
            if ref_url:
                metadata["reference_url"] = ref_url

            findings.append(
                NormalizedFinding(
                    finding_id=finding_id,
                    scanner="malcontent-diff",
                    severity=best_sev,
                    category="behavioral-diff",
                    title=title,
                    description=description,
                    file_path=file_path,
                    line_number=None,
                    evidence=evidence,
                    metadata=metadata,
                )
            )
    return findings


class MalcontentDiffAdapter(ScannerAdapter):
    name = "malcontent-diff"
    binary_name = "mal"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "Requires a Base Ref / Tag and optional 'mal' binary"
    description = "Offline behavioral capability diff between Base Ref and Target Ref"
    requires_github_token = False
    version_args = ("--version",)

    def __init__(self, base_repo_dir: Path | None = None) -> None:
        self.base_repo_dir: Path | None = base_repo_dir

    def skip_reason(self, profile: RepoProfile, settings: AppSettings) -> str | None:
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
                note=(
                    "Optional binary 'mal' (malcontent) is not installed; see README for "
                    "Homebrew installation instructions. Also requires a Base Ref / Tag."
                ),
            )
        base_avail = super().check_availability(settings, runner)
        return base_avail.model_copy(
            update={"note": "Ready when a Base Ref / Tag is provided for comparison."}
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
        if not repo.base_ref:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="No base ref provided for behavioral diff.",
                started_at=started_at,
            )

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

        if self.base_repo_dir is None or not self.base_repo_dir.exists():
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Base ref checkout directory was not prepared for behavioral diff.",
                binary_path=binary_path,
                started_at=started_at,
            )

        safe_base_dir = ensure_within_base(self.base_repo_dir, settings.clones_dir)
        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        settings.ensure_dirs()
        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )

        args = [
            binary_path,
            "diff",
            "--file-risk-increase",
            "--format",
            "json",
            "--min-file-risk",
            "medium",
            "--min-risk",
            "medium",
            "--",
            str(safe_base_dir),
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

        if cmd_result.returncode != 0 and not cmd_result.stdout.strip():
            detail = sanitize_error_tail(
                cmd_result.stderr,
                cmd_result.stdout,
                clone_dir=safe_repo_dir,
                returncode=cmd_result.returncode,
            )
            detail = redact_clone_path(detail, safe_base_dir)
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"Malcontent diff failed ({detail})",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        if cmd_result.truncated:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason="Malcontent diff output was truncated due to memory limits.",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=True,
                started_at=started_at,
            )

        try:
            findings = parse_malcontent_diff_json(
                cmd_result.stdout,
                repo_dir=safe_repo_dir,
                base_dir=safe_base_dir,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"Failed to parse Malcontent diff JSON output: {exc}",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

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
            reason=f"{len(findings)} behavioral risk increase(s) detected vs '{repo.base_ref}'."
            if findings
            else f"No medium+ behavioral risk increases detected vs '{repo.base_ref}'.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            details={"base_ref": repo.base_ref},
            started_at=started_at,
        )
