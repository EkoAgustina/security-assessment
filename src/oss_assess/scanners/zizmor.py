"""Adapter zizmor (adaptif: hanya bila ada .github/workflows, fase SCAN offline).

Flag terverifikasi pada zizmor 1.34.0:
`--offline --no-exit-codes --no-config --no-progress --color never --quiet --format json --`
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
from oss_assess.scanners.base import (
    ScannerAdapter,
    relativize_repo_path,
    sanitize_error_tail,
    sanitize_reference_url,
)
from oss_assess.scanners.integrity import incomplete
from oss_assess.security import ensure_within_base, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary


def _map_severity(raw: Any) -> Severity:
    value = str(raw or "").upper()
    if value in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        return Severity(value)
    if value in {"INFORMATIONAL", "UNKNOWN"}:
        return Severity.INFO
    return Severity.MEDIUM


def _select_primary_location(locations: Any) -> dict[str, Any] | None:
    if not isinstance(locations, list) or not locations:
        return None
    for loc in locations:
        if not isinstance(loc, dict):
            continue
        symbolic = loc.get("symbolic")
        if isinstance(symbolic, dict) and symbolic.get("kind") == "Primary":
            return loc
    first = locations[0]
    return first if isinstance(first, dict) else None


def _compact_feature(value: Any, max_chars: int = 240) -> str:
    if not isinstance(value, str):
        return ""
    compact = " ".join(value.split())
    if len(compact) > max_chars:
        return compact[: max_chars - 3] + "..."
    return compact


def _extract_path_from_key(key_obj: Any) -> str:
    if not isinstance(key_obj, dict):
        return ""
    for variant_name in ("Local", "local"):
        local_obj = key_obj.get(variant_name)
        if isinstance(local_obj, str) and local_obj.strip():
            return local_obj.strip()
        if isinstance(local_obj, dict):
            verbatim = str(local_obj.get("verbatim_path") or "").strip()
            if verbatim:
                return verbatim
            given = str(local_obj.get("given_path") or "").strip()
            prefix = str(local_obj.get("prefix") or "").strip()
            if given:
                if prefix and "/" not in given and "\\" not in given:
                    return f"{prefix.rstrip('/')}/{given}"
                return given
            path_val = str(local_obj.get("path") or "").strip()
            if path_val:
                return path_val
    for direct_key in ("verbatim_path", "given_path", "path"):
        val = str(key_obj.get(direct_key) or "").strip()
        if val:
            return val
    return ""


def _extract_zizmor_file_path(
    primary_loc: dict[str, Any],
    *,
    repo_dir: Path | None,
    workflows_dir: Path | None,
) -> str:
    symbolic = primary_loc.get("symbolic") or {}
    concrete = primary_loc.get("concrete") or {}
    raw_candidates: list[str] = []

    if isinstance(symbolic, dict):
        raw_candidates.append(_extract_path_from_key(symbolic.get("key")))
        sym_loc = symbolic.get("location")
        if isinstance(sym_loc, dict):
            raw_candidates.append(str(sym_loc.get("path") or "").strip())
            raw_candidates.append(_extract_path_from_key(sym_loc.get("key")))

    if isinstance(concrete, dict):
        raw_candidates.append(_extract_path_from_key(concrete.get("key")))
        conc_loc = concrete.get("location")
        if isinstance(conc_loc, dict):
            raw_candidates.append(_extract_path_from_key(conc_loc.get("key")))
            raw_candidates.append(str(conc_loc.get("path") or "").strip())
            raw_candidates.append(str(conc_loc.get("file") or "").strip())

    raw_candidates.append(str(primary_loc.get("path") or "").strip())
    raw_candidates.append(str(primary_loc.get("file") or "").strip())

    chosen = next((cand for cand in raw_candidates if cand), "")
    if not chosen:
        return ""

    normalized = relativize_repo_path(chosen, repo_dir).replace("\\", "/")
    if normalized.startswith("./"):
        normalized = normalized[2:]

    # Jika zizmor mengembalikan nama file saja (mis. "ci.yml") saat memindai .github/workflows
    if "/" not in normalized and normalized.endswith((".yml", ".yaml")):
        if workflows_dir is not None and (workflows_dir / normalized).exists():
            return f".github/workflows/{normalized}"
        if repo_dir is None or (repo_dir / ".github" / "workflows" / normalized).exists():
            return f".github/workflows/{normalized}"
    return normalized


def _extract_zizmor_line(primary_loc: dict[str, Any]) -> int | None:
    for section_name in ("concrete", "symbolic"):
        section = primary_loc.get(section_name)
        if not isinstance(section, dict):
            continue
        loc_obj = section.get("location")
        if not isinstance(loc_obj, dict):
            continue
        start_point = loc_obj.get("start_point")
        if isinstance(start_point, dict):
            row = start_point.get("row")
            if isinstance(row, int) and row >= 0:
                return row + 1
        start_line = loc_obj.get("start_line")
        if isinstance(start_line, int) and start_line > 0:
            return start_line
    return None


def parse_zizmor_json(
    raw_output: str,
    *,
    repo_dir: Path | None = None,
    workflows_dir: Path | None = None,
) -> list[NormalizedFinding]:
    """Parse output JSON zizmor ke skema temuan tunggal."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty scanner output")
    payload = json.loads(stripped)
    if not isinstance(payload, list):
        raise ValueError("zizmor JSON output must be an array.")

    findings: list[NormalizedFinding] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            continue
        ident = str(item.get("ident") or f"zizmor-{index}")
        desc = str(item.get("desc") or "").strip()
        determinations = item.get("determinations") or {}
        severity = _map_severity(
            determinations.get("severity") if isinstance(determinations, dict) else None
        )
        confidence = (
            str(determinations.get("confidence") or "").strip()
            if isinstance(determinations, dict)
            else ""
        )
        reference_url = sanitize_reference_url(item.get("url"))
        raw_fixes = item.get("fixes")
        fix_count = len(raw_fixes) if isinstance(raw_fixes, list) else (1 if raw_fixes else 0)
        has_fix = fix_count > 0

        primary_loc = _select_primary_location(item.get("locations"))
        file_path = ""
        line_number: int | None = None
        evidence = ""
        feature = ""
        if primary_loc is not None:
            symbolic = primary_loc.get("symbolic") or {}
            concrete = primary_loc.get("concrete") or {}
            file_path = _extract_zizmor_file_path(
                primary_loc,
                repo_dir=repo_dir,
                workflows_dir=workflows_dir,
            )
            line_number = _extract_zizmor_line(primary_loc)
            if isinstance(symbolic, dict):
                evidence = str(symbolic.get("annotation") or "")
            if isinstance(concrete, dict):
                feature = _compact_feature(concrete.get("feature"))

        metadata: dict[str, Any] = {
            "ident": ident,
            "has_fix": has_fix,
            "fix_count": fix_count,
        }
        if confidence:
            metadata["confidence"] = confidence
        if reference_url:
            metadata["reference_url"] = reference_url
        if feature:
            metadata["feature"] = feature

        base_id = f"zizmor:{ident}:{file_path or 'unknown'}:{line_number or index}"
        finding_id = base_id
        suffix = 1
        while finding_id in seen_ids:
            suffix += 1
            finding_id = f"{base_id}:{suffix}"
        seen_ids.add(finding_id)

        title = f"{ident}: {desc}" if desc else ident
        # Jangan menduplikasi deskripsi jika sudah identik dengan bagian judul setelah ":"
        findings.append(
            NormalizedFinding(
                finding_id=finding_id,
                scanner="zizmor",
                severity=severity,
                category="ci-workflow-security",
                title=title,
                description="",
                file_path=file_path,
                line_number=line_number,
                evidence=evidence[:500],
                metadata=metadata,
            )
        )
    return findings


class ZizmorAdapter(ScannerAdapter):
    name = "zizmor"
    binary_name = "zizmor"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "Repositories with .github/workflows/*.yml"
    description = "GitHub Actions security audit for workflow vulnerabilities (offline)"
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
                reason="Binary 'zizmor' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        workflows_dir = ensure_within_base(
            safe_repo_dir / ".github" / "workflows", settings.clones_dir
        )
        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
        )

        args = [
            binary_path,
            "--offline",
            "--no-exit-codes",
            "--no-config",
            "--no-progress",
            "--color",
            "never",
            "--quiet",
            "--format",
            "json",
            "--",
            str(workflows_dir),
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
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"zizmor failed ({detail})",
                binary_path=binary_path,
                binary_version=version,
                duration_ms=cmd_result.duration_ms,
                truncated_output=cmd_result.truncated,
                started_at=started_at,
            )

        try:
            findings = parse_zizmor_json(
                cmd_result.stdout,
                repo_dir=safe_repo_dir,
                workflows_dir=workflows_dir,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=f"Failed to parse zizmor JSON output: {exc}",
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
            reason=f"{len(findings)} workflow findings detected."
            if findings
            else "No workflow security issues found.",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            started_at=started_at,
        )
