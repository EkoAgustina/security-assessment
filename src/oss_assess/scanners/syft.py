"""Adapter for Syft offline CycloneDX SBOM generation."""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from oss_assess.config import AppSettings
from oss_assess.models import (
    ExecutionPhase,
    ParsedRepo,
    RepoProfile,
    ScannerRunResult,
    ScannerStatus,
    utc_now_iso,
)
from oss_assess.scanners.base import ScannerAdapter, sanitize_error_tail
from oss_assess.security import ensure_within_base, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

_ASSESSMENT_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_PURL_ECOSYSTEM_LABELS: dict[str, str] = {
    "npm": "npm",
    "pypi": "PyPI",
    "cargo": "crates.io",
    "golang": "Go",
    "gem": "RubyGems",
    "maven": "Maven",
    "composer": "Packagist",
    "nuget": "NuGet",
    "github": "GitHub Actions",
}


def _extract_ecosystem_from_component(component: dict[str, Any]) -> str:
    purl = str(component.get("purl") or "").strip()
    if purl.startswith("pkg:"):
        rest = purl[4:]
        raw_type = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().lower()
        if raw_type:
            return _PURL_ECOSYSTEM_LABELS.get(raw_type, raw_type)
    comp_type = str(component.get("type") or "").strip().lower()
    return comp_type or "unknown"


def _extract_licenses_from_component(component: dict[str, Any]) -> list[str]:
    raw_licenses = component.get("licenses")
    if not isinstance(raw_licenses, list) or not raw_licenses:
        return ["Unknown"]
    found: list[str] = []
    for entry in raw_licenses:
        if not isinstance(entry, dict):
            continue
        expr = str(entry.get("expression") or "").strip()
        if expr:
            found.append(expr)
            continue
        lic = entry.get("license")
        if isinstance(lic, dict):
            lic_id = str(lic.get("id") or lic.get("name") or "").strip()
            if lic_id:
                found.append(lic_id)
    return found or ["Unknown"]


def parse_syft_cyclonedx_json(raw_output: str) -> dict[str, Any]:
    """Validate CycloneDX JSON output from Syft and summarize components & licenses."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Syft CycloneDX JSON output is empty.")
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("Syft CycloneDX JSON output must be an object.")

    bom_format = str(payload.get("bomFormat") or "").strip()
    components = payload.get("components")
    if bom_format != "CycloneDX" or not isinstance(components, list):
        raise ValueError("Input JSON is not a valid CycloneDX SBOM.")

    if not all(isinstance(c, dict) and c.get("name") for c in components):
        raise ValueError("Malformed CycloneDX component.")
    comp_list = components
    eco_counter: Counter[str] = Counter()
    lic_counter: Counter[str] = Counter()
    for comp in comp_list:
        eco_counter[_extract_ecosystem_from_component(comp)] += 1
        for lic in _extract_licenses_from_component(comp):
            lic_counter[lic] += 1

    ecosystem_counts = dict(sorted(eco_counter.items(), key=lambda kv: (-kv[1], kv[0])))
    license_counts = dict(sorted(lic_counter.items(), key=lambda kv: (-kv[1], kv[0]))[:15])
    return {
        "bom_format": bom_format or "CycloneDX",
        "spec_version": str(payload.get("specVersion") or "").strip(),
        "component_count": len(comp_list),
        "ecosystem_counts": ecosystem_counts,
        "license_counts": license_counts,
    }


def _persist_sbom_atomically(raw_json: str, dest_path: Path) -> None:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dest_path.parent, prefix=".sbom.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(raw_json)
        os.replace(tmp_path, dest_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


class SyftAdapter(ScannerAdapter):
    name = "syft"
    binary_name = "syft"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "All repositories (offline SBOM generation)"
    description = "Generates CycloneDX SBOM and summarizes third-party components and licenses"
    requires_github_token = False
    version_args = ("--version",)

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
                reason="Binary 'syft' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        settings.ensure_dirs()
        clean_env = sanitize_env(
            cache_dir=settings.cache_dir,
            include_github_token=False,
            extra={"SYFT_CHECK_FOR_APP_UPDATE": "false"},
        )
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )

        with tempfile.TemporaryDirectory(dir=settings.cache_dir, prefix="syft-out-") as tmp_dir:
            sbom_tmp = ensure_within_base(Path(tmp_dir) / "sbom.cdx.json", settings.cache_dir)
            args = [
                binary_path,
                "scan",
                "-o",
                f"cyclonedx-json={sbom_tmp}",
                "--exclude",
                "**/.git/**",
                "--quiet",
                "--",
                f"dir:{safe_repo_dir}",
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

            if cmd_result.returncode != 0:
                detail = sanitize_error_tail(
                    cmd_result.stderr,
                    cmd_result.stdout,
                    clone_dir=safe_repo_dir,
                    returncode=cmd_result.returncode,
                )
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Syft failed ({detail})",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

            raw_json = ""
            if sbom_tmp.is_file():
                file_size = sbom_tmp.stat().st_size
                if file_size > settings.max_report_bytes:
                    return self.make_result(
                        status=ScannerStatus.ERROR,
                        reason=(
                            f"Syft CycloneDX SBOM ({file_size} bytes) exceeded the "
                            f"{settings.max_report_bytes}-byte limit."
                        ),
                        binary_path=binary_path,
                        binary_version=version,
                        duration_ms=cmd_result.duration_ms,
                        truncated_output=True,
                        started_at=started_at,
                    )
                raw_json = sbom_tmp.read_text(encoding="utf-8", errors="replace")
            elif cmd_result.truncated:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason="Syft output was truncated due to memory limits.",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=True,
                    started_at=started_at,
                )
            else:
                raw_json = cmd_result.stdout

            try:
                summary = parse_syft_cyclonedx_json(raw_json)
            except (json.JSONDecodeError, ValueError) as exc:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Failed to parse Syft CycloneDX JSON output: {exc}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

            sbom_available = False
            sbom_filename = ""
            if _ASSESSMENT_ID_RE.fullmatch(safe_repo_dir.name):
                sbom_filename = f"{safe_repo_dir.name}.cdx.json"
                dest_sbom = ensure_within_base(
                    settings.sboms_dir / sbom_filename, settings.sboms_dir
                )
                _persist_sbom_atomically(raw_json, dest_sbom)
                sbom_available = True

        details = {
            **summary,
            "sbom_available": sbom_available,
            "sbom_filename": sbom_filename,
        }
        return self.make_result(
            status=ScannerStatus.PASS,
            reason=f"Generated CycloneDX SBOM with {summary['component_count']} components.",
            binary_path=binary_path,
            binary_version=version,
            findings=[],
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            details=details,
            started_at=started_at,
        )
