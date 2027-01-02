"""Adapter for Grype offline SBOM-backed vulnerability matching."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Any

from oss_assess.bootstrap import has_grype_offline_db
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
    relativize_repo_path,
    sanitize_error_tail,
    sanitize_reference_url,
)
from oss_assess.security import ensure_within_base, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

_ASSESSMENT_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_MISSING_DB_NOTE = (
    "Offline Grype database not found. Run 'python -m oss_assess.bootstrap' to download it."
)
_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "NEGLIGIBLE": Severity.INFO,
    "UNKNOWN": Severity.INFO,
}
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def _is_dot_git_path(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return ".git" in normalized.lstrip("/").split("/")


def _compact(text: str, limit: int = 300) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def _extract_grype_cvss(
    vuln: dict[str, Any], related: list[dict[str, Any]]
) -> tuple[float | None, str]:
    best_score: float | None = None
    best_v3_vector = ""
    fallback_vector = ""

    cvss_entries: list[dict[str, Any]] = []
    if isinstance(vuln.get("cvss"), list):
        cvss_entries.extend(c for c in vuln["cvss"] if isinstance(c, dict))
    for rel in related:
        if isinstance(rel.get("cvss"), list):
            cvss_entries.extend(c for c in rel["cvss"] if isinstance(c, dict))

    for entry in cvss_entries:
        vector = str(entry.get("vector") or "").strip()
        metrics = entry.get("metrics") if isinstance(entry.get("metrics"), dict) else {}
        base_raw = metrics.get("baseScore")
        if isinstance(base_raw, (int, float)):
            score = round(float(base_raw), 1)
            if best_score is None or score > best_score:
                best_score = score
        if vector.startswith(("CVSS:3.1/", "CVSS:3.0/")) and not best_v3_vector:
            best_v3_vector = vector
        elif vector and not fallback_vector:
            fallback_vector = vector

    return best_score, best_v3_vector or fallback_vector


def parse_grype_json(
    raw_output: str, *, repo_dir: Path | None = None, scoped: bool = False
) -> list[NormalizedFinding]:
    """Parse Grype JSON output with per-(vuln_id, pkg_name) deduplication."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty scanner output")
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("Grype JSON output must be an object.")

    if "matches" not in payload or payload["matches"] is None:
        raise ValueError("Missing required matches")
    matches = payload.get("matches")
    if not isinstance(matches, list):
        raise ValueError("Grype JSON 'matches' field must be an array.")

    merged: dict[tuple, dict[str, Any]] = {}

    for match in matches:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
        artifact = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
        related = [r for r in (match.get("relatedVulnerabilities") or []) if isinstance(r, dict)]

        vuln_id = str(vuln.get("id") or "GRYPE-UNKNOWN").strip()
        pkg_name = str(artifact.get("name") or "unknown").strip()
        pkg_version = str(artifact.get("version") or "").strip()
        ecosystem = str(artifact.get("type") or artifact.get("language") or "").strip()
        raw_sev = str(vuln.get("severity") or "Unknown").strip().upper()
        severity = _SEVERITY_MAP.get(raw_sev, Severity.INFO)

        cvss_score, cvss_vector = _extract_grype_cvss(vuln, related)
        aliases: set[str] = set()
        for rel in related:
            rel_id = str(rel.get("id") or "").strip()
            if rel_id and rel_id != vuln_id:
                aliases.add(rel_id)

        fix_obj = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        raw_fix_versions = fix_obj.get("versions")
        fixed_versions: set[str] = set()
        if isinstance(raw_fix_versions, list):
            for ver in raw_fix_versions:
                ver_str = str(ver or "").strip()
                if ver_str:
                    fixed_versions.add(ver_str)

        source_paths: set[str] = set()
        raw_locs = artifact.get("locations")
        if isinstance(raw_locs, list):
            for loc in raw_locs:
                if not isinstance(loc, dict):
                    continue
                raw_path = str(loc.get("path") or "").strip()
                if not raw_path:
                    continue
                rel_path = relativize_repo_path(raw_path, repo_dir).replace("\\", "/").lstrip("/")
                if rel_path and not _is_dot_git_path(rel_path):
                    source_paths.add(rel_path)

        description = _compact(str(vuln.get("description") or vuln_id), 300)
        reference_url = sanitize_reference_url(vuln.get("dataSource"))

        key = (
            (vuln_id, pkg_name, ecosystem, pkg_version, tuple(sorted(source_paths)))
            if scoped
            else (vuln_id, pkg_name)
        )
        bucket = merged.get(key)
        if bucket is None:
            merged[key] = {
                "vuln_id": vuln_id,
                "pkg_name": pkg_name,
                "ecosystem": ecosystem,
                "description": description,
                "severity": severity,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "fixed_versions": fixed_versions,
                "aliases": aliases,
                "affected_versions": {pkg_version} if pkg_version else set(),
                "source_paths": source_paths,
                "reference_url": reference_url,
            }
        else:
            if _SEVERITY_RANK[severity] > _SEVERITY_RANK[bucket["severity"]]:
                bucket["severity"] = severity
            if cvss_score is not None and (
                bucket["cvss_score"] is None or cvss_score > bucket["cvss_score"]
            ):
                bucket["cvss_score"] = cvss_score
            if cvss_vector and not bucket["cvss_vector"]:
                bucket["cvss_vector"] = cvss_vector
            bucket["fixed_versions"].update(fixed_versions)
            bucket["aliases"].update(aliases)
            if pkg_version:
                bucket["affected_versions"].add(pkg_version)
            bucket["source_paths"].update(source_paths)
            if reference_url and not bucket["reference_url"]:
                bucket["reference_url"] = reference_url

    findings: list[NormalizedFinding] = []
    for key, bucket in merged.items():
        suffix = "@" + hashlib.sha256(json.dumps(key).encode()).hexdigest()[:24] if scoped else ""
        vuln_id = bucket["vuln_id"]
        pkg_name = bucket["pkg_name"]
        ecosystem = bucket["ecosystem"]
        versions = sorted(bucket["affected_versions"])
        sources = sorted(bucket["source_paths"])
        aliases_list = sorted(bucket["aliases"])
        fixed_list = sorted(bucket["fixed_versions"])

        if len(versions) == 1:
            title = f"{vuln_id} in {pkg_name}@{versions[0]}"
            ver_evidence = f"{pkg_name}@{versions[0]}"
        elif len(versions) > 1:
            title = f"{vuln_id} in {pkg_name} ({len(versions)} versions)"
            preview = ", ".join(versions[:4])
            if len(versions) > 4:
                preview += f", +{len(versions) - 4}"
            ver_evidence = f"{pkg_name}@[{preview}]"
        else:
            title = f"{vuln_id} in {pkg_name}"
            ver_evidence = pkg_name

        evidence = _compact(f"{ecosystem} {ver_evidence}".strip(), 300)
        metadata: dict[str, Any] = {
            "vuln_id": vuln_id,
            "ecosystem": ecosystem,
            "package_name": pkg_name,
        }
        if bucket["reference_url"]:
            metadata["reference_url"] = bucket["reference_url"]
        if versions:
            metadata["affected_versions"] = versions
            metadata["package_version"] = versions[0] if len(versions) == 1 else ", ".join(versions)
        if sources:
            metadata["source_paths"] = sources
        if aliases_list:
            metadata["aliases"] = aliases_list
        if bucket["cvss_score"] is not None:
            metadata["cvss_score"] = bucket["cvss_score"]
        if bucket["cvss_vector"]:
            metadata["cvss_vector"] = bucket["cvss_vector"]
        if fixed_list:
            metadata["fixed_version"] = ", ".join(fixed_list[:3])

        findings.append(
            NormalizedFinding(
                finding_id=f"grype:{vuln_id}:{pkg_name}{suffix}",
                scanner="grype",
                severity=bucket["severity"],
                category="dependency-vulnerability",
                title=title,
                description=bucket["description"],
                file_path=sources[0] if sources else "",
                line_number=None,
                evidence=evidence,
                metadata=metadata,
            )
        )

    findings.sort(key=lambda f: (-_SEVERITY_RANK[f.severity], f.finding_id))
    return findings


class GrypeAdapter(ScannerAdapter):
    name = "grype"
    binary_name = "grype"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "All repositories (requires offline Grype DB)"
    description = "Offline SBOM-backed vulnerability matching against local Grype database"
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
                note=f"Binary '{self.binary_name}' is not installed in PATH or data_dir/bin.",
            )

        active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
        clean_env = sanitize_env(
            cache_dir=settings.cache_dir,
            include_github_token=False,
            extra={
                "GRYPE_DB_CACHE_DIR": str(settings.grype_db_dir),
                "GRYPE_DB_AUTO_UPDATE": "false",
                "GRYPE_DB_VALIDATE_AGE": "false",
                "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            },
        )
        version = active_runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )
        if not has_grype_offline_db(settings.grype_db_dir):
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
                note=_MISSING_DB_NOTE,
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
            note="Ready to run (offline Grype DB present).",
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
                reason="Binary 'grype' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        if not has_grype_offline_db(settings.grype_db_dir):
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason=_MISSING_DB_NOTE,
                binary_path=binary_path,
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        settings.ensure_dirs()
        clean_env = sanitize_env(
            cache_dir=settings.cache_dir,
            include_github_token=False,
            extra={
                "GRYPE_DB_CACHE_DIR": str(settings.grype_db_dir),
                "GRYPE_DB_AUTO_UPDATE": "false",
                "GRYPE_DB_VALIDATE_AGE": "false",
                "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            },
        )
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=self.version_args,
        )

        # Prefer SBOM generated by Syft in the same assessment; fallback to repo directory
        target_arg = f"dir:{safe_repo_dir}"
        scan_mode = "directory"
        if _ASSESSMENT_ID_RE.fullmatch(safe_repo_dir.name):
            candidate_sbom = ensure_within_base(
                settings.sboms_dir / f"{safe_repo_dir.name}.cdx.json",
                settings.sboms_dir,
            )
            if candidate_sbom.is_file():
                target_arg = f"sbom:{candidate_sbom}"
                scan_mode = "sbom"

        with tempfile.TemporaryDirectory(dir=settings.cache_dir, prefix="grype-out-") as tmp_dir:
            report_file = ensure_within_base(Path(tmp_dir) / "grype.json", settings.cache_dir)
            args = [
                binary_path,
                "-o",
                "json",
                "--file",
                str(report_file),
                "--quiet",
                "--",
                target_arg,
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
                    reason=f"Grype failed ({detail})",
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
                            f"Grype JSON report ({file_size} bytes) exceeded the "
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
                    reason="Grype output was truncated due to memory limits.",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=True,
                    started_at=started_at,
                )
            else:
                raw_json = cmd_result.stdout

            try:
                payload = json.loads(raw_json)
                findings = parse_grype_json(raw_json, repo_dir=safe_repo_dir, scoped=True)
                partial = bool(
                    cmd_result.returncode != 0
                    or payload.get("errors")
                    or any(
                        not isinstance(row, dict)
                        or not isinstance(row.get("artifact"), dict)
                        or not row["artifact"].get("name")
                        or not isinstance(row.get("vulnerability"), dict)
                        or not row["vulnerability"].get("id")
                        for row in payload["matches"]
                    )
                )
                if partial:
                    return self.make_result(
                        status=ScannerStatus.ERROR,
                        findings=findings,
                        reason="Incomplete Grype output",
                        details={"partial": True, "scan_mode": scan_mode},
                        started_at=started_at,
                        binary_version=version,
                    )
            except (json.JSONDecodeError, ValueError) as exc:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Failed to parse Grype JSON output: {exc}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

        status = ScannerStatus.FINDINGS if findings else ScannerStatus.PASS
        mode_note = "SBOM" if scan_mode == "sbom" else "directory fallback"
        return self.make_result(
            status=status,
            reason=f"{len(findings)} unique vulnerabilities found (offline {mode_note})."
            if findings
            else f"No vulnerabilities found (offline {mode_note}).",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            details={"scan_mode": scan_mode},
            started_at=started_at,
        )
