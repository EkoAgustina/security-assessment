"""Adapter OSV-Scanner (wajib mode `scan source --offline` pada fase SCAN).

Output JSON ditulis ke file sementara di dalam cache_dir terkontrol via `--output-file`
agar output besar tidak terpotong batas stdout/stderr SafeSubprocessRunner. Pembaruan
database offline dipindahkan ke modul CLI terpisah `oss_assess.osv_db`.
"""

from __future__ import annotations

import hashlib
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
    ScannerRunResult,
    ScannerStatus,
    Severity,
    utc_now_iso,
)
from oss_assess.osv_db import download_offline_databases  # noqa: F401
from oss_assess.scanners.base import (
    ScannerAdapter,
    relativize_repo_path,
    sanitize_error_tail,
    sanitize_reference_url,
)
from oss_assess.security import ensure_within_base, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def _osv_db_is_empty(osv_db_dir: Path) -> bool:
    if not osv_db_dir.exists():
        return True
    try:
        for entry in osv_db_dir.rglob("*"):
            if entry.is_file() and not entry.name.startswith("."):
                return False
    except OSError:
        return True
    return True


def _extract_cvss(vuln: dict[str, Any]) -> tuple[float | None, str]:
    severities = vuln.get("severity")
    if not isinstance(severities, list):
        return None, ""
    best_score: float | None = None
    best_vector = ""
    for entry in severities:
        if not isinstance(entry, dict):
            continue
        score_raw = entry.get("score")
        if isinstance(score_raw, (int, float)):
            num = float(score_raw)
            if best_score is None or num > best_score:
                best_score = round(num, 1)
        elif isinstance(score_raw, str):
            stripped = score_raw.strip()
            if stripped.startswith("CVSS:") and not best_vector:
                best_vector = stripped
            else:
                try:
                    num = float(stripped)
                    if best_score is None or num > best_score:
                        best_score = round(num, 1)
                except ValueError:
                    if not best_vector and stripped:
                        best_vector = stripped
    return best_score, best_vector


def _extract_fixed_version(vuln: dict[str, Any], pkg_name: str) -> str:
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return ""
    fallback = ""
    for aff in affected:
        if not isinstance(aff, dict):
            continue
        aff_pkg = aff.get("package") or {}
        is_same_pkg = str(aff_pkg.get("name") or "") == pkg_name
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for evt in rng.get("events") or []:
                if isinstance(evt, dict) and evt.get("fixed"):
                    fixed_val = str(evt["fixed"]).strip()
                    if is_same_pkg:
                        return fixed_val
                    if not fallback:
                        fallback = fixed_val
    return fallback


def _normalize_severity(
    vuln: dict[str, Any],
    *,
    group_max_severity: str | None = None,
    cvss_score: float | None = None,
) -> Severity:
    db_specific = vuln.get("database_specific") or {}
    candidates = (
        str(db_specific.get("severity") or "").upper(),
        str(group_max_severity or "").upper(),
    )
    for raw_sev in candidates:
        if raw_sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            return Severity(raw_sev)
        if raw_sev == "MODERATE":
            return Severity.MEDIUM
    if cvss_score is not None:
        if cvss_score >= 9.0:
            return Severity.CRITICAL
        if cvss_score >= 7.0:
            return Severity.HIGH
        if cvss_score >= 4.0:
            return Severity.MEDIUM
        if cvss_score > 0.0:
            return Severity.LOW
    return Severity.MEDIUM


def _compact_text(text: str, limit: int = 300) -> str:
    compact = " ".join(text.split())
    if len(compact) > limit:
        return compact[: limit - 3] + "..."
    return compact


def parse_osv_json(
    raw_output: str, *, repo_dir: Path | None = None, scoped: bool = False
) -> list[NormalizedFinding]:
    """Parse output JSON OSV-Scanner dengan dedup groups dan multi-versi `(vuln_id, pkg_name)`."""
    payload = json.loads(raw_output)
    if not isinstance(payload, dict):
        raise ValueError("OSV-Scanner JSON output must be an object.")

    # Dedup & gabungkan entri dengan (vuln_id, pkg_name) yang sama
    merged: dict[tuple, dict[str, Any]] = {}

    if not isinstance(payload.get("results"), list):
        raise ValueError("Missing OSV results array.")
    for result in payload.get("results") or []:
        if not isinstance(result, dict):
            continue
        source = result.get("source") or {}
        source_path = relativize_repo_path(str(source.get("path") or ""), repo_dir)
        for package_entry in result.get("packages") or []:
            if not isinstance(package_entry, dict):
                continue
            pkg = package_entry.get("package") or {}
            pkg_name = str(pkg.get("name") or "unknown")
            pkg_version = str(pkg.get("version") or "")
            ecosystem = str(pkg.get("ecosystem") or "")
            vulns = [v for v in (package_entry.get("vulnerabilities") or []) if isinstance(v, dict)]
            vuln_by_id = {str(v.get("id") or ""): v for v in vulns if v.get("id")}
            groups = package_entry.get("groups")

            entries_to_process: list[tuple[dict[str, Any], list[str], list[str], str | None]] = []
            if isinstance(groups, list) and groups:
                for grp in groups:
                    if not isinstance(grp, dict):
                        continue
                    grp_ids = [str(i) for i in (grp.get("ids") or []) if i]
                    grp_aliases = [str(a) for a in (grp.get("aliases") or []) if a]
                    primary_vuln = next(
                        (vuln_by_id[gid] for gid in grp_ids if gid in vuln_by_id),
                        None,
                    )
                    if primary_vuln is None:
                        continue
                    extra_aliases = sorted(set(grp_aliases) | set(grp_ids))
                    entries_to_process.append(
                        (primary_vuln, extra_aliases, grp_ids, grp.get("max_severity"))
                    )
            covered = {gid for _, _, ids, _ in entries_to_process for gid in ids}
            for vuln in vulns:
                if str(vuln.get("id")) not in covered:
                    entries_to_process.append((vuln, [], [], None))

            for vuln, extra_aliases, grp_ids, group_max_sev in entries_to_process:
                vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
                cvss_score, cvss_vector = _extract_cvss(vuln)
                severity = _normalize_severity(
                    vuln, group_max_severity=group_max_sev, cvss_score=cvss_score
                )
                fixed_version = _extract_fixed_version(vuln, pkg_name)
                raw_aliases = vuln.get("aliases") or []
                aliases: set[str] = set()
                if isinstance(raw_aliases, list):
                    aliases.update(str(a) for a in raw_aliases if a and a != vuln_id)
                aliases.update(a for a in extra_aliases if a and a != vuln_id)
                summary = _compact_text(
                    str(vuln.get("summary") or vuln.get("details") or vuln_id), 300
                )

                key = (
                    (vuln_id, pkg_name, ecosystem, pkg_version, (source_path,))
                    if scoped
                    else (vuln_id, pkg_name)
                )
                bucket = merged.get(key)
                if bucket is None:
                    merged[key] = {
                        "vuln_id": vuln_id,
                        "pkg_name": pkg_name,
                        "ecosystem": ecosystem,
                        "summary": summary,
                        "severity": severity,
                        "cvss_score": cvss_score,
                        "cvss_vector": cvss_vector,
                        "fixed_versions": {fixed_version} if fixed_version else set(),
                        "aliases": aliases,
                        "group_ids": set(grp_ids),
                        "affected_versions": {pkg_version} if pkg_version else set(),
                        "source_paths": {source_path} if source_path else set(),
                    }
                else:
                    if SEVERITY_RANK[severity] > SEVERITY_RANK[bucket["severity"]]:
                        bucket["severity"] = severity
                    if cvss_score is not None and (
                        bucket["cvss_score"] is None or cvss_score > bucket["cvss_score"]
                    ):
                        bucket["cvss_score"] = cvss_score
                    if cvss_vector and not bucket["cvss_vector"]:
                        bucket["cvss_vector"] = cvss_vector
                    if fixed_version:
                        bucket["fixed_versions"].add(fixed_version)
                    bucket["aliases"].update(aliases)
                    bucket["group_ids"].update(grp_ids)
                    if pkg_version:
                        bucket["affected_versions"].add(pkg_version)
                    if source_path:
                        bucket["source_paths"].add(source_path)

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
        group_ids_list = sorted(bucket["group_ids"])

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

        evidence = _compact_text(f"{ecosystem} {ver_evidence}".strip(), 300)
        reference_url = sanitize_reference_url(f"https://osv.dev/vulnerability/{vuln_id}")
        metadata: dict[str, Any] = {
            "vuln_id": vuln_id,
            "ecosystem": ecosystem,
            "package_name": pkg_name,
            "reference_url": reference_url,
        }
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
        if group_ids_list:
            metadata["group_ids"] = group_ids_list

        findings.append(
            NormalizedFinding(
                finding_id=f"osv:{vuln_id}:{pkg_name}{suffix}",
                scanner="osv-scanner",
                severity=bucket["severity"],
                category="dependency-vulnerability",
                title=title,
                description=bucket["summary"],
                file_path=sources[0] if sources else "",
                line_number=None,
                evidence=evidence,
                metadata=metadata,
            )
        )

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.finding_id))
    return findings


class OsvScannerAdapter(ScannerAdapter):
    name = "osv-scanner"
    binary_name = "osv-scanner"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "Dependency lockfiles/manifests (--offline mode)"
    description = "Known CVE and advisory scanning on dependency lockfiles (offline)"
    requires_github_token = False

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
                reason="Binary 'osv-scanner' is not installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        safe_repo_dir = ensure_within_base(repo_dir, settings.clones_dir)
        settings.cache_dir.mkdir(parents=True, exist_ok=True)
        clean_env = sanitize_env(
            cache_dir=settings.cache_dir,
            osv_db_dir=settings.osv_db_dir,
            include_github_token=False,
        )
        version = runner.get_version(
            binary_path,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
        )

        db_hint = ""
        if _osv_db_is_empty(settings.osv_db_dir):
            db_hint = (
                " Offline OSV database is empty; run manual fetch: "
                ".venv/bin/python -m oss_assess.osv_db"
            )

        with tempfile.TemporaryDirectory(dir=settings.cache_dir) as tmp_out:
            output_file = Path(tmp_out) / "osv-report.json"
            # Wajib scan source + --offline ketat; tanpa --call-analysis dan tanpa --all-packages
            args = [
                binary_path,
                "scan",
                "source",
                "--offline",
                "--format=json",
                "--recursive",
                "--verbosity=error",
                "--output-file",
                str(output_file),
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

            if cmd_result.truncated:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=(
                        "OSV-Scanner stdout/stderr output was truncated because it exceeded "
                        f"the {settings.max_output_bytes}-byte limit."
                    ),
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=True,
                    started_at=started_at,
                )

            if cmd_result.returncode == 128 and "no package sources" in cmd_result.stderr.lower():
                return self.make_result(
                    status=ScannerStatus.SKIPPED,
                    reason="No package sources or lockfiles recognized by OSV-Scanner.",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    started_at=started_at,
                )

            if (
                cmd_result.returncode not in (0, 1)
                and not output_file.is_file()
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
                    reason=f"OSV-Scanner failed ({detail}).{db_hint}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

            raw_json = ""
            if output_file.exists():
                report_size = output_file.stat().st_size
                if report_size > settings.max_report_bytes:
                    return self.make_result(
                        status=ScannerStatus.ERROR,
                        reason=(
                            f"OSV-Scanner JSON report ({report_size} bytes) exceeded the "
                            f"{settings.max_report_bytes}-byte limit."
                        ),
                        binary_path=binary_path,
                        binary_version=version,
                        duration_ms=cmd_result.duration_ms,
                        truncated_output=True,
                        started_at=started_at,
                    )
                raw_json = output_file.read_text(encoding="utf-8", errors="replace")
            else:
                raw_json = cmd_result.stdout

            if not raw_json.strip():
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"OSV-Scanner did not produce JSON output.{db_hint}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    started_at=started_at,
                )

            try:
                findings = parse_osv_json(raw_json, repo_dir=safe_repo_dir, scoped=True)
                if not findings and (cmd_result.returncode or json.loads(raw_json).get("errors")):
                    raise ValueError("Inconsistent result or incomplete offline scan")
            except (json.JSONDecodeError, ValueError) as exc:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=f"Failed to parse OSV-Scanner JSON output: {exc}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=cmd_result.duration_ms,
                    truncated_output=cmd_result.truncated,
                    started_at=started_at,
                )

        payload = json.loads(raw_json)
        if (
            cmd_result.returncode not in (0, 1)
            or payload.get("errors")
            or any(
                not isinstance(r, dict)
                or not isinstance(r.get("packages"), list)
                or any(
                    not isinstance(p, dict)
                    or not isinstance(p.get("package"), dict)
                    or not p["package"].get("name")
                    or any(
                        not isinstance(v, dict) or not v.get("id")
                        for v in p.get("vulnerabilities") or []
                    )
                    for p in r["packages"]
                )
                for r in payload["results"]
            )
        ):
            return self.make_result(
                status=ScannerStatus.ERROR,
                findings=findings,
                reason="OSV reported partial output",
                details={"partial": True},
                started_at=started_at,
            )
        status = ScannerStatus.FINDINGS if findings else ScannerStatus.PASS
        return self.make_result(
            status=status,
            reason=f"{len(findings)} unique vulnerabilities found (--offline mode)."
            if findings
            else "No vulnerabilities found (--offline mode).",
            binary_path=binary_path,
            binary_version=version,
            findings=findings,
            duration_ms=cmd_result.duration_ms,
            truncated_output=cmd_result.truncated,
            started_at=started_at,
        )
