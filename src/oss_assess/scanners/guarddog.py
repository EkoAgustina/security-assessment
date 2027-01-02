"""Adapter for GuardDog offline supply-chain malware heuristics (npm, PyPI, Go)."""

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
    redact_clone_path,
    relativize_repo_path,
    sanitize_error_tail,
)
from oss_assess.scanners.integrity import incomplete
from oss_assess.security import ensure_within_base, redact_secrets, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

SUPPORTED_GUARDDOG_ECOSYSTEMS: tuple[str, ...] = ("npm", "pypi", "go")
_HIGH_RISK_RULE_KEYWORDS = (
    "exec",
    "code-execution",
    "cmd-overwrite",
    "exfiltrat",
    "obfuscat",
    "download",
    "shady-link",
    "silent-process",
    "dll-hijack",
    "steganography",
    "clipboard",
    "install-script",
    "base64",
    "backdoor",
)


def _is_dot_git_path(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return ".git" in normalized.lstrip("/").split("/")


def _detect_guarddog_ecosystems(profile: RepoProfile) -> list[str]:
    lowered = {eco.strip().lower() for eco in profile.detected_ecosystems if eco}
    return [eco for eco in SUPPORTED_GUARDDOG_ECOSYSTEMS if eco in lowered]


def _rule_severity(rule_name: str) -> Severity:
    lower = rule_name.lower()
    if lower.startswith("capability-"):
        return Severity.LOW
    if any(keyword in lower for keyword in _HIGH_RISK_RULE_KEYWORDS):
        return Severity.HIGH
    return Severity.MEDIUM


def _clean_text(text: str, repo_dir: Path | None, limit: int = 280) -> str:
    cleaned = redact_clone_path(text or "", repo_dir)
    cleaned = redact_secrets(cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def parse_guarddog_json(
    raw_output: str,
    *,
    ecosystem: str,
    repo_dir: Path | None = None,
) -> list[NormalizedFinding]:
    """Parse GuardDog `--output-format=json` results for a single ecosystem."""
    stripped = raw_output.strip()
    if not stripped:
        raise ValueError("Empty scanner output")
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("GuardDog JSON output must be an object.")

    if "results" not in payload or payload["results"] is None:
        raise ValueError("Missing required results")
    results = payload.get("results")
    if not isinstance(results, dict):
        raise ValueError("GuardDog JSON 'results' field must be an object.")

    findings: list[NormalizedFinding] = []
    seen_ids: dict[str, int] = {}

    for rule_name in sorted(results):
        matches = results[rule_name]
        if not matches:
            continue
        if isinstance(matches, str):
            match_list: list[Any] = [{"message": matches}]
        elif isinstance(matches, list):
            match_list = matches
        else:
            continue

        severity = _rule_severity(rule_name)
        for item in match_list:
            if isinstance(item, dict):
                raw_loc = str(item.get("location") or item.get("file") or "")
                raw_line = item.get("line")
                line_number = raw_line if isinstance(raw_line, int) and raw_line > 0 else None
                if ":" in raw_loc:
                    loc_head, loc_tail = raw_loc.rsplit(":", 1)
                    if loc_head and loc_tail.isdigit() and int(loc_tail) > 0:
                        raw_loc = loc_head
                        if line_number is None:
                            line_number = int(loc_tail)
                file_path = relativize_repo_path(raw_loc, repo_dir)
                if file_path and _is_dot_git_path(file_path):
                    continue
                message = _clean_text(
                    str(item.get("message") or item.get("code") or ""), repo_dir, limit=280
                )
                code_snippet = _clean_text(str(item.get("code") or ""), repo_dir, limit=200)
            else:
                file_path = ""
                line_number = None
                message = _clean_text(str(item), repo_dir, limit=280)
                code_snippet = ""

            base_id = f"guarddog:{ecosystem}:{rule_name}:{file_path}:{line_number or 0}"
            occ = seen_ids.get(base_id, 0) + 1
            seen_ids[base_id] = occ
            finding_id = base_id if occ == 1 else f"{base_id}#{occ}"

            evidence_parts = [f"ecosystem={ecosystem}", f"rule={rule_name}"]
            if code_snippet:
                evidence_parts.append(code_snippet)
            evidence = " | ".join(evidence_parts)

            metadata: dict[str, Any] = {
                "rule_id": rule_name,
                "ecosystem": ecosystem,
            }
            if code_snippet:
                metadata["feature"] = code_snippet

            findings.append(
                NormalizedFinding(
                    finding_id=finding_id,
                    scanner="guarddog",
                    severity=severity,
                    category="supply-chain-heuristic",
                    title=f"Supply-chain heuristic ({ecosystem}/{rule_name})",
                    description=message or f"GuardDog flagged heuristic '{rule_name}'.",
                    file_path=file_path,
                    line_number=line_number,
                    evidence=evidence,
                    metadata=metadata,
                )
            )
    return findings


class GuardDogAdapter(ScannerAdapter):
    name = "guarddog"
    binary_name = "guarddog"
    phase = ExecutionPhase.SCAN
    ecosystem_requirement = "npm, PyPI, or Go repositories (optional, offline local scan)"
    description = "Offline supply-chain malware heuristics for npm, PyPI, and Go source trees"
    requires_github_token = False
    version_args = ("--version",)

    def skip_reason(self, profile: RepoProfile, settings: AppSettings) -> str | None:
        if not _detect_guarddog_ecosystems(profile):
            return "No npm, PyPI, or Go ecosystem detected in repository."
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
        ecosystems = _detect_guarddog_ecosystems(profile)
        if not ecosystems:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="No npm, PyPI, or Go ecosystem detected in repository.",
                started_at=started_at,
            )

        binary_path = resolve_binary(self.binary_name)
        if not binary_path:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Binary 'guarddog' is not installed in PATH or data_dir/bin.",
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

        all_findings: list[NormalizedFinding] = []
        total_duration_ms = 0
        any_truncated = False

        roots = profile.observations.get("package_roots", {})
        jobs = []
        unknown = [eco for eco in ecosystems if not roots.get(eco)]
        for eco in ecosystems:
            selected = []
            for name in sorted(roots.get(eco, ["."]), key=lambda s: (len(Path(s).parts), s)):
                package = ensure_within_base(safe_repo_dir / name, safe_repo_dir, allow_equal=True)
                if not any(package.is_relative_to(prev) for prev in selected):
                    selected.append(package)
                    jobs.append((eco, package))
                    if len(jobs) > 64:
                        break
        for eco, package in jobs[:64]:
            args = [
                binary_path,
                eco,
                "scan",
                "--output-format=json",
                "--",
                str(package),
            ]
            cmd_result = runner.run(
                args,
                env=clean_env,
                timeout=settings.scanner_timeout_seconds,
                cwd=package,
            )
            total_duration_ms += cmd_result.duration_ms
            any_truncated = any_truncated or cmd_result.truncated

            failure = self.handle_common_failure(
                cmd_result,
                binary_path=binary_path,
                binary_version=version,
                started_at=started_at,
            )
            if failure is not None:
                failure.findings = all_findings
                failure.details["partial"] = True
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
                    findings=all_findings,
                    details={"partial": True},
                    reason=f"GuardDog ({eco}) failed ({detail})",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=total_duration_ms,
                    truncated_output=any_truncated,
                    started_at=started_at,
                )

            if cmd_result.truncated:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    findings=all_findings,
                    details={"partial": True},
                    reason=f"GuardDog ({eco}) output was truncated due to memory limits.",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=total_duration_ms,
                    truncated_output=True,
                    started_at=started_at,
                )

            try:
                eco_findings = parse_guarddog_json(
                    cmd_result.stdout,
                    ecosystem=eco,
                    repo_dir=package,
                )
            except (json.JSONDecodeError, ValueError) as exc:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    findings=all_findings,
                    details={"partial": True},
                    reason=f"Failed to parse GuardDog ({eco}) JSON output: {exc}",
                    binary_path=binary_path,
                    binary_version=version,
                    duration_ms=total_duration_ms,
                    truncated_output=any_truncated,
                    started_at=started_at,
                )
            if cmd_result.returncode == 1 and not eco_findings:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    findings=all_findings,
                    reason="Nonzero GuardDog status without recognized evidence",
                    details={"partial": True},
                    started_at=started_at,
                    binary_version=version,
                )
            prefix = package.relative_to(safe_repo_dir).as_posix()
            for f in eco_findings:
                f.metadata["package_root"] = prefix
                if prefix != ".":
                    f.file_path = prefix + "/" + f.file_path
                    f.finding_id += f"@{prefix}"
            all_findings.extend(eco_findings)
            if cmd_result.returncode not in (0, 1) or incomplete(
                self.name, json.loads(cmd_result.stdout)
            ):
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason="Incomplete package scan",
                    findings=all_findings,
                    details={"partial": True},
                    started_at=started_at,
                    binary_version=version,
                    duration_ms=total_duration_ms,
                )

        status = ScannerStatus.FINDINGS if all_findings else ScannerStatus.PASS
        eco_list = ", ".join(ecosystems)
        return self.make_result(
            status=status,
            reason=f"{len(all_findings)} supply-chain heuristic(s) flagged across {eco_list}."
            if all_findings
            else f"No supply-chain heuristics flagged across {eco_list}.",
            binary_path=binary_path,
            binary_version=version,
            findings=all_findings,
            duration_ms=total_duration_ms,
            truncated_output=any_truncated,
            details={
                "ecosystems_scanned": ecosystems,
                "scopes": [(eco, q.relative_to(safe_repo_dir).as_posix()) for eco, q in jobs[:64]],
                "unresolved_ecosystems": unknown,
                "partial": len(jobs) > 64 or not jobs or bool(unknown),
            },
            started_at=started_at,
        )
