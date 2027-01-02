"""Adapter for GitHub Artifact Attestations (gh) & Cosign release provenance verification."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

from oss_assess.bootstrap import BootstrapError, download_file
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
from oss_assess.scanners.base import ScannerAdapter
from oss_assess.security import ensure_within_base, redact_secrets, sanitize_env
from oss_assess.subprocess_runner import SafeSubprocessRunner, resolve_binary

MAX_PROVENANCE_ASSET_BYTES = 25 * 1024 * 1024
_NON_ARTIFACT_SUFFIXES = (
    ".sig",
    ".pem",
    ".crt",
    ".cert",
    ".bundle",
    ".asc",
    ".minisig",
    ".jsonl",
    ".sha256",
    ".sha512",
    ".sha256sum",
    ".sbom",
)
_CHECKSUM_NAMES = frozenset({"checksums.txt", "sha256sums", "sha256sums.txt", "shasums"})


def _is_non_artifact_name(name: str) -> bool:
    lower = name.strip().lower()
    if (
        not re.fullmatch(r"[a-z0-9_+][a-z0-9_.+ -]*", lower)
        or lower in _CHECKSUM_NAMES
        or lower.startswith(
            (
                "license",
                "readme",
                "notes",
                "changelog",
                "release-notes",
                "sha256",
                "sha512",
                "checksums",
                "sbom",
            )
        )
        or lower.endswith(
            (
                ".txt",
                ".md",
                ".json",
                ".yml",
                ".yaml",
                ".xml",
                ".html",
                ".asc",
                ".sha512",
                ".sigstore",
                ".spdx",
                ".csv",
                ".pdf",
                ".log",
                ".rst",
            )
        )
    ):
        return True
    if "checksum" in lower and lower.endswith(".txt"):
        return True
    return lower.endswith(_NON_ARTIFACT_SUFFIXES)


def matches_distribution(name: str, repo: ParsedRepo) -> bool:
    """Only accept explicit platform/arch claims evidenced by complete filename tokens."""
    tokens = set(re.split(r"[^a-z0-9]+", name.lower().replace("x86_64", "amd64")))
    for choice, variants in (
        (
            repo.target_platform,
            {
                "linux": {"linux"},
                "windows": {"win", "win32", "win64", "windows"},
                "macos": {"darwin", "macos", "osx"},
            },
        ),
        (
            repo.target_arch,
            {
                "amd64": {"amd64", "x64"},
                "arm64": {"arm64", "aarch64"},
                "386": {"386", "i386", "x86"},
            },
        ),
    ):
        if choice and {k for k, v in variants.items() if tokens & v} != {choice}:
            return False
    return not repo.target_format or name.lower().endswith("." + repo.target_format)


def _select_release_assets(
    assets: list[dict[str, Any]],
    target: str = "",
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]], bool]:
    """Pick 1 primary verifiable asset <= 25 MB and matching .bundle / .sig+.pem companions.

    Returns (primary_asset, companions_dict, had_oversized_only).
    """
    candidates = [
        a
        for a in assets
        if isinstance(a, dict)
        and isinstance(a.get("name"), str)
        and isinstance(a.get("browser_download_url"), str)
        and not _is_non_artifact_name(a["name"])
        and (not target or target == a["name"])
    ]
    if not candidates:
        return None, {}, False

    by_name = {
        str(a.get("name")): a
        for a in assets
        if isinstance(a, dict)
        and isinstance(a.get("name"), str)
        and isinstance(a.get("browser_download_url"), str)
    }

    if len(candidates) != 1:
        return None, {}, False
    chosen = candidates[0]
    size = chosen.get("size")
    if not isinstance(size, int) or size <= 0:
        return None, {}, False
    if size > MAX_PROVENANCE_ASSET_BYTES:
        return None, {}, True
    chosen_name = str(chosen["name"])
    companions: dict[str, dict[str, Any]] = {}
    if f"{chosen_name}.bundle" in by_name:
        companions["bundle"] = by_name[f"{chosen_name}.bundle"]
    elif f"{chosen_name}.sig" in by_name:
        cert_asset = by_name.get(f"{chosen_name}.pem") or by_name.get(f"{chosen_name}.crt")
        if cert_asset is not None:
            companions["sig"] = by_name[f"{chosen_name}.sig"]
            companions["cert"] = cert_asset

    return chosen, companions, False


def _default_fetch_latest_release(
    repo: ParsedRepo, settings: AppSettings
) -> tuple[dict[str, Any] | None, str | None]:
    """Fetch the requested tag, falling back to latest only when no ref was supplied."""
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.repo}/releases/" + (
        "tags/" + quote(repo.ref, safe="") if repo.ref else "latest"
    )
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "oss-security-assessment/0.2.0",
    }
    extra_secrets: tuple[str, ...] = ()
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
        extra_secrets = (settings.github_token,)

    req = urllib.request.Request(api_url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=settings.api_timeout_seconds) as resp:
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return None, "GitHub release API returned an unexpected payload."
            return payload, None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, None
        return None, redact_secrets(f"GitHub releases API HTTP {exc.code}", extra_secrets)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return None, redact_secrets(f"Failed to query GitHub releases API: {exc}", extra_secrets)


def parse_attestation_result(
    raw_output: str, *, returncode: int | None
) -> tuple[bool, dict[str, Any]]:
    """Parse `gh attestation verify --format json` result into (verified, details)."""
    if returncode != 0:
        return False, {}
    stripped = (raw_output or "").strip()
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return False, {}
    rows = payload if isinstance(payload, list) else [payload]
    valid = bool(rows) and all(
        isinstance(row, dict) and isinstance(row.get("verificationResult"), dict) for row in rows
    )
    return valid, {"attestation_count": len(rows) if valid else 0}


class ProvenanceAdapter(ScannerAdapter):
    name = "provenance"
    binary_name = "gh"
    phase = ExecutionPhase.FETCH
    ecosystem_requirement = (
        "Repositories with public GitHub Releases (optional 'gh' or 'cosign' binary)"
    )
    description = "Verifies GitHub Artifact Attestations and Cosign signatures on latest release"
    requires_github_token = False
    version_args = ("--version",)

    def __init__(
        self,
        *,
        release_fetcher: Callable[
            [ParsedRepo, AppSettings], tuple[dict[str, Any] | None, str | None]
        ] = _default_fetch_latest_release,
        asset_downloader: Callable[..., str] = download_file,
    ) -> None:
        self._release_fetcher = release_fetcher
        self._asset_downloader = asset_downloader

    def check_availability(
        self,
        settings: AppSettings,
        runner: SafeSubprocessRunner | None = None,
    ) -> ScannerAvailability:
        gh_bin = resolve_binary("gh")
        cosign_bin = resolve_binary("cosign")
        if not gh_bin and not cosign_bin:
            return ScannerAvailability(
                name=self.name,
                binary_name="gh / cosign",
                phase=self.phase,
                ecosystem_requirement=self.ecosystem_requirement,
                description=self.description,
                requires_github_token=False,
                available=False,
                ready=False,
                note="Neither 'gh' nor 'cosign' binary is installed in PATH or data_dir/bin.",
            )

        active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
        clean_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        primary_bin = gh_bin or cosign_bin
        assert primary_bin is not None
        ver_args = ("--version",) if gh_bin else ("version",)
        version = active_runner.get_version(
            primary_bin,
            env=clean_env,
            timeout=settings.version_timeout_seconds,
            version_args=ver_args,
        )
        found_tools = [name for name, path in (("gh", gh_bin), ("cosign", cosign_bin)) if path]
        return ScannerAvailability(
            name=self.name,
            binary_name=" / ".join(found_tools),
            phase=self.phase,
            ecosystem_requirement=self.ecosystem_requirement,
            description=self.description,
            requires_github_token=False,
            available=True,
            binary_path=primary_bin,
            version=version,
            ready=True,
            note=f"Ready to verify release provenance ({', '.join(found_tools)}).",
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
        gh_bin = resolve_binary("gh")
        cosign_bin = resolve_binary("cosign")
        if not gh_bin and not cosign_bin:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Neither 'gh' nor 'cosign' binary is installed in PATH or data_dir/bin.",
                started_at=started_at,
            )

        settings.ensure_dirs()
        base_env = sanitize_env(cache_dir=settings.cache_dir, include_github_token=False)
        primary_bin = gh_bin or cosign_bin
        assert primary_bin is not None
        version = runner.get_version(
            primary_bin,
            env=base_env,
            timeout=settings.version_timeout_seconds,
            version_args=("--version",) if gh_bin else ("version",),
        )

        release_payload, fetch_error = self._release_fetcher(repo, settings)
        if fetch_error:
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason=fetch_error,
                binary_path=primary_bin,
                binary_version=version,
                started_at=started_at,
            )
        if not release_payload:
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="No release for this ref.",
                details={"verification": "TARGET_ARTIFACT_NOT_FOUND"},
                binary_path=primary_bin,
                binary_version=version,
                started_at=started_at,
            )

        if repo.ref and repo.ref != release_payload.get("tag_name"):
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Requested tag mismatch",
                details={"verification": "TAG_MISMATCH"},
                started_at=started_at,
            )
        raw_assets = release_payload.get("assets")
        assets = raw_assets if isinstance(raw_assets, list) else []
        if repo.artifact and not matches_distribution(repo.artifact, repo):
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason="Filename does not match requested distribution",
                details={"verification": "DISTRIBUTION_MISMATCH"},
                started_at=started_at,
            )
        if not repo.artifact and (repo.target_platform or repo.target_arch or repo.target_format):
            assets = [
                a
                for a in assets
                if isinstance(a, dict)
                and isinstance(a.get("name"), str)
                and (_is_non_artifact_name(a["name"]) or matches_distribution(a["name"], repo))
            ]
        primary_asset, companions, had_oversized_only = _select_release_assets(
            assets, repo.artifact
        )
        if primary_asset is None:
            reason = (
                "All release artifacts exceed the 25 MB provenance verification size limit."
                if had_oversized_only
                else "Target missing or ambiguous. Choose an exact release asset."
            )
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason=reason,
                details={
                    "verification": "NOT_CHECKED_SIZE_LIMIT"
                    if had_oversized_only
                    else "TARGET_MISSING_OR_AMBIGUOUS"
                },
                binary_path=primary_bin,
                binary_version=version,
                started_at=started_at,
            )

        asset_name = Path(str(primary_asset["name"])).name
        release_tag = str(release_payload.get("tag_name") or "").strip()
        extra_secrets = (settings.github_token,) if settings.github_token else ()

        verified_by: list[str] = []
        details: dict[str, Any] = {
            "release_tag": release_tag,
            "artifact_name": asset_name,
            "requested_platform": repo.target_platform,
            "requested_arch": repo.target_arch,
            "requested_format": repo.target_format,
            "attestation": "TOOL_UNAVAILABLE",
            "signature": "TOOL_UNAVAILABLE" if companions else "MISSING",
        }
        total_duration_ms = 0

        with tempfile.TemporaryDirectory(dir=settings.cache_dir, prefix="provenance-") as tmp_dir:
            tmp_root = Path(tmp_dir)
            artifact_path = ensure_within_base(tmp_root / asset_name, settings.cache_dir)
            try:
                self._asset_downloader(
                    str(primary_asset["browser_download_url"]),
                    artifact_path,
                    max_bytes=MAX_PROVENANCE_ASSET_BYTES,
                )
            except (BootstrapError, OSError) as exc:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason=redact_secrets(
                        f"Failed to download release artifact '{asset_name}': {exc}",
                        extra_secrets,
                    ),
                    binary_path=primary_bin,
                    binary_version=version,
                    started_at=started_at,
                )

            if repo.artifact and artifact_path.stat().st_size != primary_asset["size"]:
                return self.make_result(
                    status=ScannerStatus.ERROR,
                    reason="Release size mismatch",
                    details={**details, "verification": "SIZE_MISMATCH"},
                    started_at=started_at,
                )
            details.update(
                sha256=hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
                source_repository=repo.display_url,
                source_binding="UNKNOWN",
                explicit_target=bool(repo.ref and repo.artifact),
            )
            if gh_bin:
                gh_env = sanitize_env(
                    cache_dir=settings.cache_dir,
                    include_github_token=True,
                    github_token=settings.github_token,
                )
                head = profile.observations.get("history", {}).get("head", "")
                binding = []
                if repo.ref and re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", head):
                    binding = ["--source-ref", "refs/tags/" + repo.ref, "--source-digest", head]
                gh_cmd = runner.run(
                    [
                        gh_bin,
                        "attestation",
                        "verify",
                        "--repo",
                        f"{repo.owner}/{repo.repo}",
                        *binding,
                        "--format",
                        "json",
                        "--",
                        str(artifact_path),
                    ],
                    env=gh_env,
                    timeout=settings.scanner_timeout_seconds,
                    cwd=tmp_root,
                    extra_secrets=extra_secrets,
                )
                total_duration_ms += gh_cmd.duration_ms
                if gh_cmd.timed_out:
                    return self.make_result(
                        status=ScannerStatus.TIMEOUT,
                        reason=gh_cmd.error_message or "gh attestation verify timed out.",
                        binary_path=gh_bin,
                        binary_version=version,
                        duration_ms=total_duration_ms,
                        started_at=started_at,
                    )
                gh_ok, gh_details = parse_attestation_result(
                    gh_cmd.stdout, returncode=gh_cmd.returncode
                )
                if gh_cmd.truncated:
                    return self.make_result(
                        status=ScannerStatus.ERROR,
                        reason="Attestation output truncated",
                        started_at=started_at,
                        truncated_output=True,
                    )
                if gh_ok:
                    details["attestation"] = "VERIFIED"
                    if binding:
                        details.update(source_binding="MATCH", source_commit=head)
                    verified_by.append("gh-attestation")
                    details.update(gh_details)
                else:
                    message = gh_cmd.stderr.lower()
                    details["attestation"] = (
                        "MISSING"
                        if "no attestations" in message
                        else "TOOL_ERROR"
                        if gh_cmd.returncode in {None, 0, 2, 4}
                        or any(
                            k in message
                            for k in (
                                "authentication",
                                "network",
                                "http 403",
                                "unknown flag",
                                "unknown command",
                            )
                        )
                        else "VERIFICATION_FAILED"
                    )
                    if binding and any(
                        k in message for k in ("source digest mismatch", "source ref mismatch")
                    ):
                        details["source_binding"] = "MISMATCH"

            if cosign_bin and companions:
                downloaded_comp: dict[str, Path] = {}
                try:
                    for key, comp_asset in companions.items():
                        comp_name = Path(str(comp_asset["name"])).name
                        comp_path = ensure_within_base(tmp_root / comp_name, settings.cache_dir)
                        self._asset_downloader(
                            str(comp_asset["browser_download_url"]),
                            comp_path,
                            max_bytes=5 * 1024 * 1024,
                        )
                        downloaded_comp[key] = comp_path
                except (BootstrapError, OSError):
                    downloaded_comp = {}
                    details["signature"] = "DOWNLOAD_ERROR"

                if "bundle" in downloaded_comp:
                    cosign_args = [
                        cosign_bin,
                        "verify-blob",
                        "--bundle",
                        str(downloaded_comp["bundle"]),
                        "--",
                        str(artifact_path),
                    ]
                elif "sig" in downloaded_comp and "cert" in downloaded_comp:
                    cosign_args = [
                        cosign_bin,
                        "verify-blob",
                        "--signature",
                        str(downloaded_comp["sig"]),
                        "--certificate",
                        str(downloaded_comp["cert"]),
                        "--",
                        str(artifact_path),
                    ]
                else:
                    cosign_args = []

                if cosign_args:
                    cosign_cmd = runner.run(
                        cosign_args,
                        env=base_env,
                        timeout=settings.scanner_timeout_seconds,
                        cwd=tmp_root,
                    )
                    total_duration_ms += cosign_cmd.duration_ms
                    if cosign_cmd.timed_out:
                        return self.make_result(
                            status=ScannerStatus.TIMEOUT,
                            reason=cosign_cmd.error_message or "cosign verify-blob timed out.",
                            binary_path=cosign_bin,
                            binary_version=version,
                            duration_ms=total_duration_ms,
                            started_at=started_at,
                        )
                    details["signature"] = (
                        "VERIFIED"
                        if cosign_cmd.returncode == 0 and not cosign_cmd.truncated
                        else "VERIFICATION_FAILED"
                    )
                    if details["signature"] == "VERIFIED":
                        verified_by.append("cosign")

        details["verification"] = (
            "VERIFIED"
            if verified_by
            else (
                "TOOL_ERROR"
                if details["attestation"] == "TOOL_ERROR"
                or details["signature"] == "DOWNLOAD_ERROR"
                else "VERIFICATION_FAILED"
                if "VERIFICATION_FAILED" in (details["signature"], details["attestation"])
                else "UNVERIFIED"
            )
        )
        details["verified_by"] = verified_by
        if details["verification"] == "TOOL_ERROR":
            return self.make_result(
                status=ScannerStatus.ERROR,
                details=details,
                reason="Release verification tool or download failed",
                started_at=started_at,
                binary_version=version,
                duration_ms=total_duration_ms,
            )
        if details["source_binding"] == "MISMATCH":
            details["verification"] = "SOURCE_MISMATCH"
            return self.make_result(
                status=ScannerStatus.ERROR,
                reason="Artifact source does not match",
                details=details,
                started_at=started_at,
                binary_version=version,
            )
        if verified_by:
            return self.make_result(
                status=ScannerStatus.PASS,
                reason=(
                    f"Verified release artifact '{asset_name}' "
                    f"({release_tag or 'latest'}) via {', '.join(verified_by)}."
                ),
                binary_path=primary_bin,
                binary_version=version,
                findings=[],
                duration_ms=total_duration_ms,
                details=details,
                started_at=started_at,
            )

        # AGENTS.md §4A.8: missing provenance is a LOW warning, never an automatic malware verdict
        warning_finding = NormalizedFinding(
            finding_id=f"provenance:unverified:{asset_name}",
            scanner="provenance",
            severity=Severity.LOW,
            category="supply-chain-provenance",
            title=f"Release artifact '{asset_name}' lacks verified attestation or Cosign signature",
            description=(
                "No valid GitHub Artifact Attestation or Cosign signature was verified for the "
                "selected release artifact. Missing provenance is a supply-chain hygiene warning "
                "and is NOT proof of malware."
            ),
            file_path=asset_name,
            line_number=None,
            evidence=f"release={release_tag or 'latest'} artifact={asset_name} verified=none",
            metadata={
                "release_tag": release_tag,
                "artifact_name": asset_name,
                "provenance_verified": False,
            },
        )
        return self.make_result(
            status=ScannerStatus.FINDINGS,
            reason=(
                f"Release artifact '{asset_name}' has no verified attestation or Cosign "
                "signature (supply-chain warning, not proof of malware)."
            ),
            binary_path=primary_bin,
            binary_version=version,
            findings=[warning_finding],
            duration_ms=total_duration_ms,
            details=details,
            started_at=started_at,
        )
