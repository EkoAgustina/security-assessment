"""Adapter for GitHub Artifact Attestations (gh) & Cosign release provenance verification."""

from __future__ import annotations

import json
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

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
    if not lower or lower in _CHECKSUM_NAMES:
        return True
    if "checksum" in lower and lower.endswith(".txt"):
        return True
    return lower.endswith(_NON_ARTIFACT_SUFFIXES)


def _select_release_assets(
    assets: list[dict[str, Any]],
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

    within_limit = [
        a for a in candidates if int(a.get("size") or 0) <= MAX_PROVENANCE_ASSET_BYTES
    ]
    if not within_limit:
        return None, {}, True

    # Prefer an artifact that has a companion .bundle or .sig+.pem, otherwise smallest artifact
    def _rank(asset: dict[str, Any]) -> tuple[int, int, str]:
        name = str(asset["name"])
        has_bundle = f"{name}.bundle" in by_name
        has_sig_pair = f"{name}.sig" in by_name and (
            f"{name}.pem" in by_name or f"{name}.crt" in by_name
        )
        priority = 0 if (has_bundle or has_sig_pair) else 1
        return (priority, int(asset.get("size") or 0), name)

    chosen = min(within_limit, key=_rank)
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
    """Fetch latest GitHub release metadata (returns (payload, error_msg))."""
    api_url = f"https://api.github.com/repos/{repo.owner}/{repo.repo}/releases/latest"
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
    if not stripped:
        return True, {"attestation_count": 1}
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return True, {"attestation_count": 1}

    if isinstance(payload, list):
        return len(payload) > 0, {"attestation_count": len(payload)}
    if isinstance(payload, dict):
        return bool(payload), {"attestation_count": 1}
    return False, {}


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
                reason="No public GitHub releases with verifiable artifacts found.",
                binary_path=primary_bin,
                binary_version=version,
                started_at=started_at,
            )

        raw_assets = release_payload.get("assets")
        assets = raw_assets if isinstance(raw_assets, list) else []
        primary_asset, companions, had_oversized_only = _select_release_assets(assets)
        if primary_asset is None:
            reason = (
                "All release artifacts exceed the 25 MB provenance verification size limit."
                if had_oversized_only
                else "No public GitHub releases with verifiable artifacts found."
            )
            return self.make_result(
                status=ScannerStatus.SKIPPED,
                reason=reason,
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

            if gh_bin:
                gh_env = sanitize_env(
                    cache_dir=settings.cache_dir,
                    include_github_token=True,
                    github_token=settings.github_token,
                )
                gh_cmd = runner.run(
                    [
                        gh_bin,
                        "attestation",
                        "verify",
                        "--repo",
                        f"{repo.owner}/{repo.repo}",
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
                if gh_ok:
                    verified_by.append("gh-attestation")
                    details.update(gh_details)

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
                    if cosign_cmd.returncode == 0:
                        verified_by.append("cosign")

        details["verified_by"] = verified_by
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
                "latest release artifact. Missing provenance is a supply-chain hygiene warning "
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
