"""Cross-platform scanner binary bootstrapper with SHA-256 verification (100% stdlib).

Downloads pinned official GitHub Releases with strict HTTPS redirect validation,
SHA-256 verification (`hmac.compare_digest`), safe extraction without `extractall()`,
atomic installation via `os.replace()`, and offline OSV-Scanner (`npm`, `crates.io`,
`PyPI`, `Go`) and Grype database seeding.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import platform
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urljoin, urlsplit

from oss_assess.bootstrap_catalog import (
    _RAW_SPECS,
    ALLOW_MISSING_PLATFORM_TOOLS,
    RELEASE_CATALOG,
    TOOL_INSTALL_ORDER,
    ToolAsset,
)
from oss_assess.config import AppSettings
from oss_assess.osv_db import (
    DEFAULT_OSV_ECOSYSTEMS,
    canonicalize_ecosystem,
    download_offline_databases,
)
from oss_assess.security import sanitize_env
from oss_assess.subprocess_runner import CommandResult, SafeSubprocessRunner, resolve_binary

MAX_DOWNLOAD_BYTES = 250 * 1024 * 1024
MAX_BINARY_BYTES = 250 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 300
STREAM_CHUNK_BYTES = 64 * 1024
MANIFEST_FILENAME = ".bootstrap-manifest.json"
_POSIX_EXECUTABLE_MODE = (
    stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
)


class BootstrapError(RuntimeError):
    """Raised when binary bootstrap fails or violates security checks."""


def detect_platform(
    platform_name: str | None = None,
    machine: str | None = None,
) -> tuple[str, str]:
    """Normalize OS (`darwin`/`linux`/`windows`) and CPU architecture (`arm64`/`amd64`)."""
    raw_os = (sys.platform if platform_name is None else platform_name).strip().lower()
    if raw_os == "darwin":
        norm_os = "darwin"
    elif raw_os.startswith("linux"):
        norm_os = "linux"
    elif raw_os in {"win32", "windows"}:
        norm_os = "windows"
    else:
        raise BootstrapError(
            f"Unsupported operating system: {raw_os!r}. "
            "Only darwin (macOS), linux, and win32 (Windows) are supported."
        )

    raw_arch = (platform.machine() if machine is None else machine).strip().lower()
    if raw_arch in {"arm64", "aarch64"}:
        norm_arch = "arm64"
    elif raw_arch in {"x86_64", "amd64"}:
        norm_arch = "amd64"
    else:
        raise BootstrapError(
            f"Unsupported CPU architecture: {raw_arch!r}. "
            "Only arm64/aarch64 and x86_64/amd64 are supported."
        )

    return norm_os, norm_arch


def select_assets(
    os_name: str,
    arch: str,
    *,
    with_scorecard: bool = False,
) -> list[ToolAsset]:
    """Return ordered list of pinned binary assets (osv-scanner is always first)."""
    selected: list[ToolAsset] = []
    for tool_name in TOOL_INSTALL_ORDER:
        tool_map = RELEASE_CATALOG[tool_name]
        asset = tool_map.get((os_name, arch))
        if asset is None:
            if tool_name in ALLOW_MISSING_PLATFORM_TOOLS:
                continue
            raise BootstrapError(
                f"Release asset for '{tool_name}' is unavailable for platform ({os_name}, {arch})."
            )
        if asset.optional and not with_scorecard:
            continue
        selected.append(asset)
    return selected


def missing_platform_tools(
    os_name: str,
    arch: str,
    *,
    with_scorecard: bool = False,
) -> list[str]:
    """Return tools permitted to skip when no upstream release exists for this platform."""
    missing: list[str] = []
    for tool_name in TOOL_INSTALL_ORDER:
        if tool_name not in ALLOW_MISSING_PLATFORM_TOOLS:
            continue
        if bool(_RAW_SPECS[tool_name].get("optional", False)) and not with_scorecard:
            continue
        if (os_name, arch) not in RELEASE_CATALOG[tool_name]:
            missing.append(tool_name)
    return missing


def validate_download_url(url: str) -> str:
    """Validate download/redirect URL: require HTTPS on github.com or *.githubusercontent.com."""
    if not isinstance(url, str) or not url.strip():
        raise BootstrapError("Download URL cannot be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise BootstrapError("Download URL contains invalid control characters.")

    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise BootstrapError(f"Disallowed URL scheme (HTTPS required): {parts.scheme!r}")
    if parts.username or parts.password or "@" in parts.netloc:
        raise BootstrapError("Download URL must not contain credentials or userinfo.")

    hostname = (parts.hostname or "").lower()
    if not hostname or hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
        raise BootstrapError(f"Invalid download URL hostname: {hostname!r}")

    allowed = hostname == "github.com" or hostname.endswith(".githubusercontent.com")
    if not allowed:
        raise BootstrapError(
            f"Disallowed download/redirect host: {hostname!r}. "
            "Only github.com and *.githubusercontent.com subdomains are permitted."
        )
    return url.strip()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every redirect hop stays on HTTPS and official GitHub hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_url = urljoin(req.full_url, newurl)
        validated_url = validate_download_url(resolved_url)
        return super().redirect_request(req, fp, code, msg, headers, validated_url)


def _copy_bounded_stream(
    src: BinaryIO,
    dst: BinaryIO,
    *,
    max_bytes: int,
    hasher: hashlib._Hash | None = None,
) -> int:
    total = 0
    while True:
        chunk = src.read(STREAM_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise BootstrapError(
                f"Data size exceeds safety limit ({max_bytes} bytes)."
            )
        if hasher is not None:
            hasher.update(chunk)
        dst.write(chunk)
    return total


def download_file(
    url: str,
    dest_path: Path,
    *,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    timeout: int = DOWNLOAD_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
) -> str:
    """Download a file via validated HTTPS into `dest_path` and return its hex SHA-256."""
    validated_url = validate_download_url(url)
    active_opener = opener or urllib.request.build_opener(_SafeRedirectHandler)
    request = urllib.request.Request(
        validated_url,
        headers={"User-Agent": "oss-security-assessment-bootstrap/0.1"},
    )
    hasher = hashlib.sha256()
    try:
        with active_opener.open(request, timeout=timeout) as response:
            status = getattr(response, "status", None)
            if status is None:
                status = response.getcode()
            if status is None or not (200 <= int(status) < 300):
                raise BootstrapError(
                    f"Download failed with HTTP status {status} for {validated_url}."
                )
            with dest_path.open("wb") as out_fh:
                _copy_bounded_stream(response, out_fh, max_bytes=max_bytes, hasher=hasher)
    except urllib.error.HTTPError as exc:
        raise BootstrapError(
            f"Download failed with HTTP status {exc.code} for {validated_url}."
        ) from exc
    except urllib.error.URLError as exc:
        raise BootstrapError(f"Failed to download {validated_url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise BootstrapError(f"Download exceeded timeout ({timeout}s).") from exc
    return hasher.hexdigest()


def _validate_archive_member_path(member_name: str) -> str:
    """Validate archive member path: reject path traversal, absolute paths, drives, and NUL."""
    if not member_name or "\x00" in member_name:
        raise BootstrapError(f"Invalid archive member name: {member_name!r}")
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/"):
        raise BootstrapError(f"Archive entry uses disallowed absolute path: {member_name!r}")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts:
        return ""
    if ":" in parts[0]:
        raise BootstrapError(f"Archive entry uses disallowed drive prefix: {member_name!r}")
    if any(part == ".." for part in parts):
        raise BootstrapError(
            f"Archive entry contains disallowed path traversal '..': {member_name!r}"
        )
    return parts[-1]


def _pick_archive_entry(
    matches: list, target_name: str, get_name: Callable[[object], str], archive_kind: str
):
    """Select exact single match; if multiple share basename, prefer `/bin/<target_name>`."""
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        bin_suffix = f"/bin/{target_name}"
        bin_exact = f"bin/{target_name}"
        preferred = [
            item
            for item in matches
            if (
                get_name(item).replace("\\", "/").endswith(bin_suffix)
                or get_name(item).replace("\\", "/").lstrip("./") == bin_exact
            )
        ]
        if len(preferred) == 1:
            return preferred[0]
    raise BootstrapError(
        f"Expected exactly 1 '{target_name}' entry in {archive_kind} archive, "
        f"found {len(matches)}."
    )


def _extract_from_tar_gz(
    archive_path: Path,
    target_name: str,
    dest_path: Path,
    *,
    max_bytes: int = MAX_BINARY_BYTES,
) -> None:
    """Extract exactly 1 regular file named `target_name` from `.tar.gz` without `extractall()`."""
    matches: list[tarfile.TarInfo] = []
    try:
        with tarfile.open(archive_path, mode="r:gz") as tf:
            for member in tf.getmembers():
                basename = _validate_archive_member_path(member.name)
                if member.issym() or member.islnk():
                    raise BootstrapError(
                        f"Archive contains disallowed symlink/hardlink: {member.name!r}"
                    )
                if member.isdir():
                    continue
                if not member.isreg():
                    raise BootstrapError(
                        f"Archive contains disallowed non-regular entry: {member.name!r}"
                    )
                if basename == target_name:
                    matches.append(member)

            chosen = _pick_archive_entry(matches, target_name, lambda m: m.name, "tar.gz")
            if chosen.size > max_bytes:
                raise BootstrapError(
                    f"Binary '{target_name}' size ({chosen.size} bytes) exceeds limit {max_bytes}."
                )
            src_fh = tf.extractfile(chosen)
            if src_fh is None:
                raise BootstrapError(f"Failed to read '{target_name}' from tar.gz archive.")
            with src_fh, dest_path.open("wb") as out_fh:
                _copy_bounded_stream(src_fh, out_fh, max_bytes=max_bytes)
    except tarfile.TarError as exc:
        raise BootstrapError(f"Corrupted or invalid tar.gz archive: {exc}") from exc


def _extract_from_zip_files(
    archive_path: Path,
    expected_names: Sequence[str],
    staging_dir: Path,
    *,
    tool_prefix: str,
    max_bytes: int = MAX_BINARY_BYTES,
) -> dict[str, Path]:
    """Extract exactly 1 regular file per name in `expected_names` without `extractall()`."""
    unique_names = tuple(dict.fromkeys(expected_names))
    matches: dict[str, list[zipfile.ZipInfo]] = {name: [] for name in unique_names}
    staged_paths: dict[str, Path] = {}
    try:
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            for info in zf.infolist():
                basename = _validate_archive_member_path(info.filename)
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise BootstrapError(
                        f"Zip archive contains disallowed symlink: {info.filename!r}"
                    )
                if info.is_dir():
                    continue
                file_type = stat.S_IFMT(unix_mode)
                if file_type != 0 and not stat.S_ISREG(unix_mode):
                    raise BootstrapError(
                        f"Zip archive contains disallowed non-regular entry: {info.filename!r}"
                    )
                if basename in matches:
                    matches[basename].append(info)

            total_declared = 0
            selected_infos: dict[str, zipfile.ZipInfo] = {}
            for name in unique_names:
                chosen = _pick_archive_entry(
                    matches[name], name, lambda info: info.filename, "zip"
                )
                selected_infos[name] = chosen
                total_declared += chosen.file_size
                if total_declared > max_bytes:
                    raise BootstrapError(
                        f"Total extracted size ({total_declared} bytes) "
                        f"exceeds limit {max_bytes}."
                    )

            total_written = 0
            for name in unique_names:
                chosen = selected_infos[name]
                remaining = max_bytes - total_written
                if remaining < 0:
                    raise BootstrapError(
                        f"Data size exceeds safety limit ({max_bytes} bytes)."
                    )
                st_fd, st_name = tempfile.mkstemp(dir=staging_dir, prefix=f".{tool_prefix}.bin.")
                os.close(st_fd)
                stage_path = Path(st_name)
                staged_paths[name] = stage_path
                with zf.open(chosen, "r") as src_fh, stage_path.open("wb") as out_fh:
                    total_written += _copy_bounded_stream(src_fh, out_fh, max_bytes=remaining)
    except zipfile.BadZipFile as exc:
        for path in staged_paths.values():
            path.unlink(missing_ok=True)
        raise BootstrapError(f"Corrupted or invalid zip archive: {exc}") from exc
    except Exception:
        for path in staged_paths.values():
            path.unlink(missing_ok=True)
        raise
    return staged_paths


def _extract_from_zip(
    archive_path: Path,
    target_name: str,
    dest_path: Path,
    *,
    max_bytes: int = MAX_BINARY_BYTES,
) -> None:
    """Extract exactly 1 regular file named `target_name` from `.zip` without `extractall()`."""
    staged = _extract_from_zip_files(
        archive_path,
        (target_name,),
        dest_path.parent,
        tool_prefix="zip",
        max_bytes=max_bytes,
    )
    os.replace(staged[target_name], dest_path)


def _load_manifest(bin_dir: Path) -> dict[str, dict[str, str]]:
    manifest_path = bin_dir / MANIFEST_FILENAME
    if not manifest_path.is_file():
        return {}
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    tools = raw.get("tools") if isinstance(raw, dict) else None
    if not isinstance(tools, dict):
        return {}
    cleaned: dict[str, dict[str, str]] = {}
    for key, val in tools.items():
        if isinstance(key, str) and isinstance(val, dict):
            cleaned[key] = {str(k): str(v) for k, v in val.items()}
    return cleaned


def _save_manifest(bin_dir: Path, tools: dict[str, dict[str, str]]) -> None:
    manifest_path = bin_dir / MANIFEST_FILENAME
    payload = json.dumps({"tools": tools}, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=bin_dir, prefix=".bootstrap-manifest.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_path, manifest_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _is_already_installed(
    bin_dir: Path,
    asset: ToolAsset,
    manifest: dict[str, dict[str, str]],
) -> bool:
    target_path = bin_dir / asset.target_name
    if not target_path.is_file():
        return False
    for companion in asset.companion_files:
        if not (bin_dir / companion).is_file():
            return False
    entry = manifest.get(asset.tool)
    if not entry:
        return False
    return (
        entry.get("version") == asset.version
        and entry.get("target_name") == asset.target_name
        and entry.get("asset_name") == asset.asset_name
        and hmac.compare_digest(entry.get("sha256", "").lower(), asset.sha256.lower())
    )


def install_tool_asset(
    asset: ToolAsset,
    bin_dir: Path,
    *,
    os_name: str,
    force: bool = False,
    downloader: Callable[[str, Path], str] = download_file,
    max_binary_bytes: int = MAX_BINARY_BYTES,
) -> str:
    """Install one pinned binary (plus companion files if any) atomically."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    manifest = _load_manifest(bin_dir)
    if not force and _is_already_installed(bin_dir, asset, manifest):
        return "skipped"

    dl_fd, dl_name = tempfile.mkstemp(dir=bin_dir, prefix=f".{asset.tool}.dl.")
    os.close(dl_fd)
    dl_path: Path | None = Path(dl_name)
    staged_files: dict[str, Path] = {}

    try:
        assert dl_path is not None
        actual_sha256 = downloader(asset.url, dl_path)
        if not hmac.compare_digest(actual_sha256.lower(), asset.sha256.lower()):
            raise BootstrapError(
                f"SHA-256 mismatch for {asset.asset_name}: "
                f"expected {asset.sha256}, got {actual_sha256}."
            )

        if asset.archive_format == "raw":
            if asset.companion_files:
                raise BootstrapError("Format 'raw' does not support companion_files.")
            staged_files[asset.target_name] = dl_path
        elif asset.archive_format == "tar.gz":
            if asset.companion_files:
                raise BootstrapError("Format 'tar.gz' does not support companion_files.")
            st_fd, st_name = tempfile.mkstemp(dir=bin_dir, prefix=f".{asset.tool}.bin.")
            os.close(st_fd)
            stage_path = Path(st_name)
            staged_files[asset.target_name] = stage_path
            _extract_from_tar_gz(
                dl_path, asset.target_name, stage_path, max_bytes=max_binary_bytes
            )
        elif asset.archive_format == "zip":
            expected_names = (asset.target_name, *asset.companion_files)
            staged_files = _extract_from_zip_files(
                dl_path,
                expected_names,
                bin_dir,
                tool_prefix=asset.tool,
                max_bytes=max_binary_bytes,
            )
        else:
            raise BootstrapError(f"Unsupported archive format: {asset.archive_format!r}")

        if os_name != "windows" and sys.platform != "win32":
            os.chmod(staged_files[asset.target_name], _POSIX_EXECUTABLE_MODE)

        # Atomically install companion files first, then the target binary
        install_sequence = (*asset.companion_files, asset.target_name)
        for filename in install_sequence:
            src_tmp = staged_files.pop(filename)
            os.replace(src_tmp, bin_dir / filename)
            if src_tmp == dl_path:
                dl_path = None

        manifest[asset.tool] = {
            "version": asset.version,
            "asset_name": asset.asset_name,
            "sha256": asset.sha256.lower(),
            "target_name": asset.target_name,
        }
        _save_manifest(bin_dir, manifest)
        return "installed"
    finally:
        if dl_path is not None and dl_path.exists():
            dl_path.unlink(missing_ok=True)
        for leftover in staged_files.values():
            if leftover.exists():
                leftover.unlink(missing_ok=True)


def _missing_osv_ecosystems(
    osv_db_dir: Path,
    ecosystems: Sequence[str],
    *,
    force: bool,
) -> list[str]:
    canonical = [canonicalize_ecosystem(eco) for eco in ecosystems if eco and eco.strip()]
    if force:
        return canonical
    missing: list[str] = []
    for eco in canonical:
        db_zip = osv_db_dir / "osv-scalibr" / eco / "all.zip"
        if not db_zip.is_file():
            missing.append(eco)
    return missing


def has_grype_offline_db(grype_db_dir: Path) -> bool:
    """Return True when a non-empty Grype vulnerability.db exists under grype_db_dir."""
    if not grype_db_dir.is_dir():
        return False
    try:
        for candidate in grype_db_dir.rglob("vulnerability.db"):
            if candidate.is_file() and candidate.stat().st_size > 0:
                return True
    except OSError:
        return False
    return False


def download_grype_offline_db(
    settings: AppSettings,
    runner: SafeSubprocessRunner | None = None,
    *,
    grype_binary: str | None = None,
    target_dir: Path | None = None,
) -> CommandResult:
    """Fetch/update Grype local vulnerability DB into grype_db_dir with sanitized env."""
    settings.ensure_dirs()
    db_dir = target_dir.expanduser().resolve() if target_dir is not None else settings.grype_db_dir
    db_dir.mkdir(parents=True, exist_ok=True)

    binary_path = grype_binary or resolve_binary("grype")
    if not binary_path:
        return CommandResult(
            args=("grype",),
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=0,
            not_found=True,
            error_message="Binary 'grype' is not installed in PATH or data_dir/bin.",
        )

    active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
    clean_env = sanitize_env(
        cache_dir=settings.cache_dir,
        include_github_token=False,
        extra={
            "GRYPE_DB_CACHE_DIR": str(db_dir),
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        },
    )
    return active_runner.run(
        [binary_path, "db", "update"],
        env=clean_env,
        timeout=max(settings.scanner_timeout_seconds, 180),
        cwd=db_dir,
    )


def run_bootstrap(
    *,
    settings: AppSettings | None = None,
    bin_dir: Path | None = None,
    with_scorecard: bool = False,
    skip_osv_db: bool = False,
    skip_grype_db: bool = False,
    force: bool = False,
    dry_run: bool = False,
    platform_name: str | None = None,
    machine: str | None = None,
    downloader: Callable[[str, Path], str] = download_file,
    osv_db_downloader: Callable[..., CommandResult] = download_offline_databases,
    grype_db_downloader: Callable[..., CommandResult] = download_grype_offline_db,
) -> dict[str, object]:
    """Run cross-platform scanner binary installation and offline DB seeding."""
    os_name, arch = detect_platform(platform_name=platform_name, machine=machine)
    active_settings = settings or AppSettings.from_env()
    target_bin_dir = (
        bin_dir.expanduser().resolve() if bin_dir is not None else active_settings.bin_dir
    )
    assets = select_assets(os_name, arch, with_scorecard=with_scorecard)
    unavailable_tools = missing_platform_tools(os_name, arch, with_scorecard=with_scorecard)
    existing_manifest = _load_manifest(target_bin_dir) if target_bin_dir.exists() else {}

    tool_results: dict[str, str] = {}
    if dry_run:
        print(f"[DRY-RUN] Detected platform: {os_name}/{arch}")
        print(f"[DRY-RUN] Target binary directory: {target_bin_dir}")
        for asset in assets:
            would_skip = not force and _is_already_installed(
                target_bin_dir, asset, existing_manifest
            )
            action = "skip (already installed)" if would_skip else "download & verify SHA-256"
            tool_results[asset.tool] = "would-skip" if would_skip else "would-install"
            print(f"  - {asset.tool} {asset.version}: {action} <- {asset.url}")
        for tool_name in unavailable_tools:
            tool_results[tool_name] = "unavailable"
            print(f"  - {tool_name}: unavailable for platform {os_name}/{arch} (skipped).")
        if skip_osv_db:
            osv_status = "skipped (--skip-osv-db)"
        else:
            needed = _missing_osv_ecosystems(
                active_settings.osv_db_dir, DEFAULT_OSV_ECOSYSTEMS, force=force
            )
            osv_status = (
                f"would-seed ({', '.join(needed)})" if needed else "would-skip (already present)"
            )
        print(f"[DRY-RUN] Offline OSV DB ({active_settings.osv_db_dir}): {osv_status}")
        if skip_grype_db:
            grype_db_status = "skipped (--skip-grype-db)"
        elif "grype" in unavailable_tools:
            grype_db_status = "unavailable"
        elif not force and has_grype_offline_db(active_settings.grype_db_dir):
            grype_db_status = "would-skip (already present)"
        else:
            grype_db_status = "would-seed"
        print(f"[DRY-RUN] Offline Grype DB ({active_settings.grype_db_dir}): {grype_db_status}")
        return {
            "platform": (os_name, arch),
            "bin_dir": target_bin_dir,
            "tools": tool_results,
            "osv_db": osv_status,
            "grype_db": grype_db_status,
        }

    active_settings.ensure_dirs()
    target_bin_dir.mkdir(parents=True, exist_ok=True)

    # Install binaries in order (osv-scanner & grype finish before their DB seeding)
    for asset in assets:
        status = install_tool_asset(
            asset,
            target_bin_dir,
            os_name=os_name,
            force=force,
            downloader=downloader,
        )
        tool_results[asset.tool] = status
        label = "installed" if status == "installed" else "skipped (matches manifest)"
        installed_path = target_bin_dir / asset.target_name
        print(f"[bootstrap] {asset.tool} {asset.version}: {label} ({installed_path})")

    for tool_name in unavailable_tools:
        tool_results[tool_name] = "unavailable"
        print(
            f"[bootstrap] Note: {tool_name} has no official release asset for "
            f"{os_name}/{arch} (skipped)."
        )

    if skip_osv_db:
        osv_status = "skipped"
        print("[bootstrap] Offline OSV DB seeding skipped (--skip-osv-db).")
    else:
        needed = _missing_osv_ecosystems(
            active_settings.osv_db_dir, DEFAULT_OSV_ECOSYSTEMS, force=force
        )
        if not needed:
            osv_status = "skipped"
            print(
                f"[bootstrap] Offline OSV DB ({', '.join(DEFAULT_OSV_ECOSYSTEMS)}) "
                "is already present."
            )
        else:
            print(
                f"[bootstrap] Updating offline OSV DB for ecosystems: {', '.join(needed)}..."
            )
            prev_path = os.environ.get("PATH")
            custom_path_added = False
            if target_bin_dir != active_settings.bin_dir:
                os.environ["PATH"] = (
                    f"{target_bin_dir}{os.pathsep}{prev_path}"
                    if prev_path
                    else str(target_bin_dir)
                )
                custom_path_added = True
            try:
                cmd_result = osv_db_downloader(
                    active_settings,
                    ecosystems=tuple(needed),
                    target_dir=active_settings.osv_db_dir,
                )
            finally:
                if custom_path_added:
                    if prev_path is None:
                        os.environ.pop("PATH", None)
                    else:
                        os.environ["PATH"] = prev_path

            if cmd_result.error_message:
                raise BootstrapError(
                    f"Failed to update offline OSV DB: {cmd_result.error_message}"
                )
            if cmd_result.returncode != 0:
                detail = (cmd_result.stderr or cmd_result.stdout or "").strip()
                raise BootstrapError(
                    f"Failed to update offline OSV DB (exit={cmd_result.returncode}): "
                    f"{detail[:300]}"
                )
            osv_status = f"seeded ({', '.join(needed)})"
            print(f"[bootstrap] Offline OSV DB updated ({', '.join(needed)}).")

    grype_asset = next((a for a in assets if a.tool == "grype"), None)
    if skip_grype_db:
        grype_db_status = "skipped"
        print("[bootstrap] Offline Grype DB seeding skipped (--skip-grype-db).")
    elif grype_asset is None:
        grype_db_status = "unavailable"
        print("[bootstrap] Offline Grype DB skipped (grype binary unavailable on this platform).")
    elif not force and has_grype_offline_db(active_settings.grype_db_dir):
        grype_db_status = "skipped"
        print("[bootstrap] Offline Grype DB is already present.")
    else:
        print(f"[bootstrap] Updating offline Grype DB in {active_settings.grype_db_dir}...")
        grype_bin = str(target_bin_dir / grype_asset.target_name)
        grype_res = grype_db_downloader(
            active_settings,
            grype_binary=grype_bin,
            target_dir=active_settings.grype_db_dir,
        )
        if grype_res.error_message:
            raise BootstrapError(
                f"Failed to update offline Grype DB: {grype_res.error_message}"
            )
        if grype_res.returncode != 0:
            detail = (grype_res.stderr or grype_res.stdout or "").strip()
            raise BootstrapError(
                f"Failed to update offline Grype DB (exit={grype_res.returncode}): "
                f"{detail[:300]}"
            )
        grype_db_status = "seeded"
        print("[bootstrap] Offline Grype DB updated successfully.")

    return {
        "platform": (os_name, arch),
        "bin_dir": target_bin_dir,
        "tools": tool_results,
        "osv_db": osv_status,
        "grype_db": grype_db_status,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Download and SHA-256 verify scanner binaries into data_dir/bin "
            "and seed offline OSV and Grype vulnerability databases."
        )
    )
    parser.add_argument(
        "--with-scorecard",
        action="store_true",
        help="Also download optional OpenSSF Scorecard binary (v5.7.0).",
    )
    parser.add_argument(
        "--skip-osv-db",
        action="store_true",
        help="Skip offline OSV-Scanner database seeding (npm, crates.io, PyPI, Go).",
    )
    parser.add_argument(
        "--skip-grype-db",
        action="store_true",
        help="Skip offline Grype vulnerability database seeding.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force re-downloading binaries and refreshing offline databases.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned actions without writing files or accessing the network.",
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=None,
        help="Optional target binary directory (default: AppSettings.from_env().bin_dir).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        run_bootstrap(
            bin_dir=args.bin_dir,
            with_scorecard=args.with_scorecard,
            skip_osv_db=args.skip_osv_db,
            skip_grype_db=args.skip_grype_db,
            force=args.force,
            dry_run=args.dry_run,
        )
    except BootstrapError as exc:
        print(f"Bootstrap error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
