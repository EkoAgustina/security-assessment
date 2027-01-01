"""Bootstrap lintas OS untuk mengunduh & memverifikasi biner scanner Tahap 1 (100% stdlib).

Mengunduh rilis resmi GitHub dengan validasi redirect HTTPS ketat, verifikasi SHA-256
(`hmac.compare_digest`), ekstraksi aman tanpa `extractall()`, pemasangan atomik via
`os.replace()`, serta seed awal database offline OSV-Scanner (`npm` & `crates.io`).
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
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urljoin, urlsplit

from oss_assess.config import AppSettings
from oss_assess.osv_db import download_offline_databases
from oss_assess.subprocess_runner import CommandResult

MAX_DOWNLOAD_BYTES = 250 * 1024 * 1024
MAX_BINARY_BYTES = 250 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 300
STREAM_CHUNK_BYTES = 64 * 1024
MANIFEST_FILENAME = ".bootstrap-manifest.json"
DEFAULT_OSV_ECOSYSTEMS: tuple[str, ...] = ("npm", "crates.io")


class BootstrapError(RuntimeError):
    """Dilempar saat proses bootstrap gagal atau melanggar validasi keamanan."""


@dataclass(frozen=True)
class ToolAsset:
    """Metadata rilis biner scanner terpin per OS/arsitektur."""

    tool: str
    version: str
    repo: str
    asset_name: str
    sha256: str
    archive_format: str
    target_name: str
    optional: bool = False
    companion_files: tuple[str, ...] = ()

    @property
    def url(self) -> str:
        return f"https://github.com/{self.repo}/releases/download/{self.version}/{self.asset_name}"


TOOL_INSTALL_ORDER: tuple[str, ...] = (
    "osv-scanner",
    "gitleaks",
    "actionlint",
    "opengrep",
    "scorecard",
)

_RAW_SPECS: dict[str, dict[str, object]] = {
    "osv-scanner": {
        "version": "v2.8.1",
        "repo": "google/osv-scanner",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "osv-scanner_darwin_amd64",
                "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45",
                "raw",
                "osv-scanner",
            ),
            ("darwin", "arm64"): (
                "osv-scanner_darwin_arm64",
                "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
                "raw",
                "osv-scanner",
            ),
            ("linux", "amd64"): (
                "osv-scanner_linux_amd64",
                "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
                "raw",
                "osv-scanner",
            ),
            ("linux", "arm64"): (
                "osv-scanner_linux_arm64",
                "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
                "raw",
                "osv-scanner",
            ),
            ("windows", "amd64"): (
                "osv-scanner_windows_amd64.exe",
                "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af",
                "raw",
                "osv-scanner.exe",
            ),
            ("windows", "arm64"): (
                "osv-scanner_windows_arm64.exe",
                "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9",
                "raw",
                "osv-scanner.exe",
            ),
        },
    },
    "gitleaks": {
        "version": "v8.30.1",
        "repo": "gitleaks/gitleaks",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "gitleaks_8.30.1_darwin_x64.tar.gz",
                "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
                "tar.gz",
                "gitleaks",
            ),
            ("darwin", "arm64"): (
                "gitleaks_8.30.1_darwin_arm64.tar.gz",
                "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
                "tar.gz",
                "gitleaks",
            ),
            ("linux", "amd64"): (
                "gitleaks_8.30.1_linux_x64.tar.gz",
                "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
                "tar.gz",
                "gitleaks",
            ),
            ("linux", "arm64"): (
                "gitleaks_8.30.1_linux_arm64.tar.gz",
                "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
                "tar.gz",
                "gitleaks",
            ),
            ("windows", "amd64"): (
                "gitleaks_8.30.1_windows_x64.zip",
                "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
                "zip",
                "gitleaks.exe",
            ),
            ("windows", "arm64"): (
                "gitleaks_8.30.1_windows_arm64.zip",
                "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
                "zip",
                "gitleaks.exe",
            ),
        },
    },
    "actionlint": {
        "version": "v1.7.12",
        "repo": "rhysd/actionlint",
        "optional": False,
        "assets": {
            ("darwin", "amd64"): (
                "actionlint_1.7.12_darwin_amd64.tar.gz",
                "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644",
                "tar.gz",
                "actionlint",
            ),
            ("darwin", "arm64"): (
                "actionlint_1.7.12_darwin_arm64.tar.gz",
                "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f",
                "tar.gz",
                "actionlint",
            ),
            ("linux", "amd64"): (
                "actionlint_1.7.12_linux_amd64.tar.gz",
                "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
                "tar.gz",
                "actionlint",
            ),
            ("linux", "arm64"): (
                "actionlint_1.7.12_linux_arm64.tar.gz",
                "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6",
                "tar.gz",
                "actionlint",
            ),
            ("windows", "amd64"): (
                "actionlint_1.7.12_windows_amd64.zip",
                "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9",
                "zip",
                "actionlint.exe",
            ),
            ("windows", "arm64"): (
                "actionlint_1.7.12_windows_arm64.zip",
                "cadcf7ea4efe3a68728893813643cebe1185e5b1d4be5b96245f65c9a4d5ea41",
                "zip",
                "actionlint.exe",
            ),
        },
    },
    "opengrep": {
        "version": "v2.3.0",
        "repo": "opengrep/opengrep",
        "optional": False,
        "allow_missing_platform": True,
        "assets": {
            ("darwin", "arm64"): (
                "opengrep_osx_arm64",
                "c402e38a0c79ce4bc5c809a4fa32763a88177917e8fdb55a6f92da1603ffa8ce",
                "raw",
                "opengrep",
            ),
            ("darwin", "amd64"): (
                "opengrep_osx_x86",
                "335c2640a4467d5c19793385fdeb384a9637d012cfece3830d59d5173eb71e16",
                "raw",
                "opengrep",
            ),
            ("linux", "arm64"): (
                "opengrep_linux_aarch64",
                "421c14870117f5d49d39ff9b0b1104a66b43ab377b7f6e314ad39271fd1d48cd",
                "raw",
                "opengrep",
            ),
            ("linux", "amd64"): (
                "opengrep_linux_x86",
                "d4bbf1f13eb9d56aca7b4d61a1976fa81008bfe948745852c9d42f93053e9f07",
                "raw",
                "opengrep",
            ),
            ("windows", "amd64"): (
                "opengrep_windows_x86.zip",
                "2797585b44669ebeaa91507abf8604fbeef75c7621fc9a036b9be1c1376270ba",
                "zip",
                "opengrep.exe",
                (
                    "libgcc_s_seh-1.dll",
                    "libgmp-10.dll",
                    "libpcre2-8-0.dll",
                    "libstdc++-6.dll",
                    "libwinpthread-1.dll",
                    "libzstd-1.dll",
                ),
            ),
        },
    },
    "scorecard": {
        "version": "v5.7.0",
        "repo": "ossf/scorecard",
        "optional": True,
        "assets": {
            ("darwin", "amd64"): (
                "scorecard_5.7.0_darwin_amd64.tar.gz",
                "d996794804b497d8bb267b8e7c6d5d91416437218cfbae97ecf85c7030c103dc",
                "tar.gz",
                "scorecard",
            ),
            ("darwin", "arm64"): (
                "scorecard_5.7.0_darwin_arm64.tar.gz",
                "5b9d68508787a16edadabc9559743d0ef8388b730dbccaaf3052788947050202",
                "tar.gz",
                "scorecard",
            ),
            ("linux", "amd64"): (
                "scorecard_5.7.0_linux_amd64.tar.gz",
                "3b08ec0a8681806c3e744ec9210742a502c7d66f06f25523b70f7128738235d3",
                "tar.gz",
                "scorecard",
            ),
            ("linux", "arm64"): (
                "scorecard_5.7.0_linux_arm64.tar.gz",
                "4e1e472e629689aff5877ddf160e3df0d0bc9a94694342d91b17a5f3f83581e2",
                "tar.gz",
                "scorecard",
            ),
            ("windows", "amd64"): (
                "scorecard_5.7.0_windows_amd64.tar.gz",
                "f050ec52248c434764e4f2228cba150151568b8bcc1c2b095d027afe0c32bea2",
                "tar.gz",
                "scorecard.exe",
            ),
            ("windows", "arm64"): (
                "scorecard_5.7.0_windows_arm64.tar.gz",
                "f6ede11a52bbd1e72ff20ed0578a01fd9d5beef4c92f7fa716b7b9cc26ad3ba1",
                "tar.gz",
                "scorecard.exe",
            ),
        },
    },
}


def _build_release_catalog() -> dict[str, dict[tuple[str, str], ToolAsset]]:
    catalog: dict[str, dict[tuple[str, str], ToolAsset]] = {}
    for tool_name, spec in _RAW_SPECS.items():
        version = str(spec["version"])
        repo = str(spec["repo"])
        optional = bool(spec["optional"])
        raw_assets = spec["assets"]
        assert isinstance(raw_assets, dict)
        tool_entries: dict[tuple[str, str], ToolAsset] = {}
        for key, entry in raw_assets.items():
            if len(entry) == 5:
                asset_name, sha256, archive_format, target_name, companions = entry
                companion_files = tuple(companions)
            else:
                asset_name, sha256, archive_format, target_name = entry
                companion_files = ()
            tool_entries[key] = ToolAsset(
                tool=tool_name,
                version=version,
                repo=repo,
                asset_name=asset_name,
                sha256=sha256,
                archive_format=archive_format,
                target_name=target_name,
                optional=optional,
                companion_files=companion_files,
            )
        catalog[tool_name] = tool_entries
    return catalog


RELEASE_CATALOG: dict[str, dict[tuple[str, str], ToolAsset]] = _build_release_catalog()
ALLOW_MISSING_PLATFORM_TOOLS: frozenset[str] = frozenset(
    name for name, spec in _RAW_SPECS.items() if bool(spec.get("allow_missing_platform", False))
)


def detect_platform(
    platform_name: str | None = None,
    machine: str | None = None,
) -> tuple[str, str]:
    """Normalisasi OS (`darwin`/`linux`/`windows`) dan arsitektur (`arm64`/`amd64`)."""
    raw_os = (sys.platform if platform_name is None else platform_name).strip().lower()
    if raw_os == "darwin":
        norm_os = "darwin"
    elif raw_os.startswith("linux"):
        norm_os = "linux"
    elif raw_os in {"win32", "windows"}:
        norm_os = "windows"
    else:
        raise BootstrapError(
            f"Sistem operasi tidak didukung: {raw_os!r}. "
            "Hanya darwin (macOS), linux, dan win32 (Windows) yang didukung."
        )

    raw_arch = (platform.machine() if machine is None else machine).strip().lower()
    if raw_arch in {"arm64", "aarch64"}:
        norm_arch = "arm64"
    elif raw_arch in {"x86_64", "amd64"}:
        norm_arch = "amd64"
    else:
        raise BootstrapError(
            f"Arsitektur CPU tidak didukung: {raw_arch!r}. "
            "Hanya arm64/aarch64 dan x86_64/amd64 yang didukung."
        )

    return norm_os, norm_arch


def select_assets(
    os_name: str,
    arch: str,
    *,
    with_scorecard: bool = False,
) -> list[ToolAsset]:
    """Kembalikan daftar aset biner terpin secara berurutan (osv-scanner selalu pertama)."""
    selected: list[ToolAsset] = []
    for tool_name in TOOL_INSTALL_ORDER:
        tool_map = RELEASE_CATALOG[tool_name]
        asset = tool_map.get((os_name, arch))
        if asset is None:
            if tool_name in ALLOW_MISSING_PLATFORM_TOOLS:
                continue
            raise BootstrapError(
                f"Aset untuk '{tool_name}' tidak tersedia pada platform ({os_name}, {arch})."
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
    """Kembalikan daftar tool (yang mengizinkan absen) tanpa aset pada platform ini."""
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
    """Validasi URL unduhan/redirect: wajib HTTPS ke github.com / *.githubusercontent.com."""
    if not isinstance(url, str) or not url.strip():
        raise BootstrapError("URL unduhan kosong.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise BootstrapError("URL unduhan mengandung karakter kontrol tidak valid.")

    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise BootstrapError(f"Skema URL tidak diizinkan (wajib HTTPS): {parts.scheme!r}")
    if parts.username or parts.password or "@" in parts.netloc:
        raise BootstrapError("URL unduhan tidak boleh mengandung kredensial/userinfo.")

    hostname = (parts.hostname or "").lower()
    if not hostname or hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
        raise BootstrapError(f"Hostname URL tidak valid: {hostname!r}")

    allowed = hostname == "github.com" or hostname.endswith(".githubusercontent.com")
    if not allowed:
        raise BootstrapError(
            f"Host unduhan/redirect tidak diizinkan: {hostname!r}. "
            "Hanya github.com dan subdomain *.githubusercontent.com yang diizinkan."
        )
    return url.strip()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validasi setiap hop redirect agar tidak keluar dari HTTPS & host GitHub resmi."""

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
                f"Ukuran data melebihi batas keamanan ({max_bytes} byte)."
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
    """Unduh berkas via HTTPS tervalidasi ke `dest_path` dan kembalikan hex SHA-256."""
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
                    f"Unduhan gagal dengan status HTTP {status} untuk {validated_url}."
                )
            with dest_path.open("wb") as out_fh:
                _copy_bounded_stream(response, out_fh, max_bytes=max_bytes, hasher=hasher)
    except urllib.error.HTTPError as exc:
        raise BootstrapError(
            f"Unduhan gagal dengan status HTTP {exc.code} untuk {validated_url}."
        ) from exc
    except urllib.error.URLError as exc:
        raise BootstrapError(f"Gagal mengunduh {validated_url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise BootstrapError(f"Unduhan melebihi batas timeout ({timeout} detik).") from exc
    return hasher.hexdigest()


def _validate_archive_member_path(member_name: str) -> str:
    """Validasi nama entry arsip: tolak path traversal, absolute path, drive, dan NUL."""
    if not member_name or "\x00" in member_name:
        raise BootstrapError(f"Nama entry arsip tidak valid: {member_name!r}")
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/"):
        raise BootstrapError(f"Entry arsip memakai path absolut (ditolak): {member_name!r}")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts:
        return ""
    if ":" in parts[0]:
        raise BootstrapError(f"Entry arsip memakai prefix drive (ditolak): {member_name!r}")
    if any(part == ".." for part in parts):
        raise BootstrapError(
            f"Entry arsip mengandung path traversal '..' (ditolak): {member_name!r}"
        )
    return parts[-1]


def _extract_from_tar_gz(
    archive_path: Path,
    target_name: str,
    dest_path: Path,
    *,
    max_bytes: int = MAX_BINARY_BYTES,
) -> None:
    """Ekstrak persis 1 file reguler bernama `target_name` dari `.tar.gz` tanpa `extractall()`."""
    matches: list[tarfile.TarInfo] = []
    try:
        with tarfile.open(archive_path, mode="r:gz") as tf:
            for member in tf.getmembers():
                basename = _validate_archive_member_path(member.name)
                if member.issym() or member.islnk():
                    raise BootstrapError(
                        f"Arsip mengandung symlink/hardlink yang ditolak: {member.name!r}"
                    )
                if member.isdir():
                    continue
                if not member.isreg():
                    raise BootstrapError(
                        f"Arsip mengandung entry non-reguler yang ditolak: {member.name!r}"
                    )
                if basename == target_name:
                    matches.append(member)

            if len(matches) != 1:
                raise BootstrapError(
                    f"Diharapkan tepat 1 biner '{target_name}' di arsip, ditemukan {len(matches)}."
                )
            chosen = matches[0]
            if chosen.size > max_bytes:
                raise BootstrapError(
                    f"Ukuran biner '{target_name}' ({chosen.size} byte) melebihi batas {max_bytes}."
                )
            src_fh = tf.extractfile(chosen)
            if src_fh is None:
                raise BootstrapError(f"Gagal membaca isi '{target_name}' dari arsip tar.gz.")
            with src_fh, dest_path.open("wb") as out_fh:
                _copy_bounded_stream(src_fh, out_fh, max_bytes=max_bytes)
    except tarfile.TarError as exc:
        raise BootstrapError(f"Arsip tar.gz rusak atau tidak valid: {exc}") from exc


def _extract_from_zip_files(
    archive_path: Path,
    expected_names: Sequence[str],
    staging_dir: Path,
    *,
    tool_prefix: str,
    max_bytes: int = MAX_BINARY_BYTES,
) -> dict[str, Path]:
    """Ekstrak tepat 1 file reguler untuk setiap nama di `expected_names` tanpa `extractall()`."""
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
                        f"Arsip zip mengandung symlink yang ditolak: {info.filename!r}"
                    )
                if info.is_dir():
                    continue
                file_type = stat.S_IFMT(unix_mode)
                if file_type != 0 and not stat.S_ISREG(unix_mode):
                    raise BootstrapError(
                        f"Arsip zip mengandung entry non-reguler yang ditolak: {info.filename!r}"
                    )
                if basename in matches:
                    matches[basename].append(info)

            total_declared = 0
            for name in unique_names:
                found = matches[name]
                if len(found) != 1:
                    raise BootstrapError(
                        f"Diharapkan tepat 1 berkas '{name}' di arsip zip, ditemukan {len(found)}."
                    )
                total_declared += found[0].file_size
                if total_declared > max_bytes:
                    raise BootstrapError(
                        f"Total ukuran hasil ekstraksi ({total_declared} byte) "
                        f"melebihi batas {max_bytes}."
                    )

            total_written = 0
            for name in unique_names:
                chosen = matches[name][0]
                remaining = max_bytes - total_written
                if remaining < 0:
                    raise BootstrapError(
                        f"Ukuran data melebihi batas keamanan ({max_bytes} byte)."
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
        raise BootstrapError(f"Arsip zip rusak atau tidak valid: {exc}") from exc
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
    """Ekstrak persis 1 file reguler bernama `target_name` dari `.zip` tanpa `extractall()`."""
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
    """Pasang 1 biner terpin (+ companion_files bila ada) secara atomik."""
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
                f"Checksum SHA-256 tidak cocok untuk {asset.asset_name}: "
                f"diharapkan {asset.sha256}, didapat {actual_sha256}."
            )

        if asset.archive_format == "raw":
            if asset.companion_files:
                raise BootstrapError("Format 'raw' tidak mendukung companion_files.")
            staged_files[asset.target_name] = dl_path
        elif asset.archive_format == "tar.gz":
            if asset.companion_files:
                raise BootstrapError("Format 'tar.gz' tidak mendukung companion_files.")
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
            raise BootstrapError(f"Format arsip tidak dikenal: {asset.archive_format!r}")

        if os_name != "windows" and sys.platform != "win32":
            os.chmod(staged_files[asset.target_name], 0o755)

        # Pasang companion_files dulu lalu target binary secara atomik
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
    if force:
        return list(ecosystems)
    missing: list[str] = []
    for eco in ecosystems:
        db_zip = osv_db_dir / "osv-scalibr" / eco / "all.zip"
        if not db_zip.is_file():
            missing.append(eco)
    return missing


def run_bootstrap(
    *,
    settings: AppSettings | None = None,
    bin_dir: Path | None = None,
    with_scorecard: bool = False,
    skip_osv_db: bool = False,
    force: bool = False,
    dry_run: bool = False,
    platform_name: str | None = None,
    machine: str | None = None,
    downloader: Callable[[str, Path], str] = download_file,
    osv_db_downloader: Callable[..., CommandResult] = download_offline_databases,
) -> dict[str, object]:
    """Jalankan alur bootstrap biner scanner dan seed awal database offline OSV."""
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
        print(f"[DRY-RUN] Platform terdeteksi: {os_name}/{arch}")
        print(f"[DRY-RUN] Direktori biner target: {target_bin_dir}")
        for asset in assets:
            would_skip = not force and _is_already_installed(
                target_bin_dir, asset, existing_manifest
            )
            action = "skip (sudah terpasang)" if would_skip else "unduh & verifikasi SHA-256"
            tool_results[asset.tool] = "would-skip" if would_skip else "would-install"
            print(f"  - {asset.tool} {asset.version}: {action} <- {asset.url}")
        for tool_name in unavailable_tools:
            tool_results[tool_name] = "unavailable"
            print(
                f"  - {tool_name}: belum tersedia untuk platform {os_name}/{arch} (dilewati)."
            )
        if skip_osv_db:
            osv_status = "skipped (--skip-osv-db)"
        else:
            needed = _missing_osv_ecosystems(
                active_settings.osv_db_dir, DEFAULT_OSV_ECOSYSTEMS, force=force
            )
            osv_status = (
                f"would-seed ({', '.join(needed)})" if needed else "would-skip (sudah tersedia)"
            )
        print(f"[DRY-RUN] Seed database offline OSV ({active_settings.osv_db_dir}): {osv_status}")
        return {
            "platform": (os_name, arch),
            "bin_dir": target_bin_dir,
            "tools": tool_results,
            "osv_db": osv_status,
        }

    active_settings.ensure_dirs()
    target_bin_dir.mkdir(parents=True, exist_ok=True)

    # Pasang biner secara berurutan (osv-scanner selalu selesai sebelum seed osv-db)
    for asset in assets:
        status = install_tool_asset(
            asset,
            target_bin_dir,
            os_name=os_name,
            force=force,
            downloader=downloader,
        )
        tool_results[asset.tool] = status
        label = "terpasang" if status == "installed" else "dilewati (sudah sesuai manifest)"
        installed_path = target_bin_dir / asset.target_name
        print(f"[bootstrap] {asset.tool} {asset.version}: {label} ({installed_path})")

    for tool_name in unavailable_tools:
        tool_results[tool_name] = "unavailable"
        print(
            f"[bootstrap] Catatan: {tool_name} belum tersedia di rilis resmi untuk "
            f"platform {os_name}/{arch} (dilewati)."
        )

    if skip_osv_db:
        osv_status = "skipped"
        print("[bootstrap] Seed database offline OSV dilewati (--skip-osv-db).")
    else:
        needed = _missing_osv_ecosystems(
            active_settings.osv_db_dir, DEFAULT_OSV_ECOSYSTEMS, force=force
        )
        if not needed:
            osv_status = "skipped"
            print(
                f"[bootstrap] Database offline OSV ({', '.join(DEFAULT_OSV_ECOSYSTEMS)}) "
                "sudah tersedia."
            )
        else:
            print(
                f"[bootstrap] Memperbarui database offline OSV untuk ekosistem: "
                f"{', '.join(needed)}..."
            )
            # Pastikan biner osv-scanner yang baru dipasang dapat ditemukan bila --bin-dir kustom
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
                    f"Gagal memperbarui database offline OSV: {cmd_result.error_message}"
                )
            if cmd_result.returncode != 0:
                detail = (cmd_result.stderr or cmd_result.stdout or "").strip()
                raise BootstrapError(
                    f"Gagal memperbarui database offline OSV (exit={cmd_result.returncode}): "
                    f"{detail[:300]}"
                )
            osv_status = f"seeded ({', '.join(needed)})"
            print(f"[bootstrap] Database offline OSV selesai diperbarui ({', '.join(needed)}).")

    return {
        "platform": (os_name, arch),
        "bin_dir": target_bin_dir,
        "tools": tool_results,
        "osv_db": osv_status,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Unduh dan verifikasi SHA-256 biner scanner Tahap 1 ke data_dir/bin "
            "serta seed awal database offline OSV-Scanner."
        )
    )
    parser.add_argument(
        "--with-scorecard",
        action="store_true",
        help="Ikut mengunduh biner opsional OpenSSF Scorecard (v5.7.0).",
    )
    parser.add_argument(
        "--skip-osv-db",
        action="store_true",
        help="Lewati seed database offline OSV-Scanner (npm & crates.io).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Unduh ulang biner dan perbarui ulang database offline OSV meski sudah ada.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Tampilkan rencana instalasi tanpa menulis file atau mengakses jaringan.",
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=None,
        help="Direktori target biner opsional (default: AppSettings.from_env().bin_dir).",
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
            force=args.force,
            dry_run=args.dry_run,
        )
    except BootstrapError as exc:
        print(f"Error bootstrap: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
