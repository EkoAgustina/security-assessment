"""Cross-platform offline unit tests for binary bootstrapper and scripts/setup.py."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from oss_assess import bootstrap
from oss_assess.config import AppSettings
from oss_assess.subprocess_runner import CommandResult

HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_setup_module():
    setup_path = REPO_ROOT / "scripts" / "setup.py"
    spec = importlib.util.spec_from_file_location("oss_assess_setup_script", setup_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_tar_gz_bytes(entries: list[tuple[str, bytes | None, str]]) -> bytes:
    """Bangun arsip .tar.gz sintetis. kind: 'file' | 'symlink' | 'hardlink'."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "file":
                payload = data or b""
                info.type = tarfile.REGTYPE
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = "other"
                tf.addfile(info)
    return buf.getvalue()


def _make_zip_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Bangun arsip .zip sintetis dengan external_attr opsional (unix mode << 16)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        for name, data, unix_mode in entries:
            info = zipfile.ZipInfo(filename=name)
            if unix_mode:
                info.external_attr = unix_mode << 16
            zf.writestr(info, data)
    return buf.getvalue()


@pytest.mark.parametrize(
    ("plat", "arch", "expected"),
    [
        ("darwin", "arm64", ("darwin", "arm64")),
        ("darwin", "aarch64", ("darwin", "arm64")),
        ("darwin", "x86_64", ("darwin", "amd64")),
        ("linux", "AMD64", ("linux", "amd64")),
        ("linux", "aarch64", ("linux", "arm64")),
        ("win32", "AMD64", ("windows", "amd64")),
        ("win32", "ARM64", ("windows", "arm64")),
    ],
)
def test_detect_platform_normalization(plat: str, arch: str, expected: tuple[str, str]) -> None:
    assert bootstrap.detect_platform(platform_name=plat, machine=arch) == expected


@pytest.mark.parametrize(
    ("plat", "arch"),
    [
        ("freebsd14", "amd64"),
        ("darwin", "riscv64"),
        ("linux", "i386"),
        ("win32", "mips"),
    ],
)
def test_detect_platform_rejects_unsupported(plat: str, arch: str) -> None:
    with pytest.raises(bootstrap.BootstrapError):
        bootstrap.detect_platform(platform_name=plat, machine=arch)


def test_release_catalog_has_valid_sha256_and_github_https_urls() -> None:
    expected_all_platforms = {
        ("darwin", "amd64"),
        ("darwin", "arm64"),
        ("linux", "amd64"),
        ("linux", "arm64"),
        ("windows", "amd64"),
        ("windows", "arm64"),
    }
    expected_no_win_arm64 = expected_all_platforms - {("windows", "arm64")}

    assert bootstrap.MAX_DOWNLOAD_BYTES == 250 * 1024 * 1024
    assert bootstrap.MAX_BINARY_BYTES == 250 * 1024 * 1024
    assert bootstrap.DOWNLOAD_TIMEOUT_SECONDS == 300
    assert set(bootstrap.RELEASE_CATALOG) == {
        "osv-scanner",
        "gitleaks",
        "actionlint",
        "trivy",
        "syft",
        "grype",
        "opengrep",
        "gh",
        "cosign",
        "scorecard",
    }

    total_entries = 0
    for tool_name, platform_map in bootstrap.RELEASE_CATALOG.items():
        expected = (
            expected_no_win_arm64
            if tool_name in {"trivy", "grype", "opengrep", "cosign"}
            else expected_all_platforms
        )
        assert set(platform_map) == expected, f"Platform incomplete for {tool_name}"
        for asset in platform_map.values():
            total_entries += 1
            assert HEX_64_RE.fullmatch(asset.sha256), f"Invalid SHA-256: {asset.asset_name}"
            assert asset.url.startswith("https://github.com/"), f"Invalid URL: {asset.url}"
            assert bootstrap.validate_download_url(asset.url) == asset.url

    assert total_entries == 56
    trivy_asset = bootstrap.RELEASE_CATALOG["trivy"][("darwin", "arm64")]
    assert trivy_asset.version == "v0.77.0"
    assert trivy_asset.version != "v0.69.4"
    assert bootstrap.RELEASE_CATALOG["syft"][("windows", "arm64")].version == "v1.58.0"
    assert bootstrap.RELEASE_CATALOG["grype"][("darwin", "arm64")].version == "v0.124.0"
    assert bootstrap.RELEASE_CATALOG["gh"][("windows", "arm64")].version == "v2.108.0"
    assert bootstrap.RELEASE_CATALOG["cosign"][("darwin", "arm64")].version == "v3.1.7"

    win_og = bootstrap.RELEASE_CATALOG["opengrep"][("windows", "amd64")]
    assert win_og.target_name == "opengrep.exe"
    assert win_og.companion_files == (
        "libgcc_s_seh-1.dll",
        "libgmp-10.dll",
        "libpcre2-8-0.dll",
        "libstdc++-6.dll",
        "libwinpthread-1.dll",
        "libzstd-1.dll",
    )


@pytest.mark.parametrize(
    "allowed_url",
    [
        "https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_darwin_arm64",
        "https://objects.githubusercontent.com/github-production-release-asset/12345",
        "https://release-assets.githubusercontent.com/github-production-release-asset/67890",
    ],
)
def test_redirect_and_url_validation_allows_github_hosts(allowed_url: str) -> None:
    assert bootstrap.validate_download_url(allowed_url) == allowed_url
    handler = bootstrap._SafeRedirectHandler()
    req = urllib.request.Request("https://github.com/org/repo/releases/download/v1/tool")
    redirected = handler.redirect_request(req, None, 302, "Found", {}, allowed_url)
    assert redirected is not None
    assert redirected.full_url == allowed_url


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://github.com/google/osv-scanner/releases/download/v2.8.1/file",
        "http://objects.githubusercontent.com/asset",
        "https://evil.example.com/asset",
        "https://evilgithubusercontent.com/asset",
        "https://github.com.evil.example/asset",
        "https://user:pass@github.com/asset",
        "file:///etc/passwd",
    ],
)
def test_redirect_and_url_validation_blocks_unsafe_hosts(blocked_url: str) -> None:
    with pytest.raises(bootstrap.BootstrapError):
        bootstrap.validate_download_url(blocked_url)
    handler = bootstrap._SafeRedirectHandler()
    req = urllib.request.Request("https://github.com/org/repo/releases/download/v1/tool")
    with pytest.raises(bootstrap.BootstrapError):
        handler.redirect_request(req, None, 302, "Found", {}, blocked_url)


def test_install_raw_targz_zip_idempotent_and_hash_mismatch(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"

    # 1. Raw binary + idempotensi
    raw_bytes = b"#!/bin/sh\necho osv\n"
    raw_asset = bootstrap.ToolAsset(
        tool="osv-scanner",
        version="v2.8.1",
        repo="google/osv-scanner",
        asset_name="osv-scanner_darwin_arm64",
        sha256=_sha256_bytes(raw_bytes),
        archive_format="raw",
        target_name="osv-scanner",
    )
    download_calls = 0

    def fake_raw_download(_url: str, dest: Path) -> str:
        nonlocal download_calls
        download_calls += 1
        dest.write_bytes(raw_bytes)
        return _sha256_bytes(raw_bytes)

    assert (
        bootstrap.install_tool_asset(
            raw_asset, bin_dir, os_name="darwin", downloader=fake_raw_download
        )
        == "installed"
    )
    assert (bin_dir / "osv-scanner").read_bytes() == raw_bytes
    assert download_calls == 1

    # Manifest tersimpan & run kedua di-skip
    manifest_data = json.loads((bin_dir / bootstrap.MANIFEST_FILENAME).read_text(encoding="utf-8"))
    assert manifest_data["tools"]["osv-scanner"]["sha256"] == raw_asset.sha256
    assert (
        bootstrap.install_tool_asset(
            raw_asset, bin_dir, os_name="darwin", downloader=fake_raw_download
        )
        == "skipped"
    )
    assert download_calls == 1

    # 2. tar.gz extraction
    gl_payload = b"ELF-gitleaks-binary"
    tar_bytes = _make_tar_gz_bytes(
        [
            ("README.md", b"readme", "file"),
            ("gitleaks", gl_payload, "file"),
        ]
    )
    tar_asset = bootstrap.ToolAsset(
        tool="gitleaks",
        version="v8.30.1",
        repo="gitleaks/gitleaks",
        asset_name="gitleaks_8.30.1_darwin_arm64.tar.gz",
        sha256=_sha256_bytes(tar_bytes),
        archive_format="tar.gz",
        target_name="gitleaks",
    )

    def fake_tar_download(_url: str, dest: Path) -> str:
        dest.write_bytes(tar_bytes)
        return _sha256_bytes(tar_bytes)

    assert (
        bootstrap.install_tool_asset(
            tar_asset, bin_dir, os_name="darwin", downloader=fake_tar_download
        )
        == "installed"
    )
    assert (bin_dir / "gitleaks").read_bytes() == gl_payload

    # 3. zip extraction (Windows)
    al_payload = b"MZ-actionlint-exe"
    zip_bytes = _make_zip_bytes(
        [
            ("LICENSE", b"MIT", 0o100644),
            ("actionlint.exe", al_payload, 0o100755),
        ]
    )
    zip_asset = bootstrap.ToolAsset(
        tool="actionlint",
        version="v1.7.12",
        repo="rhysd/actionlint",
        asset_name="actionlint_1.7.12_windows_amd64.zip",
        sha256=_sha256_bytes(zip_bytes),
        archive_format="zip",
        target_name="actionlint.exe",
    )

    def fake_zip_download(_url: str, dest: Path) -> str:
        dest.write_bytes(zip_bytes)
        return _sha256_bytes(zip_bytes)

    assert (
        bootstrap.install_tool_asset(
            zip_asset, bin_dir, os_name="windows", downloader=fake_zip_download
        )
        == "installed"
    )
    assert (bin_dir / "actionlint.exe").read_bytes() == al_payload

    # 4. Hash mismatch -> fails and cleans up temporary files
    bad_asset = bootstrap.ToolAsset(
        tool="scorecard",
        version="v5.7.0",
        repo="ossf/scorecard",
        asset_name="scorecard_5.7.0_darwin_arm64.tar.gz",
        sha256="0" * 64,
        archive_format="tar.gz",
        target_name="scorecard",
    )
    with pytest.raises(bootstrap.BootstrapError, match="SHA-256 mismatch"):
        bootstrap.install_tool_asset(
            bad_asset, bin_dir, os_name="darwin", downloader=fake_tar_download
        )
    assert not (bin_dir / "scorecard").exists()
    leftover_temps = [p for p in bin_dir.iterdir() if p.name.startswith(".scorecard.")]
    assert leftover_temps == []


def test_archive_extraction_rejects_path_traversal_and_symlinks(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"

    # tar.gz berisi ../evil
    evil_tar = _make_tar_gz_bytes(
        [
            ("../evil", b"boom", "file"),
            ("gitleaks", b"ok", "file"),
        ]
    )
    evil_tar_asset = bootstrap.ToolAsset(
        tool="gitleaks",
        version="v8.30.1",
        repo="gitleaks/gitleaks",
        asset_name="evil.tar.gz",
        sha256=_sha256_bytes(evil_tar),
        archive_format="tar.gz",
        target_name="gitleaks",
    )
    with pytest.raises(bootstrap.BootstrapError, match="path traversal"):
        bootstrap.install_tool_asset(
            evil_tar_asset,
            bin_dir,
            os_name="linux",
            downloader=lambda _u, d: (d.write_bytes(evil_tar), _sha256_bytes(evil_tar))[1],
        )

    # tar.gz berisi symlink
    sym_tar = _make_tar_gz_bytes(
        [
            ("gitleaks", None, "symlink"),
        ]
    )
    sym_tar_asset = bootstrap.ToolAsset(
        tool="gitleaks",
        version="v8.30.1",
        repo="gitleaks/gitleaks",
        asset_name="sym.tar.gz",
        sha256=_sha256_bytes(sym_tar),
        archive_format="tar.gz",
        target_name="gitleaks",
    )
    with pytest.raises(bootstrap.BootstrapError, match="symlink"):
        bootstrap.install_tool_asset(
            sym_tar_asset,
            bin_dir,
            os_name="linux",
            downloader=lambda _u, d: (d.write_bytes(sym_tar), _sha256_bytes(sym_tar))[1],
        )

    # zip berisi ../evil
    evil_zip = _make_zip_bytes([("../evil.exe", b"boom", 0o100755)])
    evil_zip_asset = bootstrap.ToolAsset(
        tool="actionlint",
        version="v1.7.12",
        repo="rhysd/actionlint",
        asset_name="evil.zip",
        sha256=_sha256_bytes(evil_zip),
        archive_format="zip",
        target_name="actionlint.exe",
    )
    with pytest.raises(bootstrap.BootstrapError, match="path traversal"):
        bootstrap.install_tool_asset(
            evil_zip_asset,
            bin_dir,
            os_name="windows",
            downloader=lambda _u, d: (d.write_bytes(evil_zip), _sha256_bytes(evil_zip))[1],
        )

    # zip berisi symlink (0o120777)
    sym_zip = _make_zip_bytes([("actionlint.exe", b"/etc/passwd", 0o120777)])
    sym_zip_asset = bootstrap.ToolAsset(
        tool="actionlint",
        version="v1.7.12",
        repo="rhysd/actionlint",
        asset_name="sym.zip",
        sha256=_sha256_bytes(sym_zip),
        archive_format="zip",
        target_name="actionlint.exe",
    )
    with pytest.raises(bootstrap.BootstrapError, match="symlink"):
        bootstrap.install_tool_asset(
            sym_zip_asset,
            bin_dir,
            os_name="windows",
            downloader=lambda _u, d: (d.write_bytes(sym_zip), _sha256_bytes(sym_zip))[1],
        )


def test_bootstrap_dry_run_creates_no_files_and_calls_no_network(tmp_path: Path) -> None:
    data_dir = tmp_path / "fresh-data"
    settings = AppSettings(data_dir=data_dir, start_worker=False)

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("Tidak boleh memanggil jaringan/downloader saat --dry-run")

    result = bootstrap.run_bootstrap(
        settings=settings,
        dry_run=True,
        platform_name="darwin",
        machine="arm64",
        downloader=fail_if_called,
        osv_db_downloader=fail_if_called,
    )
    assert not data_dir.exists()
    assert set(result["tools"]) == {
        "osv-scanner",
        "gitleaks",
        "actionlint",
        "trivy",
        "syft",
        "grype",
        "opengrep",
        "gh",
        "cosign",
    }
    assert result["grype_db"] == "would-seed"


def test_opengrep_zip_companion_files_missing_dll_and_cumulative_limit(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    dlls = (
        "libgcc_s_seh-1.dll",
        "libgmp-10.dll",
        "libpcre2-8-0.dll",
        "libstdc++-6.dll",
        "libwinpthread-1.dll",
        "libzstd-1.dll",
    )
    entries = [("opengrep/opengrep.exe", b"MZ-opengrep-exe", 0o100755)] + [
        (f"opengrep/{dll}", f"dll-{dll}".encode(), 0o100644) for dll in dlls
    ]
    zip_bytes = _make_zip_bytes(entries)
    asset = bootstrap.ToolAsset(
        tool="opengrep",
        version="v2.3.0",
        repo="opengrep/opengrep",
        asset_name="opengrep_windows_x86.zip",
        sha256=_sha256_bytes(zip_bytes),
        archive_format="zip",
        target_name="opengrep.exe",
        companion_files=dlls,
    )

    def fake_dl(_url: str, dest: Path) -> str:
        dest.write_bytes(zip_bytes)
        return _sha256_bytes(zip_bytes)

    assert (
        bootstrap.install_tool_asset(asset, bin_dir, os_name="windows", downloader=fake_dl)
        == "installed"
    )
    assert (bin_dir / "opengrep.exe").read_bytes() == b"MZ-opengrep-exe"
    for dll in dlls:
        assert (bin_dir / dll).read_bytes() == f"dll-{dll}".encode()

    # Idempoten saat seluruh companion_files ada
    assert (
        bootstrap.install_tool_asset(asset, bin_dir, os_name="windows", downloader=fake_dl)
        == "skipped"
    )

    # Jika 1 DLL hilang, tidak lagi dianggap terpasang
    (bin_dir / "libzstd-1.dll").unlink()
    assert (
        bootstrap.install_tool_asset(asset, bin_dir, os_name="windows", downloader=fake_dl)
        == "installed"
    )
    assert (bin_dir / "libzstd-1.dll").is_file()

    # Arsip dengan 1 DLL hilang -> error & tidak ada temp file tersisa
    incomplete_zip = _make_zip_bytes(entries[:-1])
    bad_asset = bootstrap.ToolAsset(
        tool="opengrep",
        version="v2.3.0",
        repo="opengrep/opengrep",
        asset_name="incomplete.zip",
        sha256=_sha256_bytes(incomplete_zip),
        archive_format="zip",
        target_name="opengrep.exe",
        companion_files=dlls,
    )
    clean_dir = tmp_path / "bin-missing"
    with pytest.raises(bootstrap.BootstrapError, match="libzstd-1.dll"):
        bootstrap.install_tool_asset(
            bad_asset,
            clean_dir,
            os_name="windows",
            downloader=lambda _u, d: (d.write_bytes(incomplete_zip), _sha256_bytes(incomplete_zip))[
                1
            ],
        )
    assert [p for p in clean_dir.iterdir() if p.name.startswith(".opengrep.")] == []

    # Exceeding cumulative max_binary_bytes -> error and clean temporary files
    limit_dir = tmp_path / "bin-limit"
    with pytest.raises(bootstrap.BootstrapError, match="exceeds limit"):
        bootstrap.install_tool_asset(
            asset,
            limit_dir,
            os_name="windows",
            downloader=fake_dl,
            max_binary_bytes=32,
        )
    assert [p for p in limit_dir.iterdir() if p.name.startswith(".opengrep.")] == []


def test_bootstrap_windows_arm64_skips_missing_opengrep(tmp_path: Path, capsys) -> None:
    assets = bootstrap.select_assets("windows", "arm64", with_scorecard=False)
    assert [a.tool for a in assets] == ["osv-scanner", "gitleaks", "actionlint", "syft", "gh"]

    settings = AppSettings(data_dir=tmp_path / "win-arm64", start_worker=False)
    res = bootstrap.run_bootstrap(
        settings=settings,
        dry_run=True,
        platform_name="win32",
        machine="ARM64",
    )
    captured = capsys.readouterr()
    for missing_tool in ("trivy", "grype", "opengrep", "cosign"):
        assert res["tools"][missing_tool] == "unavailable"
        assert missing_tool in captured.out
    assert res["grype_db"] == "unavailable"
    assert "windows/arm64" in captured.out


def test_gh_nested_bin_extraction_for_zip_and_tar_gz(tmp_path: Path) -> None:
    bin_dir_zip = tmp_path / "bin-zip"
    gh_zip_bytes = _make_zip_bytes(
        [
            ("gh_2.108.0_macOS_arm64/share/doc/gh", b"doc-not-binary", 0o100644),
            ("gh_2.108.0_macOS_arm64/bin/gh", b"MACHO-gh-binary", 0o100755),
        ]
    )
    gh_zip_asset = bootstrap.ToolAsset(
        tool="gh",
        version="v2.108.0",
        repo="cli/cli",
        asset_name="gh_2.108.0_macOS_arm64.zip",
        sha256=_sha256_bytes(gh_zip_bytes),
        archive_format="zip",
        target_name="gh",
    )
    assert (
        bootstrap.install_tool_asset(
            gh_zip_asset,
            bin_dir_zip,
            os_name="darwin",
            downloader=lambda _u, d: (d.write_bytes(gh_zip_bytes), _sha256_bytes(gh_zip_bytes))[1],
        )
        == "installed"
    )
    assert (bin_dir_zip / "gh").read_bytes() == b"MACHO-gh-binary"

    bin_dir_tar = tmp_path / "bin-tar"
    gh_tar_bytes = _make_tar_gz_bytes(
        [
            ("gh_2.108.0_linux_arm64/share/man/gh", b"man-not-binary", "file"),
            ("gh_2.108.0_linux_arm64/bin/gh", b"ELF-gh-binary", "file"),
        ]
    )
    gh_tar_asset = bootstrap.ToolAsset(
        tool="gh",
        version="v2.108.0",
        repo="cli/cli",
        asset_name="gh_2.108.0_linux_arm64.tar.gz",
        sha256=_sha256_bytes(gh_tar_bytes),
        archive_format="tar.gz",
        target_name="gh",
    )
    assert (
        bootstrap.install_tool_asset(
            gh_tar_asset,
            bin_dir_tar,
            os_name="linux",
            downloader=lambda _u, d: (d.write_bytes(gh_tar_bytes), _sha256_bytes(gh_tar_bytes))[1],
        )
        == "installed"
    )
    assert (bin_dir_tar / "gh").read_bytes() == b"ELF-gh-binary"


def test_bootstrap_grype_offline_db_seeding_and_skip_when_present(
    monkeypatch, tmp_path: Path
) -> None:
    settings = AppSettings(
        data_dir=tmp_path / "grype-data",
        github_token="ghp_SHOULD_NEVER_BE_SENT_12345",
        start_worker=False,
    )
    assert bootstrap.has_grype_offline_db(settings.grype_db_dir) is False

    # Verify download_grype_offline_db passes sanitized env without GITHUB_TOKEN
    recorded_calls: list[tuple[list[str], dict[str, str]]] = []

    class FakeRunner:
        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            recorded_calls.append((list(args), dict(env)))
            return CommandResult(
                args=tuple(args), returncode=0, stdout="", stderr="", duration_ms=1
            )

    dl_res = bootstrap.download_grype_offline_db(
        settings,
        FakeRunner(),
        grype_binary="/fake/bin/grype",
    )
    assert dl_res.returncode == 0
    args, env = recorded_calls[0]
    assert args == ["/fake/bin/grype", "db", "update"]
    assert env["GRYPE_DB_CACHE_DIR"] == str(settings.grype_db_dir.resolve())
    assert env["GRYPE_CHECK_FOR_APP_UPDATE"] == "false"
    assert "GITHUB_TOKEN" not in env

    # Verify has_grype_offline_db detects vulnerability.db and run_bootstrap skips re-seeding
    db_file = settings.grype_db_dir / "5" / "vulnerability.db"
    db_file.parent.mkdir(parents=True, exist_ok=True)
    db_file.write_bytes(b"sqlite-db-placeholder")
    assert bootstrap.has_grype_offline_db(settings.grype_db_dir) is True

    grype_tar = _make_tar_gz_bytes([("grype", b"grype-bin", "file")])
    fake_grype = bootstrap.ToolAsset(
        tool="grype",
        version="v0.124.0",
        repo="anchore/grype",
        asset_name="grype_0.124.0_darwin_arm64.tar.gz",
        sha256=_sha256_bytes(grype_tar),
        archive_format="tar.gz",
        target_name="grype",
    )
    monkeypatch.setattr(bootstrap, "select_assets", lambda *_a, **_kw: [fake_grype])
    monkeypatch.setattr(bootstrap, "missing_platform_tools", lambda *_a, **_kw: [])

    grype_seed_calls = 0

    def fake_grype_seed(*_args, **_kwargs):
        nonlocal grype_seed_calls
        grype_seed_calls += 1
        return CommandResult(args=("grype",), returncode=0, stdout="", stderr="", duration_ms=1)

    res_skip = bootstrap.run_bootstrap(
        settings=settings,
        skip_osv_db=True,
        platform_name="darwin",
        machine="arm64",
        downloader=lambda _u, d: (d.write_bytes(grype_tar), _sha256_bytes(grype_tar))[1],
        grype_db_downloader=fake_grype_seed,
    )
    assert res_skip["grype_db"] == "skipped"
    assert grype_seed_calls == 0

    res_force = bootstrap.run_bootstrap(
        settings=settings,
        skip_osv_db=True,
        force=True,
        platform_name="darwin",
        machine="arm64",
        downloader=lambda _u, d: (d.write_bytes(grype_tar), _sha256_bytes(grype_tar))[1],
        grype_db_downloader=fake_grype_seed,
    )
    assert res_force["grype_db"] == "seeded"
    assert grype_seed_calls == 1


def test_bootstrap_installs_osv_scanner_before_seeding_osv_db(
    monkeypatch, tmp_path: Path
) -> None:
    settings = AppSettings(data_dir=tmp_path / "data", start_worker=False)
    events: list[str] = []

    raw_osv = b"osv-bin"
    tar_gl = _make_tar_gz_bytes([("gitleaks", b"gl-bin", "file")])
    tar_al = _make_tar_gz_bytes([("actionlint", b"al-bin", "file")])

    fake_assets = [
        bootstrap.ToolAsset(
            tool="osv-scanner",
            version="v2.8.1",
            repo="google/osv-scanner",
            asset_name="osv-scanner_darwin_arm64",
            sha256=_sha256_bytes(raw_osv),
            archive_format="raw",
            target_name="osv-scanner",
        ),
        bootstrap.ToolAsset(
            tool="gitleaks",
            version="v8.30.1",
            repo="gitleaks/gitleaks",
            asset_name="gitleaks_8.30.1_darwin_arm64.tar.gz",
            sha256=_sha256_bytes(tar_gl),
            archive_format="tar.gz",
            target_name="gitleaks",
        ),
        bootstrap.ToolAsset(
            tool="actionlint",
            version="v1.7.12",
            repo="rhysd/actionlint",
            asset_name="actionlint_1.7.12_darwin_arm64.tar.gz",
            sha256=_sha256_bytes(tar_al),
            archive_format="tar.gz",
            target_name="actionlint",
        ),
    ]
    payload_by_url = {
        fake_assets[0].url: raw_osv,
        fake_assets[1].url: tar_gl,
        fake_assets[2].url: tar_al,
    }
    monkeypatch.setattr(bootstrap, "select_assets", lambda *_a, **_kw: fake_assets)

    def fake_download(url: str, dest: Path) -> str:
        tool = next(a.tool for a in fake_assets if a.url == url)
        events.append(f"install:{tool}")
        data = payload_by_url[url]
        dest.write_bytes(data)
        return _sha256_bytes(data)

    def fake_osv_seed(seed_settings: AppSettings, *, ecosystems=(), target_dir=None):
        assert (seed_settings.bin_dir / "osv-scanner").is_file()
        events.append(f"seed:{','.join(ecosystems)}")
        return CommandResult(
            args=("osv-scanner",), returncode=0, stdout="", stderr="", duration_ms=1
        )

    res = bootstrap.run_bootstrap(
        settings=settings,
        platform_name="darwin",
        machine="arm64",
        downloader=fake_download,
        osv_db_downloader=fake_osv_seed,
    )
    assert events == [
        "install:osv-scanner",
        "install:gitleaks",
        "install:actionlint",
        "seed:npm,crates.io,PyPI,Go",
    ]
    assert res["osv_db"] == "seeded (npm, crates.io, PyPI, Go)"


def test_missing_osv_ecosystems_preserves_canonical_casing_and_seeds_all_four(
    tmp_path: Path,
) -> None:
    from oss_assess import osv_db

    osv_db_dir = tmp_path / "osv-db"
    assert bootstrap._missing_osv_ecosystems(
        osv_db_dir, ("npm", "crates.io", "pypi", "go"), force=False
    ) == ["npm", "crates.io", "PyPI", "Go"]

    # Create canonical folders for npm and PyPI only -> crates.io and Go remain missing
    for eco in ("npm", "PyPI"):
        zip_path = osv_db_dir / "osv-scalibr" / eco / "all.zip"
        zip_path.parent.mkdir(parents=True, exist_ok=True)
        zip_path.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    assert bootstrap._missing_osv_ecosystems(
        osv_db_dir, bootstrap.DEFAULT_OSV_ECOSYSTEMS, force=False
    ) == ["crates.io", "Go"]

    # Force mode always requests all canonical ecosystems
    assert bootstrap._missing_osv_ecosystems(
        osv_db_dir, ("npm", "crates.io", "pypi", "go"), force=True
    ) == ["npm", "crates.io", "PyPI", "Go"]

    # Verify synthetic seed lockfiles written for all 4 ecosystems
    seed_dir = tmp_path / "seed-files"
    seed_dir.mkdir()
    unverified = osv_db.write_seed_lockfiles(seed_dir, ("npm", "crates.io", "PyPI", "Go"))
    assert unverified == []
    assert (seed_dir / "package-lock.json").is_file()
    assert (seed_dir / "Cargo.lock").is_file()
    assert (seed_dir / "requirements.txt").read_text(encoding="utf-8") == (
        "osv-seed-placeholder==0.0.0\n"
    )
    go_mod_text = (seed_dir / "go.mod").read_text(encoding="utf-8")
    assert "module example.com/osv-seed-placeholder" in go_mod_text
    assert "require example.com/osv-seed-dep v0.0.0" in go_mod_text


def test_scripts_setup_uses_shell_false_and_ordered_commands(tmp_path: Path) -> None:
    setup_mod = _load_setup_module()
    (tmp_path / "requirements.lock.txt").write_text("zizmor==1.34.0\n", encoding="utf-8")

    recorded: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        recorded.append((list(cmd), dict(kwargs)))
        return SimpleNamespace(returncode=0)

    rc = setup_mod.run_setup(
        ["--with-scorecard", "--skip-osv-db"],
        repo_root=tmp_path,
        platform_name="darwin",
        version_info=(3, 11, 9),
        runner=fake_run,
    )
    assert rc == 0
    assert len(recorded) == 4
    assert recorded[0][0][1:3] == ["-m", "venv"]
    assert recorded[1][0][1:5] == [
        "-m",
        "pip",
        "install",
        "-r",
    ]
    assert recorded[2][0][1:5] == ["-m", "pip", "install", "--no-deps"]
    assert recorded[3][0][1:] == [
        "-m",
        "oss_assess.bootstrap",
        "--with-scorecard",
        "--skip-osv-db",
    ]
    assert recorded[1][0][0].endswith(".venv/bin/python")

    # Cek padanan Windows memakai .venv\Scripts\python.exe
    win_recorded: list[list[str]] = []

    def fake_win_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        win_recorded.append(list(cmd))
        return SimpleNamespace(returncode=0)

    rc_win = setup_mod.run_setup(
        ["--dry-run"],
        repo_root=tmp_path,
        platform_name="win32",
        version_info=(3, 12, 0),
        runner=fake_win_run,
    )
    assert rc_win == 0
    assert Path(win_recorded[1][0]).parts[-3:] == (".venv", "Scripts", "python.exe")
    assert win_recorded[3][-1] == "--dry-run"

    # Verify Python < 3.11 is rejected before running any subprocess
    rc_old = setup_mod.run_setup(
        [],
        repo_root=tmp_path,
        platform_name="linux",
        version_info=(3, 10, 12),
        runner=lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not be called")),
    )
    assert rc_old == 1
