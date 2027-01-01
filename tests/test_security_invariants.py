"""Security invariant tests wajib (static/AST dibatasi hanya pada src/oss_assess/)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from oss_assess.security import SecurityError, ensure_within_base, sanitize_env, validate_github_url

SRC_ROOT = Path(__file__).resolve().parent.parent / "src" / "oss_assess"


def _iter_src_files(suffixes: tuple[str, ...]) -> list[Path]:
    return sorted(
        path for path in SRC_ROOT.rglob("*") if path.is_file() and path.suffix in suffixes
    )


def test_no_shell_true_and_all_subprocess_run_have_safe_kwargs() -> None:
    py_files = _iter_src_files((".py",))
    assert py_files

    run_calls_found = 0
    for file_path in py_files:
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}

            # Dilarang shell=True di mana pun dalam src/oss_assess/
            if "shell" in kw_map:
                shell_val = kw_map["shell"]
                assert isinstance(shell_val, ast.Constant) and shell_val.value is False, (
                    f"{file_path}: shell harus Constant False"
                )

            # Semua subprocess.run wajib punya shell=False, timeout eksplisit, dan env
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                run_calls_found += 1
                assert (
                    "shell" in kw_map
                    and isinstance(kw_map["shell"], ast.Constant)
                    and kw_map["shell"].value is False
                )
                assert "timeout" in kw_map, f"{file_path}: subprocess.run wajib punya timeout"
                assert "env" in kw_map, f"{file_path}: subprocess.run wajib punya env tersanitasi"

    assert run_calls_found >= 1


def test_no_docker_or_unsafe_xss_or_cdn_patterns_in_src() -> None:
    forbidden_python = ("docker run", "docker-compose", "import docker", "from docker", "Markup(")
    for file_path in _iter_src_files((".py",)):
        text = file_path.read_text(encoding="utf-8")
        for token in forbidden_python:
            assert token not in text, f"Pola terlarang '{token}' ditemukan di {file_path}"

    forbidden_web = (
        "|safe",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "fonts.googleapis.com",
        "unpkg.com",
        "jsdelivr.net",
        "cdnjs.cloudflare.com",
        "https://cdn",
        "http://cdn",
    )
    web_files = _iter_src_files((".html", ".js", ".css"))
    rel_web = {p.relative_to(SRC_ROOT).as_posix() for p in web_files}
    assert "frontend/templates/index.html" in rel_web
    assert "frontend/templates/detail.html" in rel_web
    assert "frontend/static/app.js" in rel_web
    assert "frontend/static/style.css" in rel_web
    for file_path in web_files:
        text = file_path.read_text(encoding="utf-8")
        for token in forbidden_web:
            assert token not in text, f"Pola terlarang '{token}' ditemukan di {file_path}"


def test_osv_scanner_uses_strict_offline_flag() -> None:
    osv_path = SRC_ROOT / "scanners" / "osv_scanner.py"
    text = osv_path.read_text(encoding="utf-8")
    assert '"--offline"' in text
    assert '"--offline-vulnerabilities"' not in text


def test_sanitize_env_strips_all_secrets_by_default(tmp_path: Path) -> None:
    fake_host_env = {
        "PATH": "/usr/bin:/bin",
        "GITHUB_TOKEN": "ghp_SHOULD_BE_REMOVED_123456789",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
        "OPENAI_API_KEY": "sk-secret",
        "NPM_TOKEN": "npm-secret",
        "SSH_AUTH_SOCK": "/tmp/agent.sock",
    }
    clean = sanitize_env(cache_dir=tmp_path / "cache", base_env=fake_host_env, is_git_command=True)
    assert clean["GIT_TERMINAL_PROMPT"] == "0"
    assert clean["HOME"] == str((tmp_path / "cache").resolve())
    for secret_key in (
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "OPENAI_API_KEY",
        "NPM_TOKEN",
        "SSH_AUTH_SOCK",
    ):
        assert secret_key not in clean


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://github.com/octocat/hello-world",
        "file:///etc/passwd",
        "ssh://git@github.com/octocat/hello-world.git",
        "git@github.com:octocat/hello-world.git",
        "https://127.0.0.1/octocat/hello-world",
        "https://localhost/octocat/hello-world",
        "https://user@github.com/octocat/hello-world",
        "https://github.com/octocat/hello-world?foo=bar",
        "https://github.com/octocat/hello-world#frag",
        "https://evil.com/octocat/hello-world",
        "-c",
        "--upload-pack=evil",
        "https://github.com/octocat/hello-world\nfoo",
    ],
)
def test_validate_github_url_rejects_malicious_inputs(bad_url: str) -> None:
    with pytest.raises(SecurityError):
        validate_github_url(bad_url)


@pytest.mark.parametrize(
    "bad_ref",
    [
        "-b",
        "--evil",
        "main..dev",
        "refs//heads/main",
        "main@{0}",
        "main.lock",
        "main branch",
        "main\n",
    ],
)
def test_validate_github_url_rejects_malicious_refs(bad_ref: str) -> None:
    with pytest.raises(SecurityError):
        validate_github_url("https://github.com/octocat/hello-world", bad_ref)


def test_validate_github_url_normalizes_valid_url() -> None:
    parsed = validate_github_url("https://github.com/octocat/hello-world.git", "v1.2.3")
    assert parsed.owner == "octocat"
    assert parsed.repo == "hello-world"
    assert parsed.display_url == "https://github.com/octocat/hello-world"
    assert parsed.clone_url == "https://github.com/octocat/hello-world.git"
    assert parsed.ref == "v1.2.3"


def test_ensure_within_base_blocks_path_traversal(tmp_path: Path) -> None:
    base = tmp_path / "clones"
    base.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(SecurityError):
        ensure_within_base(base / ".." / "outside", base)
    with pytest.raises(SecurityError):
        ensure_within_base(base, base, allow_equal=False)

    valid = ensure_within_base(base / "job-1", base)
    assert valid == (base / "job-1").resolve()


def test_default_data_dir_cross_platform_and_bin_dir(monkeypatch, tmp_path: Path) -> None:
    from oss_assess import config

    fake_home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    # macOS (darwin)
    monkeypatch.setattr(config.sys, "platform", "darwin")
    assert config.default_data_dir() == (
        fake_home / "Library" / "Application Support" / "oss-security-assessment"
    )

    # Windows (win32) dengan & tanpa LOCALAPPDATA
    monkeypatch.setattr(config.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "win-local"))
    assert config.default_data_dir() == tmp_path / "win-local" / "oss-security-assessment"
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert config.default_data_dir() == (
        fake_home / "AppData" / "Local" / "oss-security-assessment"
    )

    # Linux / POSIX dengan & tanpa XDG_DATA_HOME
    monkeypatch.setattr(config.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    assert config.default_data_dir() == tmp_path / "xdg-data" / "oss-security-assessment"
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    assert config.default_data_dir() == (
        fake_home / ".local" / "share" / "oss-security-assessment"
    )

    # AppSettings.bin_dir ikut dibuat oleh ensure_dirs()
    settings = config.AppSettings(data_dir=tmp_path / "app-data", start_worker=False)
    assert settings.bin_dir == (tmp_path / "app-data").resolve() / "bin"
    settings.ensure_dirs()
    assert settings.bin_dir.is_dir()


def test_sanitize_env_windows_isolation_and_safe_default_path(
    monkeypatch, tmp_path: Path
) -> None:
    import os

    from oss_assess import security

    monkeypatch.setattr(security.sys, "platform", "win32")
    monkeypatch.delenv("SystemRoot", raising=False)
    monkeypatch.delenv("SYSTEMROOT", raising=False)
    assert security.get_safe_default_path() == os.pathsep.join(
        (r"C:\Windows\System32", r"C:\Windows")
    )

    monkeypatch.setenv("SystemRoot", r"D:\WinOS")
    assert security.get_safe_default_path() == os.pathsep.join(
        (r"D:\WinOS\System32", r"D:\WinOS")
    )

    fake_win_env = {
        "SystemRoot": r"D:\WinOS",
        "COMSPEC": r"D:\WinOS\System32\cmd.exe",
        "PATHEXT": ".COM;.EXE;.BAT;.CMD",
        "WINDIR": r"D:\WinOS",
        "GITHUB_TOKEN": "ghp_SHOULD_BE_REMOVED_123456789",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
        "OPENAI_API_KEY": "sk-secret",
    }
    cache_dir = tmp_path / "win-cache"
    clean = sanitize_env(cache_dir=cache_dir, base_env=fake_win_env)
    resolved_cache = str(cache_dir.resolve())

    assert clean["PATH"] == os.pathsep.join((r"D:\WinOS\System32", r"D:\WinOS"))
    assert clean["SYSTEMROOT"] == r"D:\WinOS"
    assert clean["COMSPEC"] == r"D:\WinOS\System32\cmd.exe"
    assert clean["PATHEXT"] == ".COM;.EXE;.BAT;.CMD"
    assert clean["WINDIR"] == r"D:\WinOS"
    for profile_key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
        assert clean[profile_key] == resolved_cache
    for secret_key in ("GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY"):
        assert secret_key not in clean


def test_resolve_binary_priority_and_strict_validation(monkeypatch, tmp_path: Path) -> None:
    import stat

    from oss_assess import subprocess_runner

    for bad_name in ("", "-v", "--version", "dir/tool", r"dir\tool", "C:tool", r"C:\tool"):
        assert subprocess_runner.resolve_binary(bad_name) is None

    def _make_exec(directory: Path, name: str) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / name
        target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        target.chmod(target.stat().st_mode | stat.S_IXUSR)
        return target

    data_dir = tmp_path / "app-data"
    venv_dir = tmp_path / "fake-venv" / "bin"
    sys_dir = tmp_path / "fake-sys" / "bin"

    bin_in_data = _make_exec(data_dir / "bin", "demo-scanner")
    bin_in_venv = _make_exec(venv_dir, "demo-scanner")
    bin_in_sys = _make_exec(sys_dir, "demo-scanner")
    fake_python = _make_exec(venv_dir, "python")

    monkeypatch.setenv("OSS_ASSESS_DATA_DIR", str(data_dir))
    monkeypatch.setenv("PATH", str(sys_dir))
    monkeypatch.setattr(subprocess_runner.sys, "executable", str(fake_python))

    # 1. Prioritas tertinggi: data_dir/bin
    found_data = subprocess_runner.resolve_binary("demo-scanner")
    assert found_data is not None and Path(found_data).resolve() == bin_in_data.resolve()

    # 2. Berikutnya: Path(sys.executable).parent (.venv/bin atau .venv\Scripts)
    bin_in_data.unlink()
    found_venv = subprocess_runner.resolve_binary("demo-scanner")
    assert found_venv is not None and Path(found_venv).resolve() == bin_in_venv.resolve()

    # 3. Terakhir: PATH sistem
    bin_in_venv.unlink()
    found_sys = subprocess_runner.resolve_binary("demo-scanner")
    assert found_sys is not None and Path(found_sys).resolve() == bin_in_sys.resolve()


def test_opengrep_and_malcontent_security_invariants() -> None:
    from oss_assess.scanners import build_stage1_scanners

    names = [adapter.name for adapter in build_stage1_scanners()]
    assert "opengrep" in names
    assert "malcontent" in names

    og_src = (SRC_ROOT / "scanners" / "opengrep.py").read_text(encoding="utf-8")
    assert "--config auto" not in og_src
    assert '"auto"' not in og_src
    assert "--metrics" not in og_src
    assert "--disable-version-check" not in og_src
    assert '"--config"' in og_src
    assert '"--"' in og_src

    rules_dir = SRC_ROOT / "rules" / "opengrep"
    expected_rules = {
        "supply_chain_backdoor.yaml",
        "obfuscated_execution.yaml",
        "credential_exfiltration.yaml",
    }
    found_rules = {p.name for p in rules_dir.glob("*.yaml")}
    assert expected_rules.issubset(found_rules)

    mal_src = (SRC_ROOT / "scanners" / "malcontent.py").read_text(encoding="utf-8")
    assert 'binary_name = "mal"' in mal_src
    assert "--image" not in mal_src
    assert "--processes" not in mal_src
    assert '"analyze"' in mal_src
    assert '"--"' in mal_src


def test_trivy_syft_grype_registration_and_offline_invariants() -> None:
    from oss_assess.scanners import build_stage1_scanners

    names = [adapter.name for adapter in build_stage1_scanners()]
    assert names == [
        "scorecard",
        "provenance",
        "osv-scanner",
        "syft",
        "grype",
        "gitleaks",
        "zizmor",
        "actionlint",
        "trivy",
        "opengrep",
        "malcontent",
        "malcontent-diff",
        "guarddog",
    ]
    assert names.index("syft") < names.index("grype")

    trivy_src = (SRC_ROOT / "scanners" / "trivy.py").read_text(encoding="utf-8")
    assert '"--offline-scan"' in trivy_src
    assert '"--skip-dirs"' in trivy_src
    assert '".git"' in trivy_src
    assert "0.69.4" in trivy_src
    assert '"--"' in trivy_src

    syft_src = (SRC_ROOT / "scanners" / "syft.py").read_text(encoding="utf-8")
    assert '"**/.git/**"' in syft_src
    assert '"--"' in syft_src

    grype_src = (SRC_ROOT / "scanners" / "grype.py").read_text(encoding="utf-8")
    assert '"GRYPE_DB_AUTO_UPDATE": "false"' in grype_src
    assert '"GRYPE_DB_VALIDATE_AGE": "false"' in grype_src
    assert '"--"' in grype_src

    diff_src = (SRC_ROOT / "scanners" / "malcontent_diff.py").read_text(encoding="utf-8")
    assert '"diff"' in diff_src
    assert '"--file-risk-increase"' in diff_src
    assert '"--"' in diff_src

    prov_src = (SRC_ROOT / "scanners" / "provenance.py").read_text(encoding="utf-8")
    assert '"attestation"' in prov_src
    assert '"verify-blob"' in prov_src
    assert '"--"' in prov_src

    gd_src = (SRC_ROOT / "scanners" / "guarddog.py").read_text(encoding="utf-8")
    assert '"--output-format=json"' in gd_src
    assert '"--"' in gd_src
