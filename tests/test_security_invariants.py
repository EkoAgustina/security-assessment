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
