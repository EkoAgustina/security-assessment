import os
import time
from dataclasses import replace

import pytest

from oss_assess.remediation.findings import counts, targets
from oss_assess.remediation.workspace import Unsafe, Vault, publish, read_tree, safe_name
from oss_assess.security import sanitize_env, validate_github_url


@pytest.fixture
def vault(test_settings):
    test_settings.ensure_dirs()
    return Vault(replace(test_settings, remediation=True))


def test_opt_in(vault, monkeypatch):
    with pytest.raises(Unsafe):
        Vault(replace(vault.settings, remediation=False))
    assert vault.root == Vault(vault.settings).root
    monkeypatch.setenv("OSS_ASSESS_PREVIEW", "1")
    assert vault.root != Vault(vault.settings).root
    env = sanitize_env(cache_dir=vault.root, is_git_command=True)
    assert env["GIT_ALLOW_PROTOCOL"] == "https"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert "GITHUB_TOKEN" not in env


def test_capture(vault, tmp_path):
    repo = validate_github_url("https://github.com/demo/test")
    repo.snapshot_owner = "owner"
    key = "a" * 32
    head = "a" * 40
    src = tmp_path / "repo"
    src.mkdir()
    (src / ".git").mkdir()
    file = src / "first"
    file.write_bytes(b"abc")
    with pytest.raises(Unsafe):
        vault.capture(key, repo, head[:9], src)
    record = vault.capture(key, repo, head, src)
    assert vault.original(record) == {"first": b"abc"}
    with pytest.raises(Unsafe):
        vault.load(key, "intruder")
    stale = vault.load(key, "owner")
    file.write_bytes(b"abcd")
    with pytest.raises(Unsafe):
        vault.confirm(record, src, head)
    with pytest.raises(Unsafe):
        vault.save(stale, "READY", "invalid")
    assert vault.load(key, "owner")["state"] == "UNAVAILABLE"
    vault.sweep(time.time() + 10**6)
    assert not vault.folder(key).exists()


@pytest.mark.parametrize(
    "name",
    ["../file", "a/../b", "/etc", "C:/name", r"\\x\file", ".git/config", "a/con", "a\u202eb"],
)
def test_paths(name):
    with pytest.raises(Unsafe):
        safe_name(name)


def test_isolation(tmp_path):
    file = tmp_path / "outside"
    file.write_bytes(b"test")
    tree = tmp_path / "root"
    tree.mkdir()
    target = tree / "bad"
    target.symlink_to(file)
    with pytest.raises(Unsafe):
        read_tree(tree, 20)
    target.unlink()
    target.hardlink_to(file)
    with pytest.raises(Unsafe):
        read_tree(tree, 20)
    with pytest.raises(Unsafe):
        publish(tmp_path / "out", {"a": b"s", "b": b"too large"}, 2)
    assert not (tmp_path / "out").exists()
    assert file.read_bytes() == b"test"


def test_skips():
    f = dict(
        scanner="osv-scanner", severity="HIGH", metadata={"context": {"effective_severity": "LOW"}}
    )
    rows = targets({"findings": [f, f, dict(f, scanner="gitleaks"), dict(f, severity="LOW")]})
    assert counts(rows) == dict(total=3, SKIPPED=3)
    assert all(r["next_action"] for r in rows)
    assert rows[-1]["skip_reason_code"] == "SECRET_ROTATION_REQUIRED"
    assert counts([]) == {"total": 0}
