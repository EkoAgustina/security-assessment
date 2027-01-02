import json
import sqlite3
from dataclasses import replace
from types import SimpleNamespace

import pytest

from oss_assess.remediation import verify, workspace
from oss_assess.remediation.service import candidate, review
from oss_assess.remediation.workspace import Unsafe, Vault, digest
from oss_assess.security import validate_github_url
from oss_assess.worker import execute_assessment_pipeline
from test_rem_planner import PATH, PIP, REQ, YAML, example
from test_rem_validation import setup_review


def test_worker_snapshot(test_settings, test_store, monkeypatch):
    settings = replace(test_settings, remediation=True)
    repo = validate_github_url("https://github.com/demo/example")
    repo.snapshot_owner = "session"
    key = test_store.create_assessment(repo)

    def clone(repo, folder, **kwargs):
        folder.mkdir()
        (folder / "README").write_text("inert")
        return folder

    monkeypatch.setattr("oss_assess.coverage.history", lambda *a: {"head": "9" * 40})
    execute_assessment_pipeline(
        key,
        repo,
        settings=settings,
        store=test_store,
        cloner=clone,
        scanners=[],
        metadata_fetcher=lambda *a: pytest.fail("unexpected network"),
    )
    assert not (settings.clones_dir / key).exists()
    report = test_store.get_assessment(key)
    assert report["status"] == "DONE"
    assert report["repo_profile"]["observations"]["snapshot"] == "READY"
    v = Vault(settings)
    item = v.load(key, "session")
    assert v.original(item) == {"README": b"inert"}
    assert "snapshot_owner" not in item["manifest"]["profile"]


def test_recover_and_quota(test_settings, monkeypatch):
    v = Vault(replace(test_settings, remediation=True, max_jobs=1))
    key = "e" * 32
    v.reserve(key, "owner", {})
    with pytest.raises(Unsafe, match="LIMIT_EXCEEDED"):
        v.reserve("c" * 32, "other", {})
    with pytest.raises(sqlite3.OperationalError):
        with v.transaction() as db:
            db.execute("DELETE FROM jobs")
            db.execute("INSERT INTO nonexistent VALUES(1)")
    assert v.load(key, "owner")["state"] == "CAPTURING"
    v.sweep(10**11)
    assert v.folder(key).exists()
    (v.folder(key) / "working-interrupted").mkdir()
    v.recover()
    assert v.load(key, "owner")["state"] == "UNAVAILABLE"
    assert not (v.folder(key) / "working-interrupted").exists()

    def full(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(workspace.os, "fchmod", full)
    with pytest.raises(OSError):
        workspace.publish(v.folder(key) / "copy", {REQ: PIP}, 100)
    assert not (v.folder(key) / "copy").exists()


def test_cancelled_job_cannot_commit(test_settings, tmp_path, monkeypatch):
    client, url, h, root = setup_review(test_settings, tmp_path, monkeypatch, "workflow")
    work = []
    monkeypatch.setattr("oss_assess.remediation.routes.run_validation", lambda *a: work.append(a))
    with client:
        client.post(url + "/2/approve", headers=h)
        client.post(url + "/3/validate", headers=h)
        assert client.post(url + "/4/delete", headers=h).status_code == 409
        result = client.post(url + "/4/cancel", headers=h).json()
        assert result["rows"][0]["skip_reason_code"] == "CANCELLED"
        monkeypatch.setattr(verify, "verify", lambda *a: {})
        verify.run_validation(*work[0])
        assert client.get(url).json()["state"] == "CANCELLED"


def test_partial_selection_and_stale_input(test_settings, tmp_path, monkeypatch):
    from oss_assess.main import create_app
    from test_rem_web import seed

    settings = replace(test_settings, remediation=True)
    app = create_app(settings)
    key, sha = seed(app, "owner", tmp_path / "src", *example())
    monkeypatch.setenv("OSS_ASSESS_TRUST_SHA256", sha)
    vault = Vault(settings)
    item = vault.load(key, digest(b"owner"))
    report = app.state.store.get_assessment(key)
    review(vault, item, report, "plan", None, None)
    for p in item["payload"]["patches"]:
        review(
            vault,
            item,
            report,
            "approve" if p["path"] == PATH else "reject",
            p["id"],
            p["diff_hash"],
        )
    _, edited, diff = candidate(vault, item, report)
    assert edited[PATH] != YAML and edited[REQ] == PIP and REQ not in diff
    original = vault.folder(key) / "original" / PATH
    original.chmod(0o600)
    original.write_text("changed")
    with pytest.raises(Unsafe, match="STALE"):
        candidate(vault, item, report)


def test_sbom_requires_actual_version(tmp_path, monkeypatch):
    monkeypatch.setattr(verify, "resolve_binary", lambda name: "/fixture/syft")
    payload = {"bomFormat": "CycloneDX", "components": [{"name": "requests", "version": "2.19.0"}]}
    output = SimpleNamespace(
        stdout=json.dumps(payload), truncated=False, timed_out=False, stderr="", returncode=0
    )
    runner = SimpleNamespace(get_version=lambda *a, **kw: "1.58.0", run=lambda *a, **kw: output)
    assert verify.sbom(tmp_path, {REQ: PIP}, runner, tmp_path)
    with pytest.raises(Unsafe, match="STALE_SBOM"):
        verify.sbom(tmp_path, {REQ: PIP.replace(b"2.19.0", b"2.19.2")}, runner, tmp_path)


def test_disallowed_inputs(test_settings, tmp_path):
    repo = validate_github_url("https://github.com/demo/example")
    repo.snapshot_owner = "session"
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / ".gitleaks.toml").write_text("# target configuration")
    vault = Vault(replace(test_settings, remediation=True))
    item = vault.capture("1" * 32, repo, "2" * 40, tree)
    assert not workspace.permitted_input(item, "gitleaks")
    assert workspace.permitted_input(item, "zizmor")
    (tree / ".gitmodules").write_text("")
    with pytest.raises(Unsafe):
        vault.capture("2" * 32, repo, "2" * 40, tree)
    (tree / ".gitmodules").unlink()
    (tree / "a").write_text("")
    (tree / "A").write_text("")
    if len(list(tree.iterdir())) == 3:
        with pytest.raises(Unsafe):
            workspace.read_tree(tree, 1000)


def test_legacy_read_and_csrf(test_settings):
    from fastapi.testclient import TestClient

    from oss_assess.main import create_app
    from oss_assess.models import RepoProfile, RiskSummary, ScannerRunResult

    app = create_app(replace(test_settings, remediation=True))
    store = app.state.store
    key = store.create_assessment(validate_github_url("https://github.com/demo/project"))
    report, _, _ = example()
    store.save_results(
        key,
        repo_profile=RepoProfile(),
        risk_summary=RiskSummary(),
        scanner_runs=[
            ScannerRunResult(
                scanner_name="zizmor",
                phase="SCAN",
                status="FINDINGS",
                findings=report["findings"][:1],
            )
        ],
    )
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        c.cookies.set("oss_csrf", "a" * 48)
        response = c.get("/remediation/" + key).json()
        assert response["rows"][0]["skip_reason_code"] == "SNAPSHOT_UNAVAILABLE"
        assert (
            c.post(
                "/remediation/" + key + "/0/plan", headers={"x-csrf-token": "a" * 48}
            ).status_code
            == 403
        )


def test_no_leak(tmp_path, test_settings, monkeypatch):
    client, url, h, root = setup_review(test_settings, tmp_path, monkeypatch, "workflow")
    with client:
        original = root / "original" / PATH
        original.chmod(0o600)
        original.write_text("token: do-not-show")
        response = client.get(url + "/diff/" + h["x-patch"])
        assert response.status_code == 409
        assert "do-not-show" not in response.text
        assert "do-not-show" not in client.get(url).text
