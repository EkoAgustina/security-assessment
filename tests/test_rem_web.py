import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from oss_assess.main import create_app
from oss_assess.models import RepoProfile, RiskSummary, ScannerRunResult
from oss_assess.remediation.workspace import Vault, digest
from oss_assess.security import validate_github_url
from test_rem_planner import example

ORIGIN = "http://127.0.0.1:8000"


def seed(app, token, folder, report, files, policy):
    settings = app.state.settings
    store = app.state.store
    repo = validate_github_url("https://github.com/demo/project")
    repo.snapshot_owner = digest(token.encode())
    key = store.create_assessment(repo)
    vault = Vault(settings)
    folder.mkdir()
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data)
    head = "2" * 40
    item = vault.capture(key, repo, head, folder)
    vault.confirm(item, folder, head)
    profile = RepoProfile(observations=dict(history=dict(head=head), snapshot="READY"))
    runs = [
        ScannerRunResult(
            scanner_name=s,
            phase="SCAN",
            status="FINDINGS",
            findings=[f for f in report["findings"] if f["scanner"] == s],
        )
        for s in sorted({f["scanner"] for f in report["findings"]})
    ]
    store.save_results(key, repo_profile=profile, scanner_runs=runs, risk_summary=RiskSummary())
    path = settings.data_dir / "remediation-trust.json"
    path.write_text(json.dumps(policy))
    return key, digest(path.read_bytes())


@pytest.fixture
def web(tmp_path, test_settings, monkeypatch):
    app = create_app(replace(test_settings, remediation=True))
    with TestClient(app, base_url=ORIGIN) as c:
        token = "a" * 48
        key, sha = seed(app, token, tmp_path / "src", *example())
        monkeypatch.setenv("OSS_ASSESS_TRUST_SHA256", sha)
        c.cookies.set("oss_csrf", token)
        yield c, "/remediation/" + key, {"origin": ORIGIN, "x-csrf-token": token}


def test_ownership(web):
    client, url, h = web
    assert client.get(url).headers["cache-control"] == "no-store"
    assert client.post(url + "/1/plan").status_code == 403
    for changed in [
        {"origin": "https://example.com"},
        {"x-csrf-token": "x"},
        {"host": "example.com"},
    ]:
        assert client.post(url + "/1/plan", headers=h | changed).status_code == 403
    assert client.post(url + "/1/plan", headers=h, content="untrusted").status_code == 413
    assert client.post(url + "/1/export", headers=h).status_code >= 400
    client.cookies.set("oss_csrf", "b" * 48)
    assert client.get(url).status_code == 404


def test_review(web):
    c, url, h = web
    assert c.get("/assessments/" + url.split("/")[-1]).status_code == 200
    result = c.post(url + "/1/plan", headers=h).json()
    assert result["counts"]["PROPOSED"] == 2
    assert "owner" not in result and "diff" not in result["patches"][0]
    p = result["patches"][0]
    assert c.get(url + "/diff/unknown").status_code == 404
    diff = c.get(url + "/diff/" + p["id"]).json()
    assert diff["diff"].startswith("--- a/")
    auth = h | {"x-patch": p["id"], "x-receipt": diff["receipt"]}
    assert c.post(url + "/2/approve", headers=h).status_code >= 400
    assert c.post(url + "/2/approve", headers=auth).json()["patches"][0]["review"] == "APPROVED"
    assert c.post(url + "/2/reject", headers=auth).status_code == 409
    rejected = c.post(url + "/3/reject", headers=auth).json()
    assert rejected["counts"]["SKIPPED"] == 1
    assert c.post(url + "/4/undo", headers=auth).json()["counts"]["PROPOSED"] == 2
    assert c.post(url + "/5/delete", headers=h).status_code == 200
    assert c.get(url).status_code == 404
