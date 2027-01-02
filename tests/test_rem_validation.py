import json
import shutil
import subprocess
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from oss_assess.main import create_app
from oss_assess.remediation import verify
from oss_assess.remediation.workspace import Unsafe, Vault
from test_rem_planner import OSV, PATH, REQ, SHA, YAML, example
from test_rem_web import ORIGIN, seed


def setup_review(settings, tmp_path, monkeypatch, mode):
    app = create_app(replace(settings, remediation=True))
    token = "d" * 48
    report, files, policy = example()
    if mode == "pip":
        report["findings"] = report["findings"][1:]
        del files[PATH]
    else:
        del files[REQ]
        report["findings"] = report["findings"][:1]
    if mode == "mixed":
        f = report["findings"][0]
        report["findings"] += [
            dict(
                f,
                scanner="gitleaks",
                file_path="example",
                severity="CRITICAL",
                metadata={},
                evidence="redacted",
            ),
            dict(f, file_path="docs/example.yml"),
            dict(f, metadata={"ident": "other"}),
        ]
    key, sha = seed(app, token, tmp_path / "src", report, files, policy)
    monkeypatch.setenv("OSS_ASSESS_TRUST_SHA256", sha)
    client = TestClient(app, base_url=ORIGIN)
    client.cookies.set("oss_csrf", token)
    url = "/remediation/" + key
    h = {"origin": ORIGIN, "x-csrf-token": token}
    result = client.post(url + "/1/plan", headers=h).json()
    assert result["counts"]["PROPOSED"] == 1
    if mode == "mixed":
        assert result["counts"]["SKIPPED"] == 3
    pid = result["patches"][0]["id"]
    receipt = client.get(url + "/diff/" + pid).json()["receipt"]
    return (
        client,
        url,
        h | {"x-patch": pid, "x-receipt": receipt, "x-confirm": "accept-residual-risk"},
        Vault(app.state.settings).folder(key),
    )


@pytest.mark.skipif(not shutil.which("zizmor"), reason="requires installed zizmor")
@pytest.mark.parametrize("mode", ["mixed", "workflow"])
def test_offline_real_workflow(test_settings, tmp_path, monkeypatch, mode):
    c, url, h, root = setup_review(test_settings, tmp_path, monkeypatch, mode)
    with c:
        assert c.post(url + "/2/approve", headers=h).status_code == 200
        assert c.post(url + "/3/validate", headers=h).json()["state"] == "RUNNING"
        result = c.get(url).json()
        assert result["state"] == "VALIDATED", result.get("validation")
        assert result["counts"]["VERIFIED"] == 1
        assert c.post(url + "/5/export", headers=h | {"x-confirm": ""}).status_code == 409
        assert c.post(url + "/5/export", headers=h).json()["publication"] == "PATCH_EXPORTED"
        patch = root / "export-5/reviewed.patch"
        assert patch.exists()
        assert (root / "original" / PATH).read_bytes() == YAML
        # Replay on the inert fixture, never a third-party checkout.
        subprocess.run(["git", "apply", str(patch)], cwd=tmp_path / "src", check=True)
        expected = YAML.replace(b"@v2", b"@" + SHA.encode())
        assert (tmp_path / "src" / PATH).read_bytes() == expected
        response = c.post(url + "/7/copy", headers=h)
        if mode == "mixed":
            assert result["counts"] == dict(total=4, SKIPPED=3, VERIFIED=1)
            assert response.status_code == 409
            rejected = c.post(url + "/7/reject", headers=h).json()
            assert rejected["counts"] == dict(total=4, SKIPPED=4)
            assert "validation" not in rejected
            assert c.post(url + "/8/export", headers=h).status_code == 409
        else:
            assert response.json()["publication"] == "COPY_CREATED"
            assert (root / "copy-7" / PATH).read_bytes() == expected
            assert not (root / "copy-7/.git").exists()


@pytest.mark.parametrize(
    "outcome", ["success", "timeout", "truncated", "old", "new", "empty", "missing"]
)
def test_offline_osv_contract(test_settings, tmp_path, monkeypatch, outcome):
    c, url, h, root = setup_review(test_settings, tmp_path, monkeypatch, "pip")
    monkeypatch.setattr(verify, "toolchain", lambda *a: {"osv-scanner": "fixture"})
    monkeypatch.setattr(
        verify,
        "resolve_binary",
        lambda name: None if outcome == "missing" else "/fixture/osv-scanner",
    )

    class Runner:
        def __init__(self, **kwargs):
            pass

        def get_version(self, *args, **kwargs):
            return "2.8.1"

        def run(self, args, env, **kwargs):
            from pathlib import Path

            assert "--offline" in args and "--no-resolve" in args and "GITHUB_TOKEN" not in env
            path = Path(args[-1])
            payload = json.loads(OSV.read_text())
            pkg = payload["results"][0]["packages"][0]
            if b"2.19.2" in path.read_bytes():
                if outcome != "old":
                    pkg["package"]["version"] = "2.19.2"
                if outcome == "new":
                    pkg["vulnerabilities"][0]["id"] = "OTHER"
                else:
                    pkg["vulnerabilities"] = []
                if outcome == "empty":
                    payload["results"] = []
            return SimpleNamespace(
                stdout=json.dumps(payload),
                stderr="",
                returncode=0,
                timed_out=outcome == "timeout",
                error_message=None,
                truncated=outcome == "truncated",
            )

    monkeypatch.setattr(verify, "SafeSubprocessRunner", Runner)
    with c:
        c.post(url + "/2/approve", headers=h)
        c.post(url + "/3/validate", headers=h)
        result = c.get(url).json()
        if outcome == "success":
            assert result["state"] == "VALIDATED", result.get("validation")
            assert c.post(url + "/5/copy", headers=h).status_code == 200
            assert b"2.19.2" in (root / "copy-5" / REQ).read_bytes()
        else:
            assert not result["counts"].get("VERIFIED")
            assert result["rows"][0]["status"] == ("SKIPPED" if outcome == "missing" else "FAILED")
            assert c.post(url + "/5/export", headers=h).status_code == 409


def test_shifted_findings():
    report, _, _ = example()
    f = report["findings"][0]
    moved = dict(f, line_number=200, finding_id="new")
    for fresh in ([moved], [dict(moved, severity="CRITICAL")]):
        with pytest.raises(Unsafe):
            verify.compare(report, [dict(occurrences=[0])], [f], fresh)
