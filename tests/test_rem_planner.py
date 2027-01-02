import json
import time
from pathlib import Path

import pytest

from oss_assess.remediation.planner import plan, trust
from oss_assess.remediation.workspace import digest
from oss_assess.scanners.osv_scanner import parse_osv_json
from oss_assess.scanners.zizmor import parse_zizmor_json

PATH = ".github/workflows/ci.yml"
ACTION = "demo/action@v2"
SHA = "1" * 40
YAML = b"""name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: demo/action@v2
"""
REQ = "requirements.txt"
PIP = b"\xef\xbb\xbf# Keep\r\nrequests==2.19.0\r\n"
OSV = Path(__file__).parent / "fixtures" / "osv_scanner.json"


def example():
    payload = [
        dict(
            ident="unpinned-uses",
            determinations=dict(severity="High"),
            locations=[
                dict(
                    symbolic=dict(kind="Primary", key=dict(Local=PATH)),
                    concrete=dict(feature=ACTION, location=dict(start_point=dict(row=6))),
                )
            ],
        )
    ]
    findings = parse_zizmor_json(json.dumps(payload)) + parse_osv_json(OSV.read_text())
    report = {"findings": [f.model_dump(mode="json") for f in findings]}
    policy = {
        "schema": 1,
        "source": "test",
        "expires": int(time.time() + 1000),
        "actions": {ACTION: SHA},
        "pypi": {
            "requests": {
                "manifest_sha256": digest(PIP),
                "direct": True,
                "complete": True,
                "from": "2.19.0",
                "compatible": ["2.19.10", "2.19.2", "2.19.1"],
                "advisories": {"GHSA-j8r2-6x86-q33q": ["2.0.0", "2.19.2"]},
            }
        },
    }
    return report, {PATH: YAML, REQ: PIP}, policy


def test_adapter_edits():
    report, files, policy = example()
    report["findings"] *= 2
    result, out = plan(report, files, policy)
    assert result["counts"] == {"total": 4, "PROPOSED": 4}
    assert len(out) == 2
    assert PIP.replace(b"2.19.0", b"2.19.2") in out.values()
    assert YAML.replace(b"@v2", b"@" + SHA.encode()) in out.values()
    assert plan(report, files, policy) == (result, out)
    updated = {p["path"]: out[p["id"]] for p in result["patches"]}
    assert not plan(report, updated, policy)[1]


@pytest.mark.parametrize("extra", [b"name: Other\n", b"  token: fake\n", b"field: &value\n"])
def test_conflicts(extra):
    report, files, policy = example()
    files["poetry.lock"] = b""
    files[PATH] += extra
    result, out = plan(report, files, policy)
    assert not out
    assert result["rows"][1]["skip_reason_code"] == "LOCKFILE_CONFLICT"


def test_missing(tmp_path, test_settings, monkeypatch):
    report, files, policy = example()
    assert not plan(report, files, {})[1]
    test_settings.ensure_dirs()
    path = test_settings.data_dir / "remediation-trust.json"
    for expired in [False, True]:
        if expired:
            policy["expires"] = 0
        path.write_text(json.dumps(policy))
        assert not trust(test_settings)[0]
        monkeypatch.setenv("OSS_ASSESS_TRUST_SHA256", digest(path.read_bytes()))
        assert bool(trust(test_settings)[0]) != expired


def test_tinydroid():
    report = {
        "findings": [
            dict(
                scanner="malcontent", file_path="core/sqlite/sqlite3.c", severity="HIGH", evidence=s
            )
            for s in ["malicious hacker", "Testing use only!!!", "1337", "6.5.2.2"]
        ]
    }
    report["findings"].append(
        dict(scanner="gitleaks", file_path="tests/sample", severity="CRITICAL")
    )
    result, out = plan(report, {}, {})
    assert result["counts"] == {"total": 5, "SKIPPED": 5}
    assert result["rows"][-1]["skip_reason_code"] == "SECRET_ROTATION_REQUIRED"
    assert not out
