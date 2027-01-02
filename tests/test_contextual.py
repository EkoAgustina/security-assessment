"""Inert regression cases. IDs correspond to the implementation brief."""

from types import SimpleNamespace

import pytest

from oss_assess.collector import build_git_clone_args, inspect_repository
from oss_assess.contextual import enrich, evaluate, role
from oss_assess.coverage import rules, scope
from oss_assess.db import AssessmentStore
from oss_assess.models import NormalizedFinding, RepoProfile, ScannerRunResult
from oss_assess.scanners.opengrep import parse_opengrep_json
from oss_assess.scanners.provenance import (
    MAX_PROVENANCE_ASSET_BYTES,
    _select_release_assets,
    parse_attestation_result,
)
from oss_assess.scoring import calculate_risk_summary
from oss_assess.security import validate_github_url
from oss_assess.subprocess_runner import CommandResult
from oss_assess.worker import _run_single_scanner


def fixture(path="tests/input.sh", severity="CRITICAL", scanner="malcontent", rule="input", **meta):
    return NormalizedFinding(
        finding_id=scanner + ":" + rule + ":" + path,
        title=rule,
        scanner=scanner,
        severity=severity,
        category="example",
        file_path=path,
        metadata={"rule_id": rule, **meta},
    )


def repo():
    return validate_github_url("https://github.com/sample/project")


def result(fs, **kw):
    return evaluate(fs, {"gaps": []}, "library_integration", **kw)


def run(name="malcontent", rows=None, **kw):
    return ScannerRunResult(
        scanner_name=name,
        phase="SCAN",
        status="FINDINGS" if rows else "PASS",
        findings=rows or [],
        **kw,
    )


def test_sc003_sc013_gate():
    f = fixture(rule="finger")
    assert calculate_risk_summary([run(rows=[f])]).risk_score == 71
    assert result([f])["index"]["cap"] == result([])["index"]["cap"] == 69
    assert result([f])["decision"] == "REVIEW_REQUIRED"
    assert result([f])["shadow_policy"]["standard"] == "WARN"
    assert role(r"tests\input.sh") == "TEST"


def test_sc006_provider_kept():
    f = fixture(
        "tests/fixture.py", "HIGH", "gitleaks", "provider-format", possible_placeholder=True
    )
    assert enrich(f).requires_review and enrich(f).classification == "PROVIDER_CANDIDATE"
    assert (
        enrich(fixture(scanner="gitleaks", rule="generic-api-key")).classification
        == "POTENTIAL_CREDENTIAL"
    )


def test_sc009_sc015_scope(tmp_path):
    (tmp_path / "main.rs").write_text("// fixture")
    p = inspect_repository(tmp_path)
    p.observations["rules"] = rules()[0]
    r = scope(
        p,
        repo(),
        [
            run("trivy").model_copy(update={"status": "SKIPPED"}),
            run("gitleaks").model_copy(update={"status": "NOT_SELECTED"}),
        ],
    )
    assert r["unsupported"] == ["rust"] and r["states"]["trivy"] == "NOT_APPLICABLE"
    assert "gitleaks:NOT_SELECTED" in r["gaps"]
    assert "malcontent-diff" not in r["required"]
    assert (
        "malcontent-diff" in scope(p, repo().model_copy(update={"base_ref": "v1"}), [])["required"]
    )


@pytest.mark.parametrize("bad", ["", "{}", "null", "{", '["invalid"]', '{"results":null}'])
def test_sc010_broken(bad):
    with pytest.raises(ValueError):
        parse_opengrep_json(bad)
    assert parse_opengrep_json('{"results":[]}') == []


def test_sc010_partial(tmp_path, test_settings):
    bad = run("opengrep", [fixture()], details={"partial": True})
    a = SimpleNamespace(run=lambda *args: bad)
    got = _run_single_scanner(a, tmp_path, repo(), RepoProfile(), None, test_settings)
    assert got.findings and got.status == "ERROR"


def test_sc011_asset():
    def asset(name, size=1024):
        return {
            "name": name,
            "size": size,
            "browser_download_url": "https://example.invalid/" + name,
        }

    assets = [
        asset("LICENSE.txt", 1),
        asset("app-linux.zip"),
        asset("app-win.zip"),
        asset("app-win.zip.bundle"),
    ]
    assert _select_release_assets(assets)[0] is None
    assert _select_release_assets(assets, "app-win.zip")[0] == assets[2]
    assert _select_release_assets(assets[:1])[0] is None
    assert _select_release_assets([assets[0], asset("big.zip", MAX_PROVENANCE_ASSET_BYTES + 1)])[2]
    for raw in ("", "[]", "invalid", "{}"):
        assert not parse_attestation_result(raw, returncode=0)[0]


def test_sc014_depth(tmp_path):
    for h, d in [("snapshot", "1"), ("recent", "100"), ("full", None)]:
        args = build_git_clone_args("git", repo().model_copy(update={"history": h}), tmp_path)
        assert "--single-branch" in args
        assert (args[args.index("--depth") + 1] if "--depth" in args else None) == d


def test_sc020_sc023_usage():
    ctx = evaluate([], {"gaps": ["unknown"]}, "source_review")
    assert ctx["index"]["score"] == 0 and ctx["decision"] == "INSUFFICIENT_EVIDENCE"
    assert (
        "provenance"
        in scope(RepoProfile(), repo().model_copy(update={"usage": "release_binary"}), [])[
            "required"
        ]
    )
    assert "provenance" not in scope(RepoProfile(), repo(), [])["required"]


def test_sc026_info():
    summary = calculate_risk_summary([run(rows=[fixture("log", "INFO", scanner="zizmor")])])
    assert summary.risk_score == 0 and "No Findings" not in summary.verdict_label


def test_preview_uses_separate_history(monkeypatch, test_settings):
    monkeypatch.delenv("OSS_ASSESS_PREVIEW", raising=False)
    original = test_settings.db_path
    monkeypatch.setenv("OSS_ASSESS_PREVIEW", "1")
    assert original != test_settings.db_path
    assert test_settings.db_path.name == "assessments-preview.db"


def test_artifact_binding_and_mismatch(test_settings, monkeypatch):
    from oss_assess.scanners.provenance import ProvenanceAdapter

    obj = repo().model_copy(update={"artifact": "app.zip", "ref": "v1"})
    p = RepoProfile(observations={"history": {"head": "1" * 40}})
    release = {
        "tag_name": "v1",
        "assets": [
            {
                "name": "app.zip",
                "browser_download_url": "https://example.invalid/app.zip",
                "size": 4,
            }
        ],
    }

    def fake_download(url, dest, **kwargs):
        dest.write_bytes(b"test")

    calls = []

    def execute(args, **kwargs):
        calls.append(args)
        return CommandResult(
            args=tuple(args),
            returncode=0,
            stdout='[{"verificationResult":{}}]',
            stderr="",
            duration_ms=1,
        )

    runner = SimpleNamespace(run=execute, get_version=lambda *a, **k: "test")
    monkeypatch.setattr(
        "oss_assess.scanners.provenance.resolve_binary", lambda name: "gh" if name == "gh" else None
    )
    adapter = ProvenanceAdapter(
        release_fetcher=lambda *_: (release, None), asset_downloader=fake_download
    )
    scan = adapter.run(test_settings.clones_dir, obj, p, runner, test_settings)
    assert scan.details["source_binding"] == "MATCH"
    assert "--source-digest" in calls[0] and "refs/tags/v1" in calls[0]
    release["tag_name"] = "v2"
    assert (
        adapter.run(test_settings.clones_dir, obj, p, runner, test_settings).details["verification"]
        == "TAG_MISMATCH"
    )
    assert len(calls) == 1


def test_history_database_upgrade_keeps_original(test_settings):
    import sqlite3

    store = AssessmentStore(test_settings.db_path)
    aid = store.create_assessment(repo())
    runs = [run(rows=[fixture()])]
    store.save_results(
        aid,
        repo_profile=RepoProfile(),
        scanner_runs=runs,
        risk_summary=calculate_risk_summary(runs),
    )
    with sqlite3.connect(test_settings.db_path) as conn:
        conn.execute("DROP TABLE review_events")
        conn.execute("ALTER TABLE assessments DROP COLUMN schema_version")
    for _ in range(2):
        old = AssessmentStore(test_settings.db_path).get_assessment(aid)
        assert old["schema_version"] == 1 and old["risk_score"] == 71 and "contextual" not in old
