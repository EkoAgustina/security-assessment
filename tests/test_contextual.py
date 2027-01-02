"""Inert regression cases. IDs correspond to the implementation brief."""

import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from oss_assess.collector import build_git_clone_args, inspect_repository
from oss_assess.compare import compare_assessments
from oss_assess.contextual import annotate, enrich, evaluate, role, syntax
from oss_assess.coverage import freshness, rules, scope
from oss_assess.db import AssessmentStore
from oss_assess.models import NormalizedFinding, RepoProfile, ScannerRunResult
from oss_assess.report import (
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
)
from oss_assess.reviews import applied_view
from oss_assess.scanners.guarddog import GuardDogAdapter
from oss_assess.scanners.opengrep import parse_opengrep_json
from oss_assess.scanners.provenance import (
    MAX_PROVENANCE_ASSET_BYTES,
    _select_release_assets,
    parse_attestation_result,
)
from oss_assess.scoring import calculate_risk_summary
from oss_assess.security import validate_github_url
from oss_assess.subprocess_runner import CommandResult
from oss_assess.worker import _run_single_scanner, execute_assessment_pipeline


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


@pytest.mark.parametrize("sample", ["// untrusted words", "/* section 6.5.2.2 */"])
def test_sc001_sc002_syntax(sample):
    assert syntax("lib.c", sample, 1) == "COMMENT"
    e = enrich(fixture("lib.c", local_facts={"syntax": "COMMENT"}))
    assert e.classification == "LIKELY_FALSE_POSITIVE"
    assert not e.eligible_for_critical_gate
    assert syntax("lib.c", "int x=0; // trailing", 1) == "UNKNOWN"


def test_sc003_sc013_gate():
    f = fixture(rule="finger")
    assert calculate_risk_summary([run(rows=[f])]).risk_score == 71
    assert result([f])["index"]["cap"] == result([])["index"]["cap"] == 69
    assert result([f])["decision"] == "REVIEW_REQUIRED"
    assert result([f])["shadow_policy"]["standard"] == "WARN"
    assert role(r"tests\input.sh") == "TEST"


def test_sc004_sc005_sc016_vendor(tmp_path):
    root = tmp_path / "code"
    root.mkdir()
    p = root / "vendor"
    p.mkdir()
    source = p / "v.c"
    source.write_text("// comment")
    row = dict(
        repository=repo().display_url,
        path="vendor/v.c",
        component="lib",
        version="1",
        source="upstream",
        catalog_version="2",
        sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    )
    f = fixture("vendor/v.c", rule="sus/word")
    a = fixture("vendor/v.c", scanner="grype", rule="advisory")
    before = enrich(a).points
    (root / "vendor-catalog.json").write_text(json.dumps([row]))
    annotate(root, repo(), RepoProfile(), [f], root)
    assert enrich(f).vendor_status == "VENDOR_UNVERIFIED"
    (tmp_path / "vendor-catalog.json").write_text(json.dumps([row]))
    annotate(root, repo(), RepoProfile(), [f, a], tmp_path)
    assert enrich(f).vendor_status == "VERIFIED_UNMODIFIED" and enrich(a).points == before
    source.write_text("// comment!")
    annotate(root, repo(), RepoProfile(), [f], tmp_path)
    assert enrich(f).vendor_status == "VENDOR_UNVERIFIED"


def test_sc006_provider_kept():
    f = fixture(
        "tests/fixture.py", "HIGH", "gitleaks", "provider-format", possible_placeholder=True
    )
    assert enrich(f).requires_review and enrich(f).classification == "PROVIDER_CANDIDATE"
    assert (
        enrich(fixture(scanner="gitleaks", rule="generic-api-key")).classification
        == "POTENTIAL_CREDENTIAL"
    )


def test_sc007_sc017_duplicates():
    f = fixture("src/view.rs", "MEDIUM", "guarddog")
    f.line_number = 25
    rows = [f.model_copy(deep=True) for _ in range(1000)]
    for i, r in enumerate(rows):
        r.finding_id += f"#{i}"
    view = result(rows)
    assert view["index"] == result([f])["index"] and view["clusters"] == 1
    assert rows[0].metadata["context"]["occurrence_count"] == 1000
    other = fixture("src/other.rs", "MEDIUM", "guarddog")
    assert result(rows + [other]) == result([other] + rows[::-1])


def test_sc008_no_documentation_noise():
    f = fixture("lib.rs")
    assert (
        result([f])["index"]["score"]
        == result([f, fixture("docs/readme.md", "INFO")])["index"]["score"]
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


def test_sc012_sc028_entry(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "setup.py").write_text("# static reference only: tests/input.sh")
    f = fixture()
    annotate(root, repo(), inspect_repository(root), [f], tmp_path)
    assert enrich(f).reachability == "ENTRY_REFERENCE"
    fp = enrich(f).fingerprint
    reviews = {fp: "CONFIRMED"}
    view = result([f] + [fixture(f"lib/{i}", "LOW") for i in range(200)], reviews=reviews)
    assert view["decision"] == "BLOCK" and view["index"]["score"] >= 95
    assert view["shadow_policy"]["advisory"] == "WARN"


def test_sc014_depth(tmp_path):
    for h, d in [("snapshot", "1"), ("recent", "100"), ("full", None)]:
        args = build_git_clone_args("git", repo().model_copy(update={"history": h}), tmp_path)
        assert "--single-branch" in args
        assert (args[args.index("--depth") + 1] if "--depth" in args else None) == d


def test_sc018_separate_packages():
    a = fixture(
        "lock",
        scanner="grype",
        package_name="lib",
        package_version="1",
        ecosystem="npm",
        vuln_id="ADV-A",
        aliases=["ADV-B"],
    )
    b = a.model_copy(deep=True)
    b.scanner = "osv-scanner"
    b.metadata.update(vuln_id="ADV-B", aliases=[])
    assert result([a, b])["clusters"] == 1
    for k, v in [("ecosystem", "go"), ("package_version", "2")]:
        c = b.model_copy(deep=True)
        c.metadata[k] = v
        assert result([a, c])["clusters"] == 2


def test_sc019_freshness(tmp_path):
    now = datetime(2026, 1, 2, tzinfo=UTC)
    assert freshness(tmp_path, now)["state"] == "MISSING"
    p = tmp_path / "db"
    p.write_text("metadata")
    os.utime(p, (now.timestamp(), now.timestamp()))
    assert freshness(tmp_path, now)["state"] == "RECENT_ESTIMATE"
    assert freshness(tmp_path, now + timedelta(days=10))["state"] == "STALE_ESTIMATE"
    assert freshness(tmp_path, now - timedelta(days=2))["state"] == "UNKNOWN"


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


def test_sc021_sc022_sc024_sc027_review_and_exports(client, test_settings):
    store = client.app.state.store
    aid = store.create_assessment(repo())

    class Adapter:
        name = "malcontent"
        phase = "SCAN"

        def run(self, *args):
            return run(rows=[fixture(rule="<b>fixture</b>")])

    def clone(_repo, dest, **kw):
        dest.mkdir()
        return dest

    execute_assessment_pipeline(
        aid,
        repo(),
        store=store,
        settings=test_settings,
        scanners=[Adapter()],
        cloner=clone,
        metadata_fetcher=lambda *_: ({}, "OK", None),
    )
    for _ in range(2):
        store = AssessmentStore(test_settings.db_path)
    data = store.get_assessment(aid)
    assert data["status"] == "DONE", data.get("error_message")
    assert data["schema_version"] == 2
    ctx = data["contextual"]
    fp = ctx["pending"][0]
    assert ctx["decision"] == "INSUFFICIENT_EVIDENCE"
    assert ctx["decision"] in render_markdown_report(data)
    assert "<b>fixture</b>" not in render_html_report(data)
    assert json.loads(render_json_report(data))["contextual"] == ctx
    assert (
        json.loads(render_sarif_report(data))["runs"][0]["results"][0]["properties"]["contextual"][
            "fingerprint"
        ]
        == fp
    )
    url = "/assessments/" + aid
    assert client.get(url).status_code == 200
    for profile in ("strict", "advisory", "standard"):
        api = client.get("/api" + url + "?policy=" + profile).json()
        exported = client.get(url + "/export/json?policy=" + profile).json()
        assert api["policy_evaluation"] == exported["policy_evaluation"]
        assert exported["policy_evaluation"]["profile"] == profile
        assert api["contextual"] == exported["contextual"] == ctx
    assert "Required evidence is incomplete" in exported["executive_summary"]["headline"]
    token = client.cookies.get("oss_csrf")
    form = {
        "fingerprint": fp,
        "action": "CONFIRMED",
        "reviewer": "QA",
        "reason": "manual_inspection",
    }
    assert client.post(url + "/reviews", data=form).status_code == 403
    form["csrf_token"] = token
    assert client.post(url + "/reviews", data=form, follow_redirects=False).status_code == 303
    new = store.get_assessment(aid)
    assert new["contextual"]["decision"] == "BLOCK" and new["risk_score"] == data["risk_score"]
    assert compare_assessments(data, new)["method_changes"]
    applied_view(new, ctx, new["review_events"], datetime.now(UTC) + timedelta(days=40))
    assert new["contextual"] == ctx
    for action in ["SUPPRESS", "REVOKE", "FALSE_POSITIVE", "REOPEN", "ACCEPTED_RISK"]:
        store.record_review(aid, fp, action, "QA", "manual_inspection", 10)
        updated = store.get_assessment(aid)
        if action == "SUPPRESS":
            assert updated["contextual"]["decision"] == "BLOCK"
            assert updated["findings"][0]["notification_suppressed"]
            continue
        assert updated["contextual"]["index"]["score"] == (
            0 if action == "FALSE_POSITIVE" else ctx["index"]["score"]
        )
    assert len(updated["review_events"]) == 6


def test_sc025_monorepo(tmp_path, monkeypatch, test_settings):
    root = test_settings.clones_dir / "fixture"
    p = root / "web"
    p.mkdir(parents=True)
    (p / "package.json").write_text("{}")
    (root / "main.rs").write_text("// source")
    calls = []

    def fake(args, **kw):
        calls.append(args[-1])
        return CommandResult(
            args=tuple(args), returncode=0, stdout='{"results":{}}', stderr="", duration_ms=1
        )

    runner = SimpleNamespace(run=fake, get_version=lambda *a, **k: "1")
    monkeypatch.setattr("oss_assess.scanners.guarddog.resolve_binary", lambda name: "guarddog")
    GuardDogAdapter().run(root, repo(), inspect_repository(root), runner, test_settings)
    assert calls == [str(p)]


def test_sc026_info():
    summary = calculate_risk_summary([run(rows=[fixture("log", "INFO", scanner="zizmor")])])
    assert summary.risk_score == 0 and "No Findings" not in summary.verdict_label


def test_preview_uses_separate_history(monkeypatch, test_settings):
    monkeypatch.delenv("OSS_ASSESS_PREVIEW", raising=False)
    original = test_settings.db_path
    monkeypatch.setenv("OSS_ASSESS_PREVIEW", "1")
    assert original != test_settings.db_path
    assert test_settings.db_path.name == "assessments-preview.db"


def test_benchmark_visible_missed_alert_and_split_guard(fixtures_dir):
    from oss_assess.benchmark import benchmark

    data = json.loads((fixtures_dir / "context_benchmark.json").read_text())
    report = benchmark(data)
    assert report == benchmark(data)
    assert not report["calibrated"]
    assert report["metrics"]["holdout/normalized"]["unsafe_passed"]["numerator"] == 1
    assert report["stability"]["rate"] == 1
    holdout = next(x for x in data["cases"] if x["split"] == "holdout")
    dev = next(x for x in data["cases"] if x["split"] == "development")
    holdout["family"] = dev["family"]
    with pytest.raises(ValueError):
        benchmark(data)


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


def test_expiry_scope_does_not_carry_between_rulesets():
    f = fixture()
    original = enrich(f, ruleset="old").fingerprint
    updated = evaluate(
        [f], {"gaps": []}, "source_review", reviews={original: "FALSE_POSITIVE"}, ruleset="new"
    )
    assert updated["decision"] == "REVIEW_REQUIRED"
    assert updated["index"]["score"] > 0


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


@pytest.mark.parametrize("extra", ["", 'const char *v = "6.5.2.2";', "int x = 1337;"])
def test_large_c_comments(tmp_path, extra):
    from oss_assess.scanners.malcontent import parse_malcontent_json

    text = (
        "int i;\n" * 150_000 + 'char *s="/* fake */";\n'
        "/*\n** malicious hacker\n** section 6.5.2.2\n** Testing use only!!!\n** 1337\n*/\n" + extra
    )
    path = "big.c"
    (tmp_path / path).write_bytes(text.encode())
    features = [["malicious hacker", "Testing use only!!!"], ["6.5.2.2"], ["1337"], ["fake"]]
    entry = {
        "SHA256": hashlib.sha256(text.encode()).hexdigest(),
        "Behaviors": [
            {"RiskLevel": "MEDIUM", "ID": str(i), "MatchStrings": v} for i, v in enumerate(features)
        ],
    }
    fs = parse_malcontent_json(json.dumps({"Files": {path: entry}}))
    annotate(tmp_path, repo(), RepoProfile(), fs, tmp_path.parent)
    assert fs[0].metadata["local_facts"]["matched_comment_lines"] == [150003, 150005]
    assert enrich(fs[0]).classification == "LIKELY_FALSE_POSITIVE"
    assert (enrich(fs[1]).syntax_context == "COMMENT") == ("6.5.2.2" not in extra)
    assert (enrich(fs[2]).syntax_context == "COMMENT") == ("1337" not in extra)
    assert enrich(fs[3]).syntax_context == "UNKNOWN"
    fs[0].metadata["file_sha256"] = "0" * 64
    annotate(tmp_path, repo(), RepoProfile(), fs[:1], tmp_path.parent)
    assert enrich(fs[0]).syntax_context == "UNKNOWN"
