"""Production invariants across scanner coverage, scores and provenance."""

import pytest

from oss_assess.coverage import rule_matrix, rules
from oss_assess.scanners.provenance import matches_distribution
from oss_assess.security import validate_github_url


def test_rule_inventory():
    matrix, version = rule_matrix()
    counts, actual = rules()
    assert actual == version and len(matrix) == 9
    assert counts["python"] == sum("python" in langs for langs in matrix.values())
    assert all(matrix.values())


@pytest.mark.parametrize(
    "asset",
    [
        "app-darwin-x64.zip",
        "app-linux-arm64.zip",
        "app-linux-x64.tar.gz",
        "app-linux-windows-amd64.zip",
        "app-linuxish-x64.zip",
    ],
)
def test_distribution_requires_exact_tokens(asset):
    repo = validate_github_url("https://github.com/org/pkg").model_copy(
        update=dict(target_platform="linux", target_arch="amd64", target_format="zip")
    )
    assert not matches_distribution(asset, repo)
    assert matches_distribution("app-linux-x86_64.zip", repo)


def test_scope_preserved_in_production_parsers():
    import json

    from oss_assess.contextual import evaluate
    from oss_assess.scanners.grype import parse_grype_json
    from oss_assess.scanners.osv_scanner import parse_osv_json

    coords = [("npm", "1", "a"), ("npm", "2", "a"), ("npm", "2", "b"), ("PyPI", "1", "a")]
    osv, grype = [], []
    for ecosystem, version, path in coords:
        package = dict(name="same", version=version)
        osv.append(
            dict(
                source={"path": path},
                packages=[
                    dict(
                        package=dict(package, ecosystem=ecosystem),
                        vulnerabilities=[{"id": "ADV-1", "aliases": ["ADV-2"]}],
                    )
                ],
            )
        )
        grype.append(
            dict(
                artifact=dict(package, type=ecosystem, locations=[{"path": path}]),
                vulnerability={"id": "ADV-2"},
            )
        )
    fs = parse_osv_json(json.dumps({"results": osv}), scoped=True)
    fs.extend(parse_grype_json(json.dumps({"matches": grype}), scoped=True))
    assert len({f.finding_id for f in fs}) == 8
    view = evaluate(fs, {"gaps": []}, "source_review")
    assert view["clusters"] == 4
    assert evaluate(fs[::-1], {"gaps": []}, "source_review") == view


def test_database_manifest_precedes_file_mtime(tmp_path):
    from datetime import UTC, datetime

    from oss_assess.coverage import freshness

    (tmp_path / "vulnerability.db").write_text("sample")
    manifest = tmp_path / "metadata.json"
    manifest.write_text('{"version":6,"built":"2026-01-01T00:00:00Z"}')
    now = datetime(2026, 1, 11, tzinfo=UTC)
    assert freshness(tmp_path, now, 7)["state"] == "STALE"
    assert freshness(tmp_path, now, 14)["version"] == "6"
    manifest.write_text('{"built":"bad"}')
    assert freshness(tmp_path, now, 7)["state"] == "UNKNOWN"


def test_vendor_version_and_ambiguous_catalog(tmp_path):
    import hashlib
    import json

    from oss_assess.contextual import annotate
    from oss_assess.models import NormalizedFinding, RepoProfile

    repo = validate_github_url("https://github.com/org/pkg")
    root = tmp_path / "source"
    root.mkdir()
    src = root / "sqlite3.c"
    src.write_bytes(b'#define SQLITE_VERSION "1.0"\n')
    ref = dict(
        component="SQLite",
        version="2.0",
        repository=repo.display_url,
        path=src.name,
        catalog_version="1",
        source="upstream",
        sha256=hashlib.sha256(src.read_bytes()).hexdigest(),
    )
    f = NormalizedFinding(
        scanner="malcontent",
        file_path=src.name,
        title="word",
        finding_id="a",
        category="test",
        severity="HIGH",
    )
    for rows in [[ref], [ref, dict(ref, version="1.0")]]:
        (tmp_path / "vendor-catalog.json").write_text(json.dumps(rows))
        annotate(root, repo, RepoProfile(), [f], tmp_path)
        assert f.metadata["local_facts"]["vendor"] != "VERIFIED_UNMODIFIED"


def test_syntax_and_nested_entrypoint(tmp_path):
    from oss_assess.collector import inspect_repository
    from oss_assess.contextual import annotate, syntax
    from oss_assess.models import NormalizedFinding

    repo = validate_github_url("https://github.com/org/pkg")
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "package.json").write_text('{"scripts":{"test":"node ./tests/module.py"}}')
    f = NormalizedFinding(
        scanner="guarddog",
        file_path=r"pkg\tests\module.py",
        title="test",
        finding_id="b",
        category="test",
        severity="MEDIUM",
    )
    annotate(tmp_path, repo, inspect_repository(tmp_path), [f], tmp_path.parent)
    assert f.metadata["local_facts"]["entry_reference"]
    for s, kind in [
        ("word", "IDENTIFIER"),
        ("# word", "COMMENT"),
        ('"word"', "STRING_LITERAL"),
        ("print('word')", "CALL_CANDIDATE"),
    ]:
        assert syntax("t.py", s, 1) == kind


def test_bounded_weights_determinism_and_gate():
    import random

    from oss_assess.contextual import Weights, enrich, evaluate
    from oss_assess.models import NormalizedFinding

    with pytest.raises(ValueError):
        Weights(test=float("nan"))
    with pytest.raises(ValueError):
        Weights(domain_tail=(0.1, 0.3))
    fs = [
        NormalizedFinding(
            scanner="opengrep",
            file_path=f"mod{i}.py",
            title="sample",
            finding_id=f"sc-{i}",
            category="review",
            severity="MEDIUM",
        )
        for i in range(14)
    ]
    outputs = [evaluate(fs[:i], {"gaps": []}, "library_integration") for i in range(15)]
    scores = [r["index"]["score"] for r in outputs]
    assert scores == sorted(scores) and scores[-1] <= 100
    assert outputs[-1]["index"]["excluded_by_top_k"] == 11
    random.Random(23).shuffle(fs)
    assert outputs[-1] == evaluate(fs, {"gaps": []}, "library_integration")
    fs[0].severity = "CRITICAL"
    fp = enrich(fs[0]).fingerprint
    new = evaluate(fs, {"gaps": ["test"]}, "library_integration", reviews={fp: "CONFIRMED"})
    assert new["decision"] == "BLOCK" and new["index"]["cap"] == 100
    assert new["shadow_policy"] == {"standard": "FAIL", "strict": "FAIL", "advisory": "WARN"}


def test_all_profiles_and_release_requirements():
    from oss_assess.coverage import scope
    from oss_assess.models import RepoProfile

    repo = validate_github_url("https://github.com/org/pkg")
    profile = RepoProfile(has_github_workflows=True, detected_ecosystems=["PyPI"])
    for usage in (
        "library_integration",
        "source_review",
        "build_from_source",
        "ci_execution",
        "release_binary",
    ):
        req = scope(profile, repo.model_copy(update={"usage": usage}), [])["required"]
        assert ("provenance" in req) == (usage == "release_binary")
        assert ("actionlint" in req) == (usage == "ci_execution")
        assert ("guarddog" in req) == (usage not in {"source_review", "release_binary"})


def test_review_does_not_demote_confirmed_risk():
    from oss_assess.contextual import evaluate
    from oss_assess.models import NormalizedFinding
    from oss_assess.reviews import applied_view, make_event

    f = NormalizedFinding(
        scanner="malcontent",
        file_path="tests/check.sh",
        title="sample",
        finding_id="a",
        category="review",
        severity="CRITICAL",
    )
    baseline = evaluate([f], {"gaps": []}, "ci_execution")
    data = {"findings": [f.model_dump(mode="json")]}
    events = []
    for action in ["CONFIRMED", "ACCEPTED_RISK", "SUPPRESS"]:
        values = make_event(action, "QA", "manual_inspection", 2)
        events.append(
            dict(fingerprint=baseline["pending"][0], action=action, expires_utc=values[-1])
        )
    applied_view(data, baseline, events)
    assert data["contextual"]["decision"] == "BLOCK"
    assert data["findings"][0]["risk_accepted"] and data["findings"][0]["notification_suppressed"]


def test_exports_sanitize_sensitive_content_without_mutating_input():
    from oss_assess.report import public_record, safe_markdown

    token = "ghp_" + "x" * 22
    sample = {
        "binary_path": "/tmp/tools/test",
        "description": token + " /home/sample/path",
        "findings": [{"file_path": r"C:\Users\example\src.py"}],
    }
    exported = public_record(sample)
    assert exported["binary_path"] is None and token not in str(exported)
    assert "/home/sample" not in str(exported) and "example" not in str(exported)
    assert token in sample["description"]
    assert "<script" not in safe_markdown(["<script>", "![x](https://example.invalid/)"])
    assert "](https:" not in safe_markdown(["![x](https://example.invalid/)"])


def test_context_disabled_keeps_legacy_results(monkeypatch, tmp_path):
    from oss_assess.config import AppSettings

    monkeypatch.setenv("OSS_ASSESS_CONTEXTUAL", "0")
    monkeypatch.setenv("OSS_ASSESS_DATA_DIR", str(tmp_path))
    assert not AppSettings.from_env().contextual_enabled


@pytest.mark.parametrize(
    "name,payload",
    [
        ("actionlint", [None]),
        ("zizmor", [{"ident": "example"}, {}]),
        ("scorecard", {"score": 10}),
        ("trivy", {"Results": [None]}),
        ("malcontent", {"Files": {"a": {"Behaviors": "bad"}}}),
        ("malcontent-diff", {"Diff": {"Added": 42}}),
        ("guarddog", {"results": {"sample": [1]}}),
    ],
)
def test_malformed_siblings_cannot_claim_complete_coverage(name, payload):
    from oss_assess.scanners.integrity import incomplete

    assert incomplete(name, payload)


def test_nullable_calibration_diagnostics():
    from oss_assess.benchmark import probability_diagnostics

    assert probability_diagnostics([]) is None
    report = probability_diagnostics([(0.5, True), (0.5, False), (1, True)])
    assert report["brier"] == pytest.approx(1 / 6)
    assert report["reliability"][0]["observed"]["rate"] == 0.5
    with pytest.raises(ValueError):
        probability_diagnostics([(69, True)])


@pytest.mark.parametrize(
    "message,expected",
    [
        ("unknown command attestation", "TOOL_ERROR"),
        ("no attestations", "UNVERIFIED"),
        ("source digest mismatch", "SOURCE_MISMATCH"),
        ("invalid attestation", "VERIFICATION_FAILED"),
    ],
)
def test_provenance_diagnostics(message, expected, test_settings, monkeypatch):
    from types import SimpleNamespace

    from oss_assess.models import RepoProfile
    from oss_assess.scanners.provenance import ProvenanceAdapter
    from oss_assess.subprocess_runner import CommandResult

    repo = validate_github_url("https://github.com/org/pkg").model_copy(
        update={"ref": "v1", "artifact": "app.zip"}
    )
    release = {
        "tag_name": "v1",
        "assets": [
            dict(name="app.zip", size=4, browser_download_url="https://example.invalid/app.zip")
        ],
    }
    monkeypatch.setattr(
        "oss_assess.scanners.provenance.resolve_binary", lambda s: "gh" if s == "gh" else None
    )
    scanner = ProvenanceAdapter(
        release_fetcher=lambda *_: (release, None),
        asset_downloader=lambda url, dest, **kwargs: dest.write_bytes(b"test"),
    )
    runner = SimpleNamespace(
        get_version=lambda *a, **kw: "test",
        run=lambda *a, **kw: CommandResult(
            args=(), stdout="", stderr=message, returncode=1, duration_ms=1
        ),
    )
    profile = RepoProfile(observations={"history": {"head": "a" * 40}})
    result = scanner.run(test_settings.clones_dir, repo, profile, runner, test_settings)
    assert result.details["verification"] == expected
    assert result.status != "PASS" and result.details["source_binding"] != "MATCH"
