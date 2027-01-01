"""Unit test parser JSON, normalizer, risk scoring, dan perilaku fail-safe."""

from __future__ import annotations

from pathlib import Path

from oss_assess.config import AppSettings
from oss_assess.models import (
    ExecutionPhase,
    ParsedRepo,
    RepoProfile,
    ScannerRunResult,
    ScannerStatus,
    Severity,
)
from oss_assess.scanners.actionlint import ActionlintAdapter, parse_actionlint_json
from oss_assess.scanners.gitleaks import GitleaksAdapter, parse_gitleaks_json
from oss_assess.scanners.osv_scanner import OsvScannerAdapter, parse_osv_json
from oss_assess.scanners.scorecard import ScorecardAdapter, parse_scorecard_json
from oss_assess.scanners.zizmor import ZizmorAdapter, parse_zizmor_json
from oss_assess.scoring import calculate_risk_summary
from oss_assess.subprocess_runner import CommandResult


class StubRunner:
    def __init__(self, cmd_result: CommandResult, version: str | None = "1.0.0") -> None:
        self.cmd_result = cmd_result
        self.version = version
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
        self.calls.append((list(args), dict(env)))
        return self.cmd_result

    def get_version(self, binary_path, *, env, timeout=10, version_args=("--version",)):
        return self.version


def _sample_repo() -> ParsedRepo:
    return ParsedRepo(
        owner="octocat",
        repo="hello-world",
        clone_url="https://github.com/octocat/hello-world.git",
        display_url="https://github.com/octocat/hello-world",
    )


def test_parse_all_fixtures(fixtures_dir: Path) -> None:
    sc_findings, sc_score, sc_checks = parse_scorecard_json(
        (fixtures_dir / "scorecard.json").read_text()
    )
    assert sc_score == 5.4
    assert len(sc_findings) == 2  # score 10 skipped, score 2 and -1 kept
    assert len(sc_checks) == 3  # seluruh check termasuk score 10 & -1
    assert sc_findings[0].severity == Severity.HIGH
    assert sc_findings[1].severity == Severity.INFO

    osv_findings = parse_osv_json((fixtures_dir / "osv_scanner.json").read_text())
    assert len(osv_findings) == 1
    assert osv_findings[0].severity == Severity.HIGH
    assert osv_findings[0].file_path == "requirements.txt"
    assert osv_findings[0].metadata["reference_url"] == (
        "https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q"
    )

    gl_findings = parse_gitleaks_json((fixtures_dir / "gitleaks.json").read_text())
    assert len(gl_findings) == 1
    assert "[REDACTED]" in gl_findings[0].evidence

    zm_findings = parse_zizmor_json((fixtures_dir / "zizmor.json").read_text())
    assert len(zm_findings) == 1
    assert zm_findings[0].line_number == 15

    al_findings = parse_actionlint_json((fixtures_dir / "actionlint.json").read_text())
    assert len(al_findings) == 1
    assert al_findings[0].severity == Severity.MEDIUM
    assert al_findings[0].line_number == 22
    assert al_findings[0].metadata["kind"] == "shellcheck"
    assert al_findings[0].metadata["column"] == 5
    assert al_findings[0].metadata["line"] == 22
    assert al_findings[0].metadata["message"] == "shellcheck reported issue in this script"


def test_zizmor_primary_location_metadata_and_cli_flags(
    monkeypatch, test_settings: AppSettings
) -> None:
    import json

    repo_dir = test_settings.clones_dir / "zm-repo"
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    raw = json.dumps(
        [
            {
                "ident": "template-injection",
                "desc": "code injection via expression",
                "url": "https://docs.zizmor.sh/audits/#template-injection",
                "determinations": {"severity": "High", "confidence": "High"},
                "fixes": [{"title": "use env var"}],
                "locations": [
                    {
                        "symbolic": {
                            "kind": "Related",
                            "key": {
                                "Local": {
                                    "given_path": str(repo_dir / ".github/workflows/ci.yml")
                                }
                            },
                            "annotation": "related step",
                        },
                        "concrete": {
                            "location": {"start_point": {"row": 2}},
                            "feature": "run: echo",
                        },
                    },
                    {
                        "symbolic": {
                            "kind": "Primary",
                            "key": {
                                "Local": {
                                    "given_path": str(repo_dir / ".github/workflows/ci.yml")
                                }
                            },
                            "annotation": "injectable expression",
                        },
                        "concrete": {
                            "location": {"start_point": {"row": 9}},
                            "feature": "run: echo ${{ github.event.issue.title }}",
                        },
                    },
                ],
            }
        ]
    )
    findings = parse_zizmor_json(raw, repo_dir=repo_dir)
    assert len(findings) == 1
    item = findings[0]
    assert item.file_path == ".github/workflows/ci.yml"
    assert item.line_number == 10
    assert item.metadata["confidence"] == "High"
    assert item.metadata["has_fix"] is True
    assert item.metadata["reference_url"] == "https://docs.zizmor.sh/audits/#template-injection"
    assert "github.event.issue.title" in item.metadata["feature"]

    monkeypatch.setattr("oss_assess.scanners.zizmor.resolve_binary", lambda _n: "/usr/bin/zizmor")
    err_runner = StubRunner(
        CommandResult(
            args=(),
            returncode=2,
            stdout="",
            stderr=f"boom at {repo_dir}/secret",
            duration_ms=12,
        )
    )
    profile = RepoProfile(
        has_github_workflows=True, workflow_files=[".github/workflows/ci.yml"]
    )
    res = ZizmorAdapter().run(repo_dir, _sample_repo(), profile, err_runner, test_settings)
    assert res.status == ScannerStatus.ERROR
    assert "exit=2" in res.reason
    assert str(repo_dir) not in res.reason
    assert "<repo>" in res.reason
    called_args, _ = err_runner.calls[0]
    for flag in (
        "--offline",
        "--no-exit-codes",
        "--no-config",
        "--no-progress",
        "--color",
        "never",
        "--quiet",
        "--format",
        "json",
        "--",
    ):
        assert flag in called_args


def test_osv_groups_dedup_metadata_and_empty_db_hint(
    monkeypatch, test_settings: AppSettings
) -> None:
    import json

    repo_dir = test_settings.clones_dir / "osv-repo"
    repo_dir.mkdir(parents=True)
    raw = json.dumps(
        {
            "results": [
                {
                    "source": {"path": str(repo_dir / "requirements.txt"), "type": "lockfile"},
                    "packages": [
                        {
                            "package": {
                                "name": "urllib3",
                                "version": "1.26.4",
                                "ecosystem": "PyPI",
                            },
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-aaaa-1111",
                                    "summary": "Vuln summary",
                                    "aliases": ["CVE-2023-0001"],
                                    "severity": [{"type": "CVSS_V3", "score": 7.5}],
                                    "affected": [
                                        {
                                            "package": {"name": "urllib3"},
                                            "ranges": [
                                                {
                                                    "events": [
                                                        {"introduced": "0"},
                                                        {"fixed": "1.26.18"},
                                                    ]
                                                }
                                            ],
                                        }
                                    ],
                                },
                                {
                                    "id": "PYSEC-2023-1",
                                    "summary": "Duplicate alias",
                                    "aliases": ["CVE-2023-0001", "GHSA-aaaa-1111"],
                                },
                            ],
                            "groups": [
                                {
                                    "ids": ["GHSA-aaaa-1111", "PYSEC-2023-1"],
                                    "aliases": ["CVE-2023-0001"],
                                    "max_severity": "HIGH",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    findings = parse_osv_json(raw, repo_dir=repo_dir)
    assert len(findings) == 1
    f = findings[0]
    assert f.file_path == "requirements.txt"
    assert f.severity == Severity.HIGH
    assert f.metadata["cvss_score"] == 7.5
    assert f.metadata["fixed_version"] == "1.26.18"
    assert "CVE-2023-0001" in f.metadata["aliases"]
    assert f.metadata["reference_url"] == "https://osv.dev/vulnerability/GHSA-aaaa-1111"

    monkeypatch.setattr(
        "oss_assess.scanners.osv_scanner.resolve_binary", lambda _n: "/usr/bin/osv-scanner"
    )
    err_runner = StubRunner(
        CommandResult(
            args=(),
            returncode=127,
            stdout="",
            stderr=f"failed reading {repo_dir}",
            duration_ms=5,
        )
    )
    res = OsvScannerAdapter().run(
        repo_dir, _sample_repo(), RepoProfile(), err_runner, test_settings
    )
    assert res.status == ScannerStatus.ERROR
    assert "exit=127" in res.reason
    assert str(repo_dir) not in res.reason
    assert "Offline OSV database is empty" in res.reason
    called_args, _ = err_runner.calls[0]
    assert called_args[1:3] == ["scan", "source"]
    assert "--offline" in called_args
    assert "--call-analysis" not in called_args
    assert "--verbosity=error" in called_args


def test_gitleaks_metadata_and_possible_placeholder_flag() -> None:
    import json

    raw = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic key",
                "File": "docs/README.md",
                "StartLine": 8,
                "Commit": "1234567890ab",
                "Entropy": 4.5678,
                "Date": "2026-01-15T10:00:00Z",
                "Fingerprint": "abc:docs/README.md:generic-api-key:8",
                "Tags": ["decoded", "docs"],
                "Secret": "MUST_NOT_APPEAR",
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Prod key",
                "File": "src/app.py",
                "StartLine": 3,
                "Secret": "MUST_NOT_APPEAR_EITHER",
            },
        ]
    )
    findings = parse_gitleaks_json(raw)
    assert len(findings) == 2
    assert findings[0].metadata["possible_placeholder"] is True
    assert findings[0].metadata["entropy"] == 4.57
    assert findings[0].metadata["commit_date"] == "2026-01-15T10:00:00Z"
    assert findings[0].metadata["fingerprint"] == "abc:docs/README.md:generic-api-key:8"
    assert findings[0].metadata["tags"] == ["decoded", "docs"]
    assert "MUST_NOT_APPEAR" not in findings[0].evidence
    assert findings[1].metadata["possible_placeholder"] is False


def test_risk_scoring_fail_safe_never_clean_when_incomplete() -> None:
    runs = [
        ScannerRunResult(
            scanner_name="gitleaks", phase=ExecutionPhase.SCAN, status=ScannerStatus.PASS
        ),
        ScannerRunResult(
            scanner_name="osv-scanner",
            phase=ExecutionPhase.SCAN,
            status=ScannerStatus.SKIPPED,
            reason="binary missing",
        ),
        ScannerRunResult(
            scanner_name="scorecard",
            phase=ExecutionPhase.FETCH,
            status=ScannerStatus.ERROR,
            reason="api error",
        ),
    ]
    summary = calculate_risk_summary(runs)
    assert summary.risk_score == 0
    assert summary.coverage_complete is False
    assert summary.risk_level.value == "INCOMPLETE"
    assert "never treated as CLEAN" in summary.summary_note


def test_risk_scoring_none_only_when_complete_and_zero_findings() -> None:
    runs = [
        ScannerRunResult(
            scanner_name="gitleaks", phase=ExecutionPhase.SCAN, status=ScannerStatus.PASS
        ),
        ScannerRunResult(
            scanner_name="osv-scanner", phase=ExecutionPhase.SCAN, status=ScannerStatus.PASS
        ),
    ]
    summary = calculate_risk_summary(runs)
    assert summary.risk_score == 0
    assert summary.coverage_complete is True
    assert summary.risk_level.value == "NONE"


def test_scorecard_skipped_when_binary_or_token_missing(
    monkeypatch, test_settings: AppSettings
) -> None:
    repo = _sample_repo()
    profile = RepoProfile()
    adapter = ScorecardAdapter()
    dummy_runner = StubRunner(
        CommandResult(args=(), returncode=0, stdout="{}", stderr="", duration_ms=1)
    )

    monkeypatch.setattr("oss_assess.scanners.scorecard.resolve_binary", lambda _name: None)
    res_no_bin = adapter.run(
        test_settings.clones_dir / "x", repo, profile, dummy_runner, test_settings
    )
    assert res_no_bin.status == ScannerStatus.SKIPPED

    monkeypatch.setattr(
        "oss_assess.scanners.scorecard.resolve_binary", lambda _name: "/usr/local/bin/scorecard"
    )
    res_no_token = adapter.run(
        test_settings.clones_dir / "x", repo, profile, dummy_runner, test_settings
    )
    assert res_no_token.status == ScannerStatus.SKIPPED
    assert "GITHUB_TOKEN" in res_no_token.reason


def test_adapters_handle_timeout_and_corrupt_json_as_non_clean(
    monkeypatch,
    test_settings: AppSettings,
) -> None:
    repo = _sample_repo()
    repo_dir = test_settings.clones_dir / "sample-repo"
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    wf = repo_dir / ".github" / "workflows" / "ci.yml"
    wf.write_text("name: CI\n", encoding="utf-8")
    profile = RepoProfile(
        has_github_workflows=True,
        workflow_files=[".github/workflows/ci.yml"],
    )

    timeout_res = CommandResult(
        args=(),
        returncode=None,
        stdout="",
        stderr="",
        duration_ms=120000,
        timed_out=True,
        error_message="Eksekusi melebihi batas timeout.",
    )
    corrupt_res = CommandResult(
        args=(),
        returncode=0,
        stdout="{not-valid-json",
        stderr="",
        duration_ms=10,
    )

    monkeypatch.setattr(
        "oss_assess.scanners.osv_scanner.resolve_binary", lambda _name: "/usr/bin/osv-scanner"
    )
    monkeypatch.setattr(
        "oss_assess.scanners.gitleaks.resolve_binary", lambda _name: "/usr/bin/gitleaks"
    )
    monkeypatch.setattr(
        "oss_assess.scanners.zizmor.resolve_binary", lambda _name: "/usr/bin/zizmor"
    )
    monkeypatch.setattr(
        "oss_assess.scanners.actionlint.resolve_binary", lambda _name: "/usr/bin/actionlint"
    )

    assert (
        OsvScannerAdapter()
        .run(repo_dir, repo, profile, StubRunner(timeout_res), test_settings)
        .status
        == ScannerStatus.TIMEOUT
    )
    assert (
        GitleaksAdapter()
        .run(repo_dir, repo, profile, StubRunner(corrupt_res), test_settings)
        .status
        == ScannerStatus.ERROR
    )
    assert (
        ZizmorAdapter().run(repo_dir, repo, profile, StubRunner(corrupt_res), test_settings).status
        == ScannerStatus.ERROR
    )
    assert (
        ActionlintAdapter()
        .run(repo_dir, repo, profile, StubRunner(corrupt_res), test_settings)
        .status
        == ScannerStatus.ERROR
    )


def test_extract_pure_version_helper() -> None:
    from oss_assess.subprocess_runner import extract_pure_version

    assert extract_pure_version("osv-scanner version: 2.8.1\ncommit: abc") == "2.8.1"
    assert extract_pure_version("zizmor 1.34.0") == "1.34.0"
    assert extract_pure_version("v8.21.2") == "8.21.2"
    assert extract_pure_version("") is None


def test_osv_multiversion_dedup_and_report_size_limit(
    monkeypatch, test_settings: AppSettings
) -> None:
    import json

    from oss_assess.config import AppSettings as SettingsCls

    raw = json.dumps(
        {
            "results": [
                {
                    "source": {"path": "bun.lock", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "vite", "version": "5.4.21", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-vite-1",
                                    "summary": "Vite issue",
                                    "database_specific": {"severity": "CRITICAL"},
                                }
                            ],
                        },
                        {
                            "package": {"name": "vite", "version": "7.0.6", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-vite-1",
                                    "summary": "Vite issue",
                                    "database_specific": {"severity": "CRITICAL"},
                                }
                            ],
                        },
                    ],
                },
                {
                    "source": {"path": "apps/web/package-lock.json", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "vite", "version": "7.2.2", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-vite-1",
                                    "summary": "Vite issue",
                                    "database_specific": {"severity": "CRITICAL"},
                                }
                            ],
                        }
                    ],
                },
            ]
        }
    )
    findings = parse_osv_json(raw)
    assert len(findings) == 1
    assert findings[0].metadata["affected_versions"] == ["5.4.21", "7.0.6", "7.2.2"]
    assert findings[0].metadata["source_paths"] == [
        "apps/web/package-lock.json",
        "bun.lock",
    ]
    assert "(3 versions)" in findings[0].title

    # Uji --output-file melebihi batas max_report_bytes -> ERROR eksplisit
    repo_dir = test_settings.clones_dir / "big-osv"
    repo_dir.mkdir(parents=True, exist_ok=True)
    small_settings = SettingsCls(
        data_dir=test_settings.data_dir,
        max_report_bytes=32,
        start_worker=False,
    )
    monkeypatch.setattr(
        "oss_assess.scanners.osv_scanner.resolve_binary", lambda _n: "/usr/bin/osv-scanner"
    )

    class BigFileRunner:
        def __init__(self) -> None:
            self.args: list[str] = []

        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            self.args = list(args)
            out_idx = self.args.index("--output-file") + 1
            Path(self.args[out_idx]).write_text("{" + ("a" * 200) + "}", encoding="utf-8")
            return CommandResult(
                args=tuple(args), returncode=1, stdout="", stderr="", duration_ms=5
            )

        def get_version(self, binary_path, *, env, timeout=10, version_args=("--version",)):
            return "2.8.1"

    big_runner = BigFileRunner()
    res_big = OsvScannerAdapter().run(
        repo_dir, _sample_repo(), RepoProfile(), big_runner, small_settings
    )
    assert res_big.status == ScannerStatus.ERROR
    assert "exceeded" in res_big.reason
    assert "--output-file" in big_runner.args
    assert "--all-packages" not in big_runner.args
    assert "--call-analysis" not in big_runner.args

    # Uji cmd_result.truncated -> ERROR eksplisit sebelum JSONDecodeError
    trunc_runner = StubRunner(
        CommandResult(
            args=(),
            returncode=1,
            stdout='{"results": [',
            stderr="",
            duration_ms=5,
            truncated=True,
        )
    )
    res_trunc = OsvScannerAdapter().run(
        repo_dir, _sample_repo(), RepoProfile(), trunc_runner, test_settings
    )
    assert res_trunc.status == ScannerStatus.ERROR
    assert "truncated" in res_trunc.reason


def test_zizmor_bare_filename_and_no_duplicate_description(tmp_path: Path) -> None:
    import json

    from oss_assess.scanners.zizmor import parse_zizmor_json

    repo_dir = tmp_path / "repo"
    wf_dir = repo_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text("name: CI\n", encoding="utf-8")

    raw = json.dumps(
        [
            {
                "ident": "unpinned-uses",
                "desc": "unpinned action reference",
                "determinations": {"severity": "High", "confidence": "Low"},
                "locations": [
                    {
                        "symbolic": {
                            "kind": "Primary",
                            "key": {"Local": {"given_path": "ci.yml"}},
                            "annotation": "not pinned",
                        },
                        "concrete": {"location": {"start_point": {"row": 11}}},
                    }
                ],
            },
            {
                "ident": "unpinned-uses",
                "desc": "unpinned action reference",
                "determinations": {"severity": "High", "confidence": "Low"},
                "locations": [
                    {
                        "symbolic": {
                            "kind": "Primary",
                            "key": {"Local": {"given_path": "ci.yml"}},
                            "annotation": "second occurrence",
                        },
                        "concrete": {"location": {"start_point": {"row": 11}}},
                    }
                ],
            },
        ]
    )
    findings = parse_zizmor_json(raw, repo_dir=repo_dir, workflows_dir=wf_dir)
    assert len(findings) == 2
    assert findings[0].file_path == ".github/workflows/ci.yml"
    assert findings[0].line_number == 12
    assert findings[0].description == ""
    assert findings[0].finding_id != findings[1].finding_id


def test_scoring_calibration_placeholder_and_ci_hygiene_vs_real_critical() -> None:
    from oss_assess.models import NormalizedFinding

    hygiene_and_placeholders = [
        NormalizedFinding(
            finding_id=f"gl-{i}",
            scanner="gitleaks",
            severity=Severity.HIGH,
            category="secret-leak",
            title="placeholder",
            metadata={"possible_placeholder": True},
        )
        for i in range(10)
    ] + [
        NormalizedFinding(
            finding_id=f"zm-{i}",
            scanner="zizmor",
            severity=Severity.HIGH,
            category="ci-workflow-security",
            title="unpinned-uses: not pinned",
            metadata={"ident": "unpinned-uses", "confidence": "Low"},
        )
        for i in range(30)
    ]
    summary_low = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="gitleaks",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=hygiene_and_placeholders[:10],
            ),
            ScannerRunResult(
                scanner_name="zizmor",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=hygiene_and_placeholders[10:],
            ),
        ]
    )
    assert summary_low.severity_counts["CRITICAL"] == 0
    assert summary_low.risk_score <= 44
    assert summary_low.risk_level.value != "CRITICAL"

    real_critical = [
        NormalizedFinding(
            finding_id=f"osv-crit-{i}",
            scanner="osv-scanner",
            severity=Severity.CRITICAL,
            category="dependency-vulnerability",
            title=f"GHSA-crit-{i}",
        )
        for i in range(3)
    ]
    summary_crit = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="osv-scanner",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=real_critical,
            )
        ]
    )
    assert summary_crit.risk_score >= 70
    assert summary_crit.risk_level.value == "CRITICAL"


def test_gitleaks_fixture_and_keymap_low_signal_classification() -> None:
    import json

    raw = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Fixture secret",
                "File": "crates/app/tests/fixtures/sample.json",
                "StartLine": 4,
                "Entropy": 4.2,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Test dir secret",
                "File": "test/auth_helper.py",
                "StartLine": 2,
                "Entropy": 4.1,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Mocks dir secret",
                "File": "src/mocks/api.ts",
                "StartLine": 10,
                "Entropy": 4.3,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Spec file secret",
                "File": "src/auth.spec.ts",
                "StartLine": 7,
                "Entropy": 4.4,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Test file secret",
                "File": "src/auth.test.js",
                "StartLine": 9,
                "Entropy": 4.4,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Keymap JSON low entropy",
                "File": "assets/keymaps/default-macos.json",
                "StartLine": 120,
                "Entropy": 3.4,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Keybindings JSON low entropy",
                "File": "config/keybindings.json",
                "StartLine": 15,
                "Entropy": 3.79,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Keymap JSON high entropy",
                "File": "assets/keymaps/suspicious.json",
                "StartLine": 5,
                "Entropy": 4.1,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Rust prod code high entropy",
                "File": "src/keymap.rs",
                "StartLine": 20,
                "Entropy": 4.5,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Rust prod code low entropy",
                "File": "src/auth.rs",
                "StartLine": 30,
                "Entropy": 3.2,
            },
            {
                "RuleID": "github-pat",
                "Description": "Wrong rule id on keymap",
                "File": "assets/keymaps/default.json",
                "StartLine": 3,
                "Entropy": 3.1,
            },
        ]
    )
    findings = parse_gitleaks_json(raw)
    assert len(findings) == 11

    # Semua path test/fixtures/mocks/*.test.*/*.spec.* ditandai possible_placeholder
    for idx in range(5):
        assert findings[idx].metadata["possible_placeholder"] is True
        assert findings[idx].metadata["low_signal_hint"] is False

    # Hanya *.json keymap/keybinding dengan generic-api-key & entropy < 3.8
    assert findings[5].metadata["possible_placeholder"] is False
    assert findings[5].metadata["low_signal_hint"] is True
    assert findings[6].metadata["possible_placeholder"] is False
    assert findings[6].metadata["low_signal_hint"] is True

    # Entropi tinggi, file .rs, atau rule selain generic-api-key TIDAK diturunkan
    for idx in (7, 8, 9, 10):
        assert findings[idx].metadata["possible_placeholder"] is False
        assert findings[idx].metadata["low_signal_hint"] is False

    # Verifikasi bobot scoring: keymap low_signal (1) < fixture (2) < prod .rs (15)
    s_keymap = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="gitleaks",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[findings[5]],
            )
        ]
    )
    s_fixture = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="gitleaks",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[findings[0]],
            )
        ]
    )
    s_prod_rs = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="gitleaks",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[findings[8]],
            )
        ]
    )
    # Verify probabilistic scoring hierarchy: keymap (8) < fixture (12) < prod .rs (69 capped)
    assert s_keymap.risk_score < s_fixture.risk_score < s_prod_rs.risk_score
    assert s_keymap.risk_score <= 15
    assert s_fixture.risk_score <= 20
    assert s_prod_rs.risk_score == 69


def test_scoring_caps_ci_hygiene_73_unpinned_uses_without_critical() -> None:
    from oss_assess.models import NormalizedFinding

    unpinned_medium = [
        NormalizedFinding(
            finding_id=f"zm-med-{i}",
            scanner="zizmor",
            severity=Severity.HIGH,
            category="ci-workflow-security",
            title="unpinned-uses: not pinned",
            metadata={"ident": "unpinned-uses", "confidence": "Medium"},
        )
        for i in range(73)
    ]
    unpinned_low = [
        NormalizedFinding(
            finding_id=f"zm-low-{i}",
            scanner="zizmor",
            severity=Severity.HIGH,
            category="ci-workflow-security",
            title="unpinned-uses: not pinned",
            metadata={"ident": "unpinned-uses", "confidence": "Low"},
        )
        for i in range(20)
    ]
    summary = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="zizmor",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=unpinned_medium + unpinned_low,
            )
        ]
    )
    assert summary.severity_counts["CRITICAL"] == 0
    assert summary.risk_score <= 44
    assert summary.risk_score < 100
    assert summary.risk_level.value != "CRITICAL"

    breakdown_by_domain = {row["domain"]: row for row in summary.score_breakdown}
    ci_row = breakdown_by_domain["ci_cd"]
    assert ci_row["count"] == 93
    assert ci_row["domain_risk_pct"] <= 35.0
    assert ci_row["ceiling_pct"] == 70


def test_opengrep_parser_and_adapter_offline_states(
    monkeypatch, test_settings: AppSettings
) -> None:
    import json

    from oss_assess.scanners.opengrep import OpengrepAdapter, parse_opengrep_json

    repo_dir = test_settings.clones_dir / "og-repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(
        {
            "version": "2.3.0",
            "results": [
                {
                    "check_id": (
                        "opt.workspace.src.oss_assess.rules.opengrep."
                        "supply-chain-curl-pipe-shell"
                    ),
                    "path": str(repo_dir / "scripts" / "install.sh"),
                    "start": {"line": 12},
                    "extra": {
                        "message": "Detected remote pipe-to-shell pattern",
                        "severity": "ERROR",
                        "lines": "sample_pipe_to_shell_fixture",
                        "metadata": {
                            "category": "supply-chain-backdoor",
                            "confidence": "HIGH",
                        },
                    },
                },
                {
                    "check_id": "local.rules.obfuscated-js-dynamic-function",
                    "path": str(repo_dir / "src" / "index.js"),
                    "start": {"line": 4},
                    "extra": {
                        "message": "Dynamic function constructor",
                        "severity": "WARNING",
                        "lines": "sample_dynamic_fn_fixture",
                        "metadata": {
                            "category": "obfuscated-execution",
                            "confidence": "MEDIUM",
                        },
                    },
                },
            ],
            "errors": [],
        }
    )
    findings = parse_opengrep_json(raw, repo_dir=repo_dir)
    assert len(findings) == 2
    first = findings[0]
    assert first.severity == Severity.CRITICAL
    assert first.file_path == "scripts/install.sh"
    assert first.line_number == 12
    assert first.metadata["rule_id"] == "supply-chain-curl-pipe-shell"
    assert "opt" not in first.finding_id
    assert "workspace" not in first.finding_id
    assert "workspace" not in first.evidence
    assert findings[1].severity == Severity.MEDIUM

    # 1. Biner hilang -> SKIPPED
    adapter = OpengrepAdapter()
    monkeypatch.setattr("oss_assess.scanners.opengrep.resolve_binary", lambda _n: None)
    skip_bin = adapter.run(repo_dir, _sample_repo(), RepoProfile(), StubRunner(
        CommandResult(args=(), returncode=0, stdout="", stderr="", duration_ms=1)
    ), test_settings)
    assert skip_bin.status == ScannerStatus.SKIPPED

    # 2. Direktori rule kosong -> SKIPPED (tidak fallback ke --config auto)
    empty_rules = test_settings.cache_dir / "empty-rules"
    empty_rules.mkdir(parents=True, exist_ok=True)
    empty_adapter = OpengrepAdapter(rules_dir=empty_rules)
    monkeypatch.setattr(
        "oss_assess.scanners.opengrep.resolve_binary", lambda _n: "/usr/bin/opengrep"
    )
    avail_empty = empty_adapter.check_availability(
        test_settings,
        StubRunner(CommandResult(args=(), returncode=0, stdout="", stderr="", duration_ms=1)),
    )
    assert avail_empty.available is True and avail_empty.ready is False
    skip_rules = empty_adapter.run(repo_dir, _sample_repo(), RepoProfile(), StubRunner(
        CommandResult(args=(), returncode=0, stdout="", stderr="", duration_ms=1)
    ), test_settings)
    assert skip_rules.status == ScannerStatus.SKIPPED

    # 3. Eksekusi normal menulis ke --output file & env bersih tanpa GITHUB_TOKEN
    class OutputFileRunner:
        def __init__(self, payload_text: str, returncode: int = 0) -> None:
            self.payload_text = payload_text
            self.returncode = returncode
            self.calls: list[tuple[list[str], dict[str, str]]] = []

        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            self.calls.append((list(args), dict(env)))
            out_idx = list(args).index("--output") + 1
            Path(args[out_idx]).write_text(self.payload_text, encoding="utf-8")
            return CommandResult(
                args=tuple(args),
                returncode=self.returncode,
                stdout="",
                stderr="",
                duration_ms=10,
            )

        def get_version(self, binary_path, *, env, timeout=10, version_args=("--version",)):
            return "2.3.0"

    og_runner = OutputFileRunner(raw)
    res_ok = adapter.run(repo_dir, _sample_repo(), RepoProfile(), og_runner, test_settings)
    assert res_ok.status == ScannerStatus.FINDINGS
    assert len(res_ok.findings) == 2
    called_args, called_env = og_runner.calls[0]
    assert called_args[1] == "scan"
    assert "--json" in called_args
    assert "--config" in called_args
    assert "auto" not in called_args
    assert "--metrics" not in called_args
    assert "--disable-version-check" not in called_args
    assert "--" in called_args
    assert "GITHUB_TOKEN" not in called_env

    # 4. TIMEOUT & ERROR (JSON rusak / non-zero)
    timeout_res = CommandResult(
        args=(), returncode=None, stdout="", stderr="", duration_ms=50, timed_out=True
    )
    assert (
        adapter.run(repo_dir, _sample_repo(), RepoProfile(), StubRunner(timeout_res), test_settings)
        .status
        == ScannerStatus.TIMEOUT
    )
    err_runner = OutputFileRunner("{corrupt-json", returncode=2)
    assert (
        adapter.run(repo_dir, _sample_repo(), RepoProfile(), err_runner, test_settings).status
        == ScannerStatus.ERROR
    )


def test_malcontent_parser_and_adapter_offline_states(
    monkeypatch, test_settings: AppSettings
) -> None:
    import json

    from oss_assess.scanners.malcontent import MalcontentAdapter, parse_malcontent_json

    repo_dir = test_settings.clones_dir / "mal-repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    # Hasil {} bersih
    assert parse_malcontent_json("{}", repo_dir=repo_dir) == []

    # Hasil Files/Behaviors (termasuk /private/var vs /var & URL sanitasi)
    raw_path_variant = str(repo_dir.resolve() / "bin" / "helper.sh")
    raw = json.dumps(
        {
            "Files": {
                raw_path_variant: {
                    "Path": raw_path_variant,
                    "SHA256": "abc123def456",
                    "Size": 512,
                    "Behaviors": [
                        {
                            "ID": "net/http/download",
                            "RuleName": "http_download",
                            "Description": f"Downloads file into {repo_dir}/tmp",
                            "MatchStrings": ["curl", f"{repo_dir}/payload"],
                            "RiskScore": 3,
                            "RiskLevel": "HIGH",
                            "RuleURL": (
                                "https://github.com/chainguard-dev/malcontent/"
                                "blob/main/rules/net.yara"
                            ),
                            "ReferenceURL": "javascript:alert(1)",
                        },
                        {
                            "ID": "info/low-signal",
                            "Description": "Harmless low behavior",
                            "RiskScore": 1,
                            "RiskLevel": "LOW",
                        },
                    ],
                }
            }
        }
    )
    findings = parse_malcontent_json(raw, repo_dir=repo_dir)
    assert len(findings) == 1
    item = findings[0]
    assert item.severity == Severity.HIGH
    assert item.file_path == "bin/helper.sh"
    assert item.finding_id == "malcontent:net/http/download:bin/helper.sh"
    assert str(repo_dir) not in item.title
    assert str(repo_dir) not in item.evidence
    assert item.metadata["reference_url"].startswith("https://github.com/chainguard-dev/malcontent")
    assert "javascript:" not in item.metadata["reference_url"]
    assert item.metadata["risk_score"] == 3

    # Biner mal hilang -> SKIPPED dengan catatan Homebrew
    adapter = MalcontentAdapter()
    monkeypatch.setattr("oss_assess.scanners.malcontent.resolve_binary", lambda _n: None)
    avail = adapter.check_availability(test_settings)
    assert avail.available is False and avail.ready is False
    assert "Homebrew" in avail.note
    skip_res = adapter.run(
        repo_dir,
        _sample_repo(),
        RepoProfile(),
        StubRunner(CommandResult(args=(), returncode=0, stdout="{}", stderr="", duration_ms=1)),
        test_settings,
    )
    assert skip_res.status == ScannerStatus.SKIPPED

    # Eksekusi normal via --output & verifikasi CLI 100% offline
    monkeypatch.setattr("oss_assess.scanners.malcontent.resolve_binary", lambda _n: "/usr/bin/mal")

    class MalOutputRunner:
        def __init__(self, payload_text: str, returncode: int = 0) -> None:
            self.payload_text = payload_text
            self.returncode = returncode
            self.calls: list[tuple[list[str], dict[str, str]]] = []

        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            self.calls.append((list(args), dict(env)))
            out_idx = list(args).index("--output") + 1
            Path(args[out_idx]).write_text(self.payload_text, encoding="utf-8")
            return CommandResult(
                args=tuple(args), returncode=self.returncode, stdout="", stderr="", duration_ms=8
            )

        def get_version(self, binary_path, *, env, timeout=10, version_args=("--version",)):
            return "1.28.5"

    mal_runner = MalOutputRunner(raw)
    res_ok = adapter.run(repo_dir, _sample_repo(), RepoProfile(), mal_runner, test_settings)
    assert res_ok.status == ScannerStatus.FINDINGS
    assert len(res_ok.findings) == 1
    called_args, called_env = mal_runner.calls[0]
    assert "--image" not in called_args
    assert "--processes" not in called_args
    assert "analyze" in called_args
    assert "--" in called_args
    assert "GITHUB_TOKEN" not in called_env

    # Bersih ({}) -> PASS
    clean_res = adapter.run(
        repo_dir, _sample_repo(), RepoProfile(), MalOutputRunner("{}"), test_settings
    )
    assert clean_res.status == ScannerStatus.PASS

    # Non-zero exit -> ERROR; TIMEOUT -> TIMEOUT
    assert (
        adapter.run(
            repo_dir,
            _sample_repo(),
            RepoProfile(),
            MalOutputRunner("{}", returncode=1),
            test_settings,
        ).status
        == ScannerStatus.ERROR
    )
    timeout_res = CommandResult(
        args=(), returncode=None, stdout="", stderr="", duration_ms=50, timed_out=True
    )
    assert (
        adapter.run(repo_dir, _sample_repo(), RepoProfile(), StubRunner(timeout_res), test_settings)
        .status
        == ScannerStatus.TIMEOUT
    )


def test_gitleaks_default_keymaps_dir_substring_and_rust_exclusion() -> None:
    import json

    raw = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Linux default keymap",
                "File": "resources/default-keymaps/linux.json",
                "StartLine": 10,
                "Entropy": 3.51,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "macOS default keymap",
                "File": "resources/default-keymaps/macos.json",
                "StartLine": 20,
                "Entropy": 3.62,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Windows default keymap",
                "File": "resources/default-keymaps/windows.json",
                "StartLine": 30,
                "Entropy": 3.74,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Rust source low entropy must stay False",
                "File": "crates/rustcode-workbench/src/window/parity_commands.rs",
                "StartLine": 44,
                "Entropy": 3.58,
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Default keymap high entropy must stay False",
                "File": "resources/default-keymaps/macos.json",
                "StartLine": 55,
                "Entropy": 3.8,
            },
        ]
    )
    findings = parse_gitleaks_json(raw)
    assert len(findings) == 5
    for idx in (0, 1, 2):
        assert findings[idx].metadata["low_signal_hint"] is True
        assert findings[idx].metadata["possible_placeholder"] is False
    assert findings[3].metadata["low_signal_hint"] is False
    assert findings[4].metadata["low_signal_hint"] is False


def test_malcontent_skips_dot_git_but_keeps_dot_github_and_repo_files(tmp_path: Path) -> None:
    import json

    from oss_assess.scanners.malcontent import parse_malcontent_json

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    raw = json.dumps(
        {
            "Files": {
                str(repo_dir / ".git" / "hooks" / "pre-commit.sample"): {
                    "Path": str(repo_dir / ".git" / "hooks" / "pre-commit.sample"),
                    "Behaviors": [
                        {
                            "ID": "shell/exec",
                            "Description": "Sample git hook",
                            "RiskScore": 2,
                            "RiskLevel": "MEDIUM",
                        }
                    ],
                },
                str(repo_dir / ".github" / "workflows" / "ci.yml"): {
                    "Path": str(repo_dir / ".github" / "workflows" / "ci.yml"),
                    "Behaviors": [
                        {
                            "ID": "ci/curl",
                            "Description": "Workflow download",
                            "RiskScore": 2,
                            "RiskLevel": "MEDIUM",
                        }
                    ],
                },
                str(repo_dir / ".gitignore"): {
                    "Path": str(repo_dir / ".gitignore"),
                    "Behaviors": [
                        {
                            "ID": "meta/ignore",
                            "Description": "Ignore file check",
                            "RiskScore": 2,
                            "RiskLevel": "MEDIUM",
                        }
                    ],
                },
                str(repo_dir / "src" / "main.rs"): {
                    "Path": str(repo_dir / "src" / "main.rs"),
                    "Behaviors": [
                        {
                            "ID": "net/connect",
                            "Description": "Network call",
                            "RiskScore": 3,
                            "RiskLevel": "HIGH",
                        }
                    ],
                },
            }
        }
    )
    findings = parse_malcontent_json(raw, repo_dir=repo_dir)
    paths = [f.file_path for f in findings]
    assert ".git/hooks/pre-commit.sample" not in paths
    assert ".github/workflows/ci.yml" in paths
    assert ".gitignore" in paths
    assert "src/main.rs" in paths


def test_scoring_critical_gate_and_malcontent_caps() -> None:
    from oss_assess.models import NormalizedFinding, RiskLevel

    # 1. Repo pola vscode-in-rust: CRITICAL: 0, banyak HIGH + MEDIUM -> maks 69 (HIGH)
    many_high = [
        NormalizedFinding(
            finding_id=f"osv-high-{i}",
            scanner="osv-scanner",
            severity=Severity.HIGH,
            category="dependency-vulnerability",
            title=f"GHSA-high-{i}",
        )
        for i in range(10)
    ]
    many_med = [
        NormalizedFinding(
            finding_id=f"osv-med-{i}",
            scanner="osv-scanner",
            severity=Severity.MEDIUM,
            category="dependency-vulnerability",
            title=f"GHSA-med-{i}",
        )
        for i in range(15)
    ]
    many_mal_high = [
        NormalizedFinding(
            finding_id=f"mal-high-{i}",
            scanner="malcontent",
            severity=Severity.HIGH,
            category="behavior-capability",
            title=f"mal-high-{i}",
        )
        for i in range(8)
    ]
    summary_no_crit = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="osv-scanner",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=many_high + many_med,
            ),
            ScannerRunResult(
                scanner_name="malcontent",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=many_mal_high,
            ),
        ]
    )
    assert summary_no_crit.severity_counts["CRITICAL"] == 0
    assert summary_no_crit.risk_score == 69
    assert summary_no_crit.risk_level == RiskLevel.HIGH

    # 2. 200 malcontent MEDIUM signals alone stay LOW (<= 19)
    mal_meds = [
        NormalizedFinding(
            finding_id=f"mal-med-{i}",
            scanner="malcontent",
            severity=Severity.MEDIUM,
            category="behavior-capability",
            title=f"mal-med-{i}",
        )
        for i in range(200)
    ]
    summary_mal_med = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="malcontent",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=mal_meds,
            )
        ]
    )
    assert 1 <= summary_mal_med.risk_score <= 19
    assert summary_mal_med.risk_level == RiskLevel.LOW

    # 3. Single confirmed Opengrep CRITICAL backdoor -> CRITICAL (>= 70)
    single_backdoor = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="opengrep",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[
                    NormalizedFinding(
                        finding_id="og-crit-1",
                        scanner="opengrep",
                        severity=Severity.CRITICAL,
                        category="supply-chain-backdoor",
                        title="remote pipe-to-shell pattern",
                        metadata={"confidence": "High"},
                    )
                ],
            )
        ]
    )
    assert single_backdoor.risk_score >= 70
    assert single_backdoor.risk_level == RiskLevel.CRITICAL

    # 4. Real CRITICAL CVEs + HIGH findings -> CRITICAL (>= 70)
    real_crit_and_high = [
        NormalizedFinding(
            finding_id="osv-crit-1",
            scanner="osv-scanner",
            severity=Severity.CRITICAL,
            category="dependency-vulnerability",
            title="GHSA-crit-1",
            metadata={"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
        ),
        *many_high[:4],
    ]
    summary_with_crit = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="osv-scanner",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=real_crit_and_high,
            )
        ]
    )
    assert summary_with_crit.severity_counts["CRITICAL"] == 1
    assert summary_with_crit.risk_score >= 70
    assert summary_with_crit.risk_level == RiskLevel.CRITICAL


def test_cvss3_exact_base_score_and_fallback() -> None:
    from oss_assess.scoring import compute_cvss3_base_score

    # Official FIRST CVSS v3.1 reference vectors
    assert compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert compute_cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == 1.8
    assert compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert compute_cvss3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8

    # CVSS v4.0 and invalid vectors safely return None (triggering qualitative band fallback)
    cvss4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert compute_cvss3_base_score(cvss4) is None
    assert compute_cvss3_base_score("not-a-vector") is None
    assert compute_cvss3_base_score(None) is None


def test_trivy_parser_adapter_and_cve_2026_33634_guard(
    monkeypatch, test_settings: AppSettings
) -> None:
    import json

    from oss_assess.scanners.trivy import TrivyAdapter, parse_trivy_json

    repo_dir = test_settings.clones_dir / "trivy-repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    raw = json.dumps(
        {
            "Results": [
                {
                    "Target": str(repo_dir / "Dockerfile"),
                    "Type": "dockerfile",
                    "Misconfigurations": [
                        {
                            "AVDID": "AVD-DS-0002",
                            "ID": "DS002",
                            "Title": "Image user should not be 'root'",
                            "Description": (
                                "Running containers with 'root' user can lead to escalation."
                            ),
                            "Resolution": "Add 'USER <non root user>' instruction.",
                            "Severity": "HIGH",
                            "Status": "FAIL",
                            "PrimaryURL": "https://avd.aquasec.com/misconfig/ds002",
                            "CauseMetadata": {"StartLine": 12},
                        },
                        {
                            "AVDID": "AVD-DS-0001",
                            "ID": "DS001",
                            "Title": "Passed check",
                            "Severity": "LOW",
                            "Status": "PASS",
                        },
                    ],
                },
                {
                    "Target": str(repo_dir / ".git" / "hooks" / "Dockerfile"),
                    "Type": "dockerfile",
                    "Misconfigurations": [
                        {
                            "AVDID": "AVD-DS-9999",
                            "Title": "Must be ignored inside .git",
                            "Severity": "CRITICAL",
                            "Status": "FAIL",
                        }
                    ],
                },
            ]
        }
    )
    findings = parse_trivy_json(raw, repo_dir=repo_dir)
    assert len(findings) == 1
    item = findings[0]
    assert item.scanner == "trivy"
    assert item.category == "iac-misconfiguration"
    assert item.severity == Severity.HIGH
    assert item.file_path == "Dockerfile"
    assert item.line_number == 12
    assert item.finding_id == "trivy:AVD-DS-0002:Dockerfile:12"
    assert item.metadata["resolution"] == "Add 'USER <non root user>' instruction."
    assert item.metadata["reference_url"] == "https://avd.aquasec.com/misconfig/ds002"

    adapter = TrivyAdapter()
    # Adaptive skip when no IaC files
    skip_no_iac = adapter.run(
        repo_dir,
        _sample_repo(),
        RepoProfile(has_iac_files=False),
        StubRunner(CommandResult(args=(), returncode=0, stdout="{}", stderr="", duration_ms=1)),
        test_settings,
    )
    assert skip_no_iac.status == ScannerStatus.SKIPPED

    # CVE-2026-33634 safety guard blocks Trivy 0.69.4
    monkeypatch.setattr("oss_assess.scanners.trivy.resolve_binary", lambda _n: "/usr/bin/trivy")
    bad_ver_runner = StubRunner(
        CommandResult(args=(), returncode=0, stdout="{}", stderr="", duration_ms=1),
        version="0.69.4",
    )
    avail_blocked = adapter.check_availability(test_settings, bad_ver_runner)
    assert avail_blocked.available is True and avail_blocked.ready is False
    assert "CVE-2026-33634" in avail_blocked.note
    err_blocked = adapter.run(
        repo_dir,
        _sample_repo(),
        RepoProfile(has_iac_files=True, iac_files=["Dockerfile"]),
        bad_ver_runner,
        test_settings,
    )
    assert err_blocked.status == ScannerStatus.ERROR
    assert "CVE-2026-33634" in err_blocked.reason
    assert bad_ver_runner.calls == []

    # Valid version runs strictly offline with --output and no GITHUB_TOKEN
    class TrivyRunner:
        def __init__(self) -> None:
            self.calls: list[tuple[list[str], dict[str, str]]] = []

        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            self.calls.append((list(args), dict(env)))
            out_idx = list(args).index("--output") + 1
            Path(args[out_idx]).write_text(raw, encoding="utf-8")
            return CommandResult(
                args=tuple(args), returncode=0, stdout="", stderr="", duration_ms=5
            )

        def get_version(self, binary_path, *, env, timeout=10, version_args=("--version",)):
            return "0.77.0"

    ok_runner = TrivyRunner()
    res_ok = adapter.run(
        repo_dir,
        _sample_repo(),
        RepoProfile(has_iac_files=True, iac_files=["Dockerfile"]),
        ok_runner,
        test_settings,
    )
    assert res_ok.status == ScannerStatus.FINDINGS
    assert len(res_ok.findings) == 1
    args, env = ok_runner.calls[0]
    assert "--offline-scan" in args
    assert "--skip-dirs" in args and ".git" in args
    assert "--scanners" in args and "misconfig" in args
    assert "--" in args
    assert env["TRIVY_DISABLE_TELEMETRY"] == "true"
    assert "GITHUB_TOKEN" not in env


def test_syft_cyclonedx_parser_and_grype_parser() -> None:
    import json

    from oss_assess.scanners.grype import parse_grype_json
    from oss_assess.scanners.syft import parse_syft_cyclonedx_json

    sbom_raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "type": "library",
                    "name": "lodash",
                    "version": "4.17.20",
                    "purl": "pkg:npm/lodash@4.17.20",
                    "licenses": [{"license": {"id": "MIT"}}],
                },
                {
                    "type": "library",
                    "name": "requests",
                    "version": "2.31.0",
                    "purl": "pkg:pypi/requests@2.31.0",
                    "licenses": [{"expression": "Apache-2.0"}],
                },
                {
                    "type": "library",
                    "name": "serde",
                    "version": "1.0.200",
                    "purl": "pkg:cargo/serde@1.0.200",
                    "licenses": [],
                },
            ],
        }
    )
    sbom_summary = parse_syft_cyclonedx_json(sbom_raw)
    assert sbom_summary["bom_format"] == "CycloneDX"
    assert sbom_summary["spec_version"] == "1.5"
    assert sbom_summary["component_count"] == 3
    assert sbom_summary["ecosystem_counts"] == {"PyPI": 1, "crates.io": 1, "npm": 1}
    assert sbom_summary["license_counts"] == {"Apache-2.0": 1, "MIT": 1, "Unknown": 1}

    grype_raw = json.dumps(
        {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2026-1234",
                        "severity": "Critical",
                        "description": "Remote code execution in lodash",
                        "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
                        "cvss": [
                            {
                                "version": "3.1",
                                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "metrics": {"baseScore": 9.8},
                            }
                        ],
                        "fix": {"versions": ["4.17.21"]},
                    },
                    "relatedVulnerabilities": [{"id": "GHSA-xxxx-1111"}],
                    "artifact": {
                        "name": "lodash",
                        "version": "4.17.20",
                        "type": "npm",
                        "locations": [{"path": "/package-lock.json"}],
                    },
                },
                {
                    "vulnerability": {
                        "id": "CVE-2026-1234",
                        "severity": "Critical",
                        "description": "Remote code execution in lodash",
                    },
                    "relatedVulnerabilities": [{"id": "GHSA-xxxx-1111"}],
                    "artifact": {
                        "name": "lodash",
                        "version": "4.17.19",
                        "type": "npm",
                        "locations": [{"path": "web/package-lock.json"}],
                    },
                },
            ]
        }
    )
    grype_findings = parse_grype_json(grype_raw)
    assert len(grype_findings) == 1
    gf = grype_findings[0]
    assert gf.scanner == "grype"
    assert gf.finding_id == "grype:CVE-2026-1234:lodash"
    assert gf.severity == Severity.CRITICAL
    assert gf.metadata["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert gf.metadata["aliases"] == ["GHSA-xxxx-1111"]
    assert gf.metadata["fixed_version"] == "4.17.21"
    assert gf.metadata["affected_versions"] == ["4.17.19", "4.17.20"]


def test_scoring_cross_scanner_dedup_and_trivy_iac_domain() -> None:
    from oss_assess.models import NormalizedFinding

    osv_finding = NormalizedFinding(
        finding_id="osv:GHSA-xxxx-1111:lodash",
        scanner="osv-scanner",
        severity=Severity.CRITICAL,
        category="dependency-vulnerability",
        title="GHSA-xxxx-1111 in lodash@4.17.20",
        metadata={
            "package_name": "lodash",
            "aliases": ["CVE-2026-1234"],
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        },
    )
    grype_finding = NormalizedFinding(
        finding_id="grype:CVE-2026-1234:lodash",
        scanner="grype",
        severity=Severity.CRITICAL,
        category="dependency-vulnerability",
        title="CVE-2026-1234 in lodash@4.17.20",
        metadata={
            "vuln_id": "CVE-2026-1234",
            "package_name": "lodash",
            "aliases": ["GHSA-xxxx-1111"],
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        },
    )

    single_summary = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="osv-scanner",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[osv_finding],
            )
        ]
    )
    both_summary = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="osv-scanner",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[osv_finding],
            ),
            ScannerRunResult(
                scanner_name="grype",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[grype_finding],
            ),
        ]
    )
    assert both_summary.risk_score == single_summary.risk_score
    dep_row = next(r for r in both_summary.score_breakdown if r["domain"] == "dependencies")
    assert dep_row["domain_risk_pct"] == single_summary.score_breakdown[0]["domain_risk_pct"]
    assert dep_row["deduplicated_count"] == 1
    assert dep_row["raw_count"] == 2
    assert "cross-scanner deduplication" in str(dep_row["explanation"])

    # Trivy maps to iac_misconfig domain with ceiling 80%
    trivy_summary = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="trivy",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[
                    NormalizedFinding(
                        finding_id=f"trivy:AVD-{i}:Dockerfile:{i}",
                        scanner="trivy",
                        severity=Severity.CRITICAL,
                        category="iac-misconfiguration",
                        title=f"AVD-{i}: Critical misconfig",
                    )
                    for i in range(10)
                ],
            )
        ]
    )
    iac_row = next(r for r in trivy_summary.score_breakdown if r["domain"] == "iac_misconfig")
    assert iac_row["label"] == "IaC & Container Configuration"
    assert iac_row["ceiling_pct"] == 80
    assert iac_row["domain_risk_pct"] <= 80.0


def test_malcontent_diff_parser_and_adapter(monkeypatch, test_settings: AppSettings) -> None:
    import json

    from oss_assess.scanners.malcontent_diff import (
        MalcontentDiffAdapter,
        parse_malcontent_diff_json,
    )

    base_dir = test_settings.clones_dir / "diff_base"
    repo_dir = test_settings.clones_dir / "diff_target"
    base_dir.mkdir(parents=True, exist_ok=True)
    repo_dir.mkdir(parents=True, exist_ok=True)

    raw = json.dumps(
        {
            "Diff": {
                "Added": {
                    str(repo_dir / "scripts" / "postinstall.sh"): {
                        "Path": str(repo_dir / "scripts" / "postinstall.sh"),
                        "RiskLevel": "CRITICAL",
                        "RiskScore": 4,
                        "Behaviors": [
                            {
                                "ID": "c2/remote-session",
                                "Description": f"Unauthorized remote session in {repo_dir}/scripts",
                                "RiskLevel": "CRITICAL",
                            }
                        ],
                    },
                    str(repo_dir / ".git" / "hooks" / "pre-commit.sample"): {
                        "Path": str(repo_dir / ".git" / "hooks" / "pre-commit.sample"),
                        "RiskLevel": "HIGH",
                        "Behaviors": [{"ID": "shell/exec", "RiskLevel": "HIGH"}],
                    },
                },
                "Modified": [
                    {
                        "Path": str(repo_dir / "src" / "updater.py"),
                        "PreviousRiskLevel": "LOW",
                        "RiskLevel": "HIGH",
                        "PreviousRiskScore": 1,
                        "RiskScore": 3,
                        "Behaviors": [
                            {
                                "ID": "net/exfil",
                                "Description": "Uploads env variables",
                                "RiskLevel": "HIGH",
                            }
                        ],
                    }
                ],
            }
        }
    )
    findings = parse_malcontent_diff_json(raw, repo_dir=repo_dir, base_dir=base_dir)
    assert len(findings) == 2
    by_path = {f.file_path: f for f in findings}
    assert ".git/hooks/pre-commit.sample" not in by_path
    added = by_path["scripts/postinstall.sh"]
    assert added.finding_id == "malcontent-diff:scripts/postinstall.sh:added"
    assert added.severity == Severity.CRITICAL
    assert added.category == "behavioral-diff"
    assert str(repo_dir) not in added.description

    modified = by_path["src/updater.py"]
    assert modified.finding_id == "malcontent-diff:src/updater.py:modified"
    assert modified.severity == Severity.HIGH
    assert "LOW to HIGH" in modified.description

    # Skip when no base_ref provided
    adapter = MalcontentDiffAdapter(base_repo_dir=base_dir)
    skip_res = adapter.run(
        repo_dir,
        _sample_repo(),
        RepoProfile(),
        StubRunner(CommandResult(args=(), returncode=0, stdout="{}", stderr="", duration_ms=1)),
        test_settings,
    )
    assert skip_res.status == ScannerStatus.SKIPPED
    assert "No base ref" in skip_res.reason

    # Run with base_ref -> offline CLI & clean env
    monkeypatch.setattr(
        "oss_assess.scanners.malcontent_diff.resolve_binary", lambda _n: "/usr/bin/mal"
    )
    runner = StubRunner(CommandResult(args=(), returncode=0, stdout=raw, stderr="", duration_ms=9))
    repo_with_base = _sample_repo().model_copy(update={"base_ref": "v1.0.0"})
    run_res = adapter.run(repo_dir, repo_with_base, RepoProfile(), runner, test_settings)
    assert run_res.status == ScannerStatus.FINDINGS
    assert len(run_res.findings) == 2
    called_args, called_env = runner.calls[0]
    assert called_args[1] == "diff"
    assert "--file-risk-increase" in called_args
    assert "--" in called_args
    assert "GITHUB_TOKEN" not in called_env


def test_provenance_adapter_verified_unverified_oversized_and_cleanup(
    monkeypatch, test_settings: AppSettings
) -> None:
    from oss_assess.scanners.provenance import ProvenanceAdapter

    test_settings.ensure_dirs()
    repo_dir = test_settings.clones_dir / "prov-repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    downloaded_paths: list[Path] = []

    def fake_download(_url: str, dest: Path, **_kwargs) -> str:
        dest.write_bytes(b"fake-release-artifact")
        downloaded_paths.append(dest)
        return "0" * 64

    release_ok = {
        "tag_name": "v2.0.0",
        "assets": [
            {
                "name": "tool-linux.tar.gz",
                "size": 1024,
                "browser_download_url": "https://github.com/octocat/hello-world/releases/download/v2.0.0/tool-linux.tar.gz",
            }
        ],
    }

    monkeypatch.setattr(
        "oss_assess.scanners.provenance.resolve_binary",
        lambda name: "/usr/bin/gh" if name == "gh" else None,
    )

    # 1. Verified via gh attestation verify -> PASS & temp dir cleaned up
    adapter_ok = ProvenanceAdapter(
        release_fetcher=lambda _r, _s: (release_ok, None),
        asset_downloader=fake_download,
    )
    gh_pass = StubRunner(
        CommandResult(
            args=(),
            returncode=0,
            stdout='[{"verificationResult": {}}]',
            stderr="",
            duration_ms=5,
        )
    )
    res_pass = adapter_ok.run(repo_dir, _sample_repo(), RepoProfile(), gh_pass, test_settings)
    assert res_pass.status == ScannerStatus.PASS
    assert res_pass.findings == []
    assert downloaded_paths and not downloaded_paths[-1].exists()

    # 2. Unverified -> single LOW warning, explicitly NOT proof of malware
    gh_fail = StubRunner(
        CommandResult(args=(), returncode=1, stdout="", stderr="no attestations", duration_ms=5)
    )
    res_warn = adapter_ok.run(repo_dir, _sample_repo(), RepoProfile(), gh_fail, test_settings)
    assert res_warn.status == ScannerStatus.FINDINGS
    assert len(res_warn.findings) == 1
    warn = res_warn.findings[0]
    assert warn.severity == Severity.LOW
    assert warn.category == "supply-chain-provenance"
    assert warn.finding_id == "provenance:unverified:tool-linux.tar.gz"
    assert "NOT proof of malware" in warn.description

    # 3. No release -> SKIPPED
    adapter_none = ProvenanceAdapter(
        release_fetcher=lambda _r, _s: (None, None),
        asset_downloader=fake_download,
    )
    assert (
        adapter_none.run(repo_dir, _sample_repo(), RepoProfile(), gh_pass, test_settings).status
        == ScannerStatus.SKIPPED
    )

    # 4. Only > 25 MB assets -> SKIPPED
    release_big = {
        "tag_name": "v2.0.0",
        "assets": [
            {
                "name": "huge-installer.dmg",
                "size": 30 * 1024 * 1024,
                "browser_download_url": "https://github.com/octocat/hello-world/releases/download/v2.0.0/huge.dmg",
            }
        ],
    }
    adapter_big = ProvenanceAdapter(
        release_fetcher=lambda _r, _s: (release_big, None),
        asset_downloader=fake_download,
    )
    res_big = adapter_big.run(repo_dir, _sample_repo(), RepoProfile(), gh_pass, test_settings)
    assert res_big.status == ScannerStatus.SKIPPED
    assert "25 MB" in res_big.reason


def test_guarddog_parser_adapter_and_scoring_weights(
    monkeypatch, test_settings: AppSettings
) -> None:
    import json

    from oss_assess.models import NormalizedFinding
    from oss_assess.scanners.guarddog import GuardDogAdapter, _rule_severity, parse_guarddog_json

    assert _rule_severity("capability-filesystem-write-executable") == Severity.LOW
    assert _rule_severity("capability-network-download") == Severity.LOW
    assert _rule_severity("threat-filesystem-read") == Severity.MEDIUM
    assert _rule_severity("empty-information") == Severity.MEDIUM
    assert _rule_severity("threat-process-download-exec") == Severity.HIGH
    assert _rule_severity("exec-base64") == Severity.HIGH

    repo_dir = test_settings.clones_dir / "gd-repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(
        {
            "results": {
                "exec-base64": [
                    {
                        "location": str(repo_dir / "setup.py"),
                        "line": 14,
                        "code": "sample_encoded_payload_fixture",
                        "message": "Detected obfuscated base64 execution",
                    },
                    {
                        "location": str(repo_dir / ".git" / "hooks" / "sample.py"),
                        "line": 2,
                        "message": "Should be ignored inside .git",
                    },
                ],
                "empty-information": [
                    {
                        "location": str(repo_dir / "pyproject.toml"),
                        "message": "Missing project description",
                    }
                ],
            }
        }
    )
    findings = parse_guarddog_json(raw, ecosystem="pypi", repo_dir=repo_dir)
    assert len(findings) == 2
    by_rule = {f.metadata["rule_id"]: f for f in findings}
    assert by_rule["exec-base64"].severity == Severity.HIGH
    assert by_rule["exec-base64"].file_path == "setup.py"
    assert by_rule["exec-base64"].line_number == 14
    assert by_rule["exec-base64"].finding_id == "guarddog:pypi:exec-base64:setup.py:14"
    assert by_rule["empty-information"].severity == Severity.MEDIUM

    adapter = GuardDogAdapter()
    # Skips unsupported Rust-only repo
    skip_rust = adapter.run(
        repo_dir,
        _sample_repo(),
        RepoProfile(detected_ecosystems=["crates.io"]),
        StubRunner(CommandResult(args=(), returncode=0, stdout="{}", stderr="", duration_ms=1)),
        test_settings,
    )
    assert skip_rust.status == ScannerStatus.SKIPPED

    # Runs offline for PyPI with sanitized env
    monkeypatch.setattr(
        "oss_assess.scanners.guarddog.resolve_binary", lambda _n: "/usr/bin/guarddog"
    )
    gd_runner = StubRunner(
        CommandResult(args=(), returncode=1, stdout=raw, stderr="", duration_ms=6)
    )
    res_ok = adapter.run(
        repo_dir,
        _sample_repo(),
        RepoProfile(detected_ecosystems=["PyPI"]),
        gd_runner,
        test_settings,
    )
    assert res_ok.status == ScannerStatus.FINDINGS
    called_args, called_env = gd_runner.calls[0]
    assert called_args[1:4] == ["pypi", "scan", "--output-format=json"]
    assert "--" in called_args
    assert "GITHUB_TOKEN" not in called_env

    # Scoring confidence check: malcontent-diff HIGH (0.60) > static malcontent HIGH (0.35),
    # guarddog HIGH (0.70), provenance LOW (0.45 -> stays LOW, never High/Critical)
    s_static_mal = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="malcontent",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[
                    NormalizedFinding(
                        finding_id="m1",
                        scanner="malcontent",
                        severity=Severity.HIGH,
                        category="behavior-capability",
                        title="cap",
                    )
                ],
            )
        ]
    )
    s_diff_mal = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="malcontent-diff",
                phase=ExecutionPhase.SCAN,
                status=ScannerStatus.FINDINGS,
                findings=[
                    NormalizedFinding(
                        finding_id="md1",
                        scanner="malcontent-diff",
                        severity=Severity.HIGH,
                        category="behavioral-diff",
                        title="diff cap",
                    )
                ],
            )
        ]
    )
    s_prov = calculate_risk_summary(
        [
            ScannerRunResult(
                scanner_name="provenance",
                phase=ExecutionPhase.FETCH,
                status=ScannerStatus.FINDINGS,
                findings=[
                    NormalizedFinding(
                        finding_id="provenance:unverified:app.tar.gz",
                        scanner="provenance",
                        severity=Severity.LOW,
                        category="supply-chain-provenance",
                        title="Unverified release",
                    )
                ],
            )
        ]
    )
    assert s_diff_mal.risk_score > s_static_mal.risk_score
    assert s_prov.risk_level.value == "LOW"
    assert s_prov.risk_score <= 15
