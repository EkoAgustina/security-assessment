"""Unit test collector, alur worker QUEUED->RUNNING->DONE/FAILED, adaptif & fase fetch/scan."""

from __future__ import annotations

from pathlib import Path

from oss_assess.collector import build_git_clone_args, clone_repository, inspect_repository
from oss_assess.config import AppSettings
from oss_assess.db import AssessmentStore
from oss_assess.models import (
    ExecutionPhase,
    JobStatus,
    ParsedRepo,
    RepoProfile,
    ScannerRunResult,
    ScannerStatus,
)
from oss_assess.scanners.actionlint import ActionlintAdapter
from oss_assess.scanners.base import ScannerAdapter
from oss_assess.scanners.osv_scanner import OsvScannerAdapter, download_offline_databases
from oss_assess.scanners.scorecard import ScorecardAdapter
from oss_assess.scanners.zizmor import ZizmorAdapter
from oss_assess.subprocess_runner import CommandResult
from oss_assess.worker import execute_assessment_pipeline


class RecordingRunner:
    def __init__(self, stdout: str = "{}", returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
        self.calls.append((list(args), dict(env)))
        return CommandResult(
            args=tuple(args),
            returncode=self.returncode,
            stdout=self.stdout,
            stderr="",
            duration_ms=5,
        )

    def get_version(self, binary_path, *, env, timeout=10, version_args=("--version",)):
        return "test-version-1.0"


class FakeAdapter(ScannerAdapter):
    def __init__(self, name: str, phase: ExecutionPhase, status: ScannerStatus) -> None:
        self.name = name
        self.binary_name = name
        self.phase = phase
        self.ecosystem_requirement = "test"
        self._status = status

    def run(self, repo_dir, repo, profile, runner, settings):
        return self.make_result(status=self._status, reason="mocked")


def _repo(ref: str | None = None) -> ParsedRepo:
    return ParsedRepo(
        owner="octocat",
        repo="sample",
        clone_url="https://github.com/octocat/sample.git",
        display_url="https://github.com/octocat/sample",
        ref=ref,
    )


def test_git_clone_args_and_env_isolation(monkeypatch, tmp_path: Path) -> None:
    settings = AppSettings(
        data_dir=tmp_path / "app-data",
        github_token="ghp_SUPERSECRETTOKEN1234567890",
        start_worker=False,
    )
    settings.ensure_dirs()
    runner = RecordingRunner()
    monkeypatch.setattr("oss_assess.collector.resolve_binary", lambda _name: "/usr/bin/git")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-value")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_SUPERSECRETTOKEN1234567890")

    dest = settings.clones_dir / "job-1"
    clone_repository(_repo("v1.0.0"), dest, settings=settings, runner=runner)

    args, env = runner.calls[0]
    assert "--config" in args
    assert "core.hooksPath=/dev/null" in args
    assert "--no-recurse-submodules" in args
    assert "submodule.recurse=false" in args
    assert "--" in args
    assert args.index("--") < args.index("https://github.com/octocat/sample.git")
    assert env.get("GIT_TERMINAL_PROMPT") == "0"
    assert "GITHUB_TOKEN" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env


def test_build_git_clone_args_with_separator() -> None:
    args = build_git_clone_args("/usr/bin/git", _repo(), Path("/tmp/dest"))
    sep_idx = args.index("--")
    assert args[sep_idx + 1] == "https://github.com/octocat/sample.git"


def test_osv_download_does_not_receive_github_token(monkeypatch, tmp_path: Path) -> None:
    import json

    settings = AppSettings(
        data_dir=tmp_path / "app-data",
        github_token="ghp_SUPERSECRETTOKEN1234567890",
        start_worker=False,
    )
    seen_seed_lockfile: list[dict] = []

    class SeedInspectRunner:
        def __init__(self) -> None:
            self.calls: list[tuple[list[str], dict[str, str]]] = []

        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            self.calls.append((list(args), dict(env)))
            if cwd is not None:
                lock = cwd / "package-lock.json"
                assert lock.exists()
                seen_seed_lockfile.append(json.loads(lock.read_text(encoding="utf-8")))
            return CommandResult(
                args=tuple(args), returncode=0, stdout="", stderr="", duration_ms=5
            )

    runner = SeedInspectRunner()
    monkeypatch.setattr(
        "oss_assess.osv_db.resolve_binary", lambda _name: "/usr/bin/osv-scanner"
    )
    download_offline_databases(settings, runner)

    args, env = runner.calls[0]
    assert args[1:3] == ["scan", "source"]
    assert "--offline" in args
    assert "--download-offline-databases" in args
    assert "--no-resolve" in args
    assert "--call-analysis" not in args
    assert "--all-packages" not in args
    assert "GITHUB_TOKEN" not in env
    assert env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str(settings.osv_db_dir.resolve())
    assert seen_seed_lockfile and seen_seed_lockfile[0]["lockfileVersion"] == 3


def test_osv_db_cli_has_no_runtime_warning() -> None:
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "oss_assess.osv_db", "--help"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0
    assert "RuntimeWarning" not in proc.stderr
    assert "--ecosystems" in proc.stdout
    assert "--target-dir" in proc.stdout


def test_osv_seed_crates_io_and_npm_verified_without_token(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    from oss_assess import osv_db

    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    unverified = osv_db.write_seed_lockfiles(seed_dir, ["npm", "crates.io", "PyPI", "Go"])
    assert unverified == []
    assert (seed_dir / "package-lock.json").exists()

    cargo_lock = seed_dir / "Cargo.lock"
    assert cargo_lock.exists()
    cargo_text = cargo_lock.read_text(encoding="utf-8")
    assert "version = 3" in cargo_text
    assert 'name = "osv-seed-placeholder"' in cargo_text
    assert 'version = "0.0.0"' in cargo_text
    assert 'source = "registry+https://github.com/rust-lang/crates.io-index"' in cargo_text

    assert (seed_dir / "requirements.txt").read_text(encoding="utf-8") == (
        "osv-seed-placeholder==0.0.0\n"
    )
    assert "require example.com/osv-seed-dep v0.0.0" in (seed_dir / "go.mod").read_text(
        encoding="utf-8"
    )

    unverified_other = osv_db.write_seed_lockfiles(seed_dir, ["maven"])
    assert unverified_other == ["maven"]

    settings = AppSettings(
        data_dir=tmp_path / "app-data",
        github_token="ghp_SUPERSECRETTOKEN1234567890",
        start_worker=False,
    )
    seen_files: list[set[str]] = []

    class MultiSeedRunner:
        def __init__(self) -> None:
            self.calls: list[tuple[list[str], dict[str, str]]] = []

        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            self.calls.append((list(args), dict(env)))
            if cwd is not None:
                seen_files.append({p.name for p in cwd.iterdir()})
            return CommandResult(
                args=tuple(args), returncode=0, stdout="", stderr="", duration_ms=5
            )

    runner = MultiSeedRunner()
    monkeypatch.setattr("oss_assess.osv_db.resolve_binary", lambda _name: "/usr/bin/osv-scanner")
    osv_db.download_offline_databases(
        settings, runner, ecosystems=("npm", "crates.io", "PyPI", "Go")
    )
    args, env = runner.calls[0]
    assert "--offline" in args
    assert "--download-offline-databases" in args
    assert "--no-resolve" in args
    assert "GITHUB_TOKEN" not in env
    assert seen_files and {
        "package-lock.json",
        "Cargo.lock",
        "requirements.txt",
        "go.mod",
    }.issubset(seen_files[0])

    # CLI prints no unverified warning for npm, crates.io, PyPI, Go
    monkeypatch.setattr(
        "oss_assess.osv_db.download_offline_databases",
        lambda _s, ecosystems=(), target_dir=None: CommandResult(
            args=("osv-scanner",), returncode=0, stdout="", stderr="", duration_ms=1
        ),
    )
    monkeypatch.setenv("OSS_ASSESS_DATA_DIR", str(tmp_path / "cli-data"))
    rc = osv_db._cli_main(["--ecosystems", "npm,crates.io,PyPI,Go"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "requires manual verification" not in captured.err


def test_scorecard_receives_token_only_when_allowed_while_osv_uses_offline(
    monkeypatch,
    tmp_path: Path,
) -> None:
    settings = AppSettings(
        data_dir=tmp_path / "app-data",
        github_token="ghp_SUPERSECRETTOKEN1234567890",
        start_worker=False,
    )
    settings.ensure_dirs()
    repo_dir = settings.clones_dir / "repo-a"
    repo_dir.mkdir(parents=True)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-value")

    sc_runner = RecordingRunner(stdout='{"score": 10, "checks": []}')
    monkeypatch.setattr(
        "oss_assess.scanners.scorecard.resolve_binary", lambda _name: "/usr/bin/scorecard"
    )
    ScorecardAdapter().run(repo_dir, _repo(), RepoProfile(), sc_runner, settings)
    _, sc_env = sc_runner.calls[0]
    assert sc_env.get("GITHUB_TOKEN") == "ghp_SUPERSECRETTOKEN1234567890"
    assert "OPENAI_API_KEY" not in sc_env

    osv_runner = RecordingRunner(stdout='{"results": []}')
    monkeypatch.setattr(
        "oss_assess.scanners.osv_scanner.resolve_binary", lambda _name: "/usr/bin/osv-scanner"
    )
    OsvScannerAdapter().run(repo_dir, _repo(), RepoProfile(), osv_runner, settings)
    osv_args, osv_env = osv_runner.calls[0]
    assert osv_args[1:3] == ["scan", "source"]
    assert "--offline" in osv_args
    assert "--call-analysis" not in osv_args
    assert "--offline-vulnerabilities" not in osv_args
    assert "GITHUB_TOKEN" not in osv_env
    assert "OPENAI_API_KEY" not in osv_env


def test_workflow_scanners_skipped_adaptively_when_no_workflows(test_settings: AppSettings) -> None:
    profile = RepoProfile(has_github_workflows=False, workflow_files=[])
    runner = RecordingRunner()
    z_res = ZizmorAdapter().run(
        test_settings.clones_dir / "r", _repo(), profile, runner, test_settings
    )
    a_res = ActionlintAdapter().run(
        test_settings.clones_dir / "r", _repo(), profile, runner, test_settings
    )
    assert z_res.status == ScannerStatus.SKIPPED
    assert a_res.status == ScannerStatus.SKIPPED
    assert runner.calls == []


def test_worker_pipeline_completes_and_cleans_clone(
    test_settings: AppSettings, test_store: AssessmentStore
) -> None:
    repo = _repo()
    assessment_id = test_store.create_assessment(repo)
    assert test_store.get_assessment(assessment_id)["status"] == JobStatus.QUEUED.value

    created_clone: list[Path] = []

    def fake_clone(_repo_arg, dest_dir: Path, *, settings: AppSettings, runner):
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
        created_clone.append(dest_dir)
        return dest_dir

    def fake_meta(_repo_arg, _settings):
        return {"full_name": "octocat/sample"}, "OK", "ok"

    execute_assessment_pipeline(
        assessment_id,
        repo,
        settings=test_settings,
        store=test_store,
        scanners=[
            FakeAdapter("scorecard", ExecutionPhase.FETCH, ScannerStatus.SKIPPED),
            FakeAdapter("gitleaks", ExecutionPhase.SCAN, ScannerStatus.PASS),
        ],
        cloner=fake_clone,
        metadata_fetcher=fake_meta,
    )

    saved = test_store.get_assessment(assessment_id)
    assert saved is not None
    assert saved["status"] == JobStatus.DONE.value
    assert saved["coverage_complete"] is False
    assert saved["risk_level"] == "INCOMPLETE"
    assert len(saved["scanner_runs"]) == 2
    assert created_clone and not created_clone[0].exists()


def test_inspect_repository_detects_workflows_and_ecosystems(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    (repo_dir / ".git").mkdir(parents=True)
    wf_dir = repo_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (repo_dir / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    (repo_dir / "bun.lock").write_text("{}\n", encoding="utf-8")

    profile = inspect_repository(repo_dir)
    assert profile.has_git_dir is True
    assert profile.has_github_workflows is True
    assert profile.workflow_files == [".github/workflows/ci.yml"]
    assert "PyPI" in profile.detected_ecosystems
    assert "npm" in profile.detected_ecosystems


def test_worker_pipeline_marks_failed_on_clone_error(
    test_settings: AppSettings, test_store: AssessmentStore
) -> None:
    from oss_assess.collector import CollectionError

    repo = _repo()
    assessment_id = test_store.create_assessment(repo)

    def failing_clone(_repo_arg, dest_dir: Path, *, settings: AppSettings, runner):
        dest_dir.mkdir(parents=True, exist_ok=True)
        raise CollectionError("mock clone failure")

    execute_assessment_pipeline(
        assessment_id,
        repo,
        settings=test_settings,
        store=test_store,
        cloner=failing_clone,
    )
    saved = test_store.get_assessment(assessment_id)
    assert saved is not None
    assert saved["status"] == JobStatus.FAILED.value
    assert "mock clone failure" in saved["error_message"]
    assert not (test_settings.clones_dir / assessment_id).exists()
    assert isinstance(
        ScannerRunResult(scanner_name="x", phase=ExecutionPhase.SCAN, status=ScannerStatus.ERROR),
        ScannerRunResult,
    )


def test_worker_pipeline_selective_scanners_marks_not_selected_without_running(
    test_settings: AppSettings, test_store: AssessmentStore
) -> None:
    repo = _repo()
    assessment_id = test_store.create_assessment(repo, selected_scanners=["gitleaks"])
    executed: list[str] = []

    class TrackingAdapter(FakeAdapter):
        def run(self, repo_dir, repo, profile, runner, settings):
            executed.append(self.name)
            return super().run(repo_dir, repo, profile, runner, settings)

    def fake_clone(_repo_arg, dest_dir: Path, *, settings: AppSettings, runner):
        dest_dir.mkdir(parents=True, exist_ok=True)
        return dest_dir

    def fake_meta(_repo_arg, _settings):
        return {"full_name": "octocat/sample"}, "OK", "ok"

    execute_assessment_pipeline(
        assessment_id,
        repo,
        settings=test_settings,
        store=test_store,
        scanners=[
            TrackingAdapter("scorecard", ExecutionPhase.FETCH, ScannerStatus.PASS),
            TrackingAdapter("gitleaks", ExecutionPhase.SCAN, ScannerStatus.PASS),
            TrackingAdapter("opengrep", ExecutionPhase.SCAN, ScannerStatus.PASS),
        ],
        selected_scanners=["gitleaks"],
        cloner=fake_clone,
        metadata_fetcher=fake_meta,
    )

    assert executed == ["gitleaks"]
    saved = test_store.get_assessment(assessment_id)
    assert saved is not None
    assert saved["status"] == JobStatus.DONE.value
    assert saved["coverage_complete"] is False
    assert saved["is_partial_score"] is True
    by_name = {r["scanner_name"]: r for r in saved["scanner_runs"]}
    assert by_name["gitleaks"]["status"] == ScannerStatus.PASS.value
    assert by_name["scorecard"]["status"] == ScannerStatus.NOT_SELECTED.value
    assert by_name["opengrep"]["status"] == ScannerStatus.NOT_SELECTED.value
    assert "NOT_SELECTED" in saved["summary_note"]


def test_inspect_repository_detects_iac_files_and_ignores_git_and_workflows(tmp_path: Path) -> None:
    repo_dir = tmp_path / "iac-repo"
    (repo_dir / ".git" / "hooks").mkdir(parents=True)
    (repo_dir / ".git" / "hooks" / "Dockerfile").write_text("FROM alpine\n", encoding="utf-8")
    (repo_dir / "node_modules" / "pkg").mkdir(parents=True)
    (repo_dir / "node_modules" / "pkg" / "Dockerfile").write_text("FROM node\n", encoding="utf-8")
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    (repo_dir / ".github" / "workflows" / "ci.yml").write_text(
        "apiVersion: v1\nkind: Workflow\nname: CI\n", encoding="utf-8"
    )
    (repo_dir / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")
    (repo_dir / ("docker" + "-compose.yml")).write_text("services: {}\n", encoding="utf-8")
    (repo_dir / "infra").mkdir()
    (repo_dir / "infra" / "main.tf").write_text('resource "null" "a" {}\n', encoding="utf-8")
    (repo_dir / "deploy").mkdir()
    (repo_dir / "deploy" / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n", encoding="utf-8"
    )
    (repo_dir / "deploy" / "plain.yaml").write_text("foo: bar\n", encoding="utf-8")

    profile = inspect_repository(repo_dir)
    assert profile.has_iac_files is True
    assert "Dockerfile" in profile.iac_files
    assert ("docker" + "-compose.yml") in profile.iac_files
    assert "infra/main.tf" in profile.iac_files
    assert "deploy/deployment.yaml" in profile.iac_files
    assert "deploy/plain.yaml" not in profile.iac_files
    assert ".github/workflows/ci.yml" not in profile.iac_files
    assert all(not p.startswith(".git/") and "node_modules" not in p for p in profile.iac_files)


def test_syft_to_grype_sbom_handoff_and_directory_fallback(
    monkeypatch, test_settings: AppSettings, test_store: AssessmentStore
) -> None:
    import json

    from oss_assess.scanners.grype import GrypeAdapter
    from oss_assess.scanners.syft import SyftAdapter

    test_settings.ensure_dirs()
    db_file = test_settings.grype_db_dir / "5" / "vulnerability.db"
    db_file.parent.mkdir(parents=True, exist_ok=True)
    db_file.write_bytes(b"sqlite-db")

    sbom_payload = json.dumps(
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
                }
            ],
        }
    )
    grype_payload = json.dumps({"matches": []})

    class PipelineRunner:
        def __init__(self) -> None:
            self.grype_targets: list[str] = []

        def run(self, args, *, env, timeout, cwd=None, extra_secrets=()):
            arg_list = list(args)
            if arg_list[0].endswith("syft"):
                out_arg = next(a for a in arg_list if a.startswith("cyclonedx-json="))
                Path(out_arg.split("=", 1)[1]).write_text(sbom_payload, encoding="utf-8")
            elif arg_list[0].endswith("grype"):
                self.grype_targets.append(arg_list[-1])
                out_idx = arg_list.index("--file") + 1
                Path(arg_list[out_idx]).write_text(grype_payload, encoding="utf-8")
            return CommandResult(
                args=tuple(args), returncode=0, stdout="", stderr="", duration_ms=4
            )

        def get_version(self, binary_path, *, env, timeout=10, version_args=("--version",)):
            return "1.58.0" if binary_path.endswith("syft") else "0.124.0"

    monkeypatch.setattr("oss_assess.scanners.syft.resolve_binary", lambda _n: "/usr/bin/syft")
    monkeypatch.setattr("oss_assess.scanners.grype.resolve_binary", lambda _n: "/usr/bin/grype")

    def fake_clone(_repo_arg, dest_dir: Path, *, settings: AppSettings, runner):
        dest_dir.mkdir(parents=True, exist_ok=True)
        return dest_dir

    # 1. Both syft and grype selected -> grype scans sbom:<sbom_file>
    runner1 = PipelineRunner()
    aid1 = test_store.create_assessment(_repo(), selected_scanners=["syft", "grype"])
    execute_assessment_pipeline(
        aid1,
        _repo(),
        settings=test_settings,
        store=test_store,
        runner=runner1,
        scanners=[SyftAdapter(), GrypeAdapter()],
        selected_scanners=["syft", "grype"],
        cloner=fake_clone,
        metadata_fetcher=lambda _r, _s: ({}, "OK", "ok"),
    )
    sbom_path = test_settings.sboms_dir / f"{aid1}.cdx.json"
    assert sbom_path.is_file()
    assert runner1.grype_targets == [f"sbom:{sbom_path.resolve()}"]
    saved1 = test_store.get_assessment(aid1)
    assert saved1 is not None
    assert saved1["repo_profile"]["sbom_summary"]["component_count"] == 1

    # 2. Only grype selected (syft NOT_SELECTED) -> grype falls back to dir:<repo>
    runner2 = PipelineRunner()
    aid2 = test_store.create_assessment(_repo(), selected_scanners=["grype"])
    execute_assessment_pipeline(
        aid2,
        _repo(),
        settings=test_settings,
        store=test_store,
        runner=runner2,
        scanners=[SyftAdapter(), GrypeAdapter()],
        selected_scanners=["grype"],
        cloner=fake_clone,
        metadata_fetcher=lambda _r, _s: ({}, "OK", "ok"),
    )
    assert len(runner2.grype_targets) == 1
    assert runner2.grype_targets[0].startswith("dir:")


def test_worker_dual_clone_for_base_ref_and_guaranteed_cleanup(
    test_settings: AppSettings, test_store: AssessmentStore
) -> None:
    from oss_assess.collector import CollectionError

    repo = _repo("v2.0.0").model_copy(update={"base_ref": "v1.0.0"})
    aid = test_store.create_assessment(repo, selected_scanners=["malcontent-diff"])

    cloned_refs: list[tuple[str | None, Path]] = []
    seen_base_dirs: list[Path | None] = []

    class FakeDiffAdapter(FakeAdapter):
        def __init__(self) -> None:
            super().__init__("malcontent-diff", ExecutionPhase.SCAN, ScannerStatus.PASS)
            self.base_repo_dir: Path | None = None

        def run(self, repo_dir, repo_arg, profile, runner, settings):
            seen_base_dirs.append(self.base_repo_dir)
            assert self.base_repo_dir is not None and self.base_repo_dir.exists()
            return super().run(repo_dir, repo_arg, profile, runner, settings)

    def fake_clone(repo_arg: ParsedRepo, dest_dir: Path, *, settings: AppSettings, runner):
        dest_dir.mkdir(parents=True, exist_ok=True)
        cloned_refs.append((repo_arg.ref, dest_dir))
        return dest_dir

    execute_assessment_pipeline(
        aid,
        repo,
        settings=test_settings,
        store=test_store,
        scanners=[FakeDiffAdapter()],
        selected_scanners=["malcontent-diff"],
        cloner=fake_clone,
        metadata_fetcher=lambda _r, _s: ({}, "OK", "ok"),
    )
    assert [ref for ref, _ in cloned_refs] == ["v2.0.0", "v1.0.0"]
    assert seen_base_dirs and seen_base_dirs[0] == test_settings.clones_dir / f"{aid}_base"
    assert not (test_settings.clones_dir / aid).exists()
    assert not (test_settings.clones_dir / f"{aid}_base").exists()

    # Even if base clone fails partway, both directories are cleaned up
    aid_fail = test_store.create_assessment(repo, selected_scanners=["malcontent-diff"])

    def failing_second_clone(
        repo_arg: ParsedRepo, dest_dir: Path, *, settings: AppSettings, runner
    ):
        dest_dir.mkdir(parents=True, exist_ok=True)
        if repo_arg.ref == "v1.0.0":
            raise CollectionError("mock base ref clone error")
        return dest_dir

    execute_assessment_pipeline(
        aid_fail,
        repo,
        settings=test_settings,
        store=test_store,
        scanners=[FakeDiffAdapter()],
        selected_scanners=["malcontent-diff"],
        cloner=failing_second_clone,
        metadata_fetcher=lambda _r, _s: ({}, "OK", "ok"),
    )
    assert not (test_settings.clones_dir / aid_fail).exists()
    assert not (test_settings.clones_dir / f"{aid_fail}_base").exists()
    saved_fail = test_store.get_assessment(aid_fail)
    assert saved_fail is not None and saved_fail["status"] == JobStatus.FAILED.value
