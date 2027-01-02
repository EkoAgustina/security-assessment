"""Non-blocking local background worker for repository security assessments."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable, Sequence
from pathlib import Path

from oss_assess.collector import (
    CollectionError,
    cleanup_clone_dir,
    clone_repository,
    fetch_github_metadata,
    get_repo_commit_sha,
    inspect_repository,
)
from oss_assess.config import AppSettings
from oss_assess.db import AssessmentStore
from oss_assess.models import (
    ExecutionPhase,
    JobStatus,
    ParsedRepo,
    RepoProfile,
    ScannerRunResult,
    ScannerStatus,
    utc_now_iso,
)
from oss_assess.scanners import build_stage1_scanners
from oss_assess.scanners.base import ScannerAdapter
from oss_assess.scoring import calculate_risk_summary
from oss_assess.security import redact_secrets
from oss_assess.subprocess_runner import SafeSubprocessRunner

MetadataFetcher = Callable[[ParsedRepo, AppSettings], tuple[dict, str, str]]
RepoCloner = Callable[..., Path]
RepoInspector = Callable[[Path], RepoProfile]


def execute_assessment_pipeline(
    assessment_id: str,
    repo: ParsedRepo,
    *,
    settings: AppSettings,
    store: AssessmentStore,
    runner: SafeSubprocessRunner | None = None,
    scanners: list[ScannerAdapter] | None = None,
    selected_scanners: Sequence[str] | None = None,
    cloner: RepoCloner = clone_repository,
    metadata_fetcher: MetadataFetcher = fetch_github_metadata,
    inspector: RepoInspector = inspect_repository,
) -> None:
    """Run fetch -> scan -> scoring -> save SQLite -> cleanup clone pipeline."""
    active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
    active_scanners = scanners if scanners is not None else build_stage1_scanners()
    selected_set = (
        {str(name) for name in selected_scanners} if selected_scanners is not None else None
    )
    settings.ensure_dirs()
    clone_dir = settings.clones_dir / assessment_id
    base_clone_dir = settings.clones_dir / f"{assessment_id}_base"
    extra_secrets = (settings.github_token,) if settings.github_token else ()
    needs_base_clone = bool(repo.base_ref) and any(
        adapter.name == "malcontent-diff" and (selected_set is None or adapter.name in selected_set)
        for adapter in active_scanners
    )

    store.update_status(
        assessment_id,
        status=JobStatus.RUNNING,
        stage="Fetch phase: cloning repository",
        started_at=utc_now_iso(),
    )

    retain = settings.remediation and bool(repo.snapshot_owner)
    snapshot = None
    base_cloned_path: Path | None = None
    try:
        cloned_path = cloner(repo, clone_dir, settings=settings, runner=active_runner)
        if needs_base_clone and repo.base_ref:
            store.update_status(
                assessment_id,
                status=JobStatus.RUNNING,
                stage=f"Fetch phase: cloning base ref {repo.base_ref}",
            )
            base_repo = repo.model_copy(update={"ref": repo.base_ref})
            base_cloned_path = cloner(
                base_repo, base_clone_dir, settings=settings, runner=active_runner
            )
        store.update_status(
            assessment_id,
            status=JobStatus.RUNNING,
            stage="Inspecting ecosystems & commit SHA",
        )
        profile = inspector(cloned_path)
        from oss_assess.coverage import history

        profile.observations["history"] = history(cloned_path, settings, active_runner, repo)
        if repo.base_ref and base_cloned_path:
            profile.observations["base_history"] = history(
                base_cloned_path, settings, active_runner, base_repo
            )
        if not profile.commit_sha:
            try:
                profile.commit_sha = get_repo_commit_sha(
                    cloned_path, settings=settings, runner=active_runner
                )
            except Exception:
                profile.commit_sha = None

        if retain:
            from oss_assess.remediation.workspace import Vault

            try:
                vault = Vault(settings)
                snapshot = vault.capture(
                    assessment_id, repo, profile.observations["history"].get("head"), cloned_path
                )
            except Exception:
                profile.observations["snapshot"] = "UNAVAILABLE"
            metadata, meta_status, meta_reason = {}, "SKIPPED", "Local remediation mode"
        else:
            metadata, meta_status, meta_reason = metadata_fetcher(repo, settings)
        profile.github_metadata = metadata
        profile.metadata_status = meta_status
        profile.metadata_reason = meta_reason

        results: list[ScannerRunResult] = []
        fetch_scanners = [s for s in active_scanners if s.phase == ExecutionPhase.FETCH]
        scan_scanners = [s for s in active_scanners if s.phase == ExecutionPhase.SCAN]

        for adapter in fetch_scanners:
            if selected_set is not None and adapter.name not in selected_set:
                results.append(_not_selected_result(adapter))
                continue
            store.update_status(
                assessment_id,
                status=JobStatus.RUNNING,
                stage=f"Fetch phase: running {adapter.name}",
            )
            if retain:
                results.append(
                    ScannerRunResult(
                        scanner_name=adapter.name,
                        phase=adapter.phase,
                        status=ScannerStatus.SKIPPED,
                        reason="Network enrichment disabled for local remediation.",
                    )
                )
                continue
            results.append(
                _run_single_scanner(adapter, cloned_path, repo, profile, active_runner, settings)
            )

        for adapter in scan_scanners:
            if selected_set is not None and adapter.name not in selected_set:
                results.append(_not_selected_result(adapter))
                continue
            store.update_status(
                assessment_id,
                status=JobStatus.RUNNING,
                stage=f"Offline scan phase: running {adapter.name}",
            )
            if snapshot:
                from oss_assess.remediation.workspace import permitted_input

                if not permitted_input(snapshot, adapter.name):
                    results.append(
                        ScannerRunResult(
                            scanner_name=adapter.name,
                            phase=adapter.phase,
                            status=ScannerStatus.SKIPPED,
                            reason="Target-provided scanner configuration blocked.",
                        )
                    )
                    continue
            if adapter.name == "malcontent-diff" and hasattr(adapter, "base_repo_dir"):
                adapter.base_repo_dir = base_cloned_path
            try:
                run_result = _run_single_scanner(
                    adapter, cloned_path, repo, profile, active_runner, settings
                )
            finally:
                if adapter.name == "malcontent-diff" and hasattr(adapter, "base_repo_dir"):
                    adapter.base_repo_dir = None
            if (
                adapter.name == "syft"
                and run_result.status in {ScannerStatus.PASS, ScannerStatus.FINDINGS}
                and run_result.details
            ):
                profile.sbom_summary = {
                    "bom_format": run_result.details.get("bom_format", "CycloneDX"),
                    "spec_version": run_result.details.get("spec_version", ""),
                    "component_count": int(run_result.details.get("component_count", 0)),
                    "ecosystem_counts": dict(run_result.details.get("ecosystem_counts") or {}),
                    "license_counts": dict(run_result.details.get("license_counts") or {}),
                    "sbom_available": bool(run_result.details.get("sbom_available", False)),
                }
            results.append(run_result)

        store.update_status(
            assessment_id,
            status=JobStatus.RUNNING,
            stage="Finalizing & calculating risk score",
        )
        from oss_assess.contextual import annotate, evaluate
        from oss_assess.coverage import collect

        coverage = collect(cloned_path, profile, repo, results, settings, active_runner)
        findings = [f for run in results for f in run.findings]
        if settings.contextual_enabled:
            annotate(cloned_path, repo, profile, findings, settings.data_dir)
            profile.observations["assessment"] = evaluate(
                findings, coverage, repo.usage, ruleset=profile.observations["ruleset_version"]
            )
        else:
            profile.observations["shadow_disabled"] = True
        if snapshot:
            try:
                vault.confirm(
                    snapshot,
                    cloned_path,
                    history(cloned_path, settings, active_runner, repo).get("head"),
                )
                profile.observations["snapshot"] = "READY"
            except Exception:
                profile.observations["snapshot"] = "UNAVAILABLE"
        summary = calculate_risk_summary(results)
        profile.observations["legacy_trace"] = summary.trace
        store.save_results(
            assessment_id,
            repo_profile=profile,
            scanner_runs=results,
            risk_summary=summary,
        )
    except CollectionError as exc:
        store.update_status(
            assessment_id,
            status=JobStatus.FAILED,
            stage="Failed to fetch repository",
            error_message=redact_secrets(str(exc), extra_secrets),
            finished_at=utc_now_iso(),
        )
    except Exception as exc:  # pragma: no cover - fail-safe safety net
        store.update_status(
            assessment_id,
            status=JobStatus.FAILED,
            stage="Internal assessment error",
            error_message=redact_secrets(str(exc), extra_secrets),
            finished_at=utc_now_iso(),
        )
    finally:
        if snapshot and snapshot["state"] == "CAPTURING":
            import contextlib

            with contextlib.suppress(Exception):
                vault.save(snapshot, "UNAVAILABLE", "assessment interrupted")
        cleanup_clone_dir(clone_dir, settings.clones_dir)
        cleanup_clone_dir(base_clone_dir, settings.clones_dir)


def _not_selected_result(adapter: ScannerAdapter) -> ScannerRunResult:
    now = utc_now_iso()
    return ScannerRunResult(
        scanner_name=adapter.name,
        phase=adapter.phase,
        status=ScannerStatus.NOT_SELECTED,
        reason="Not selected by user for this assessment.",
        findings=[],
        duration_ms=0,
        started_at=now,
        finished_at=now,
    )


def _run_single_scanner(
    adapter: ScannerAdapter,
    repo_dir: Path,
    repo: ParsedRepo,
    profile: RepoProfile,
    runner: SafeSubprocessRunner,
    settings: AppSettings,
) -> ScannerRunResult:
    try:
        result = adapter.run(repo_dir, repo, profile, runner, settings)
        if result.status == ScannerStatus.FINDINGS and not result.findings:
            result.details["partial"] = True
        if result.status == ScannerStatus.PASS and result.findings:
            result.status = ScannerStatus.FINDINGS
        if result.truncated_output or result.details.get("partial"):
            result.details["partial"] = True
            if result.status in {ScannerStatus.PASS, ScannerStatus.FINDINGS}:
                result.status = ScannerStatus.ERROR
                result.reason = "Incomplete scanner output. Any available findings are retained."
        return result
    except Exception as exc:
        extra_secrets = (settings.github_token,) if settings.github_token else ()
        return ScannerRunResult(
            scanner_name=adapter.name,
            phase=adapter.phase,
            status=ScannerStatus.ERROR,
            reason=redact_secrets(f"Adapter error: {exc}", extra_secrets),
        )


class AssessmentWorker:
    """In-process single-thread queue so the web UI stays responsive."""

    def __init__(self, settings: AppSettings, store: AssessmentStore) -> None:
        self.settings = settings
        self.store = store
        self._queue: queue.Queue[tuple[str, ParsedRepo, tuple[str, ...] | None] | None] = (
            queue.Queue()
        )
        self._thread: threading.Thread | None = None
        self._started = False
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._thread = threading.Thread(
                target=self._loop, name="oss-assess-worker", daemon=True
            )
            self._thread.start()
            self._started = True

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                return
            self._queue.put(None)
            thread = self._thread
            self._started = False
        if thread is not None:
            thread.join(timeout=5)

    def enqueue(
        self,
        assessment_id: str,
        repo: ParsedRepo,
        selected_scanners: Sequence[str] | None = None,
    ) -> None:
        selected_tuple = tuple(selected_scanners) if selected_scanners is not None else None
        self._queue.put((assessment_id, repo, selected_tuple))

    def _loop(self) -> None:
        while True:
            if self.settings.remediation:
                try:
                    item = self._queue.get(timeout=300)
                except queue.Empty:
                    from oss_assess.remediation.workspace import Vault

                    try:
                        Vault(self.settings).sweep()
                    except Exception:
                        import logging

                        logging.getLogger(__name__).warning("Private snapshot cleanup deferred")
                    continue
            else:
                item = self._queue.get()
            try:
                if item is None:
                    return
                assessment_id, repo, selected_scanners = item
                execute_assessment_pipeline(
                    assessment_id,
                    repo,
                    settings=self.settings,
                    store=self.store,
                    selected_scanners=selected_scanners,
                )
            finally:
                self._queue.task_done()
