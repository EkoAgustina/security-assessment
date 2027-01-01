"""Background worker lokal non-blocking untuk menjalankan asesmen Tahap 1."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable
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
    cloner: RepoCloner = clone_repository,
    metadata_fetcher: MetadataFetcher = fetch_github_metadata,
    inspector: RepoInspector = inspect_repository,
) -> None:
    """Jalankan alur fetch -> scan -> scoring -> simpan SQLite -> bersihkan clone."""
    active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
    active_scanners = scanners if scanners is not None else build_stage1_scanners()
    settings.ensure_dirs()
    clone_dir = settings.clones_dir / assessment_id
    extra_secrets = (settings.github_token,) if settings.github_token else ()

    store.update_status(
        assessment_id,
        status=JobStatus.RUNNING,
        stage="Fase fetch: mengambil repositori",
        started_at=utc_now_iso(),
    )

    try:
        cloned_path = cloner(repo, clone_dir, settings=settings, runner=active_runner)
        store.update_status(
            assessment_id,
            status=JobStatus.RUNNING,
            stage="Deteksi ekosistem & commit SHA",
        )
        profile = inspector(cloned_path)
        if not profile.commit_sha:
            try:
                profile.commit_sha = get_repo_commit_sha(
                    cloned_path, settings=settings, runner=active_runner
                )
            except Exception:
                profile.commit_sha = None

        metadata, meta_status, meta_reason = metadata_fetcher(repo, settings)
        profile.github_metadata = metadata
        profile.metadata_status = meta_status
        profile.metadata_reason = meta_reason

        results: list[ScannerRunResult] = []
        fetch_scanners = [s for s in active_scanners if s.phase == ExecutionPhase.FETCH]
        scan_scanners = [s for s in active_scanners if s.phase == ExecutionPhase.SCAN]

        for adapter in fetch_scanners:
            store.update_status(
                assessment_id,
                status=JobStatus.RUNNING,
                stage=f"Fase fetch: menjalankan {adapter.name}",
            )
            results.append(
                _run_single_scanner(adapter, cloned_path, repo, profile, active_runner, settings)
            )

        for adapter in scan_scanners:
            store.update_status(
                assessment_id,
                status=JobStatus.RUNNING,
                stage=f"Fase scan (offline): menjalankan {adapter.name}",
            )
            results.append(
                _run_single_scanner(adapter, cloned_path, repo, profile, active_runner, settings)
            )

        summary = calculate_risk_summary(results)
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
            stage="Gagal mengambil repositori",
            error_message=redact_secrets(str(exc), extra_secrets),
            finished_at=utc_now_iso(),
        )
    except Exception as exc:  # pragma: no cover - jaring pengaman fail-safe
        store.update_status(
            assessment_id,
            status=JobStatus.FAILED,
            stage="Kesalahan internal pemindaian",
            error_message=redact_secrets(str(exc), extra_secrets),
            finished_at=utc_now_iso(),
        )
    finally:
        cleanup_clone_dir(clone_dir, settings.clones_dir)


def _run_single_scanner(
    adapter: ScannerAdapter,
    repo_dir: Path,
    repo: ParsedRepo,
    profile: RepoProfile,
    runner: SafeSubprocessRunner,
    settings: AppSettings,
) -> ScannerRunResult:
    try:
        return adapter.run(repo_dir, repo, profile, runner, settings)
    except Exception as exc:
        extra_secrets = (settings.github_token,) if settings.github_token else ()
        return ScannerRunResult(
            scanner_name=adapter.name,
            phase=adapter.phase,
            status=ScannerStatus.ERROR,
            reason=redact_secrets(f"Kesalahan adapter: {exc}", extra_secrets),
        )


class AssessmentWorker:
    """Antrean thread tunggal in-process agar UI web tidak pernah terblokir."""

    def __init__(self, settings: AppSettings, store: AssessmentStore) -> None:
        self.settings = settings
        self.store = store
        self._queue: queue.Queue[tuple[str, ParsedRepo] | None] = queue.Queue()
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

    def enqueue(self, assessment_id: str, repo: ParsedRepo) -> None:
        self._queue.put((assessment_id, repo))

    def _loop(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                assessment_id, repo = item
                execute_assessment_pipeline(
                    assessment_id,
                    repo,
                    settings=self.settings,
                    store=self.store,
                )
            finally:
                self._queue.task_done()
