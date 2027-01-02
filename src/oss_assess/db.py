"""Local SQLite persistence for assessment history, scanner runs, and findings."""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from oss_assess.models import (
    JobStatus,
    ParsedRepo,
    RepoProfile,
    RiskSummary,
    ScannerRunResult,
    utc_now_iso,
)
from oss_assess.security import SecurityError, ensure_within_base

ACTIVE_JOB_STATUSES = (JobStatus.QUEUED.value, JobStatus.RUNNING.value)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    repo_url TEXT NOT NULL,
    display_url TEXT NOT NULL,
    owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    ref TEXT,
    base_ref TEXT,
    status TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'QUEUED',
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'INCOMPLETE',
    verdict_label TEXT NOT NULL DEFAULT '',
    is_partial_score INTEGER NOT NULL DEFAULT 0,
    coverage_complete INTEGER NOT NULL DEFAULT 0,
    summary_note TEXT NOT NULL DEFAULT '',
    total_findings INTEGER NOT NULL DEFAULT 0,
    severity_counts_json TEXT NOT NULL DEFAULT '{}',
    status_counts_json TEXT NOT NULL DEFAULT '{}',
    score_breakdown_json TEXT NOT NULL DEFAULT '[]',
    repo_profile_json TEXT NOT NULL DEFAULT '{}',
    selected_scanners_json TEXT NOT NULL DEFAULT '[]',
    error_message TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS scanner_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    scanner_name TEXT NOT NULL,
    phase TEXT NOT NULL,
    status TEXT NOT NULL,
    binary_path TEXT,
    binary_version TEXT,
    reason TEXT NOT NULL DEFAULT '',
    finding_count INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    truncated_output INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    scanner TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL DEFAULT '',
    line_number INTEGER,
    evidence TEXT NOT NULL DEFAULT '',
    execution_status TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scanner_runs_assessment_id ON scanner_runs(assessment_id);
CREATE INDEX IF NOT EXISTS idx_findings_assessment_id ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_assessments_created_at ON assessments(created_at DESC);
"""


class AssessmentStore:
    """Parameterized SQLite repository for local assessment history."""

    def __init__(self, db_path: Path, *, sboms_dir: Path | None = None) -> None:
        self.db_path = db_path.resolve()
        self.sboms_dir = sboms_dir.resolve() if sboms_dir is not None else None
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _cleanup_sboms(self, assessment_ids: Sequence[str]) -> None:
        if self.sboms_dir is None or not self.sboms_dir.exists():
            return
        for aid in assessment_ids:
            if not aid:
                continue
            try:
                sbom_path = ensure_within_base(self.sboms_dir / f"{aid}.cdx.json", self.sboms_dir)
            except SecurityError:
                continue
            if sbom_path.is_file():
                sbom_path.unlink(missing_ok=True)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute("""CREATE TABLE IF NOT EXISTS review_events(
                id INTEGER PRIMARY KEY,
                assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                fingerprint TEXT NOT NULL, action TEXT NOT NULL,
                reviewer TEXT NOT NULL, reason TEXT NOT NULL,
                created_utc TEXT NOT NULL, expires_utc TEXT NOT NULL)""")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS review_lookup ON review_events(assessment_id,id)"
            )
            self._ensure_columns(
                conn,
                "assessments",
                {
                    "base_ref": "TEXT",
                    "schema_version": "INTEGER NOT NULL DEFAULT 1",
                    "verdict_label": "TEXT NOT NULL DEFAULT ''",
                    "is_partial_score": "INTEGER NOT NULL DEFAULT 0",
                    "score_breakdown_json": "TEXT NOT NULL DEFAULT '[]'",
                    "selected_scanners_json": "TEXT NOT NULL DEFAULT '[]'",
                },
            )
            self._ensure_columns(
                conn,
                "scanner_runs",
                {"details_json": "TEXT NOT NULL DEFAULT '{}'"},
            )
            self._ensure_columns(
                conn,
                "findings",
                {"metadata_json": "TEXT NOT NULL DEFAULT '{}'"},
            )

    @staticmethod
    def _ensure_columns(conn: sqlite3.Connection, table: str, required: dict[str, str]) -> None:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        for col_name, col_def in required.items():
            if col_name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")

    def create_assessment(
        self,
        repo: ParsedRepo,
        selected_scanners: Sequence[str] | None = None,
    ) -> str:
        assessment_id = uuid.uuid4().hex
        now = utc_now_iso()
        selected_list = [str(name) for name in (selected_scanners or ())]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assessments (
                    id, repo_url, display_url, owner, repo_name, ref, base_ref,
                    status, stage, selected_scanners_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment_id,
                    repo.clone_url,
                    repo.display_url,
                    repo.owner,
                    repo.repo,
                    repo.ref,
                    repo.base_ref,
                    JobStatus.QUEUED.value,
                    "Queued for execution",
                    json.dumps(selected_list),
                    now,
                ),
            )
        return assessment_id

    def update_status(
        self,
        assessment_id: str,
        *,
        status: JobStatus,
        stage: str,
        error_message: str | None = None,
        started_at: str | None = None,
        finished_at: str | None = None,
    ) -> None:
        fields = ["status = ?", "stage = ?"]
        params: list[Any] = [status.value, stage]
        if error_message is not None:
            fields.append("error_message = ?")
            params.append(error_message)
        if started_at is not None:
            fields.append("started_at = ?")
            params.append(started_at)
        if finished_at is not None:
            fields.append("finished_at = ?")
            params.append(finished_at)
        params.append(assessment_id)
        query = f"UPDATE assessments SET {', '.join(fields)} WHERE id = ?"
        with self._connect() as conn:
            conn.execute(query, tuple(params))

    def save_results(
        self,
        assessment_id: str,
        *,
        repo_profile: RepoProfile,
        scanner_runs: list[ScannerRunResult],
        risk_summary: RiskSummary,
    ) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute("DELETE FROM scanner_runs WHERE assessment_id = ?", (assessment_id,))
            conn.execute("DELETE FROM findings WHERE assessment_id = ?", (assessment_id,))

            for run in scanner_runs:
                conn.execute(
                    """
                    INSERT INTO scanner_runs (
                        assessment_id, scanner_name, phase, status, binary_path,
                        binary_version, reason, finding_count, duration_ms,
                        truncated_output, details_json, started_at, finished_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        assessment_id,
                        run.scanner_name,
                        run.phase.value,
                        run.status.value,
                        run.binary_path,
                        run.binary_version,
                        run.reason,
                        len(run.findings),
                        run.duration_ms,
                        int(run.truncated_output),
                        json.dumps(run.details, ensure_ascii=False),
                        run.started_at,
                        run.finished_at,
                    ),
                )
                for finding in run.findings:
                    conn.execute(
                        """
                        INSERT INTO findings (
                            assessment_id, finding_id, scanner, severity, category,
                            title, description, file_path, line_number, evidence,
                            execution_status, metadata_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            assessment_id,
                            finding.finding_id,
                            finding.scanner,
                            finding.severity.value,
                            finding.category,
                            finding.title,
                            finding.description,
                            finding.file_path,
                            finding.line_number,
                            finding.evidence,
                            finding.execution_status.value,
                            json.dumps(finding.metadata, ensure_ascii=False),
                        ),
                    )

            conn.execute(
                """
                UPDATE assessments
                SET status = ?,
                    stage = ?,
                    risk_score = ?,
                    risk_level = ?,
                    verdict_label = ?,
                    is_partial_score = ?,
                    schema_version = 2, coverage_complete = ?,
                    summary_note = ?,
                    total_findings = ?,
                    severity_counts_json = ?,
                    status_counts_json = ?,
                    score_breakdown_json = ?,
                    repo_profile_json = ?,
                    finished_at = ?
                WHERE id = ?
                """,
                (
                    JobStatus.DONE.value,
                    "Completed",
                    risk_summary.risk_score,
                    risk_summary.risk_level.value,
                    risk_summary.verdict_label,
                    int(risk_summary.is_partial_score),
                    int(risk_summary.coverage_complete),
                    risk_summary.summary_note,
                    risk_summary.total_findings,
                    json.dumps(risk_summary.severity_counts),
                    json.dumps(risk_summary.status_counts),
                    json.dumps(risk_summary.score_breakdown, ensure_ascii=False),
                    repo_profile.model_dump_json(),
                    now,
                    assessment_id,
                ),
            )

    def list_assessments(self, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM assessments
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [self._row_to_assessment(row) for row in rows]

    def get_assessment(self, assessment_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM assessments WHERE id = ?",
                (assessment_id,),
            ).fetchone()
            if row is None:
                return None
            runs = conn.execute(
                "SELECT * FROM scanner_runs WHERE assessment_id = ? ORDER BY id ASC",
                (assessment_id,),
            ).fetchall()
            findings = conn.execute(
                """
                SELECT * FROM findings
                WHERE assessment_id = ?
                ORDER BY CASE severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END, id ASC
                """,
                (assessment_id,),
            ).fetchall()

        data = self._row_to_assessment(row)
        parsed_runs: list[dict[str, Any]] = []
        for item in runs:
            run_dict = dict(item)
            run_dict["details"] = json.loads(run_dict.pop("details_json", "{}") or "{}")
            parsed_runs.append(run_dict)
        parsed_findings: list[dict[str, Any]] = []
        for item in findings:
            f_dict = dict(item)
            f_dict["metadata"] = json.loads(f_dict.pop("metadata_json", "{}") or "{}")
            parsed_findings.append(f_dict)
        data["scanner_runs"] = parsed_runs
        data["findings"] = parsed_findings
        baseline = data["repo_profile"].get("observations", {}).get("assessment")
        if baseline:
            from oss_assess.reviews import applied_view

            with self._connect() as conn:
                events = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM review_events WHERE assessment_id=? ORDER BY id",
                        (assessment_id,),
                    )
                ]
            applied_view(data, baseline, events)
        return data

    def record_review(self, assessment_id, fingerprint, action, reviewer, reason, days):
        from oss_assess.contextual import MODEL
        from oss_assess.reviews import make_event

        item = self.get_assessment(assessment_id)
        if not item or item["status"] != "DONE" or "contextual" not in item:
            raise ValueError("Assessment not available")
        if item["contextual"].get("model_version") != MODEL:
            raise ValueError("New assessment required for this model")
        if not any(
            f["metadata"].get("context", {}).get("fingerprint") == fingerprint
            for f in item["findings"]
        ):
            raise ValueError("Unknown evidence")
        values = make_event(action, reviewer, reason, days)
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO review_events
            (assessment_id,fingerprint,action,reviewer,reason,created_utc,expires_utc)
            VALUES (?,?,?,?,?,?,?)""",
                (assessment_id, fingerprint, *values),
            )

    def delete_assessment(self, assessment_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM assessments WHERE id = ? AND status NOT IN (?, ?)",
                (assessment_id, *ACTIVE_JOB_STATUSES),
            )
            deleted = cursor.rowcount > 0
        if deleted:
            self._cleanup_sboms([assessment_id])
        return deleted

    def delete_assessments_bulk(self, assessment_ids: Sequence[str]) -> dict[str, int]:
        """Delete selected non-active assessments and their child rows in a transaction."""
        unique_ids = list(dict.fromkeys(str(item) for item in assessment_ids if item))
        if not unique_ids:
            return {"deleted": 0, "skipped_active": 0}

        deleted = 0
        skipped_active = 0
        deletable_ids: list[str] = []
        with self._connect() as conn:
            placeholders = ", ".join("?" for _ in unique_ids)
            rows = conn.execute(
                f"SELECT id, status FROM assessments WHERE id IN ({placeholders})",
                tuple(unique_ids),
            ).fetchall()
            for row in rows:
                if row["status"] in ACTIVE_JOB_STATUSES:
                    skipped_active += 1
                else:
                    deletable_ids.append(str(row["id"]))

            if deletable_ids:
                del_placeholders = ", ".join("?" for _ in deletable_ids)
                params = tuple(deletable_ids)
                conn.execute(
                    f"DELETE FROM findings WHERE assessment_id IN ({del_placeholders})",
                    params,
                )
                conn.execute(
                    f"DELETE FROM scanner_runs WHERE assessment_id IN ({del_placeholders})",
                    params,
                )
                cursor = conn.execute(
                    f"DELETE FROM assessments WHERE id IN ({del_placeholders})",
                    params,
                )
                deleted = cursor.rowcount
        if deletable_ids:
            self._cleanup_sboms(deletable_ids)
        return {"deleted": deleted, "skipped_active": skipped_active}

    def delete_all_assessments(self) -> dict[str, int]:
        """Delete all non-active assessments and their child rows in a transaction."""
        deletable_ids: list[str] = []
        with self._connect() as conn:
            active_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM assessments WHERE status IN (?, ?)",
                ACTIVE_JOB_STATUSES,
            ).fetchone()
            skipped_active = int(active_row["cnt"]) if active_row is not None else 0

            deletable_rows = conn.execute(
                "SELECT id FROM assessments WHERE status NOT IN (?, ?)",
                ACTIVE_JOB_STATUSES,
            ).fetchall()
            deletable_ids = [str(row["id"]) for row in deletable_rows]
            if not deletable_ids:
                return {"deleted": 0, "skipped_active": skipped_active}

            placeholders = ", ".join("?" for _ in deletable_ids)
            params = tuple(deletable_ids)
            conn.execute(
                f"DELETE FROM findings WHERE assessment_id IN ({placeholders})",
                params,
            )
            conn.execute(
                f"DELETE FROM scanner_runs WHERE assessment_id IN ({placeholders})",
                params,
            )
            cursor = conn.execute(
                f"DELETE FROM assessments WHERE id IN ({placeholders})",
                params,
            )
            deleted = cursor.rowcount
        if deletable_ids:
            self._cleanup_sboms(deletable_ids)
        return {"deleted": deleted, "skipped_active": skipped_active}

    @staticmethod
    def _row_to_assessment(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["coverage_complete"] = bool(item.get("coverage_complete", 0))
        item["is_partial_score"] = bool(item.get("is_partial_score", 0))
        item["severity_counts"] = json.loads(item.pop("severity_counts_json", "{}") or "{}")
        item["status_counts"] = json.loads(item.pop("status_counts_json", "{}") or "{}")
        item["score_breakdown"] = json.loads(item.pop("score_breakdown_json", "[]") or "[]")
        item["repo_profile"] = json.loads(item.pop("repo_profile_json", "{}") or "{}")
        raw_selected = json.loads(item.pop("selected_scanners_json", "[]") or "[]")
        item["selected_scanners"] = (
            [str(name) for name in raw_selected] if isinstance(raw_selected, list) else []
        )
        if not item.get("verdict_label"):
            item["verdict_label"] = (
                "Incomplete — Manual Review Required"
                if not item["coverage_complete"]
                else f"{str(item.get('risk_level', 'NONE')).title()} Risk"
            )
        return item
