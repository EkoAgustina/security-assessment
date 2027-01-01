"""Penyimpanan SQLite lokal untuk riwayat asesmen, status scanner, dan temuan."""

from __future__ import annotations

import json
import sqlite3
import uuid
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

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    repo_url TEXT NOT NULL,
    display_url TEXT NOT NULL,
    owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    ref TEXT,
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
    """Repository SQLite dengan query terparameterisasi."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            self._ensure_columns(
                conn,
                "assessments",
                {
                    "verdict_label": "TEXT NOT NULL DEFAULT ''",
                    "is_partial_score": "INTEGER NOT NULL DEFAULT 0",
                    "score_breakdown_json": "TEXT NOT NULL DEFAULT '[]'",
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
    def _ensure_columns(
        conn: sqlite3.Connection, table: str, required: dict[str, str]
    ) -> None:
        existing = {
            row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        for col_name, col_def in required.items():
            if col_name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")

    def create_assessment(self, repo: ParsedRepo) -> str:
        assessment_id = uuid.uuid4().hex
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assessments (
                    id, repo_url, display_url, owner, repo_name, ref,
                    status, stage, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment_id,
                    repo.clone_url,
                    repo.display_url,
                    repo.owner,
                    repo.repo,
                    repo.ref,
                    JobStatus.QUEUED.value,
                    "Menunggu antrean",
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
                    coverage_complete = ?,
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
                    "Selesai",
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
        return data

    def delete_assessment(self, assessment_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
            return cursor.rowcount > 0

    @staticmethod
    def _row_to_assessment(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["coverage_complete"] = bool(item.get("coverage_complete", 0))
        item["is_partial_score"] = bool(item.get("is_partial_score", 0))
        item["severity_counts"] = json.loads(item.pop("severity_counts_json", "{}") or "{}")
        item["status_counts"] = json.loads(item.pop("status_counts_json", "{}") or "{}")
        item["score_breakdown"] = json.loads(item.pop("score_breakdown_json", "[]") or "[]")
        item["repo_profile"] = json.loads(item.pop("repo_profile_json", "{}") or "{}")
        if not item.get("verdict_label"):
            item["verdict_label"] = (
                "Belum Lengkap — Perlu Pengecekan Manual"
                if not item["coverage_complete"]
                else f"Risiko {item.get('risk_level', 'NONE')}"
            )
        return item
