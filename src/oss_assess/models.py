"""Unified normalized data schema for security assessments."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Kembalikan timestamp UTC dalam format ISO-8601."""
    return datetime.now(UTC).isoformat()


class JobStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    DONE = "DONE"
    FAILED = "FAILED"


class ScannerStatus(StrEnum):
    PASS = "PASS"
    FINDINGS = "FINDINGS"
    SKIPPED = "SKIPPED"
    NOT_SELECTED = "NOT_SELECTED"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"


class ExecutionPhase(StrEnum):
    FETCH = "FETCH"
    SCAN = "SCAN"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class RiskLevel(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"
    INCOMPLETE = "INCOMPLETE"


class ParsedRepo(BaseModel):
    snapshot_owner: str = Field("",exclude=True,repr=False)
    owner: str
    repo: str
    usage: Literal[
        "source_review",
        "build_from_source",
        "library_integration",
        "release_binary",
        "ci_execution",
        "unspecified",
    ] = "unspecified"
    history: Literal["snapshot", "recent", "full"] = "snapshot"
    artifact: str = Field("", max_length=200, pattern=r"^[a-zA-Z0-9_.+ -]*$")
    target_platform: Literal["", "linux", "windows", "macos"] = ""
    target_arch: Literal["", "amd64", "arm64", "386"] = ""
    target_format: Literal[
        "", "zip", "tar.gz", "tgz", "tar.xz", "exe", "dmg", "deb", "rpm", "msi"
    ] = ""
    clone_url: str
    display_url: str
    ref: str | None = None
    base_ref: str | None = None


class RepoProfile(BaseModel):
    observations: dict[str, Any] = Field(default_factory=dict)
    has_git_dir: bool = False
    has_github_workflows: bool = False
    workflow_files: list[str] = Field(default_factory=list)
    has_iac_files: bool = False
    iac_files: list[str] = Field(default_factory=list)
    sbom_summary: dict[str, Any] = Field(default_factory=dict)
    detected_ecosystems: list[str] = Field(default_factory=list)
    file_count: int = 0
    commit_sha: str | None = None
    github_metadata: dict[str, Any] = Field(default_factory=dict)
    metadata_status: str = "SKIPPED"
    metadata_reason: str | None = None


class NormalizedFinding(BaseModel):
    finding_id: str
    scanner: str
    severity: Severity
    category: str
    title: str
    description: str = ""
    file_path: str = ""
    line_number: int | None = None
    evidence: str = ""
    execution_status: ScannerStatus = ScannerStatus.FINDINGS
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScannerAvailability(BaseModel):
    name: str
    binary_name: str
    phase: ExecutionPhase
    ecosystem_requirement: str
    description: str = ""
    requires_github_token: bool = False
    available: bool = False
    binary_path: str | None = None
    version: str | None = None
    ready: bool = False
    note: str = ""


class ScannerRunResult(BaseModel):
    scanner_name: str
    phase: ExecutionPhase
    status: ScannerStatus
    binary_path: str | None = None
    binary_version: str | None = None
    reason: str = ""
    findings: list[NormalizedFinding] = Field(default_factory=list)
    duration_ms: int = 0
    truncated_output: bool = False
    details: dict[str, Any] = Field(default_factory=dict)
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: str = Field(default_factory=utc_now_iso)


class Evidence(BaseModel):
    usage_profile: str = "unspecified"
    impact: float = Field(0, ge=0, le=1)
    impact_source: str = "unknown"
    confidence_weight: float = Field(0, ge=0, le=1)
    exposure_weight: float = Field(0, ge=0, le=1)
    original_severity: Severity
    effective_severity: Severity
    evidence_strength: Literal["WEAK", "MODERATE", "STRONG"]
    classification: str
    file_role: str
    syntax_context: str = "UNKNOWN"
    vendor_status: str = "UNKNOWN"
    reachability: str = "UNKNOWN"
    exposure: str = "UNKNOWN"
    fingerprint: str
    cluster_id: str
    occurrence_count: int = 1
    sources: list[str] = Field(default_factory=list)
    requires_review: bool
    eligible_for_critical_gate: bool
    reason_codes: list[str]
    points: float


class RiskSummary(BaseModel):
    trace: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk_level: RiskLevel = RiskLevel.INCOMPLETE
    verdict_label: str = "Incomplete — Manual Review Required"
    is_partial_score: bool = True
    coverage_complete: bool = False
    total_findings: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    status_counts: dict[str, int] = Field(default_factory=dict)
    score_breakdown: list[dict[str, Any]] = Field(default_factory=list)
    summary_note: str = ""
