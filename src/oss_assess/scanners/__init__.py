"""Registry of active security scanner adapters."""

from __future__ import annotations

from oss_assess.config import AppSettings
from oss_assess.models import ScannerAvailability
from oss_assess.scanners.actionlint import ActionlintAdapter
from oss_assess.scanners.base import ScannerAdapter
from oss_assess.scanners.gitleaks import GitleaksAdapter
from oss_assess.scanners.grype import GrypeAdapter
from oss_assess.scanners.guarddog import GuardDogAdapter
from oss_assess.scanners.malcontent import MalcontentAdapter
from oss_assess.scanners.malcontent_diff import MalcontentDiffAdapter
from oss_assess.scanners.opengrep import OpengrepAdapter
from oss_assess.scanners.osv_scanner import OsvScannerAdapter
from oss_assess.scanners.provenance import ProvenanceAdapter
from oss_assess.scanners.scorecard import ScorecardAdapter
from oss_assess.scanners.syft import SyftAdapter
from oss_assess.scanners.trivy import TrivyAdapter
from oss_assess.scanners.zizmor import ZizmorAdapter
from oss_assess.subprocess_runner import SafeSubprocessRunner


def build_stage1_scanners() -> list[ScannerAdapter]:
    """Return ordered list of all 13 registered scanner adapters (syft always before grype)."""
    return [
        ScorecardAdapter(),
        ProvenanceAdapter(),
        OsvScannerAdapter(),
        SyftAdapter(),
        GrypeAdapter(),
        GitleaksAdapter(),
        ZizmorAdapter(),
        ActionlintAdapter(),
        TrivyAdapter(),
        OpengrepAdapter(),
        MalcontentAdapter(),
        MalcontentDiffAdapter(),
        GuardDogAdapter(),
    ]


build_default_scanners = build_stage1_scanners


def collect_scanner_availability(
    settings: AppSettings,
    runner: SafeSubprocessRunner | None = None,
) -> list[ScannerAvailability]:
    """Check binary availability and version for all registered scanners."""
    active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
    return [
        adapter.check_availability(settings, active_runner) for adapter in build_stage1_scanners()
    ]
