"""Registry adapter scanner aktif (Tahap 1 + Tahap 2A offline)."""

from __future__ import annotations

from oss_assess.config import AppSettings
from oss_assess.models import ScannerAvailability
from oss_assess.scanners.actionlint import ActionlintAdapter
from oss_assess.scanners.base import ScannerAdapter
from oss_assess.scanners.gitleaks import GitleaksAdapter
from oss_assess.scanners.malcontent import MalcontentAdapter
from oss_assess.scanners.opengrep import OpengrepAdapter
from oss_assess.scanners.osv_scanner import OsvScannerAdapter
from oss_assess.scanners.scorecard import ScorecardAdapter
from oss_assess.scanners.zizmor import ZizmorAdapter
from oss_assess.subprocess_runner import SafeSubprocessRunner


def build_stage1_scanners() -> list[ScannerAdapter]:
    """Kembalikan daftar adapter scanner terpasang (Tahap 1 + Tahap 2A)."""
    return [
        ScorecardAdapter(),
        OsvScannerAdapter(),
        GitleaksAdapter(),
        ZizmorAdapter(),
        ActionlintAdapter(),
        OpengrepAdapter(),
        MalcontentAdapter(),
    ]


build_default_scanners = build_stage1_scanners


def collect_scanner_availability(
    settings: AppSettings,
    runner: SafeSubprocessRunner | None = None,
) -> list[ScannerAvailability]:
    """Periksa status ketersediaan dan versi seluruh biner scanner aktif."""
    active_runner = runner or SafeSubprocessRunner(max_output_bytes=settings.max_output_bytes)
    return [
        adapter.check_availability(settings, active_runner) for adapter in build_stage1_scanners()
    ]
