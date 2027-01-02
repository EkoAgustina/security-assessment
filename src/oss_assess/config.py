"""Konfigurasi aplikasi lokal untuk Tahap 1."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 8000
VALID_POLICY_PROFILES = frozenset({"standard", "strict", "advisory"})


def default_data_dir() -> Path:
    """Kembalikan direktori data default lintas OS (terpisah dari Desktop/Documents)."""
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "oss-security-assessment"
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
        return base / "oss-security-assessment"
    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data_home) if xdg_data_home else (Path.home() / ".local" / "share")
    return base / "oss-security-assessment"


DEFAULT_DATA_DIR = default_data_dir()


def _parse_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


@dataclass(frozen=True)
class AppSettings:
    """Pengaturan runtime yang terisolasi di dalam data_dir."""

    data_dir: Path
    clone_timeout_seconds: int = 120
    scanner_timeout_seconds: int = 120
    version_timeout_seconds: int = 10
    api_timeout_seconds: int = 15
    max_output_bytes: int = 2 * 1024 * 1024
    max_report_bytes: int = 32 * 1024 * 1024
    bind_host: str = DEFAULT_BIND_HOST
    bind_port: int = DEFAULT_BIND_PORT
    default_policy: str = "standard"
    github_token: str | None = field(default=None, repr=False)
    start_worker: bool = True
    contextual_enabled: bool = True
    remediation: bool = False
    snapshot_bytes: int = 16 * 1024 * 1024
    retention_hours: int = 24
    max_jobs: int = 5

    def __post_init__(self) -> None:
        resolved = self.data_dir.expanduser().resolve()
        object.__setattr__(self, "data_dir", resolved)

    @property
    def bin_dir(self) -> Path:
        return self.data_dir / "bin"

    @property
    def db_path(self) -> Path:
        if os.environ.get("OSS_ASSESS_PREVIEW") == "1":
            return self.data_dir / "assessments-preview.db"
        return self.data_dir / "assessments.db"

    @property
    def clones_dir(self) -> Path:
        return self.data_dir / "clones"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def osv_db_dir(self) -> Path:
        return self.data_dir / "osv-db"

    @property
    def grype_db_dir(self) -> Path:
        return self.data_dir / "grype-db"

    @property
    def sboms_dir(self) -> Path:
        return self.data_dir / "sboms"

    def ensure_dirs(self) -> None:
        """Ensure all isolated application data directories exist."""
        for directory in (
            self.data_dir,
            self.bin_dir,
            self.clones_dir,
            self.cache_dir,
            self.osv_db_dir,
            self.grype_db_dir,
            self.sboms_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls) -> AppSettings:
        """Muat pengaturan dari environment variable."""
        env_data_dir = os.environ.get("OSS_ASSESS_DATA_DIR", "").strip()
        data_dir = Path(env_data_dir) if env_data_dir else default_data_dir()
        raw_token = os.environ.get("GITHUB_TOKEN", "").strip()
        raw_policy = os.environ.get("OSS_ASSESS_DEFAULT_POLICY", "").strip().lower()
        default_policy = raw_policy if raw_policy in VALID_POLICY_PROFILES else "standard"
        return cls(
            data_dir=data_dir,
            remediation=os.environ.get("OSS_ASSESS_REMEDIATION") == "1",
            retention_hours=_parse_int_env("OSS_ASSESS_RETAIN_HOURS", 24, 1, 168),
            snapshot_bytes=_parse_int_env("OSS_ASSESS_SNAPSHOT_MIB", 16, 1, 64) * 1024 * 1024,
            max_jobs=_parse_int_env("OSS_ASSESS_MAX_SNAPSHOTS", 5, 1, 20),
            contextual_enabled=os.environ.get("OSS_ASSESS_CONTEXTUAL", "1") != "0",
            clone_timeout_seconds=_parse_int_env("OSS_ASSESS_CLONE_TIMEOUT_SECONDS", 120, 10, 600),
            scanner_timeout_seconds=_parse_int_env(
                "OSS_ASSESS_SCANNER_TIMEOUT_SECONDS", 120, 10, 600
            ),
            max_output_bytes=_parse_int_env(
                "OSS_ASSESS_MAX_OUTPUT_BYTES", 2 * 1024 * 1024, 65536, 16 * 1024 * 1024
            ),
            max_report_bytes=_parse_int_env(
                "OSS_ASSESS_MAX_REPORT_BYTES", 32 * 1024 * 1024, 65536, 128 * 1024 * 1024
            ),
            default_policy=default_policy,
            github_token=raw_token or None,
        )
