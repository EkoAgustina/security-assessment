#!/usr/bin/env python3
"""One-command cross-platform setup script (macOS / Linux / Windows) using stdlib Python.

Steps executed:
1. Validate Python >= 3.11.
2. Create the `.venv` virtual environment if not present.
3. Install locked dependencies (`requirements.lock.txt`) + project package (`--no-deps -e .`).
4. Run `python -m oss_assess.bootstrap` to install verified scanner binaries & seed offline DBs.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

MIN_PYTHON = (3, 11)
STEP_TIMEOUT_SECONDS = 600


def get_venv_python(venv_dir: Path, *, platform_name: str | None = None) -> Path:
    """Return the Python interpreter path inside `.venv` for the target OS."""
    plat = (sys.platform if platform_name is None else platform_name).lower()
    if plat == "win32":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def format_run_command(platform_name: str | None = None) -> str:
    """Return the command to start the local web server for the target OS."""
    plat = (sys.platform if platform_name is None else platform_name).lower()
    if plat == "win32":
        return r".venv\Scripts\python.exe -m oss_assess.main"
    return ".venv/bin/python -m oss_assess.main"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "One-command setup for OSS Security Assessment (.venv, locked dependencies, "
            "SHA-256 verified scanner binaries, and offline OSV/Grype vulnerability databases)."
        )
    )
    parser.add_argument(
        "--with-scorecard",
        action="store_true",
        help="Also install optional OpenSSF Scorecard binary (v5.7.0).",
    )
    parser.add_argument(
        "--skip-osv-db",
        action="store_true",
        help="Skip offline OSV-Scanner database seeding during setup.",
    )
    parser.add_argument(
        "--skip-grype-db",
        action="store_true",
        help="Skip offline Grype vulnerability database seeding during setup.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force re-downloading scanner binaries and refreshing offline databases.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Pass --dry-run to the binary bootstrap step.",
    )
    return parser


def _collect_bootstrap_flags(args: argparse.Namespace) -> list[str]:
    flags: list[str] = []
    if args.with_scorecard:
        flags.append("--with-scorecard")
    if args.skip_osv_db:
        flags.append("--skip-osv-db")
    if args.skip_grype_db:
        flags.append("--skip-grype-db")
    if args.force:
        flags.append("--force")
    if args.dry_run:
        flags.append("--dry-run")
    return flags


def run_setup(
    argv: Sequence[str] | None = None,
    *,
    repo_root: Path | None = None,
    platform_name: str | None = None,
    version_info: tuple[int, ...] | None = None,
    runner=subprocess.run,
) -> int:
    """Execute the complete setup workflow using `subprocess.run(..., shell=False)`."""
    ver = sys.version_info if version_info is None else version_info
    if tuple(ver[:2]) < MIN_PYTHON:
        print(
            f"Error: Python >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]} is required "
            f"(detected {ver[0]}.{ver[1]}).",
            file=sys.stderr,
        )
        return 1

    args = build_arg_parser().parse_args(argv)
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    venv_dir = root / ".venv"
    venv_python = get_venv_python(venv_dir, platform_name=platform_name)
    lockfile = root / "requirements.lock.txt"

    if not lockfile.is_file():
        print(f"Error: Lockfile not found: {lockfile}", file=sys.stderr)
        return 1

    steps: list[tuple[str, list[str]]] = []
    if not venv_python.exists():
        steps.append(
            (
                "Creating virtual environment (.venv)",
                [sys.executable, "-m", "venv", str(venv_dir)],
            )
        )

    steps.append(
        (
            "Installing locked Python dependencies (requirements.lock.txt)",
            [str(venv_python), "-m", "pip", "install", "-r", str(lockfile)],
        )
    )
    steps.append(
        (
            "Installing project package in editable mode (--no-deps)",
            [str(venv_python), "-m", "pip", "install", "--no-deps", "-e", str(root)],
        )
    )
    bootstrap_flags = _collect_bootstrap_flags(args)
    steps.append(
        (
            "Running scanner binary bootstrap and offline vulnerability DB seeding",
            [str(venv_python), "-m", "oss_assess.bootstrap", *bootstrap_flags],
        )
    )

    for label, cmd in steps:
        print(f"[setup] {label}...")
        result = runner(
            cmd,
            shell=False,
            cwd=str(root),
            timeout=STEP_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode != 0:
            print(
                f"Error: Step failed ({label}) with exit code {result.returncode}.",
                file=sys.stderr,
            )
            return result.returncode or 1

    start_cmd = format_run_command(platform_name=platform_name)
    print("\nSetup complete!")
    print("Start the local web application with:")
    print(f"  {start_cmd}")
    print("Then open in your browser: http://127.0.0.1:8000")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run_setup(argv)


if __name__ == "__main__":
    raise SystemExit(main())
