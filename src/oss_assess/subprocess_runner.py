"""Wrapper aman untuk menjalankan biner native via subprocess.run(shell=False)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from oss_assess.config import default_data_dir
from oss_assess.security import get_safe_default_path, redact_secrets

VERSION_NUMBER_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?)\b")


def extract_pure_version(raw_output: str) -> str | None:
    """Ekstrak angka versi murni dari output <scanner> --version."""
    combined = (raw_output or "").strip()
    if not combined:
        return None
    first_line = combined.splitlines()[0].strip()
    if not first_line:
        return None
    match = VERSION_NUMBER_RE.search(first_line)
    if match:
        return match.group(1)[:64]
    return first_line[:64]


@dataclass(frozen=True)
class CommandResult:
    """Hasil eksekusi subprocess yang terukur dan dibatasi ukuran outputnya."""

    args: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    truncated: bool = False
    not_found: bool = False
    error_message: str | None = None


def resolve_binary(binary_name: str, search_path: str | None = None) -> str | None:
    """Cari lokasi absolut biner lokal dengan prioritas data_dir/bin > venv > PATH."""
    if (
        not binary_name
        or binary_name.startswith("-")
        or "/" in binary_name
        or "\\" in binary_name
        or ":" in binary_name
        or (os.path.altsep and os.path.altsep in binary_name)
    ):
        return None
    effective_path = search_path
    if effective_path is None:
        env_data_dir = os.environ.get("OSS_ASSESS_DATA_DIR", "").strip()
        base_data_dir = Path(env_data_dir) if env_data_dir else default_data_dir()
        app_bin_dir = str(base_data_dir.expanduser().resolve() / "bin")
        venv_bin_dir = str(Path(sys.executable).parent)
        system_path = os.environ.get("PATH") or get_safe_default_path()
        effective_path = os.pathsep.join((app_bin_dir, venv_bin_dir, system_path))
    return shutil.which(binary_name, path=effective_path)


def _read_bounded_file(
    fh: tempfile._TemporaryFileWrapper[bytes], max_bytes: int
) -> tuple[str, bool]:
    fh.seek(0)
    data = fh.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    if truncated:
        data = data[:max_bytes]
    return data.decode("utf-8", errors="replace"), truncated


def _truncate_text(value: str | bytes | None, max_bytes: int) -> tuple[str, bool]:
    if value is None:
        return "", False
    raw = value if isinstance(value, bytes) else value.encode("utf-8", errors="replace")
    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
    return raw.decode("utf-8", errors="replace"), truncated


class SafeSubprocessRunner:
    """Menjalankan perintah native dengan shell=False, timeout, batas output, dan env bersih."""

    def __init__(self, *, max_output_bytes: int = 2 * 1024 * 1024) -> None:
        self.max_output_bytes = max_output_bytes

    def run(
        self,
        args: Sequence[str],
        *,
        env: Mapping[str, str],
        timeout: int,
        cwd: Path | None = None,
        extra_secrets: Sequence[str] = (),
    ) -> CommandResult:
        if not args:
            return CommandResult(
                args=(),
                returncode=None,
                stdout="",
                stderr="",
                duration_ms=0,
                error_message="Daftar argumen perintah kosong.",
            )

        arg_list = [str(item) for item in args]
        start = time.monotonic()

        with (
            tempfile.TemporaryFile() as out_fh,
            tempfile.TemporaryFile() as err_fh,
        ):
            try:
                completed = subprocess.run(
                    arg_list,
                    shell=False,
                    cwd=str(cwd) if cwd is not None else None,
                    env=dict(env),
                    stdin=subprocess.DEVNULL,
                    stdout=out_fh,
                    stderr=err_fh,
                    timeout=timeout,
                    check=False,
                )
            except FileNotFoundError:
                duration_ms = int((time.monotonic() - start) * 1000)
                return CommandResult(
                    args=tuple(arg_list),
                    returncode=None,
                    stdout="",
                    stderr="",
                    duration_ms=duration_ms,
                    not_found=True,
                    error_message=f"Biner tidak ditemukan: {arg_list[0]}",
                )
            except subprocess.TimeoutExpired as exc:
                duration_ms = int((time.monotonic() - start) * 1000)
                out_text, out_trunc = _read_bounded_file(out_fh, self.max_output_bytes)
                err_text, err_trunc = _read_bounded_file(err_fh, self.max_output_bytes)
                if not out_text and exc.stdout is not None:
                    out_text, out_trunc = _truncate_text(exc.stdout, self.max_output_bytes)
                if not err_text and exc.stderr is not None:
                    err_text, err_trunc = _truncate_text(exc.stderr, self.max_output_bytes)
                return CommandResult(
                    args=tuple(arg_list),
                    returncode=None,
                    stdout=redact_secrets(out_text, extra_secrets),
                    stderr=redact_secrets(err_text, extra_secrets),
                    duration_ms=duration_ms,
                    timed_out=True,
                    truncated=out_trunc or err_trunc,
                    error_message=f"Eksekusi melebihi batas timeout ({timeout} detik).",
                )
            except OSError as exc:
                duration_ms = int((time.monotonic() - start) * 1000)
                return CommandResult(
                    args=tuple(arg_list),
                    returncode=None,
                    stdout="",
                    stderr="",
                    duration_ms=duration_ms,
                    error_message=redact_secrets(
                        f"Gagal menjalankan perintah: {exc}", extra_secrets
                    ),
                )

            duration_ms = int((time.monotonic() - start) * 1000)
            out_text, out_trunc = _read_bounded_file(out_fh, self.max_output_bytes)
            err_text, err_trunc = _read_bounded_file(err_fh, self.max_output_bytes)

            # Dukungan bila subprocess.run di-mock dan mengembalikan stdout/stderr langsung
            if not out_text and completed.stdout is not None:
                out_text, out_trunc = _truncate_text(completed.stdout, self.max_output_bytes)
            if not err_text and completed.stderr is not None:
                err_text, err_trunc = _truncate_text(completed.stderr, self.max_output_bytes)

            return CommandResult(
                args=tuple(arg_list),
                returncode=completed.returncode,
                stdout=redact_secrets(out_text, extra_secrets),
                stderr=redact_secrets(err_text, extra_secrets),
                duration_ms=duration_ms,
                truncated=out_trunc or err_trunc,
            )

    def get_version(
        self,
        binary_path: str,
        *,
        env: Mapping[str, str],
        timeout: int = 10,
        version_args: Sequence[str] = ("--version",),
    ) -> str | None:
        """Ambil baris versi pertama dari biner scanner."""
        result = self.run([binary_path, *version_args], env=env, timeout=timeout)
        if result.timed_out or result.not_found or result.error_message:
            return None
        combined = (result.stdout or result.stderr).strip()
        return extract_pure_version(combined)
