"""Core security controls for the local web application and native scanner execution."""

from __future__ import annotations

import hmac
import os
import re
import secrets
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

from oss_assess.models import ParsedRepo


def get_safe_default_path() -> str:
    """Return a minimal safe default PATH for the current operating system."""
    if sys.platform == "win32":
        raw_root = os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT") or ""
        system_root = raw_root.strip() or r"C:\Windows"
        system32 = system_root.rstrip("\\/") + r"\System32"
        return os.pathsep.join((system32, system_root))
    if sys.platform == "darwin":
        return "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    return "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


SAFE_DEFAULT_PATH = get_safe_default_path()
ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost"})
GITHUB_PATH_RE = re.compile(
    r"^/([A-Za-z0-9](?:[A-Za-z0-9._-]{0,38}))/([A-Za-z0-9._-]{1,100})(?:\.git)?/?$"
)
SAFE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
TOKEN_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)

CSP_HEADER_VALUE = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


class SecurityError(ValueError):
    """Raised when a security validation check fails."""


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_github_url(
    raw_url: str,
    raw_ref: str | None = None,
    raw_base_ref: str | None = None,
) -> ParsedRepo:
    """Strictly validate GitHub repository URL and optional ref/base_ref."""
    if not isinstance(raw_url, str):
        raise SecurityError("Repository URL must be text.")
    if _has_control_chars(raw_url):
        raise SecurityError("Repository URL contains invalid control characters.")

    url = raw_url.strip()
    if not url:
        raise SecurityError("Repository URL cannot be empty.")
    if len(url) > 512:
        raise SecurityError("Repository URL is too long.")
    if _has_control_chars(url) or any(ch.isspace() for ch in url):
        raise SecurityError("Repository URL contains whitespace or invalid control characters.")
    if url.startswith("-"):
        raise SecurityError("Repository URL must not start with '-'.")
    if "\\" in url:
        raise SecurityError("Repository URL must not contain backslashes.")

    parts = urlsplit(url)
    if parts.scheme != "https":
        raise SecurityError("Only HTTPS protocol is allowed (https://github.com/owner/repo).")
    if parts.username or parts.password or "@" in parts.netloc:
        raise SecurityError("URL must not contain credentials or userinfo.")
    if parts.port is not None:
        raise SecurityError("Custom ports are not allowed in GitHub URLs.")
    if parts.query or parts.fragment:
        raise SecurityError("Query strings and fragments are not allowed in GitHub URLs.")

    hostname = (parts.hostname or "").lower()
    if hostname != "github.com":
        raise SecurityError("Only the github.com domain is allowed.")

    match = GITHUB_PATH_RE.fullmatch(parts.path)
    if not match:
        raise SecurityError("URL format must be https://github.com/<owner>/<repo>.")

    owner, repo = match.group(1), match.group(2)
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not repo or repo in {".", ".."} or repo.startswith("-") or repo.endswith("."):
        raise SecurityError("Invalid repository name.")
    if owner in {".", ".."} or owner.startswith("-") or owner.endswith("."):
        raise SecurityError("Invalid repository owner name.")

    ref = validate_git_ref(raw_ref)
    base_ref = validate_git_ref(raw_base_ref)
    display_url = f"https://github.com/{owner}/{repo}"
    clone_url = f"{display_url}.git"
    return ParsedRepo(
        owner=owner,
        repo=repo,
        clone_url=clone_url,
        display_url=display_url,
        ref=ref,
        base_ref=base_ref,
    )


def validate_git_ref(raw_ref: str | None) -> str | None:
    """Validate optional ref/tag/branch against a strict character allowlist."""
    if raw_ref is None:
        return None
    if _has_control_chars(raw_ref):
        raise SecurityError("Ref/tag contains invalid control characters.")
    ref = raw_ref.strip()
    if not ref:
        return None
    if _has_control_chars(ref) or any(ch.isspace() for ch in ref):
        raise SecurityError("Ref/tag contains whitespace or invalid control characters.")
    if ref.startswith("-") or ref.startswith("/") or ref.endswith("/") or ref.endswith("."):
        raise SecurityError("Invalid ref/tag format.")
    if ".." in ref or "//" in ref or "@{" in ref or ref.endswith(".lock"):
        raise SecurityError("Ref/tag contains disallowed patterns.")
    if not SAFE_REF_RE.fullmatch(ref):
        raise SecurityError(
            "Ref/tag may only contain letters, digits, '.', '_', '-', and '/'."
        )
    return ref


def ensure_within_base(target: Path, base_dir: Path, *, allow_equal: bool = False) -> Path:
    """Ensure target path remains within base_dir after resolve()."""
    resolved_base = base_dir.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise SecurityError(f"Path is outside the allowed directory boundary: {resolved_target}")
    if not allow_equal and resolved_target == resolved_base:
        raise SecurityError("Target path must not equal the base directory.")
    return resolved_target


def sanitize_env(
    *,
    cache_dir: Path,
    base_env: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
    include_github_token: bool = False,
    github_token: str | None = None,
    osv_db_dir: Path | None = None,
    is_git_command: bool = False,
) -> dict[str, str]:
    """Build a minimal allowlisted environment stripped of host credentials."""
    source = os.environ if base_env is None else base_env
    resolved_cache = str(cache_dir.resolve())
    path_value = source.get("PATH") or get_safe_default_path()

    clean_env: dict[str, str] = {
        "PATH": path_value,
        "HOME": resolved_cache,
        "TMPDIR": resolved_cache,
        "XDG_CACHE_HOME": resolved_cache,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }

    if sys.platform == "win32":
        source_upper = {key.upper(): value for key, value in source.items()}
        for win_key in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR"):
            win_val = source_upper.get(win_key)
            if win_val:
                clean_env[win_key] = win_val
        for profile_key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"):
            clean_env[profile_key] = resolved_cache

    if is_git_command:
        clean_env["GIT_TERMINAL_PROMPT"] = "0"
        clean_env["GIT_CONFIG_GLOBAL"] = os.devnull
        clean_env["GIT_ALLOW_PROTOCOL"] = "https"
        clean_env["GIT_CONFIG_COUNT"] = "2"
        clean_env["GIT_CONFIG_KEY_0"] = "http.followRedirects"
        clean_env["GIT_CONFIG_VALUE_0"] = "false"
        clean_env["GIT_CONFIG_KEY_1"] = "credential.helper"
        clean_env["GIT_CONFIG_VALUE_1"] = ""
        clean_env["GIT_CONFIG_NOSYSTEM"] = "1"
        clean_env["GIT_ATTR_NOSYSTEM"] = "1"
        clean_env["GIT_OPTIONAL_LOCKS"] = "0"

    if osv_db_dir is not None:
        clean_env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(osv_db_dir.resolve())

    if include_github_token:
        token = (github_token or "").strip()
        if token:
            clean_env["GITHUB_TOKEN"] = token

    if extra:
        for key, value in extra.items():
            # Never allow covert credential injection through extra env vars
            upper_key = key.upper()
            if "TOKEN" in upper_key or "SECRET" in upper_key or "PASSWORD" in upper_key:
                continue
            if "API_KEY" in upper_key or "CREDENTIAL" in upper_key:
                continue
            clean_env[key] = value

    return clean_env


def redact_secrets(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Redact secret values and GitHub token patterns before storing or rendering."""
    redacted = text
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            redacted = redacted.replace(secret, "[REDACTED]")
    for pattern in TOKEN_PATTERNS:
        redacted = pattern.sub("[REDACTED_TOKEN]", redacted)
    return redacted


def parse_local_host_header(host_header: str | None) -> tuple[str, int] | None:
    """Parse and strictly validate Host header (127.0.0.1/localhost + valid port only)."""
    if not host_header:
        return None
    if _has_control_chars(host_header):
        return None
    raw = host_header.strip().lower()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    if "/" in raw or "@" in raw or "\\" in raw or "?" in raw or "#" in raw:
        return None
    if raw.startswith("[") or "]" in raw:
        return None

    if ":" in raw:
        parts = raw.split(":")
        if len(parts) != 2:
            return None
        hostname, port_str = parts
        if not port_str or not (port_str.isascii() and port_str.isdigit()):
            return None
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
    else:
        hostname = raw
        port = 80

    if hostname not in ALLOWED_LOCAL_HOSTS:
        return None
    return hostname, port


def is_allowed_host_header(host_header: str | None) -> bool:
    """Ensure Host header points strictly to 127.0.0.1 or localhost with a valid port."""
    return parse_local_host_header(host_header) is not None


def is_allowed_origin_header(
    origin_header: str | None,
    host_header: str | None,
    *,
    allow_path: bool = False,
) -> bool:
    """Strictly match Origin/Referer (http scheme + hostname + port == Host)."""
    if origin_header is None:
        return True
    if _has_control_chars(origin_header):
        return False
    raw = origin_header.strip()
    if not raw or raw.lower() == "null" or any(ch.isspace() for ch in raw):
        return False

    expected = parse_local_host_header(host_header)
    if expected is None:
        return False
    expected_host, expected_port = expected

    parts = urlsplit(raw)
    if parts.scheme != "http":
        return False
    if parts.username or parts.password or "@" in parts.netloc:
        return False
    if not allow_path and (parts.path or parts.query or parts.fragment):
        return False

    hostname = (parts.hostname or "").lower()
    if hostname not in ALLOWED_LOCAL_HOSTS:
        return False
    try:
        origin_port = 80 if parts.port is None else parts.port
    except ValueError:
        return False

    return hostname == expected_host and origin_port == expected_port


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def verify_csrf_token(cookie_token: str | None, submitted_token: str | None) -> bool:
    if not cookie_token or not submitted_token:
        return False
    return hmac.compare_digest(cookie_token, submitted_token)


def security_headers() -> dict[str, str]:
    """Standard HTTP security headers applied to all responses."""
    return {
        "Content-Security-Policy": CSP_HEADER_VALUE,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        # Use same-origin (not no-referrer) so browsers do not send Origin: null
        # on local POST forms while still preventing external referrer leakage.
        "Referrer-Policy": "same-origin",
        "Cache-Control": "no-store",
    }
