"""Occurrence-preserving projection. Never send arbitrary evidence to a reviewer."""

import re
from collections import Counter

from oss_assess.security import redact_secrets

from .workspace import Unsafe, require, safe_name

HIGH = {"CRITICAL", "HIGH"}
REASONS = {
    "NO_SAFE_FIXER": "Inspect the rule manually. No supported transformation.",
    "AMBIGUOUS_CONTEXT": "Check the syntax and execution context by hand.",
    "UNTRUSTED_SOURCE": "Verify origin and integrity before use.",
    "SNAPSHOT_UNAVAILABLE": "Start a fresh assessment with snapshot retention enabled.",
    "VENDOR_OR_GENERATED": "Verify upstream and update the source dependency or generator.",
    "TEST_OR_DOCUMENTATION": "Check whether the example or test is ever executed.",
    "SECRET_ROTATION_REQUIRED": "Revoke or rotate the credential and review history.",
    "MISSING_TRUSTED_METADATA": "Obtain current, independently verified offline metadata.",
    "LOCKFILE_CONFLICT": "Resolve dependency constraints and regenerate the lockfile manually.",
    "PATCH_CONFLICT": "Resolve conflicting changes together by hand.",
    "UNSAFE_PATH": "Check the file and directory layout outside this tool.",
    "LIMIT_EXCEEDED": "Review resource limits before retrying.",
    "USER_REJECTED": "Review the rejected proposal or address it manually.",
    "CANCELLED": "Start a new review when ready.",
    "VALIDATION_UNAVAILABLE": "Restore the required offline scanner or database and replan.",
    "SENSITIVE_CONTENT": "Inspect privately and remove secrets before requesting a new assessment.",
}


def sensitive(text):
    return redact_secrets(text) != text or bool(
        re.search(
            r"(?i)password|passwd|secret|(?:api|private|access)[_-]?key|token|authorization|bearer\s|://[^/\s]+@|-----BEGIN|AKIA[A-Z0-9]{16}|[A-Za-z0-9+/]{48,}|[\x00-\x08\x0b\x0c\x0e-\x1f\u202a-\u202e\u2066-\u2069]",
            text,
        )
    )


def safe_label(value):
    return (
        value
        if isinstance(value, str)
        and re.fullmatch(r"[\w./@+ -]{1,240}", value)
        and not sensitive(value)
        else "[withheld]"
    )


def skipped(row, code, eligibility="MANUAL_ONLY"):
    row.update(
        status="SKIPPED",
        eligibility=eligibility,
        skip_reason_code=code,
        reason=code.replace("_", " ").capitalize(),
        next_action=REASONS[code],
    )
    return row


def targets(report, default="NO_SAFE_FIXER"):
    rows = []
    for n, f in enumerate(report["findings"]):
        meta = f.get("metadata", {})
        ctx = meta.get("context", {})
        original = ctx.get("original_severity", f["severity"])
        effective = ctx.get("effective_severity", f["severity"])
        if not {original, effective, f["severity"]} & HIGH:
            continue
        name = f.get("file_path", "")
        try:
            safe_name(name)
        except Unsafe:
            name = "[withheld]"
        rule = meta.get("ident") or meta.get("vuln_id") or meta.get("rule_id") or f.get("category")
        row = dict(
            occurrence=n,
            scanner=safe_label(f["scanner"]),
            rule=safe_label(rule),
            line=f.get("line_number"),
            path=safe_label(name),
            original=original,
            effective=effective,
            raw=f["severity"],
            context=safe_label(ctx.get("file_role", "unknown")),
            suppressed=bool(f.get("notification_suppressed")),
        )
        code = default
        if f["scanner"] == "gitleaks":
            code = "SECRET_ROTATION_REQUIRED"
        elif default == "NO_SAFE_FIXER":
            if (
                re.search(r"(?i)(^|/)(vendor|third[-_]party|generated|node_modules)(/|$)", name)
                or "VENDOR" in str(ctx.get("file_role", "")).upper()
                or ctx.get("vendor_status") in {"VERIFIED", "MODIFIED"}
            ):
                code = "VENDOR_OR_GENERATED"
            elif re.search(r"(?i)(^|/)(tests?|examples?|docs?|fixtures?)(/|$)", name) or str(
                ctx.get("syntax_context", "")
            ).upper() in {"COMMENT", "DOCUMENTATION"}:
                code = "TEST_OR_DOCUMENTATION"
            elif f["scanner"] in {"guarddog", "malcontent", "malcontent-diff", "provenance"}:
                code = "UNTRUSTED_SOURCE"
        rows.append(skipped(row, code))
    return rows


def counts(rows):
    result = Counter(r["status"] for r in rows)
    require(set(result) <= {"SKIPPED", "FAILED", "VERIFIED", "PROPOSED"}, "INCOMPLETE")
    require(len({r["occurrence"] for r in rows}) == len(rows), "INCOMPLETE")
    return {"total": len(rows), **result}
