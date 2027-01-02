"""Local, append-only review decisions scoped to a single assessment snapshot."""

import re
from datetime import UTC, datetime, timedelta

from oss_assess.contextual import MODEL, evaluate
from oss_assess.models import NormalizedFinding
from oss_assess.security import redact_secrets

ACTIONS = {"CONFIRMED", "FALSE_POSITIVE", "ACCEPTED_RISK", "SUPPRESS", "REOPEN", "REVOKE"}


def make_event(action, reviewer, reason, days):
    if (
        action not in ACTIONS
        or not 1 <= days <= 365
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,24}", reviewer)
    ):
        raise ValueError("Invalid local reviewer, action or duration.")
    if (
        reason
        not in {
            "manual_inspection",
            "documented_behavior",
            "duplicate",
            "approved_exception",
            "changed_evidence",
            "correction",
        }
        or redact_secrets(reviewer) != reviewer
    ):
        raise ValueError("Invalid review reason or alias.")
    now = datetime.now(UTC)
    return (action, reviewer, reason, now.isoformat(), (now + timedelta(days=days)).isoformat())


def applied_view(data, baseline, events, now=None):
    data["contextual"] = baseline
    data["review_events"] = events
    if not events or baseline["model_version"] != MODEL:
        return
    accepted = {}
    latest = {}
    muted = {}
    for event in events:
        fp = event["fingerprint"]
        if event["action"] == "ACCEPTED_RISK":
            accepted[fp] = event
            continue
        if event["action"] == "SUPPRESS":
            muted[fp] = event
            continue
        if event["action"] in {"REOPEN", "REVOKE"}:
            muted.pop(fp, None)
        accepted.pop(fp, None)
        latest[fp] = event
    now = now or datetime.now(UTC)
    reviews = {
        fp: r["action"]
        for fp, r in latest.items()
        if datetime.fromisoformat(r["expires_utc"]) > now
        and r["action"] not in {"REOPEN", "REVOKE"}
    }

    fs = [NormalizedFinding.model_validate(f) for f in data["findings"]]
    data["contextual"] = evaluate(
        fs,
        baseline["coverage"],
        baseline["usage_profile"],
        reviews=reviews,
        ruleset=baseline["ruleset_version"],
    )
    for f, row in zip(fs, data["findings"], strict=True):
        ctx = f.metadata["context"]
        row["metadata"]["context"] = ctx
        exception = accepted.get(ctx["fingerprint"])
        row["risk_accepted"] = bool(
            exception and datetime.fromisoformat(exception["expires_utc"]) > now
        )
        if row["risk_accepted"]:
            ctx["reason_codes"].append("ACCEPTED_RISK")
        mute = muted.get(ctx["fingerprint"])
        row["notification_suppressed"] = bool(
            mute and datetime.fromisoformat(mute["expires_utc"]) > now
        )
