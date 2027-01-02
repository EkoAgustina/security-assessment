"""Local revision-bound review. Recompute patches from sealed inputs, never from HTTP."""

from .findings import counts, skipped, targets
from .planner import REVISION, difference, plan, trust
from .workspace import digest, require


def check_binding(item, report):
    manifest = item["manifest"]
    obs = report["repo_profile"].get("observations", {})
    require(
        report["id"] == item["id"]
        and report["display_url"] == manifest["repo"]
        and obs.get("snapshot") == "READY"
        and obs.get("history", {}).get("head") == manifest["head"],
        "STALE",
    )


def public(item, report):
    data = item["payload"].copy()
    missing = item["state"] in {"UNAVAILABLE", "CAPTURING"}
    if not data:
        rows = targets(report, "SNAPSHOT_UNAVAILABLE") if missing else []
        data = dict(rows=rows, patches=[], counts=counts(rows))
    # Do not publish the inventory, trust paths or owner.
    return dict(
        **data,
        validation_available=True,
        state=item["state"],
        version=item["version"],
        events=item["events"],
        head=item["manifest"].get("head"),
        usage=item["manifest"].get("profile", {}).get("usage"),
        assessment=report["id"],
        repo=report["display_url"],
        baseline_score=report["risk_score"],
    )


def build(vault, item, report):
    check_binding(item, report)
    policy, key = trust(vault.settings)
    files = vault.original(item)
    result, outputs = plan(report, files, policy)
    result.update(catalog=key, registry=REVISION)
    return result, outputs, files


def current(vault, item, report):
    result, outputs, files = build(vault, item, report)
    previous = item["payload"]
    require(
        previous
        and result["catalog"] == previous["catalog"]
        and result["registry"] == previous["registry"]
        and result["patches"] == [dict(p, review="PENDING_REVIEW") for p in previous["patches"]],
        "STALE",
    )
    return outputs, files


def patch_for(item, pid):
    for patch in item["payload"].get("patches", []):
        if patch["id"] == pid:
            return patch
    require(False, "NOT_FOUND")


def preview(vault, item, report, pid):
    outputs, files = current(vault, item, report)
    patch = patch_for(item, pid)
    diff = difference(patch["path"], files[patch["path"]], outputs[pid])
    require(digest(diff.encode()) == patch["diff_hash"], "STALE")
    return {"diff": diff, "version": item["version"], "receipt": patch["diff_hash"]}


def candidate(vault, item, report):
    outputs, files = current(vault, item, report)
    edited = files.copy()
    diffs = []
    for p in item["payload"]["patches"]:
        if p["review"] == "APPROVED":
            path = p["path"]
            edited[path] = outputs[p["id"]]
            diffs.append(difference(path, files[path], edited[path]))
    require(diffs, "NO_APPROVED_PATCH")
    return files, edited, "".join(diffs)


def review(vault, item, report, action, pid, receipt):
    require(item["state"] in {"READY", "REVIEW", "VALIDATED", "FAILED", "CANCELLED"}, "STALE")
    if action == "plan":
        item["payload"] = build(vault, item, report)[0]
        vault.save(item, "REVIEW", "planned")
        return
    require(action in {"approve", "reject", "undo"}, "NOT_FOUND")
    patch = patch_for(item, pid)
    require(receipt and preview(vault, item, report, pid)["receipt"] == receipt, "STALE")
    patch["review"] = {"approve": "APPROVED", "reject": "REJECTED", "undo": "PENDING_REVIEW"}[
        action
    ]
    data = item["payload"]
    data.pop("validation", None)
    data["publication"] = "NOT_EXPORTED"
    for row in data["rows"]:
        if "patch" in row:
            if patch_for(item, row["patch"])["review"] == "REJECTED":
                skipped(row, "USER_REJECTED", "AUTO_FIXABLE")
            else:
                for key in ("skip_reason_code", "reason", "next_action", "error"):
                    row.pop(key, None)
                row.update(status="PROPOSED", eligibility="AUTO_FIXABLE")
    data["counts"] = counts(data["rows"])
    vault.save(item, "REVIEW", action + " " + pid[:12])
