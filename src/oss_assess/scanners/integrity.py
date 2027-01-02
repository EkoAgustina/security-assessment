"""Validate scanner-specific report shapes independently of finding extraction."""

from typing import Any


def incomplete(name: str, payload: Any) -> bool:
    """Inspect parsed reports. A bad sibling must invalidate coverage but preserve useful rows."""
    if name in {"zizmor", "actionlint"}:
        if payload is None and name == "actionlint":
            return False  # JSON null represents a nil slice with no issues.
        key = "ident" if name == "zizmor" else "message"
        return not isinstance(payload, list) or any(
            not isinstance(row, dict) or not row.get(key) for row in payload
        )
    if not isinstance(payload, dict) or payload.get("errors") or payload.get("Errors"):
        return True
    if name == "scorecard":
        checks = payload.get("checks")
        return (
            not checks
            or not isinstance(checks, list)
            or any(
                not isinstance(row, dict)
                or not row.get("name")
                or type(row.get("score")) is not int
                for row in checks
            )
        )
    if name == "trivy":
        rows = payload.get("Results")
        return not isinstance(rows, list) or any(
            not isinstance(row, dict)
            or not row.get("Target")
            or not isinstance(row.get("Misconfigurations", []), list)
            or any(
                not isinstance(item, dict) or not (item.get("AVDID") or item.get("ID"))
                for item in row.get("Misconfigurations", [])
            )
            for row in rows
        )
    if name == "malcontent":
        files = payload.get("Files", {} if not payload else None)
        return not isinstance(files, dict) or any(
            not isinstance(row, dict)
            or not isinstance(row.get("Behaviors", []), list)
            or any(
                not isinstance(b, dict) or not b.get("RiskLevel") for b in row.get("Behaviors", [])
            )
            for row in files.values()
        )
    if name == "malcontent-diff":
        diff = payload.get("Diff", {} if not payload else None)
        if not isinstance(diff, dict):
            return True
        for section in ("Added", "Modified"):
            group = diff.get(section, [])
            if group is None:
                continue
            if not isinstance(group, (list, dict)) or any(
                not isinstance(row, dict)
                for row in (group.values() if isinstance(group, dict) else group)
            ):
                return True
        return False
    if name == "guarddog":
        results = payload.get("results")
        return not isinstance(results, dict) or any(
            not isinstance(v, (str, list))
            or isinstance(v, list)
            and any(not isinstance(row, (str, dict)) for row in v)
            for v in results.values()
        )
    raise ValueError("Unexpected report contract")
