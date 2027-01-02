"""Run with PYTHONPATH=src python tests/remediation_benchmark.py (offline)."""

import json
import statistics
import tempfile
import time
import tracemalloc
from collections import Counter
from pathlib import Path

from oss_assess.remediation.planner import plan
from oss_assess.remediation.workspace import publish
from test_rem_planner import PATH, PIP, REQ, SHA, YAML, example


def trial(size, enabled):
    report, files, policy = example()
    critical = dict(report["findings"][0], scanner="gitleaks", severity="CRITICAL", metadata={})
    report["findings"].append(critical)
    report["findings"] *= size
    expected = {
        PATH: YAML.replace(b"@v2", b"@" + SHA.encode()),
        REQ: PIP.replace(b"2.19.0", b"2.19.2"),
    }
    files["padding.txt"] = b"demo\n" * (400 * size)
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "snapshot"
        tracemalloc.start()
        start = time.perf_counter()
        if enabled:
            publish(tree, files, 16 * 1024 * 1024)
            data, out = plan(report, files, policy)
        elapsed = time.perf_counter() - start
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        metrics = dict(
            seconds=elapsed,
            peak_python_bytes=peak,
            disk_bytes=sum(p.stat().st_size for p in tree.rglob("*") if p.is_file()),
        )
    if not enabled:
        return metrics
    edited = {p["path"]: out[p["id"]] for p in data["patches"]}
    actual = files | edited
    rows = data["rows"]
    proposed = sum(r["status"] == "PROPOSED" for r in rows)
    verified = sum(r["status"] == "VERIFIED" for r in rows)
    metrics.update(
        targets=len(rows),
        proposed=proposed,
        proposal_rate=proposed / len(rows),
        approved=0,
        verified=verified,
        verified_per_target=verified / len(rows),
        verified_per_approved=None,
        false_verified=sum(
            r["status"] == "VERIFIED" and actual.get(r["path"]) != expected.get(r["path"])
            for r in rows
        ),
        wrong_edits=sum(edited.get(k) != v for k, v in expected.items()),
        outside_scope=len(edited.keys() - expected.keys()),
        second_pass=len(plan(report, actual, policy)[1]),
        skip_reasons=dict(Counter(r["skip_reason_code"] for r in rows if "skip_reason_code" in r)),
    )
    return metrics


if __name__ == "__main__":
    for size in (1, 1000):
        for enabled in (False, True):
            runs = [trial(size, enabled) for _ in range(3)]
            result = runs[0].copy()
            for key in ("seconds", "peak_python_bytes", "disk_bytes"):
                result[key] = statistics.median(r[key] for r in runs)
            print(json.dumps(dict(size=size, enabled=enabled, **result), sort_keys=True))
