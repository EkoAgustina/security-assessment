"""Offline replay and policy experiments, separate from the active gate."""

import argparse
import json
from collections import Counter, defaultdict
from dataclasses import asdict
from math import sqrt
from pathlib import Path

from oss_assess.contextual import DEFAULT_WEIGHTS, MODEL, Weights, aggregate, enrich, evaluate
from oss_assess.models import Evidence, NormalizedFinding, ScannerRunResult
from oss_assess.policy import evaluate_policy
from oss_assess.scanners.gitleaks import parse_gitleaks_json
from oss_assess.scanners.opengrep import parse_opengrep_json
from oss_assess.scoring import calculate_risk_summary


def replay(record, *, weights=DEFAULT_WEIGHTS, volume_decay=0.35, likelihood_scale=None):
    groups = defaultdict(list)
    fs = [NormalizedFinding.model_validate(x) for x in record.get("findings", [])]
    for f in fs:
        groups[f.scanner].append(f)
    runs = [
        ScannerRunResult.model_validate({**r, "findings": groups.pop(r["scanner_name"], [])})
        for r in record["scanner_runs"]
    ]
    if groups:
        raise ValueError("Findings with no scanner run")
    legacy = calculate_risk_summary(
        runs, volume_decay=volume_decay, likelihood_scale=likelihood_scale
    )
    obs = record.get("repo_profile", {}).get("observations", {})
    baseline = obs.get("assessment", {})
    gaps = baseline.get("coverage", {"gaps": ["historical_scope_unknown"]})
    ctx = evaluate(
        fs,
        gaps,
        baseline.get("usage_profile", "unspecified"),
        ruleset=baseline.get("ruleset_version", ""),
        weights=weights,
    )
    rows = [(f, Evidence.model_validate(f.metadata["context"])) for f in fs]
    return {
        "weights": asdict(weights),
        "legacy": legacy.trace,
        "policy": evaluate_policy(record, profile_name="standard").verdict,
        "policy_profile": "standard",
        "provenance": {
            "input_model": baseline.get("model_version", "legacy_v1"),
            "output_model": MODEL,
            "stored_reviews_applied": False,
            "config_version": ctx["config_version"],
        },
        "shadow_policy": ctx["shadow_policy"],
        "legacy_domains": {r["domain"]: r["domain_risk_pct"] for r in legacy.score_breakdown},
        "matching_original": legacy.risk_score == record.get("risk_score"),
        "context_noisy_or": aggregate(rows, legacy=True),
        "raw_top_k": aggregate(rows, context=False, weights=weights),
        "path_top_k": aggregate(rows, context=False, path_only=True, weights=weights),
        "context_top_k": ctx["index"],
        "max_context": max((e.points for f, e in rows), default=0),
        "decision": ctx["decision"],
        "groups": ctx["clusters"],
        "occurrences": len(rows),
        "review_groups": len(ctx["pending"]),
        "coverage_gaps": gaps["gaps"],
    }


def rate(n, d):
    if not d:
        return {"numerator": n, "denominator": d, "rate": None}
    p = n / d
    z = 1.96
    c = (p + z * z / (2 * d)) / (1 + z * z / d)
    h = z * sqrt(p * (1 - p) / d + z * z / (4 * d * d)) / (1 + z * z / d)
    return {
        "numerator": n,
        "denominator": d,
        "rate": round(p, 5),
        "wilson95": [round(max(0, c - h), 5), round(min(1, c + h), 5)],
    }


def probability_diagnostics(pairs):
    """Optional externally supplied probabilities and observed binary outcomes only."""
    if not pairs:
        return None
    buckets = defaultdict(list)
    for prediction, observed in pairs:
        if (
            type(prediction) not in (int, float)
            or not 0 <= prediction <= 1
            or not isinstance(observed, bool)
        ):
            raise ValueError("Expected a finite probability and a boolean outcome")
        buckets[min(9, int(10 * prediction))].append((prediction, observed))
    return {
        "n": len(pairs),
        "brier": sum((p - y) ** 2 for p, y in pairs) / len(pairs),
        "reliability": [
            {
                "bin": b,
                "mean_prediction": sum(p for p, _ in values) / len(values),
                "observed": rate(sum(y for _, y in values), len(values)),
            }
            for b, values in sorted(buckets.items())
        ],
    }


def benchmark(manifest, *, weights=DEFAULT_WEIGHTS):
    families = {}
    outcomes = []
    buckets = defaultdict(Counter)
    rules = defaultdict(Counter)
    ids = set()
    excluded = 0
    predictions = defaultdict(list)
    for case in manifest["cases"]:
        split = case["split"]
        if split not in {"development", "holdout", "calibration"}:
            raise ValueError("Unknown dataset split")
        if case["id"] in ids or families.setdefault(case["family"], split) != split:
            raise ValueError("Duplicate ID or project family leakage")
        ids.add(case["id"])
        adapter = case.get("adapter", "normalized")
        if adapter == "normalized":
            fs = [NormalizedFinding.model_validate(v) for v in case["input"]]
        else:
            fs = {"opengrep": parse_opengrep_json, "gitleaks": parse_gitleaks_json}[adapter](
                json.dumps(case["input"])
            )
        if case.get("review") != "labelled":
            excluded += 1
            continue
        if "outcome_probability" in case:
            if (
                not manifest.get("outcome_definition")
                or not manifest.get("horizon")
                or not manifest.get("prediction_source")
            ):
                raise ValueError(
                    "Probability diagnostics require a defined outcome, horizon and source"
                )
            predictions[split].append((case["outcome_probability"], case["observed_outcome"]))
        label = case["expected_decision"]
        expected = case["expected_alert"]
        if not isinstance(expected, bool) or not isinstance(case["unsafe"], bool):
            raise ValueError("Boolean ground truth required")
        ctx = evaluate(fs, {"gaps": case["gaps"]}, case["usage"], weights=weights)
        decision = ctx["decision"]
        counts = Counter()
        counts["n"] += 1
        counts["actual:" + label + " -> " + decision] += 1
        counts["tp" if fs and expected else "fp" if fs else "fn" if expected else "tn"] += 1
        counts["dangerous"] += int(case["unsafe"])
        counts["approved"] += int(decision == "ELIGIBLE_FOR_NEXT_STEP")
        counts["miss"] += int(case["unsafe"] and decision == "ELIGIBLE_FOR_NEXT_STEP")
        counts["rejected"] += int(not case["unsafe"] and decision == "BLOCK")
        counts["review"] += int(decision == "REVIEW_REQUIRED")
        counts["gaps"] += int(decision == "INSUFFICIENT_EVIDENCE")
        counts["groups"] += ctx["clusters"]
        counts["review_groups"] += len(ctx["pending"])
        counts["alerts"] += len(fs)
        counts["saturated"] += int(ctx["index"]["score"] >= 95)
        counts["capped"] += int(ctx["index"]["limited"])
        counts["decision_match"] += int(label == decision)
        buckets[(split, adapter)].update(counts)
        for dim in ("project_type", "size", "category", "usage"):
            if case.get(dim):
                buckets[(split, adapter + "/" + dim + "/" + case[dim])].update(counts)
        if split == "development" and len(fs) == 1:
            f = fs[0]
            key = (
                f.scanner,
                case["version"],
                f.metadata.get("rule_id", "unknown"),
                f.metadata.get("ecosystem", "unknown"),
                enrich(f).file_role,
            )
            rules["/".join(key)]["labels"] += 1
            rules["/".join(key)]["positive"] += int(expected)
        outcomes.append(
            dict(
                id=case["id"],
                expected=label,
                decision=decision,
                score=ctx["index"]["score"],
                matched=label == decision,
            )
        )
    metrics = {}
    for (split, adapter), c in sorted(buckets.items()):
        tp, fp, fn, tn = (c[k] for k in ("tp", "fp", "fn", "tn"))
        metrics[split + "/" + adapter] = {
            "counts": dict(c),
            "decision_agreement": rate(c["decision_match"], c["n"]),
            "cap_rate": rate(c["capped"], c["n"]),
            "review_groups_per_case": c["review_groups"] / c["n"],
            "input_precision": rate(tp, tp + fp),
            "input_recall": rate(tp, tp + fn),
            "input_f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
            "input_fpr": rate(fp, tn + fp),
            "input_fnr": rate(fn, tp + fn),
            "unsafe_passed": rate(c["miss"], c["dangerous"]),
            "unsafe_among_approved": rate(c["miss"], c["approved"]),
            "rejected_safe": rate(c["rejected"], c["n"] - c["dangerous"]),
            "review": rate(c["review"], c["n"]),
            "insufficient": rate(c["gaps"], c["n"]),
            "saturation": rate(c["saturated"], c["n"]),
            "duplicates": rate(c["alerts"] - c["groups"], c["alerts"]),
        }
    by_id = {row["id"]: row for row in outcomes}
    pairs = [
        (by_id[row["unchanged_from"]], by_id[row["id"]])
        for row in manifest["cases"]
        if row.get("unchanged_from") in by_id and row["id"] in by_id
    ]
    return {
        "stability": rate(
            sum(a["decision"] == b["decision"] and a["score"] == b["score"] for a, b in pairs),
            len(pairs),
        ),
        "dataset": manifest["version"],
        "seed": manifest.get("seed"),
        "weights": asdict(weights),
        "unlabelled_cases": excluded,
        "source": manifest.get("source", "synthetic"),
        "probability_diagnostics": {
            k: probability_diagnostics(pairs) for k, pairs in sorted(predictions.items())
        }
        or None,
        "outcome_definition": manifest.get("outcome_definition"),
        "horizon": manifest.get("horizon"),
        "prediction_source": manifest.get("prediction_source"),
        "rule_policy": "Development evidence only. Default weights remain active.",
        "model": MODEL,
        "metrics": metrics,
        "rule_evidence": {k: rate(v["positive"], v["labels"]) for k, v in sorted(rules.items())},
        "outcomes": outcomes,
        "calibrated": False,
        "limits": "Supplied samples only. No live accuracy or promotion claim.",
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("input", type=Path)
    cli.add_argument("--json", action="store_true")
    cli.add_argument("--test-weight", type=float, default=DEFAULT_WEIGHTS.test)
    cli.add_argument("--vendor-weight", type=float, default=DEFAULT_WEIGHTS.vendor)
    cli.add_argument("--comment-weight", type=float, default=DEFAULT_WEIGHTS.comment)
    args = cli.parse_args()
    weights = Weights(test=args.test_weight, vendor=args.vendor_weight, comment=args.comment_weight)
    data = json.loads(args.input.read_text(encoding="utf-8"))
    out = benchmark(data, weights=weights) if "cases" in data else replay(data, weights=weights)
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    elif "outcomes" in out:
        for r in out["outcomes"]:
            print(r["id"], r["decision"], r["score"], "OK" if r["matched"] else "DIFF")
        for group, metrics in out["metrics"].items():
            if group.count("/") != 1:
                continue
            print(group, "cases", metrics["counts"]["n"])
            for key in (
                "input_precision",
                "input_recall",
                "unsafe_passed",
                "review",
                "insufficient",
            ):
                stat = metrics[key]
                print(
                    " ",
                    key,
                    f"{stat['numerator']}/{stat['denominator']}" if stat["denominator"] else "N/A",
                )
        print(out["limits"])
    else:
        print("Legacy", out["legacy"]["after_cap"], out["policy"])
        print("Experimental", out["context_top_k"]["score"], out["decision"])
        print("Gaps", out["coverage_gaps"])


if __name__ == "__main__":
    main()
