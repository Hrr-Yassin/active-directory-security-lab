"""Measure the pinned OpenRouter model using only ADIE's fixed fictional cases."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from statistics import median

from adie.cloud_policy import generate_policy_table
from adie.cloud_reasoning import CASES, MODEL, assess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--policy-table", action="store_true")
    args = parser.parse_args()
    results = []
    with args.output.open("x", encoding="utf-8") as artifact:
        for _ in range(args.repetitions):
            for case in ([None] if args.policy_table else CASES):
                result = generate_policy_table() if case is None else assess(case)
                results.append(result)
                print(f"{case or 'policy table'} {result['outcome']} {result['latency_ms']} ms", flush=True)
        metrics = {
            "model": MODEL, "at": datetime.now(timezone.utc).isoformat(), "attempted": len(results),
            "http_200": sum(row["http_status"] == 200 for row in results),
            "verified": sum(row["outcome"] == "VERIFIED" for row in results),
            "median_ms": median(row["latency_ms"] for row in results),
            "max_ms": max(row["latency_ms"] for row in results),
        }
        if args.policy_table:
            validations = [row["validation"] for row in results if row["validation"]]
            metrics.update(parsed_tables=len(validations),
                           expected_rows=sum(row["patterns"] for row in validations),
                           unique_rows=sum(row["unique_patterns"] for row in validations),
                           correct_status=sum(row["correct_status"] for row in validations),
                           correct_attribution=sum(row["correct_attribution"] for row in validations))
        else:
            predictions = [row for row in results if row["status_match"] is not None]
            metrics.update(parseable_conclusions=len(predictions),
                           correct_status=sum(row["status_match"] for row in predictions),
                           correct_attribution=sum(row["attribution_match"] for row in predictions),
                           unsupported_conclusions=sum(not row["status_match"] or not row["attribution_match"]
                                                       for row in predictions))
        json.dump({"metrics": metrics, "results": results}, artifact, indent=2)
        artifact.write("\n")
    print(json.dumps(metrics))


if __name__ == "__main__":
    main()
