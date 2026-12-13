"""Measure the pinned OpenRouter model using only ADIE's fixed fictional cases."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from statistics import median

from adie.cloud_reasoning import CASES, MODEL, assess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, choices=(1, 2, 3), default=1)
    args = parser.parse_args()
    results = []
    with args.output.open("x", encoding="utf-8") as artifact:
        for _ in range(args.repetitions):
            for case in CASES:
                result = assess(case)
                results.append(result)
                print(f"{case} {result['outcome']} {result['latency_ms']} ms", flush=True)
        predictions = [row for row in results if row["status_match"] is not None]
        metrics = {
            "model": MODEL, "at": datetime.now(timezone.utc).isoformat(), "attempted": len(results),
            "http_200": sum(row["http_status"] == 200 for row in results),
            "parseable_conclusions": len(predictions),
            "correct_status": sum(row["status_match"] for row in predictions),
            "correct_attribution": sum(row["attribution_match"] for row in predictions),
            "unsupported_conclusions": sum(not row["status_match"] or not row["attribution_match"] for row in predictions),
            "verified": sum(row["outcome"] == "VERIFIED" for row in results),
            "median_ms": median(row["latency_ms"] for row in results),
            "max_ms": max(row["latency_ms"] for row in results),
        }
        json.dump({"metrics": metrics, "results": results}, artifact, indent=2)
        artifact.write("\n")
    print(json.dumps(metrics))


if __name__ == "__main__":
    main()
