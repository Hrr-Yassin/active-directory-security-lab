"""Measure bounded scheduled native discovery using an isolated ADIE database."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import resource
from time import monotonic, process_time, sleep

from adie.service import run_task, schedule
from adie.settings import load_settings
from adie.storage import Binding, Store


def size(root):
    return sum(path.stat().st_size for path in root.glob("adie.sqlite3*") if path.is_file())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--cycles", type=int, default=4, choices=range(2, 61))
    parser.add_argument("--interval", type=int, default=60)
    args = parser.parse_args()
    os.umask(0o077)
    settings = load_settings()
    options = [(project, profile) for project in settings.projects for profile in project.profiles]
    project, profile = max(options, key=lambda pair: len(pair[1].sections))
    scoped = settings.model_copy(update={
        "projects": [project.model_copy(update={
            "profiles": [profile.model_copy(update={"interval_seconds": max(60, args.interval), "execution": None,
                                                    "windows_execution": None})],
        })],
    })
    args.runtime.mkdir(mode=0o700)
    store = Store(args.runtime)
    binding = Binding(project.organization, project.project)
    started, cpu, initial_size = monotonic(), process_time(), size(args.runtime)
    records = []
    output = args.runtime / "measurement.json"
    while len(records) < args.cycles:
        schedule(store, scoped)
        task = store.claim()
        if task is None:
            sleep(1)
            continue
        cycle = monotonic()
        print(f"Starting scheduled discovery {len(records) + 1}/{args.cycles}", flush=True)
        run_task(store, scoped, task)
        with store.db() as conn:
            result = store.task(conn, binding, task["id"])
            backlog = sum(item["status"] in {"RUNNING", "QUEUED"} for item in store.tasks(conn, binding))
        records.append({"status": result["status"], "duration_seconds": round(monotonic() - cycle, 3), "backlog": backlog})
        elapsed = monotonic() - started
        summary = {
            "scheduled_cycles": args.cycles, "cycles_finished": len(records), "cycles": records,
            "result_counts": dict(Counter(item["status"] for item in records)),
            "elapsed_seconds": round(elapsed, 3), "worker_cpu_seconds": round(process_time() - cpu, 3),
            "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "database_initial_bytes": initial_size, "database_final_bytes": size(args.runtime),
        }
        temporary = output.with_suffix(".tmp")
        temporary.write_text(json.dumps(summary, indent=2) + "\n")
        temporary.replace(output)
        print(records[-1], flush=True)


if __name__ == "__main__":
    main()
