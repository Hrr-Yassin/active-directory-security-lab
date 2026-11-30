"""Measure bounded concurrent SQLite access and mutation-task deduplication."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic

from adie.models import Snapshot, new_id
from adie.storage import Binding, Store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    snapshot = Snapshot.model_validate_json(args.snapshot.read_bytes())
    payload = snapshot.model_dump(mode="json")
    binding = Binding("capacity-fixture", "archive")
    with TemporaryDirectory(prefix="adie-sqlite-") as directory:
        store = Store(Path(directory))

        def writer(_index):
            for _ in range(30):
                identifier = new_id()
                with store.db(write=True) as conn:
                    store.put(conn, binding, "snapshot", identifier, payload | {"id": identifier}, tag=snapshot.profile)
            return 30

        def reader(_index):
            for _ in range(120):
                with store.db() as conn:
                    store.list(conn, binding, "snapshot", tag=snapshot.profile, limit=4)
            return 120

        def enqueue(_index):
            try:
                with store.db(write=True) as conn:
                    store.enqueue(conn, binding, snapshot.profile, "fictional", "apply", "same-sealed-plan")
            except sqlite3.IntegrityError:
                return 0
            return 1

        start = monotonic()
        with ThreadPoolExecutor(max_workers=4) as workers:
            pending = [workers.submit(task, index) for task in (writer, reader) for index in range(2)]
            counts = [item.result() for item in pending]
            enqueued = sum(workers.map(enqueue, range(8)))
        elapsed = monotonic() - start
        with store.db() as conn:
            observed = len(store.list(conn, binding, "snapshot", tag=snapshot.profile, limit=60))
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        output = {
            "mode": mode, "writers": 2, "readers": 2, "writes": sum(counts[:2]), "reads": sum(counts[2:]),
            "records_verified": observed, "duplicate_attempts": 8, "same_plan_tasks_enqueued": enqueued,
            "elapsed_seconds": round(elapsed, 3), "snapshot_bytes": len(snapshot.model_dump_json().encode()),
            "database_bytes": store.path.stat().st_size,
        }
        args.output.write_text(json.dumps(output, indent=2) + "\n")
        print(json.dumps(output))
        if observed != 60 or enqueued != 1:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
