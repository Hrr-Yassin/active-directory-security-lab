"""Measure bounded access projections on a native capture and a scaled fixture."""
import argparse
from collections import Counter
from pathlib import Path
from statistics import median
from time import perf_counter

from adie.models import Relationship, Snapshot
from adie.planning import access_projections, canonical, digest


def workload(snapshot: Snapshot, size: int):
    entities = {item.id: item for item in snapshot.entities}
    finance = next(item for item in snapshot.entities if item.kind == "group" and item.name == "GG-Lab-Finance")
    membership = snapshot.sections["membership"].evidence.id
    member = next(entities[edge.source_id] for edge in snapshot.relationships
                  if edge.kind == "member_of" and edge.target_id == finance.id
                  and entities[edge.source_id].kind == "user"
                  and entities[edge.source_id].attributes.get("enabled") is True)
    resources = {item.id for item in snapshot.entities if item.kind == "resource" and item.evidence.visibility.usable}
    if not resources:
        raise ValueError("Expected an approved native snapshot with SMB resources")
    if size:
        original = snapshot.model_copy(deep=True, update={"mode": "fixture"})
        users = []
        for index in range(size):
            identifier = f"capacity:user:{index:06d}"
            users.append(identifier)
            original.entities.append(member.model_copy(update={
                "id": identifier, "name": identifier, "dn": f"CN={identifier},{snapshot.base_dn}",
                "sid": f"S-1-5-21-50001-50002-50003-{10000 + index}",
                "attributes": {"enabled": True},
            }))
            original.relationships.append(Relationship(
                source_id=identifier, target_id=finance.id, kind="member_of", evidence_id=membership,
            ))
        targets = set(users[::2])
        affected = set(users)
    else:
        original = snapshot
        targets = affected = {member.id}
    projected = original.model_copy(update={"relationships": [
        edge for edge in original.relationships
        if not (edge.kind == "member_of" and edge.source_id in targets and edge.target_id == finance.id)
    ]})
    return original, projected, affected, resources


def measure(snapshot, size, repetitions):
    before, after, affected, resources = workload(snapshot, size)
    times = []
    for _ in range(repetitions):
        start = perf_counter()
        rows, omitted = access_projections(before, after, affected, resources)
        times.append(round((perf_counter() - start) * 1000, 3))
    return {
        "observed_objects": len(before.entities), "observed_relationships": len(before.relationships),
        "synthetic_users": size, "evaluated_pairs": len(rows), "omitted_pairs": omitted,
        "decisions": dict(Counter(row["before"] + " → " + row["after"] for row in rows)),
        "output_digest": digest(rows), "median_ms": median(times), "runs_ms": times,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--synthetic-users", type=int, choices=(1000, 5000, 10000, 25000), default=10000)
    parser.add_argument("--repetitions", type=int, choices=(1, 3, 5), default=3)
    args = parser.parse_args()
    snapshot = Snapshot.model_validate_json(args.snapshot.read_bytes())
    result = {"native": measure(snapshot, 0, args.repetitions),
              "scaled": measure(snapshot, args.synthetic_users, args.repetitions)}
    with args.output.open("x", encoding="utf-8") as output:
        output.write(canonical(result) + "\n")
    print(canonical(result))


if __name__ == "__main__":
    main()
