"""Check read-only object reconciliation against the existing disposable AD fixture."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path

from adie.models import DesiredState, ObjectIntent, ObjectRef, Snapshot
from adie.planning import compile_plan, simulate
from adie.service import configuration_digest, run_task
from adie.storage import Binding
from tools.ldap_execution_acceptance import call, prepare, wait
from tools.ldap_interruption_acceptance import login_clients


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--enrollment", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    app, cfg, passwords, _, _, profile, enrolled, *_ = prepare(
        args.enrollment, args.output, enable_worker=False, enable_reader=True,
    )
    store = app.state.store
    binding = Binding("lab", "identity")
    with ExitStack() as stack:
        _, _, operator = login_clients(app, passwords, stack)
        discovery = call(operator, "POST", f"/profiles/{profile.id}/discover", 202)
        task = store.claim()
        if not task or task["id"] != discovery["id"]:
            raise RuntimeError("Unexpected task in the private acceptance workspace")
        run_task(store, cfg, task)
        completed = wait(operator, discovery)
        if completed["status"] not in {"COMPLETED", "PARTIAL"}:
            raise RuntimeError(f"Native scope discovery ended {completed['status']}: {completed['detail']}")
        capture = call(operator, "GET", f"/snapshots/{completed['result_id']}")
        snapshot = Snapshot.model_validate(capture)
        original_id = enrolled["subject_id"]
        assert snapshot.sections["scope"].values["guid"].casefold() == enrolled["scope_id"]
        assert any(entity.id == original_id for entity in snapshot.entities)
        # Only the private pre-write fixture omits the subject. The live
        # directory is used as-is for both independent reads.
        planning_snapshot = snapshot.model_copy(update={
            "entities": [entity for entity in snapshot.entities if entity.id != original_id],
            "relationships": [edge for edge in snapshot.relationships
                              if original_id not in (edge.source_id, edge.target_id)],
        })
        enabled_snapshot = snapshot.model_copy(update={
            "entities": [item.model_copy(update={"attributes": item.attributes | {"enabled": True}})
                         if item.id == original_id else item for item in snapshot.entities],
        })
        subject = ObjectRef(kind="user", path="AdieApplySubject")
        missing_subject = ObjectRef(kind="user", path="AdieUncreatedSample")
        cases = (
            (planning_snapshot, ObjectIntent(target=subject), "create", "apply", "MATCHING_OBJECT_UNATTRIBUTED", original_id),
            (planning_snapshot, ObjectIntent(target=missing_subject), "create", "apply", "OBJECT_INCONCLUSIVE", None),
            (snapshot, ObjectIntent(target=subject, description="Synthetic requested description"), "describe", "apply",
             "OBJECT_INCONCLUSIVE", original_id),
            (enabled_snapshot, ObjectIntent(target=subject, disabled=True), "disable", "apply", "POSTCONDITION_OBSERVED", original_id),
            (enabled_snapshot, ObjectIntent(target=subject, disabled=True), "disable", "rollback", "PRECONDITION_OBSERVED", original_id),
        )
        summaries = []
        for planning_base, intent, kind, action, expected, expected_id in cases:
            desired = DesiredState(name="Read-only recovery fixture", profile=profile.id, approved_by="reviewer",
                                   requirements=[{"requirement_id": "RECOVERY", "intent": intent}])
            plan = compile_plan(planning_base, desired, profile.scope_dn, "operator",
                                configuration_digest=configuration_digest(profile))
            assert not plan.blockers and len(plan.operations) == 1 and plan.operations[0].kind == kind
            impact = simulate(planning_base, plan)
            with store.db(write=True) as conn:
                store.put(conn, binding, "plan", plan.id, plan.model_dump(mode="json"), tag=profile.id)
                store.put(conn, binding, "simulation", plan.id, impact.model_dump(mode="json"), tag=profile.id)
                enqueued = store.enqueue(conn, binding, profile.id, "operator", action, reference=plan.id)
            running = store.claim()
            assert running["id"] == enqueued["id"]
            assert store.start_operation(running["id"], plan.operations[0].id)
            store.recover()
            path = f"/tasks/{running['id']}"
            evidence = call(operator, "POST", path + "/reconciliation", 201)
            assert evidence["observation"] == expected
            assert evidence["target_id"] == expected_id
            assert call(operator, "GET", path + "/reconciliation") == [evidence]
            assert call(operator, "GET", path)["status"] == "UNKNOWN"
            run, = call(operator, "GET", f"/plans/{plan.id}")["runs"]
            assert run["receipts"] == [] and run["reconciliation"] == [evidence]
            summaries.append(evidence)
    result = {"directory_writes": 0, "interruption_metadata_seeded": True, "observations": summaries}
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
