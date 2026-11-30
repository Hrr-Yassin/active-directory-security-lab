from datetime import timedelta

from adie.models import Approval, AssertionIntent, ObjectIntent, ObjectRef, Visibility, utcnow
from adie.planning import compare_desired_states, compile_plan
from adie.service import configuration_digest, run_task, schedule
from adie.settings import Settings
from adie.storage import Binding, Store


def worker_settings(root):
    return Settings(root=root, projects=[{
        "organization": "acme", "project": "identity", "profiles": [{
            "id": "directory", "label": "Test fixture", "expected_domain": "atelier.example",
            "approved_endpoints": ["dc.atelier.example"], "scope_dn": "OU=Managed,DC=atelier,DC=example",
            "endpoint": {"host": "dc.atelier.example", "username": "read-fixture", "credential_ref": "fixture-reader"},
            "execution": {"host": "dc.atelier.example", "username": "scope-fixture", "credential_ref": "fixture-writer"},
            "interval_seconds": 60,
        }],
    }])


def test_scheduler_uses_single_pending_task_and_recovers_interruption(tmp_path):
    settings = worker_settings(tmp_path / "private")
    store = Store(settings.root)
    binding = Binding("acme", "identity")
    for _ in range(2):
        schedule(store, settings)
    pending = store.claim()
    with store.db() as conn:
        tasks = store.tasks(conn, binding)
        assert len(tasks) == 1 and tasks[0]["actor"] == "scheduler"
    store.recover()
    with store.db() as conn:
        task = store.task(conn, binding, pending["id"])
        assert task["status"] == "INTERRUPTED"
        assert task["detail"] == "WORKER_INTERRUPTED"
        assert not store.list(conn, binding, "snapshot")


def test_read_only_gate_is_rechecked_before_opening_execution(tmp_path, topology, desired_state, monkeypatch):
    settings = worker_settings(tmp_path / "private")
    binding = Binding("acme", "identity")
    profile = settings.profile_map(*binding)["directory"]
    store = Store(settings.root)
    store.set_user(binding, "operator", "synthetic-operator-credential", "operator")
    store.set_user(binding, "reviewer", "synthetic-reviewer-credential", "approver")
    snapshot, scope, observe, _ = topology()
    snapshot.mode = "native"
    observe("authentication", {"machine_account_quota": 0})
    gate = AssertionIntent(section="authentication", attribute="machine_account_quota", expected=0, deployment_gate=True)
    desired = desired_state(snapshot.profile, gate, ObjectIntent(target=ObjectRef(kind="ou", path="Stage")))
    plan = compile_plan(snapshot, desired, scope, "operator", configuration_digest=configuration_digest(profile))
    assert len(plan.operations) == 1 and not plan.blockers
    live = snapshot.model_copy(deep=True)
    live.sections["authentication"].evidence.visibility = Visibility.ACCESS_DENIED
    monkeypatch.setattr("adie.service.discover", lambda _settings, _profile: live)

    def unexpected_connector(*args, **kwargs):
        raise AssertionError("Execution connector opened before a satisfied gate")

    monkeypatch.setattr("adie.service.open_ldap", unexpected_connector)
    approval = Approval(plan_id=plan.id, plan_digest=plan.digest, requester="operator", approver="reviewer",
                        action="apply", approved_at=utcnow() - timedelta(seconds=1), expires_at=utcnow() + timedelta(minutes=1))
    with store.db(write=True) as conn:
        for kind, model, identifier in (("snapshot", snapshot, snapshot.id), ("desired", desired, desired.id),
                                        ("plan", plan, plan.id), ("approval", approval, plan.id + ":apply")):
            store.put(conn, binding, kind, identifier, model.model_dump(mode="json"), tag=profile.id)
        task = store.enqueue(conn, binding, profile.id, "operator", "apply", plan.id)
    run_task(store, settings, store.claim())
    with store.db() as conn:
        current = store.task(conn, binding, task["id"])
        assert current["detail"] == "LIVE_CONFIGURATION_GATE_UNSATISFIED"
        assert not store.receipts(conn, task["id"])
        assert store.get(conn, binding, "preflight", task["id"])["findings"][0]["status"] == "UNKNOWN"


def test_historical_desired_diff_uses_targets(desired_state):
    target = ObjectRef(kind="group", path="Plant/Dispatch")
    old = desired_state("directory", ObjectIntent(target=target, description="Night shift"))
    new = desired_state("directory", ObjectIntent(target=target, description="All shifts"))
    changes = compare_desired_states(old, new)
    assert [(row["change"], row["target"]) for row in changes] == [("MODIFIED", target.key)]
    assert changes[0]["before"]["description"] == "Night shift"
