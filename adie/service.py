import json
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timedelta

from .auth import CAPABILITIES
from .compliance import ControlException, evaluate
from .discovery import discover, invoke, ConnectorError
from .execution import approval_error, apply, rollback
from .ldap_directory import DirectoryError, GROUP_GLOBAL_SECURITY, LdapDirectory, open_ldap
from .models import Approval, AssertionIntent, DesiredState, Operation, Plan, Receipt, Snapshot, WindowsOperation, WindowsState, utcnow
from .planning import compare, compare_snapshots, digest, managed_dn
from .settings import Profile, Settings
from .storage import Binding, Store
from .windows_controls import WindowsDirectory


def latest_native(store: Store, conn, binding: Binding, profile: str) -> Snapshot | None:
    row = store.latest_native_snapshot(conn, binding, profile)
    return Snapshot.model_validate(row) if row else None


def current_desired(store: Store, conn, binding: Binding, profile: str) -> DesiredState | None:
    latest = store.list(conn, binding, "desired", tag=profile, limit=1)
    return DesiredState.model_validate(latest[0]) if latest else None


def configuration_digest(profile: Profile) -> str:
    exclude = {"windows_controls", "windows_execution"} if not (profile.windows_controls or profile.windows_execution) else set()
    if not profile.ldap_verification:
        exclude.add("ldap_verification")
    if not profile.ldap_discovery:
        exclude.add("ldap_discovery")
    return digest(profile.model_dump(mode="json", exclude=exclude))


def record_snapshot(store: Store, conn, binding: Binding, snapshot: Snapshot, profile: Profile | None,
                    actor: str) -> Snapshot:
    previous = latest_native(store, conn, binding, snapshot.profile) if snapshot.mode == "native" else None
    saved = Snapshot.model_validate(store.put(conn, binding, "snapshot", snapshot.id, snapshot.model_dump(mode="json"),
                                              tag=snapshot.profile))
    if not saved.domain or saved.mode != "native":
        return saved
    desired = current_desired(store, conn, binding, saved.profile)
    unaligned = [finding.model_dump(mode="json") for finding in compare(saved, desired, profile.scope_dn)
                 if finding.status in ("DIFFERENT", "MISSING")] if desired and profile else []
    replaced_domain = bool(previous and previous.domain == saved.domain and previous.differs_in_domain_identity(saved))
    if replaced_domain:
        store.audit(conn, binding, actor, "directory.identity_changed", saved.id, {"previous_snapshot_id": previous.id})
    comparable = bool(previous and previous.domain == saved.domain and not replaced_domain
                      and (previous.native_transport or "psrp") == (saved.native_transport or "psrp"))
    change = compare_snapshots(previous, saved) if comparable else []
    substantive = [entry for entry in change if entry["change"] != "VISIBILITY_CHANGED"]
    previous_state = {}
    try:
        previous_state = store.get(conn, binding, "monitor_state", saved.profile)
    except KeyError:
        pass
    gap_signature = digest([
        {key: item[key] for key in ("requirement_id", "status", "expected", "observed")}
        for item in sorted(unaligned, key=lambda entry: entry["requirement_id"])
    ])
    if substantive or (unaligned and gap_signature != previous_state.get("gap_signature")):
        change_keys = [
            {"object": entry["object"], "kind": entry["change"], "fields": entry["fields"]} for entry in substantive
        ]
        value = {"id": saved.id, "snapshot_id": saved.id, "previous_snapshot_id": previous.id if previous else None,
                 "at": saved.collected_at.isoformat(), "profile": saved.profile, "changes": change, "requirements": unaligned,
                 "fingerprint": digest([saved.profile, change_keys, gap_signature]),
                 "severity": "high" if any(
                     x["object"].startswith(("native.", "gpo:", "smb:")) or
                     set(x["fields"]).intersection({"member_of", "ntfs_acl", "share_access", "linked_policy", "permissions"})
                     for x in substantive
                 ) else "medium",
                 "recommendation": "Review recorded evidence and requirements. Compile an approved plan for supported fixes."}
        store.put(conn, binding, "drift", saved.id, value, tag=saved.profile)
        store.audit(conn, binding, actor, "drift.detected", saved.id,
                    {"differences": len(substantive), "requirement_gaps": len(unaligned)})
    exceptions = [ControlException.model_validate(item) for item in
                  store.list(conn, binding, "control_exception", tag=saved.profile, limit=-1)]
    failures = sorted(control.id for control in evaluate(saved, exceptions=exceptions) if control.status == "NON_COMPLIANT")
    if failures and failures != previous_state.get("failures"):
        store.audit(conn, binding, actor, "compliance.failed", saved.id, {"controls": failures})
    state = {"gap_signature": gap_signature, "failures": failures}
    if previous_state:
        if state != previous_state:
            store.update(conn, binding, "monitor_state", saved.profile, state)
    else:
        store.put(conn, binding, "monitor_state", saved.profile, state)
    return saved


def schedule(store: Store, settings: Settings):
    now = utcnow()
    with store.db(write=True) as conn:
        for project in settings.projects:
            binding = Binding(project.organization, project.project)
            for profile in project.profiles:
                if not profile.interval_seconds:
                    continue
                row = store.latest_discovery(conn, binding, profile.id)
                if not row or (now - datetime.fromisoformat(row["created_at"])).total_seconds() >= profile.interval_seconds:
                    exists = conn.execute("""
                        SELECT 1 FROM tasks WHERE organization=? AND project=? AND profile=? AND kind='discovery'
                        AND status IN ('QUEUED','RUNNING')
                    """, (*binding, profile.id)).fetchone()
                    if not exists:
                        store.enqueue(conn, binding, profile.id, "scheduler", "discovery")


def check_role(store: Store, binding: Binding, actor: str, capability: str) -> bool:
    role = store.permissions(binding.organization, actor).get(binding.project)
    return bool(role and capability in CAPABILITIES[role])


def independent_checks(store: Store, settings: Settings, profile: Profile, conn, task: dict, plan: Plan) -> dict:
    receipts = [Receipt.model_validate(item) for item in store.receipts(conn, task["id"])]
    by_op = {receipt.operation_id: receipt for receipt in receipts}
    targets = {}
    for op in plan.operations:
        if isinstance(op, WindowsOperation):
            continue
        if op.id not in by_op:
            continue
        if by_op[op.id].status in ("VERIFIED", "ROLLED_BACK"):
            dn = managed_dn(op.target, plan.scope_dn)
            targets[dn] = {"dn": dn}

    proof = invoke(settings, profile.endpoint, "measure", {
        "expected_domain": profile.expected_domain, "targets": list(targets.values()), "inventory": False,
    }) if targets else None
    raw = {item["dn"].casefold(): item for item in proof["targets"]} if proof else {}
    out = []
    removed = {op.target.key for op in plan.operations if op.kind == "create" and op.id in by_op} if task["kind"] == "rollback" else set()
    for op in plan.operations:
        if isinstance(op, WindowsOperation):
            continue
        if op.id not in by_op or by_op[op.id].status not in ("VERIFIED", "ROLLED_BACK"):
            continue
        receipt = by_op[op.id]
        dn = managed_dn(op.target, plan.scope_dn).casefold()
        current = raw.get(dn)
        expected = op.before if task["kind"] == "rollback" else op.after
        value = None
        if current and current["exists"]:
            match op.kind:
                case "create":
                    kind = "ou" if current["kind"].casefold() == "organizationalunit" else current["kind"].casefold()
                    value = {"kind": kind, "description": current["description"]}
                    if op.target.kind == "user":
                        value["enabled"] = not bool(current["uac"] & 2) if type(current["uac"]) is int else None
                    if op.target.kind == "group":
                        value["group_type"] = "GlobalSecurity" if current["group_type"] == GROUP_GLOBAL_SECURITY else None
                case "describe":
                    value = current["description"]
                case "member":
                    value = managed_dn(op.member, plan.scope_dn).casefold() in {m.casefold() for m in current["members"]}
                case "disable":
                    value = not bool(current["uac"] & 2) if type(current["uac"]) is int else None
        if op.target.key in removed:
            expected = None
        observed = bool(current and (
            (current["exists"] is False and op.target.key in removed) or
            (current["exists"] is True and current["guid"].casefold() == receipt.object_id.casefold())
        ) and value == expected)
        out.append({"operation_id": op.id, "status": "VERIFIED" if observed else "MISMATCH",
                    "evidence_id": f"{task['id']}/independent/{op.id}"})
    methods = ["Windows DirectorySearcher"] if proof else []
    native = [op for op in plan.operations if isinstance(op, WindowsOperation) and op.id in by_op
              and by_op[op.id].status in {"VERIFIED", "ROLLED_BACK"}]
    control_measures = None
    if native:
        control_measures = WindowsDirectory(settings, profile, plan.scope_id).read(native)
        measured = {item.id: item.state for item in control_measures.controls}
        methods.append("Enrolled Windows control read")
        for op in native:
            expected = WindowsState.model_validate(by_op[op.id].observed)
            current = measured.get(op.control.id)
            out.append({
                "operation_id": op.id, "status": "VERIFIED" if current == expected else "MISMATCH",
                "evidence_id": f"{task['id']}/independent/{op.id}", "method": "Separate Windows reader session",
            })
    source = proof["source"] if proof else control_measures.source if control_measures else profile.endpoint.host
    collected = proof["captured_at"] if proof else control_measures.captured_at.isoformat() if control_measures else utcnow().isoformat()
    return {"source": source, "collected_at": collected, "method": " and ".join(methods), "checks": out}


def run_task(store: Store, settings: Settings, task: dict):
    binding = Binding(task["organization"], task["project"])
    profile = settings.profile_map(*binding).get(task["profile"])

    def finish(status, code=None, result=None, proof=None):
        with store.db(write=True) as conn:
            if proof is not None:
                store.put(conn, binding, "verification", task["id"], proof, tag=task["profile"])
            store.finish(conn, task, status, code, result)

    if profile is None:
        finish("DENIED", "PROFILE_UNAVAILABLE")
        return
    if task["kind"] == "discovery":
        if task["actor"] != "scheduler" and not check_role(store, binding, task["actor"], "discover"):
            finish("DENIED", "ROLE_CHANGED")
            return
        snapshot = discover(settings, profile)
        with store.db(write=True) as conn:
            if store.task(conn, binding, task["id"])["cancel_requested"]:
                store.finish(conn, task, "CANCELLED", "CANCELLED_AFTER_READ")
                return
            saved = record_snapshot(store, conn, binding, snapshot, profile, task["actor"])
            if saved.domain is None:
                store.finish(conn, task, "FAILED", next(iter(saved.sections.values())).evidence.note, saved.id)
            else:
                store.finish(conn, task, "COMPLETED" if saved.complete else "PARTIAL",
                             None if saved.complete else "LIMITED_VISIBILITY", saved.id)
        return

    action = task["kind"]
    if not check_role(store, binding, task["actor"], "execute"):
        finish("DENIED", "ROLE_CHANGED")
        return
    with store.db() as conn:
        plan = Plan.model_validate(store.get(conn, binding, "plan", task["reference"]))
        approval = Approval.model_validate(store.get(conn, binding, "approval", f"{plan.id}:{action}"))
        desired = current_desired(store, conn, binding, profile.id)
        snapshot = Snapshot.model_validate(store.get(conn, binding, "snapshot", plan.snapshot_id))
        previous = [] if action == "apply" else conn.execute("""
            SELECT id,status FROM tasks WHERE organization=? AND project=? AND kind='apply' AND reference=?
        """, (*binding, plan.id)).fetchone()
        old = [Receipt.model_validate(item) for item in store.receipts(conn, previous["id"])] if previous else []
    if (
        not profile.enabled_for(plan.operations) or not profile.scope_dn or profile.scope_dn.casefold() != plan.scope_dn.casefold()
        or snapshot.mode != "native"
        or plan.configuration_digest != configuration_digest(profile)
        or (action == "apply" and (desired is None or desired.id != plan.desired_id))
        or task["actor"] != plan.requested_by
    ):
        finish("DENIED", "STALE_TARGET_OR_CONFIGURATION")
        return
    if code := approval_error(plan, approval, action):
        finish("DENIED", code)
        return
    if action == "rollback" and (not previous or previous["status"] not in ("COMPLETED", "PARTIAL")):
        finish("DENIED", "RECONCILIATION_REQUIRED")
        return
    gates = {
        item.requirement_id: item.intent for item in desired.requirements
        if isinstance(item.intent, AssertionIntent) and item.intent.deployment_gate
    } if action == "apply" else {}
    if gates:
        live = discover(settings, profile.model_copy(update={"sections": sorted({item.section for item in gates.values()})}))
        checked = [finding for finding in compare(live, desired, profile.scope_dn) if finding.requirement_id in gates]
        with store.db(write=True) as conn:
            store.put(conn, binding, "preflight", task["id"], {
                "findings": [item.model_dump(mode="json") for item in checked],
                "observations": {key: value.model_dump(mode="json") for key, value in live.sections.items()},
            }, tag=profile.id)
        if any(item.status != "MATCH" for item in checked):
            finish("DENIED", "LIVE_CONFIGURATION_GATE_UNSATISFIED")
            return

    def journal(receipt):
        store.add_receipt(task["id"], receipt.model_dump(mode="json"))

    def before_write(operation):
        return (check_role(store, binding, task["actor"], "execute")
                and check_role(store, binding, approval.approver, "approve")
                and store.start_operation(task["id"], operation.id))

    try:
        with ExitStack() as stack:
            directory = windows = None
            if any(isinstance(operation, Operation) for operation in plan.operations):
                connection = stack.enter_context(open_ldap(profile.execution, settings))
                directory = LdapDirectory(connection, plan.scope_dn)
            if any(isinstance(operation, WindowsOperation) for operation in plan.operations):
                windows = WindowsDirectory(settings, profile, plan.scope_id)
            if action == "apply":
                status, reason = apply(directory, plan, approval, task["id"], journal, before_write, windows=windows)
            else:
                status, reason = rollback(directory, plan, approval, old, task["id"], journal, before_write, windows=windows)
    except (DirectoryError, ConnectorError) as exc:
        with store.db() as conn:
            touched = store.task(conn, binding, task["id"])["active_operation"]
        finish("UNKNOWN" if touched else "DENIED", exc.code)
        return

    proof = None
    if status in ("COMPLETED", "PARTIAL", "ROLLED_BACK"):
        try:
            with store.db() as conn:
                proof = independent_checks(store, settings, profile, conn, task, plan)
            if any(item["status"] != "VERIFIED" for item in proof["checks"]):
                status, reason = "UNKNOWN", "INDEPENDENT_VERIFICATION_MISMATCH"
        except (ConnectorError, DirectoryError, ValueError, KeyError, IndexError, AttributeError, TypeError):
            proof = {"checks": [], "status": "UNAVAILABLE", "method": "Windows DirectorySearcher"}
            status, reason = "PARTIAL", "INDEPENDENT_VERIFICATION_UNAVAILABLE"
    finish(status, reason, proof=proof)


def workspace(store: Store, conn, binding: Binding, profile: Profile | None, known_snapshot: str | None = None):
    profiles = store.list(conn, binding, "snapshot", tag=profile.id, limit=20) if profile else []
    snapshot = latest_native(store, conn, binding, profile.id) if profile else None
    desired = current_desired(store, conn, binding, profile.id) if profile else None
    summaries = [{
        "id": value["id"], "version": value["version"], "mode": value["mode"],
        "collected_at": value["collected_at"], "entity_count": len(value["entities"]),
        "domain": value["domain"], "visibility": dict(Counter(
            section["evidence"]["visibility"] for section in value["sections"].values()
        )),
    } for value in profiles]
    plans = store.list(conn, binding, "plan", tag=profile.id, limit=20) if profile else []
    unchanged = bool(snapshot and snapshot.id == known_snapshot)
    return {
        "snapshot": snapshot.model_dump(mode="json") if snapshot and not unchanged else None,
        "snapshot_unchanged": unchanged,
        "snapshots": summaries, "desired": desired.model_dump(mode="json") if desired else None,
        "plans": plans,
        "tasks": [task for task in store.tasks(conn, binding) if not profile or task["profile"] == profile.id],
        "drift": store.list(conn, binding, "drift", tag=profile.id, limit=25) if profile else [],
    }
