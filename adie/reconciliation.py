"""Collect independent read-only evidence after an interrupted LDAP write."""
from typing import Literal
from uuid import UUID

from pydantic import JsonValue

from .execution import inspect
from .ldap_directory import DirectoryError, LdapDirectory, open_ldap
from .membership_verification import read_entry
from .models import Contract, Operation, Plan, new_id, utcnow
from .planning import managed_dn, plan_digest
from .service import configuration_digest
from .settings import Profile, Settings


class ReconciliationEvidence(Contract):
    schema_version: Literal[1] = 1
    id: str
    task_id: str
    plan_id: str
    operation_id: str
    reviewed_by: str
    observed_at: str
    source: str


class MembershipReconciliation(ReconciliationEvidence):
    observation: Literal["PRECONDITION_OBSERVED", "POSTCONDITION_OBSERVED", "MEMBERSHIP_INCONCLUSIVE"]
    membership: bool | None
    target_id: str
    member_id: str
    revision: str


class ObjectReconciliation(ReconciliationEvidence):
    operation_kind: Literal["create", "describe", "disable"]
    observation: Literal[
        "PRECONDITION_OBSERVED", "POSTCONDITION_OBSERVED", "OBJECT_STATE_DIFFERS",
        "MATCHING_OBJECT_UNATTRIBUTED", "OBJECT_INCONCLUSIVE",
    ]
    observed: JsonValue
    target_id: str | None
    revision: str | None


Reconciliation = MembershipReconciliation | ObjectReconciliation


def reconcile_directory_write(settings: Settings, profile: Profile, plan: Plan, task: dict, actor: str) -> Reconciliation:
    if task["status"] != "UNKNOWN" or task["detail"] != "NATIVE_WRITE_INTERRUPTED":
        raise ValueError("Reconciliation requires a task interrupted at the native write boundary")
    if plan.profile != profile.id or plan.digest != plan_digest(plan) or plan.blockers:
        raise ValueError("Reconciliation requires the original sealed plan")
    verifier = profile.ldap_verification
    if not verifier or not profile.scope_dn or profile.scope_dn.casefold() != plan.scope_dn.casefold():
        raise ValueError("Reconciliation requires an independent LDAP reader for the original scope")
    operation = next((item for item in plan.operations if item.id == task["active_operation"]), None)
    if not isinstance(operation, Operation) or task["kind"] not in ("apply", "rollback"):
        raise ValueError("Reconciliation requires an interrupted LDAP operation")
    if plan.configuration_digest != configuration_digest(profile):
        raise ValueError("Reconciliation requires the original execution profile configuration")
    if operation.kind == "member":
        if (not operation.member or not (operation.target_id and operation.member_id)
                or type(operation.before) is not bool or type(operation.after) is not bool
                or operation.before == operation.after):
            raise ValueError("Reconciliation requires an interrupted membership operation with two sealed identities")
    elif operation.kind == "create":
        if task["kind"] != "apply" or operation.target_id is not None or operation.before is not None:
            raise ValueError("Reconciliation requires an interrupted create with an unassigned object identity")
    elif not operation.target_id:
        raise ValueError("Reconciliation requires a sealed target identity")
    common = {"id": new_id(), "task_id": task["id"], "plan_id": plan.id, "operation_id": operation.id,
              "reviewed_by": actor, "source": verifier.host}
    with open_ldap(verifier, settings, read_only=True) as connection:
        directory = LdapDirectory(connection, plan.scope_dn)
        directory.check_scope(plan.scope_dn, plan.scope_id)
        if operation.kind != "member":
            return reconcile_object(directory, plan, operation, task["kind"], common)
        present, group, member = inspect(directory, operation, plan.scope_dn, {})
        entry = read_entry(connection, managed_dn(operation.target, plan.scope_dn),
                           ["member", "objectGUID", "uSNChanged"])
        ids, revisions = entry.get("objectGUID", []), entry.get("uSNChanged", [])
        if (len(ids) != 1 or len(ids[0]) != 16 or str(UUID(bytes_le=ids[0])) != group.guid
                or len(revisions) != 1 or revisions[0].decode() != group.revision):
            raise DirectoryError("RECONCILIATION_TARGET_CHANGED")
        if not present:
            # LDAP may omit an empty value or hide the attribute. A readable,
            # unranged member list on the same revision can corroborate absence.
            if not entry.get("member") or any(key.casefold().startswith("member;") for key in entry):
                present = None
            elif managed_dn(operation.member, plan.scope_dn).casefold() in {value.decode().casefold() for value in entry["member"]}:
                raise DirectoryError("RECONCILIATION_READ_MISMATCH")
    previous = operation.before if task["kind"] == "apply" else operation.after
    observation = ("MEMBERSHIP_INCONCLUSIVE" if present is None else
                   "PRECONDITION_OBSERVED" if present == previous else "POSTCONDITION_OBSERVED")
    return MembershipReconciliation(
        **common, observed_at=utcnow().isoformat(),
        observation=observation,
        membership=present, target_id=group.guid, member_id=member.guid, revision=group.revision,
    )


def reconcile_object(directory: LdapDirectory, plan: Plan, operation: Operation, action: str, common: dict) -> ObjectReconciliation:
    observed, obj, _ = inspect(directory, operation, plan.scope_dn, {})
    if observed is None:
        observation = "OBJECT_INCONCLUSIVE"
    elif operation.kind == "create":
        observation = "MATCHING_OBJECT_UNATTRIBUTED" if observed == operation.after else "OBJECT_STATE_DIFFERS"
    else:
        before, after = (operation.before, operation.after) if action == "apply" else (operation.after, operation.before)
        observation = ("PRECONDITION_OBSERVED" if observed == before else
                       "POSTCONDITION_OBSERVED" if observed == after else "OBJECT_STATE_DIFFERS")
    return ObjectReconciliation(
        **common, observed_at=utcnow().isoformat(), operation_kind=operation.kind, observation=observation,
        observed=observed, target_id=obj.guid if obj else None, revision=obj.revision if obj else None,
    )
