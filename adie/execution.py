from collections.abc import Callable

from .ldap_directory import Directory, DirectoryError, DirectoryObject
from .models import Approval, Operation, Plan, Receipt, utcnow
from .planning import managed_dn, plan_digest


def approval_error(plan: Plan, approval: Approval, action: str) -> str | None:
    now = utcnow()
    if plan.digest != plan_digest(plan) or not plan.operations or plan.blockers:
        return "PLAN_INTEGRITY_OR_BLOCKERS"
    if (
        approval.plan_id != plan.id or approval.plan_digest != plan.digest
        or approval.requester != plan.requested_by or approval.approver == approval.requester
        or approval.action != action
    ):
        return "APPROVAL_BINDING_INVALID"
    if not approval.approved_at <= now < approval.expires_at:
        return "APPROVAL_EXPIRED"
    return None


def require_identity(record: DirectoryObject | None, expected, kind: str) -> DirectoryObject:
    if not record or not expected or record.guid.casefold() != expected.casefold() or record.kind != kind:
        raise DirectoryError("TARGET_IDENTITY_CHANGED")
    if record.protected:
        raise DirectoryError("PROTECTED_IDENTITY")
    return record


def expected_guid(operation: Operation, created: dict[str, str], *, membership=False) -> str | None:
    ref = operation.member if membership else operation.target
    return (operation.member_id if membership else operation.target_id) or created.get(ref.key)


def inspect(directory: Directory, operation: Operation, scope_dn: str, created: dict[str, str]):
    dn = managed_dn(operation.target, scope_dn)
    obj = directory.read(dn)
    member = None
    if operation.kind == "create":
        return obj.initial_state if obj else None, obj, member
    obj = require_identity(obj, expected_guid(operation, created), operation.target.kind)
    if operation.kind == "describe":
        return obj.description, obj, member
    if operation.kind == "disable":
        return obj.enabled, obj, member
    member_dn = managed_dn(operation.member, scope_dn)
    member = require_identity(directory.read(member_dn), expected_guid(operation, created, membership=True), operation.member.kind)
    return directory.member_present(dn, member_dn), obj, member


def validate_preflight(directory: Directory, plan: Plan) -> None:
    directory.check_scope(plan.scope_dn, plan.scope_id)
    pending = {operation.target.key for operation in plan.operations if operation.kind == "create"}
    only_pending = set()
    for operation in plan.operations:
        dn = managed_dn(operation.target, plan.scope_dn)
        if operation.kind == "create":
            if directory.read(dn) is not None:
                raise DirectoryError("LIVE_PRECONDITION_CHANGED")
            only_pending.add(operation.target.key)
        else:
            affected = [operation.target, *([operation.member] if operation.member else [])]
            if any(ref.key in pending for ref in affected):
                for ref, live_guid in zip(affected, (operation.target_id, operation.member_id)):
                    if ref.key in pending:
                        if ref.key not in only_pending or live_guid is not None or directory.read(managed_dn(ref, plan.scope_dn)):
                            raise DirectoryError("LIVE_PRECONDITION_CHANGED")
                    else:
                        require_identity(directory.read(managed_dn(ref, plan.scope_dn)), live_guid, ref.kind)
                if operation.kind != "member" or operation.before is not False:
                    raise DirectoryError("INVALID_PLANNED_DEPENDENCY")
            elif inspect(directory, operation, plan.scope_dn, {})[0] != operation.before:
                raise DirectoryError("LIVE_PRECONDITION_CHANGED")


def _receipt(run: str, operation: Operation, status, *, code=None, observed=None, obj=None, member=None, prior=None) -> Receipt:
    return Receipt(
        operation_id=operation.id, status=status, evidence_id=f"{run}/{operation.id}",
        object_id=obj.guid if obj else None, member_id=member.guid if member else None,
        observed=observed, revision=obj.revision if obj else None, previous_account_flags=prior,
        account_flags=obj.account_flags if obj else None, code=code,
    )


def apply(
    directory: Directory, plan: Plan, approval: Approval, run: str,
    journal: Callable[[Receipt], None], before_write: Callable[[Operation], bool],
) -> tuple[str, str | None]:
    if code := approval_error(plan, approval, "apply"):
        return "DENIED", code
    try:
        validate_preflight(directory, plan)
    except DirectoryError as exc:
        return "DENIED", exc.code

    created: dict[str, str] = {}
    succeeded: set[str] = set()
    for operation in plan.operations:
        if not before_write(operation):
            return ("PARTIAL" if succeeded else "CANCELLED"), "CANCELLED_OR_LEASE_LOST"
        if code := approval_error(plan, approval, "apply"):
            return ("PARTIAL" if succeeded else "DENIED"), code

        invoked = False
        try:
            directory.check_scope(plan.scope_dn, plan.scope_id)
            if not set(operation.dependencies).issubset(succeeded):
                raise DirectoryError("DEPENDENCY_NOT_APPLIED")
            value, obj, _ = inspect(directory, operation, plan.scope_dn, created)
            if value != operation.before:
                raise DirectoryError("LIVE_PRECONDITION_CHANGED")
            dn = managed_dn(operation.target, plan.scope_dn)
            prior = obj.account_flags if obj and operation.kind == "disable" else None
            invoked = True
            match operation.kind:
                case "create":
                    directory.create(dn, operation)
                case "describe":
                    directory.describe(dn, operation.after)
                case "member":
                    directory.set_member(dn, managed_dn(operation.member, plan.scope_dn), operation.after)
                case "disable":
                    directory.set_account_flags(dn, prior | 2)
            observed, obj, member = inspect(directory, operation, plan.scope_dn, created)
            if observed != operation.after or obj is None:
                raise DirectoryError("VERIFICATION_FAILED")
            if operation.kind == "create":
                created[operation.target.key] = obj.guid
            journal(_receipt(run, operation, "VERIFIED", observed=observed, obj=obj, member=member, prior=prior))
            succeeded.add(operation.id)
        except DirectoryError as exc:
            # A server refusal with a numeric LDAP result is conclusive. A timeout
            # or lost response after sending a change requires independent reconciliation.
            uncertain = invoked and not (exc.code.startswith("LDAP_") and exc.code[5:].isdigit())
            journal(_receipt(run, operation, "UNKNOWN" if uncertain else "FAILED", code=exc.code))
            return ("UNKNOWN" if uncertain else "PARTIAL" if succeeded else "FAILED"), exc.code
    return "COMPLETED", None


def rollback(
    directory: Directory, plan: Plan, approval: Approval, original: list[Receipt], run: str,
    journal: Callable[[Receipt], None], before_write: Callable[[Operation], bool],
) -> tuple[str, str | None]:
    if code := approval_error(plan, approval, "rollback"):
        return "DENIED", code
    if not original or any(receipt.status == "UNKNOWN" for receipt in original):
        return "DENIED", "RECONCILIATION_REQUIRED"
    by_id = {receipt.operation_id: receipt for receipt in original if receipt.status == "VERIFIED"}
    created = {
        operation.target.key: by_id[operation.id].object_id
        for operation in plan.operations if operation.kind == "create" and operation.id in by_id
    }
    if not by_id:
        return "DENIED", "NO_VERIFIED_MUTATION"
    revisions = {receipt.object_id: receipt.revision for receipt in original if receipt.status == "VERIFIED"}
    reversed_count = 0
    for operation in reversed(plan.operations):
        prior = by_id.get(operation.id)
        if not prior:
            continue
        if not before_write(operation):
            return ("PARTIAL" if reversed_count else "CANCELLED"), "CANCELLED_OR_LEASE_LOST"
        if code := approval_error(plan, approval, "rollback"):
            return ("PARTIAL" if reversed_count else "DENIED"), code
        invoked = False
        try:
            directory.check_scope(plan.scope_dn, plan.scope_id)
            value, obj, member = inspect(directory, operation, plan.scope_dn, created)
            if not obj or obj.guid != prior.object_id or value != operation.after:
                raise DirectoryError("ROLLBACK_PRECONDITION_CHANGED")
            if obj.revision != revisions.get(obj.guid):
                raise DirectoryError("ROLLBACK_REVISION_CHANGED")
            if prior.member_id and (not member or member.guid != prior.member_id):
                raise DirectoryError("ROLLBACK_MEMBER_CHANGED")
            dn = managed_dn(operation.target, plan.scope_dn)
            if operation.kind == "disable" and (
                prior.previous_account_flags is None or prior.account_flags != obj.account_flags
            ):
                raise DirectoryError("ROLLBACK_FLAGS_CHANGED")
            invoked = True
            match operation.kind:
                case "create":
                    directory.delete_owned(dn, operation.target, obj.guid, obj.revision)
                case "describe":
                    directory.describe(dn, operation.before)
                case "member":
                    directory.set_member(dn, managed_dn(operation.member, plan.scope_dn), operation.before)
                case "disable":
                    directory.set_account_flags(dn, prior.previous_account_flags)
            observed, current, member = inspect(directory, operation, plan.scope_dn, created)
            if observed != operation.before or (operation.kind != "create" and current is None):
                raise DirectoryError("ROLLBACK_VERIFICATION_FAILED")
            if current:
                revisions[current.guid] = current.revision
            journal(_receipt(run, operation, "ROLLED_BACK", observed=observed, obj=obj, member=member))
            reversed_count += 1
        except DirectoryError as exc:
            denied = exc.code.startswith(("ROLLBACK_REVISION", "ROLLBACK_OBJECT", "ROLLBACK_PRECONDITION", "ROLLBACK_MEMBER", "ROLLBACK_FLAGS"))
            uncertain = invoked and not denied and not (exc.code.startswith("LDAP_") and exc.code[5:].isdigit())
            journal(_receipt(run, operation, "UNKNOWN" if uncertain else "FAILED", code=exc.code))
            return ("UNKNOWN" if uncertain else "PARTIAL" if reversed_count else "DENIED"), exc.code
    return "ROLLED_BACK", None
