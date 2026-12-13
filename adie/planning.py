from collections import defaultdict, deque
from datetime import timedelta
from hashlib import sha256
from itertools import combinations
import json
from typing import NamedTuple

from .access import AccessEvaluator, PrincipalResolver
from .compliance import evaluate_value
from .discovery import parent_dn
from .models import (
    AssertionIntent, BusinessIntent, Contract, DesiredState, DesignIntent, Entity, Finding, Intent, MembershipIntent, ObjectIntent,
    DelegationControl, GpoLinkControl, GpoRegistryControl, NtfsControl, ObjectRef, Operation, Plan, Relationship,
    ShareControl, Snapshot, WindowsControl, WindowsIntent, WindowsOperation, WindowsRef, WindowsState, utcnow,
)
from .prose import normalize_term


def canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)


def digest(value: object) -> str:
    return sha256(canonical(value).encode()).hexdigest()


def operation_id(kind: str, target: ObjectRef, member: ObjectRef | None = None) -> str:
    return digest([kind, target.key, member.key if member else None])[:24]


def managed_dn(ref: ObjectRef, scope_dn: str) -> str:
    prefix = "OU" if ref.kind == "ou" else "CN"
    parents = ",".join(f"OU={part}" for part in reversed(ref.path.split("/")[:-1]))
    return ",".join(part for part in (f"{prefix}={ref.name}", parents, scope_dn) if part)


class Scope(NamedTuple):
    dn: str
    identity: str
    snapshot: Snapshot
    objects: dict[str, Entity]

    def locate(self, ref: ObjectRef) -> Entity | None:
        return self.objects.get(managed_dn(ref, self.dn).casefold())

    def type_complete(self, kind: str) -> bool:
        section = self.snapshot.sections.get(kind)
        domain = self.snapshot.sections.get("domain")
        if not section or not section.evidence.visibility.usable or not domain or not domain.evidence.visibility.usable:
            return False
        base = domain.values.get("collection_base")
        return (
            isinstance(base, str) and domain.values.get("collection_depth") == "subtree"
            and (self.dn.casefold() == base.casefold() or self.dn.casefold().endswith("," + base.casefold()))
        )


def scope_of(snapshot: Snapshot, expected_dn: str | None) -> Scope | None:
    scope = snapshot.sections.get("scope")
    if not (expected_dn and scope and scope.evidence.visibility.usable and scope.values.get("exists") is True):
        return None
    actual = scope.values.get("dn")
    identity = scope.values.get("guid")
    if not isinstance(actual, str) or actual.casefold() != expected_dn.casefold() or not isinstance(identity, str):
        return None
    return Scope(actual, identity, snapshot, {item.dn.casefold(): item for item in snapshot.entities if item.dn})


def target_ref(intent: ObjectIntent | MembershipIntent) -> ObjectRef:
    return intent.target if isinstance(intent, ObjectIntent) else intent.group


def intent_key(intent: Intent) -> str:
    if isinstance(intent, ObjectIntent):
        return intent.target.key
    if isinstance(intent, MembershipIntent):
        return f"{intent.member.key} → {intent.group.key}"
    if isinstance(intent, AssertionIntent):
        return f"setting:{intent.section}/{intent.attribute}"
    if isinstance(intent, WindowsIntent):
        return f"windows:{intent.control}"
    if isinstance(intent, BusinessIntent):
        resource = normalize_term(intent.resource or intent.subject)
        actors = ", ".join(sorted(normalize_term(actor) for actor in intent.actors))
        return f"{intent.family}:{actors} → {resource}" if actors else f"{intent.family}:{resource}"
    return f"{intent.category}:{intent.subject.casefold()}"


def opposing_intents(left: Intent, right: Intent) -> bool:
    if isinstance(left, BusinessIntent) and isinstance(right, BusinessIntent):
        if not left.actors or not right.actors or not left.resource or not right.resource:
            return False
        return {left.effect, right.effect} == {"allow", "deny"}
    return canonical(left.model_dump(mode="json")) != canonical(right.model_dump(mode="json"))


def contradictions(items: list) -> dict[str, list[str]]:
    intents = defaultdict(list)
    for item in items:
        if item.intent is not None:
            intents[intent_key(item.intent)].append(item)
    conflicts = {}
    for key, values in intents.items():
        opposing = {
            item.requirement_id for left, right in combinations(values, 2)
            if opposing_intents(left.intent, right.intent) for item in (left, right)
        }
        if opposing:
            conflicts[key] = sorted(opposing)
    return dict(sorted(conflicts.items()))


def _membership(scope: Scope, intent: MembershipIntent) -> tuple[bool | None, list[str]]:
    member, group = scope.locate(intent.member), scope.locate(intent.group)
    evidence = []
    membership = scope.snapshot.sections.get("membership")
    if membership:
        evidence.append(membership.evidence.id)
    if not member or not group:
        if scope.type_complete(intent.member.kind) and scope.type_complete("group"):
            return False, evidence
        return None, evidence
    matches = [edge for edge in scope.snapshot.relationships
               if edge.kind == "member_of" and edge.source_id == member.id and edge.target_id == group.id]
    if matches:
        if not intent.present and any(edge.attributes.get("primary") for edge in matches):
            return None, evidence
        return True, evidence
    if membership and membership.evidence.visibility.usable:
        return False, evidence
    # A partial global graph can still contain a complete direct membership read
    # for this group. Check the principal's primary group separately.
    if membership and group.id in membership.values.get("direct_observed_groups", []):
        if member.kind == "group":
            return False, evidence
        rid = member.attributes.get("primary_group_rid")
        if member.sid and group.sid and isinstance(rid, int):
            primary_sid = f"{member.sid.rsplit('-', 1)[0]}-{rid}"
            if primary_sid == group.sid:
                return (True if intent.present else None), evidence
            return False, evidence
    return None, evidence


def compare(snapshot: Snapshot, desired: DesiredState, scope_dn: str | None) -> list[Finding]:
    scope = scope_of(snapshot, scope_dn)
    stale = utcnow() - snapshot.collected_at > timedelta(hours=24)
    output = []
    for item in desired.requirements:
        intent = item.intent
        common = dict(requirement_id=item.requirement_id, target=intent_key(intent))
        if isinstance(intent, (DesignIntent, BusinessIntent)):
            expected = intent.specification if isinstance(intent, DesignIntent) else intent.model_dump(mode="json")
            output.append(Finding(**common, status="UNSUPPORTED", expected=expected,
                                  detail="Approved architecture guidance requires a manual implementation or measurement."))
            continue
        if isinstance(intent, AssertionIntent):
            section = snapshot.sections.get(intent.section)
            actual = section.values.get(intent.attribute) if section and section.evidence.visibility.usable and not stale else None
            passes = evaluate_value(actual, intent.operator, intent.expected)
            state = "UNKNOWN" if passes is None else "MATCH" if passes else "DIFFERENT"
            output.append(Finding(**common, status=state, expected=intent.expected, observed=actual,
                                  evidence_ids=[section.evidence.id] if section else [],
                                  detail="Read-only deployment gate." if intent.deployment_gate else "Read-only configuration assertion."))
            continue
        if isinstance(intent, WindowsIntent):
            section = snapshot.sections.get(f"native.{intent.control}")
            usable = section and section.evidence.visibility.usable and not stale
            fact = WindowsState.model_validate(section.values["state"]) if usable and "state" in section.values else None
            status = "UNKNOWN" if fact is None else "MATCH" if (
                type(fact.value) is type(intent.desired) and fact.value == intent.desired
            ) else "DIFFERENT"
            output.append(Finding(**common, status=status, expected=intent.desired, observed=fact.value if fact else None,
                                  evidence_ids=[section.evidence.id] if section else [],
                                  detail="Configured Windows state. Effective behavior requires separate evidence."))
            continue
        if not scope or stale:
            scope_fact = snapshot.sections.get("scope")
            output.append(Finding(
                **common, status="UNKNOWN", expected=intent.model_dump(mode="json"),
                evidence_ids=[scope_fact.evidence.id] if scope_fact else [],
                detail="The approved OU scope is unavailable or the snapshot is stale.",
            ))
            continue
        if isinstance(intent, MembershipIntent):
            value, evidence = _membership(scope, intent)
            status = "UNKNOWN" if value is None else "MATCH" if value == intent.present else "DIFFERENT"
            output.append(Finding(**common, status=status, expected=intent.present, observed=value, evidence_ids=evidence))
            continue
        ref = intent.target
        item_observed = scope.locate(ref)
        if not item_observed:
            section = snapshot.sections.get(ref.kind)
            status = "MISSING" if scope.type_complete(ref.kind) else "UNKNOWN"
            output.append(Finding(**common, status=status, expected="exists",
                                  evidence_ids=[section.evidence.id] if section else [],
                                  detail="Deactivation requires an existing identity." if intent.require_existing else ""))
            continue
        if item_observed.kind != ref.kind or not item_observed.evidence.visibility.usable:
            output.append(Finding(**common, status="UNKNOWN", expected=ref.kind, observed=item_observed.kind,
                                  evidence_ids=[item_observed.evidence.id], detail="Conflicting object class or incomplete evidence."))
            continue
        expected = {}
        if intent.description is not None:
            expected["description"] = intent.description
        if intent.disabled:
            expected["enabled"] = False
        actual = {key: item_observed.attributes.get(key) for key in expected}
        status = "MATCH" if expected == actual else "DIFFERENT"
        if any(key not in item_observed.attributes or (key == "enabled" and actual[key] is None) for key in expected):
            status = "UNKNOWN"
        output.append(Finding(
            **common, status=status, expected=expected, observed=actual, evidence_ids=[item_observed.evidence.id],
        ))
    return output


def compare_desired_states(before: DesiredState, after: DesiredState) -> list[dict]:
    if before.profile != after.profile:
        raise ValueError("Desired versions must use the same infrastructure profile")
    left = {intent_key(item.intent): item for item in before.requirements}
    right = {intent_key(item.intent): item for item in after.requirements}
    changes = []
    for key in sorted(left.keys() | right.keys()):
        old, new = left.get(key), right.get(key)
        old_value = old.intent.model_dump(mode="json") if old else None
        new_value = new.intent.model_dump(mode="json") if new else None
        if old_value != new_value:
            changes.append({
                "target": key, "change": "MODIFIED" if old and new else "ADDED" if new else "REMOVED",
                "before": old_value, "after": new_value,
                "requirement_ids": [*([old.requirement_id] if old else []), *([new.requirement_id] if new else [])],
            })
    return changes


def compare_snapshots(before: Snapshot, after: Snapshot) -> list[dict]:
    if before.profile != after.profile or before.mode != after.mode or before.domain != after.domain:
        raise ValueError("Snapshots must describe the same profile, domain, and collection mode")
    if before.differs_in_domain_identity(after):
        raise ValueError("Snapshots have different observed domain SIDs")
    if (before.native_transport or "psrp") != (after.native_transport or "psrp"):
        raise ValueError("Snapshots must use the same directory discovery transport")
    old = {item.id: item for item in before.entities}
    new = {item.id: item for item in after.entities}

    def complete(snapshot: Snapshot, kind: str) -> bool:
        section = snapshot.sections.get(kind)
        return bool(section and section.evidence.visibility.usable)

    old_domain = before.sections.get("domain")
    new_domain = after.sections.get("domain")
    scope_keys = ("collection_base", "collection_depth")
    same_scope = bool(old_domain and new_domain and all(old_domain.values.get(k) == new_domain.values.get(k) for k in scope_keys))
    results = []
    for key in sorted(old.keys() | new.keys()):
        left, right = old.get(key), new.get(key)
        if left and right:
            fields = [name for name in ("dn", "name", "sid", "attributes") if getattr(left, name) != getattr(right, name)]
            if fields:
                results.append({"change": "MODIFIED", "object": key, "fields": fields,
                                "evidence": [left.evidence.id, right.evidence.id]})
        else:
            entity = left or right
            other = after if left else before
            state = ("REMOVED" if left else "ADDED") if same_scope and complete(other, entity.kind) else "VISIBILITY_CHANGED"
            results.append({"change": state, "object": key, "fields": [], "evidence": [entity.evidence.id]})
    for kind in ("member_of", "linked_policy", "trusts"):
        old_edges = {(e.source_id, e.target_id, canonical(e.attributes)): e for e in before.relationships if e.kind == kind}
        new_edges = {(e.source_id, e.target_id, canonical(e.attributes)): e for e in after.relationships if e.kind == kind}
        section = {"member_of": "membership", "linked_policy": "gpo", "trusts": "trust"}[kind]
        for key in sorted(old_edges.keys() ^ new_edges.keys()):
            left = old_edges.get(key)
            edge = left or new_edges[key]
            other = after if left else before
            covered = complete(other, section)
            if kind == "member_of" and not edge.attributes.get("primary") and (fact := other.sections.get(section)):
                group_absent = complete(other, "group") and edge.target_id not in (new if left else old)
                covered |= group_absent or edge.target_id in fact.values.get("direct_observed_groups", [])
                source_fact = (before if left else after).sections.get(section)
                if source_fact and source_fact.evidence.method == "Get-ADGroupMember / primaryGroupID":
                    primary = (edge.source_id, edge.target_id, canonical({"primary": True}))
                    if primary in (old_edges if left else new_edges):
                        covered = False
            state = ("RELATIONSHIP_REMOVED" if left else "RELATIONSHIP_ADDED") if same_scope and covered else "VISIBILITY_CHANGED"
            results.append({"change": state, "object": edge.source_id, "target": edge.target_id,
                            "fields": [kind], "evidence": [edge.evidence_id]})
    # These observations represent actual configuration. Volatile counters, clock
    # values, replication statistics and signature age have their own health views.
    config_sections = {
        "forest": ("domains",), "forest.domains": ("domains",),
        "authentication": None, "authentication_objects": None, "delegation": ("rows",),
        "host.audit": None, "host.firewall": None, "host.lsa": None, "host.smb": None,
        "host.laps_effective": ("backup_directory", "encrypt_password", "password_length"),
        "host.sysmon": ("configuration_present", "event_channel_enabled", "last_configuration_event"),
        "host.defender": ("antivirus", "real_time", "behavior_monitor", "ioav"),
    }
    for key, selected in config_sections.items():
        left, right = before.sections.get(key), after.sections.get(key)
        if not left or not right:
            continue
        usable = left.evidence.visibility.usable and right.evidence.visibility.usable
        if not usable and left.evidence.visibility == right.evidence.visibility:
            continue
        if left.evidence.source.casefold() != right.evidence.source.casefold():
            continue
        fields = [
            name for name in selected or sorted(left.values.keys() | right.values.keys())
            if left.values.get(name) != right.values.get(name)
        ]
        if fields or not usable:
            results.append({
                "change": "SETTING_CHANGED" if same_scope and usable else "VISIBILITY_CHANGED",
                "object": key, "fields": fields, "evidence": [left.evidence.id, right.evidence.id],
            })
    return results


def make_operation(
    kind: str, target: ObjectRef, requirement: str, before, after, *, target_id: str | None = None,
    member: ObjectRef | None = None, member_id: str | None = None, dependencies: list[str] | None = None,
) -> Operation:
    privilege, risk, verify, rollback = {
        "create": ("Create child for the object class", "medium", "Read the new DN, GUID, class and required attributes",
                   "Delete the newly created GUID only if unmodified and empty of dependent objects"),
        "describe": ("Write description", "low", "Read the description by GUID", "Restore the captured description"),
        "member": ("Write member on the scoped group", "high", "Read the direct membership of the identified principals",
                   "Restore the captured direct membership"),
        "disable": ("Write userAccountControl", "high", "Read the account disabled bit by GUID",
                    "Restore the captured enabled state if other account flags are unchanged"),
    }[kind]
    return Operation(
        id=operation_id(kind, target, member), kind=kind, target=target, member=member,
        before=before, after=after, target_id=target_id, member_id=member_id, requirement_id=requirement,
        privilege=privilege, dependencies=dependencies or [], risk=risk, verification=verify, rollback=rollback,
    )


def plan_digest(plan: Plan) -> str:
    return digest(plan.model_dump(mode="json", exclude={"digest"}))


def compile_windows(snapshot: Snapshot, desired: DesiredState, findings: list[Finding], controls: list[WindowsControl]):
    approved = {item.id: item for item in controls}
    sources = {item.requirement_id: item for item in desired.requirements if isinstance(item.intent, WindowsIntent)}
    operations, blockers, boundaries = [], [], set()
    for finding in findings:
        item = sources.get(finding.requirement_id)
        if not item:
            continue
        intent = item.intent
        control = approved.get(intent.control)
        if not control or not control.allows(intent.desired) or not item.trace:
            blockers.append(f"Windows control {intent.control} requires enrollment, a supported value and an approved source.")
            continue
        if finding.status != "DIFFERENT":
            continue
        before = WindowsState.model_validate(snapshot.sections[f"native.{intent.control}"].values["state"])
        if not control.allows(before.value) or before.value == intent.desired:
            blockers.append(f"Windows control {intent.control} has a configuration outside supported restoration.")
            continue
        if control.boundary in boundaries:
            blockers.append(f"Multiple changes share one native state boundary at {intent.control}.")
            continue
        boundaries.add(control.boundary)
        privilege = {
            "gpo_registry": "Edit settings on the enrolled pilot GPO",
            "gpo_link": "Write the Group Policy link on the enrolled pilot OU",
            "smb_share": "Manage the enrolled SMB share security descriptor",
            "ntfs": "Write the DACL on the enrolled Windows directory",
            "ou_delegation": "Write the DACL on the enrolled pilot OU",
        }[control.target.kind]
        operations.append(WindowsOperation(
            id=digest(["windows", control.model_dump(mode="json")])[:24],
            target=WindowsRef(path=control.id), control=control, before=before,
            after=intent.desired, requirement_id=item.requirement_id, privilege=privilege,
            verification="Read the exact target through an independent Windows session and check unchanged surrounding state",
            rollback="Restore the captured value or ACE if target identity and the verified revision still match",
        ))
    operations.sort(key=lambda operation: (isinstance(operation.control.target, GpoLinkControl), operation.target.path))
    for operation in operations:
        target = operation.control.target
        if isinstance(target, GpoLinkControl):
            operation.dependencies = [
                setting.id for setting in operations if isinstance(setting.control.target, GpoRegistryControl)
                and setting.control.target.gpo_id.casefold() == target.gpo_id.casefold()
            ]
    return operations, blockers


def compile_plan(snapshot: Snapshot, desired: DesiredState, scope_dn: str | None, requester: str, *,
                 configuration_digest: str = "", windows_controls: list[WindowsControl] | None = None) -> Plan:
    if snapshot.profile != desired.profile:
        raise ValueError("Desired state and snapshot profiles differ")
    scope = scope_of(snapshot, scope_dn)
    if not scope:
        raise ValueError("A discovered, explicitly approved managed OU is required")
    base = {item.requirement_id: item.intent for item in desired.requirements}
    findings = compare(snapshot, desired, scope_dn)
    blockers = []
    for finding in findings:
        intent = base[finding.requirement_id]
        if isinstance(intent, AssertionIntent):
            if intent.deployment_gate and finding.status != "MATCH":
                blockers.append(f"Configuration gate {finding.requirement_id} is {finding.status.lower()}")
        elif finding.status == "UNKNOWN":
            blockers.append(f"Unverified state for {finding.requirement_id}")
    blockers.extend(f"Contradictory desired intents for {key}" for key in contradictions(desired.requirements))
    operations: list[Operation] = []
    creates: dict[str, str] = {}
    missing = [
        (base[f.requirement_id], f.requirement_id) for f in findings if f.status == "MISSING"
    ]
    used_dns: set[str] = set()
    for intent, source in sorted(missing, key=lambda pair: (pair[0].target.path.count("/"), pair[0].target.key)):
        ref = intent.target
        if intent.require_existing:
            blockers.append(f"Existing account required for {source}")
            continue
        dn = managed_dn(ref, scope.dn).casefold()
        if dn in used_dns:
            blockers.append(f"Conflicting target names at {ref.path}")
            continue
        used_dns.add(dn)
        parent = ObjectRef(kind="ou", path=ref.parent) if ref.parent else None
        if parent and not (parent.key in creates or scope.locate(parent)):
            blockers.append(f"Missing managed parent OU for {ref.path}")
            continue
        expected = {"kind": ref.kind, "description": intent.description}
        if ref.kind == "group":
            expected["group_type"] = "GlobalSecurity"
        elif ref.kind == "user":
            expected["enabled"] = False
        op = make_operation(
            "create", ref, source, None, expected,
            dependencies=[creates[parent.key]] if parent and parent.key in creates else [],
        )
        creates[ref.key] = op.id
        operations.append(op)

    for found in sorted(findings, key=lambda item: (item.target, item.requirement_id)):
        if found.status != "DIFFERENT":
            continue
        intent = base[found.requirement_id]
        if isinstance(intent, (AssertionIntent, WindowsIntent)):
            continue
        ref = target_ref(intent)
        entity = scope.locate(ref)
        if isinstance(intent, MembershipIntent):
            if intent.require_existing:
                blockers.append(f"Existing membership required for {found.requirement_id}")
                continue
            member = scope.locate(intent.member)
            if (not entity and ref.key not in creates) or (not member and intent.member.key not in creates):
                blockers.append(f"Both membership participants must exist or be approved for creation ({found.requirement_id})")
                continue
            if (entity and entity.kind != "group") or (member and member.kind != intent.member.kind):
                blockers.append(f"Unexpected membership participant class ({found.requirement_id})")
                continue
            if (
                (entity and entity.attributes.get("admin_count") == 1)
                or (member and member.attributes.get("admin_count") == 1)
            ):
                blockers.append(f"Protected account or group in {found.requirement_id}")
                continue
            deps = sorted({creates[r.key] for r in (ref, intent.member) if r.key in creates})
            operations.append(make_operation(
                "member", ref, found.requirement_id, found.observed, found.expected,
                member=intent.member, target_id=entity.id if entity else None, member_id=member.id if member else None,
                dependencies=deps,
            ))
            continue
        if entity.attributes.get("admin_count") == 1:
            blockers.append(f"Protected account or group in {found.requirement_id}")
            continue
        for attribute, kind in (("description", "describe"), ("enabled", "disable")):
            if attribute in found.expected and found.expected[attribute] != found.observed[attribute]:
                operations.append(make_operation(kind, ref, found.requirement_id, found.observed[attribute],
                                                 found.expected[attribute], target_id=entity.id))

    unique: dict[str, Operation] = {}
    for op in operations:
        if op.id in unique and unique[op.id].after != op.after:
            blockers.append(f"Conflicting operations for {op.target.path}")
        unique.setdefault(op.id, op)
    native, native_blockers = compile_windows(snapshot, desired, findings, windows_controls or [])
    blockers.extend(native_blockers)
    plan = Plan(
        profile=snapshot.profile, snapshot_id=snapshot.id, desired_id=desired.id, desired_version=desired.version,
        requested_by=requester, scope_dn=scope.dn, scope_id=scope.identity,
        configuration_digest=configuration_digest, operations=[*unique.values(), *native],
        blockers=sorted(set(blockers)), digest="",
    )
    return plan.model_copy(update={"digest": plan_digest(plan)})


class Impact(Contract):
    affected_users: list[str]
    affected_computers: list[str]
    affected_groups: list[str]
    affected_policies: list[str]
    related_resources: list[str]
    introduced_cycles: list[str]
    hypotheses: list[str]
    evidence_ids: list[str]
    risk: str
    risk_factors: list[str]
    affected_ids: list[str] = []
    projected_changes: list[dict] = []
    access_projections: list[dict] = []
    access_pairs_not_evaluated: int = 0


def reachable(start: str, adjacency: dict[str, set[str]]) -> set[str]:
    visited = {start}
    pending = deque([start])
    while pending:
        for item in adjacency.get(pending.popleft(), ()):
            if item not in visited:
                visited.add(item)
                pending.append(item)
    return visited - {start}


def project_resource(snapshot: Snapshot, operation: WindowsOperation, resolver: PrincipalResolver):
    target = operation.control.target
    if not isinstance(target, (ShareControl, NtfsControl)):
        return None
    resource = next((
        item for item in snapshot.entities if item.kind == "resource" and item.evidence.visibility.usable
        and item.name.casefold() == target.share.casefold()
        and str(item.attributes.get("path", "")).casefold() == target.local_path.casefold()
    ), None)
    if not resource:
        return None
    field = "share_access" if isinstance(target, ShareControl) else "ntfs_acl"
    seen = resource.attributes.get(field)
    if not isinstance(seen, list):
        return None
    candidates = [
        index for index, entry in enumerate(seen) if isinstance(entry, dict) and str(entry.get("access", "")).casefold() == "allow"
        and not entry.get("inherited") and resolver.resolve(entry, resource.evidence).sid == target.trustee.sid
    ]
    if operation.after and not candidates:
        entry = {"sid": target.trustee.sid, "access": "Allow", "rights": target.rights}
        if isinstance(target, NtfsControl):
            entry["rights_mask"] = 1 if target.rights == "read" else 3
        # Explicit allows precede inherited ACEs in the supported canonical DACL.
        start = next((index for index, item in enumerate(seen) if isinstance(item, dict) and item.get("inherited")), len(seen))
        seen.insert(start, entry)
    elif operation.after is False and len(candidates) == 1:
        del seen[candidates[0]]
    else:
        return None
    return resource


def access_projections(snapshot: Snapshot, projected: Snapshot, affected: set[str], resources: set[str]):
    users = sorted(item.id for item in snapshot.entities if item.kind == "user" and item.id in affected
                   and item.evidence.visibility.usable)
    resources = sorted(resources)
    if not users or not resources:
        return [], 0
    limit = 120
    omitted = max(0, len(users) * len(resources) - limit)
    before = AccessEvaluator(snapshot)
    after = AccessEvaluator(projected)
    rows = []
    for principal in users:
        for resource in resources:
            if len(rows) >= limit:
                return rows, omitted
            actual = before.calculate(principal, resource, "list")
            forecast = after.calculate(principal, resource, "list")
            rows.append({
                "principal_id": principal, "resource_id": resource, "operation": "list", "before": actual["status"],
                "after": forecast["status"], "evidence_ids": sorted(set(actual["evidence_ids"] + forecast["evidence_ids"])),
            })
    return rows, omitted


def simulate(snapshot: Snapshot, plan: Plan) -> Impact:
    if snapshot.id != plan.snapshot_id or not (scope := scope_of(snapshot, plan.scope_dn)):
        raise ValueError("Plan and snapshot scope do not match")
    adjacency = defaultdict(set)
    names = {item.id: (item.kind, item.name) for item in snapshot.entities}
    by_dn = {item.dn.casefold(): item.id for item in snapshot.entities if item.dn}
    evidence: set[str] = set()
    affected: set[str] = set()
    cycles = set()
    for edge in snapshot.relationships:
        if edge.kind == "member_of":
            adjacency[edge.source_id].add(edge.target_id)
            evidence.add(edge.evidence_id)
    before = {key: set(value) for key, value in adjacency.items()}

    def identifier(ref: ObjectRef) -> str:
        entity = scope.locate(ref)
        if entity:
            evidence.add(entity.evidence.id)
            return entity.id
        identity = "proposed:" + ref.key
        names[identity] = (ref.kind, ref.name)
        return identity

    for operation in plan.operations:
        if isinstance(operation, WindowsOperation):
            evidence.add(snapshot.sections[f"native.{operation.control.id}"].evidence.id)
            continue
        target = identifier(operation.target)
        affected.add(target)
        if operation.member:
            member = identifier(operation.member)
            affected.add(member)
            if operation.after:
                adjacency[member].add(target)
                if member in reachable(target, adjacency):
                    cycles.add(operation.target.path)
            else:
                adjacency[member].discard(target)
    for principal in set(before) | set(adjacency):
        difference = reachable(principal, before) ^ reachable(principal, adjacency)
        if difference:
            affected.add(principal)
            affected.update(difference)

    policy_names = set()
    resource_names = set()
    resource_ids = set()
    projected = snapshot.model_copy(deep=True)
    resolver = PrincipalResolver(snapshot)
    unresolved_controls = []
    changed = []
    for operation in plan.operations:
        before_value = operation.before.value if isinstance(operation, WindowsOperation) else operation.before
        changed.append({"operation_id": operation.id, "target": operation.target.key, "before": before_value, "after": operation.after})
        if isinstance(operation, WindowsOperation):
            target = operation.control.target
            if isinstance(target, (GpoLinkControl, GpoRegistryControl, DelegationControl)):
                affected.update({
                    item.id for item in snapshot.entities if item.dn and (
                        item.dn.casefold().endswith("," + target.pilot_ou.casefold()) or item.dn.casefold() == target.pilot_ou.casefold()
                    )
                })
            if isinstance(target, (GpoLinkControl, GpoRegistryControl)):
                policy_names.add(target.name)
            if not isinstance(target, (GpoLinkControl, GpoRegistryControl)):
                group = next((item for item in snapshot.entities if item.kind == "group" and item.sid == target.trustee.sid), None)
                if group:
                    affected.add(group.id)
                    affected.update(principal for principal in adjacency if group.id in reachable(principal, adjacency))
            if isinstance(target, (ShareControl, NtfsControl)):
                resource_names.add(target.share)
                resource = project_resource(projected, operation, resolver)
                if resource:
                    resource_ids.add(resource.id)
                else:
                    unresolved_controls.append(operation.control.id)
            continue
        candidate = managed_dn(operation.target, plan.scope_dn)
        while (candidate := parent_dn(candidate)):
            parent = by_dn.get(candidate.casefold())
            for edge in snapshot.relationships:
                if edge.kind == "linked_policy" and edge.source_id == parent:
                    policy_names.add(names[edge.target_id][1])
                    evidence.add(edge.evidence_id)
    affected_group_ids = {key for key in affected if names.get(key, ("", ""))[0] == "group"}
    for entity in snapshot.entities:
        if entity.kind != "resource" or not entity.evidence.visibility.usable:
            continue
        layer_acls = [entity.attributes.get(field) for field in ("share_access", "ntfs_acl")]
        acls = [entry for layer in layer_acls if isinstance(layer, list) for entry in layer]
        principals = [resolver.resolve(entry, entity.evidence).entity for entry in acls if isinstance(entry, dict)]
        if any(item and item.id in affected_group_ids for item in principals):
            resource_names.add(entity.name)
            resource_ids.add(entity.id)
            evidence.add(entity.evidence.id)
    existing = {item.id for item in snapshot.entities}
    # Apply graph deltas to a copy for calculating resource-side predictions.
    membership = {(edge.source_id, edge.target_id): edge for edge in snapshot.relationships if edge.kind == "member_of"}
    for (left, right), edge in membership.items():
        if right not in adjacency.get(left, set()):
            projected.relationships.remove(edge)
    membership_evidence = snapshot.sections.get("membership")
    if membership_evidence:
        for left, linked in adjacency.items():
            for right in linked:
                if left in existing and right in existing and (left, right) not in membership:
                    projected.relationships.append(Relationship(
                        source_id=left, target_id=right, kind="member_of", evidence_id=membership_evidence.evidence.id,
                    ))
    predictions, omitted = access_projections(snapshot, projected, affected, resource_ids)
    tiers = {"low": 0, "medium": 1, "high": 2}
    risk = max((op.risk for op in plan.operations), key=tiers.get, default="low")
    factors = sorted({f"{op.kind} requires {op.privilege.lower()}" for op in plan.operations})
    hypotheses = [
        "Nested memberships are calculated from the observed graph. Token construction, ACL precedence and application access require a native pilot.",
        "Linked policies are candidates from ancestor containers. Security and WMI filtering, inheritance and effective settings require native policy results.",
    ]
    if not snapshot.complete:
        hypotheses.append("Discovery contains coverage gaps. Additional dependencies can exist.")
    if unresolved_controls:
        hypotheses.append("Resource evidence could not be projected for " + ", ".join(unresolved_controls) + ".")
    return Impact(
        affected_users=sorted(names[key][1] for key in affected if names.get(key, ("", ""))[0] == "user"),
        affected_computers=sorted(names[key][1] for key in affected if names.get(key, ("", ""))[0] == "computer"),
        affected_groups=sorted(names[key][1] for key in affected if names.get(key, ("", ""))[0] == "group"),
        affected_policies=sorted(policy_names), related_resources=sorted(resource_names),
        introduced_cycles=sorted(cycles), hypotheses=hypotheses, evidence_ids=sorted(evidence), risk=risk,
        risk_factors=factors, affected_ids=sorted(affected | resource_ids), projected_changes=changed,
        access_projections=predictions, access_pairs_not_evaluated=omitted,
    )
