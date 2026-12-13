"""Project observed ACL records and explicit desired-state conflicts into the identity graph."""
from collections import defaultdict, deque

from pydantic import Field

from .access import acl_graph
from .models import Contract, DesiredState, MembershipIntent, Relationship, Snapshot, new_id, utcnow
from .planning import access_projections, compare, digest, reachable, scope_of


class MembershipRemoval(Contract):
    member_id: str = Field(min_length=1, max_length=512)
    group_id: str = Field(min_length=1, max_length=512)


def prohibited_memberships(snapshot: Snapshot, desired: DesiredState | None, scope_dn: str | None) -> list[dict]:
    scope = scope_of(snapshot, scope_dn)
    if not desired or not scope:
        return []
    entities = {entity.id: entity for entity in snapshot.entities if entity.evidence.visibility.usable}
    incoming = defaultdict(list)
    for edge in snapshot.relationships:
        if edge.kind == "member_of" and edge.source_id in entities and edge.target_id in entities:
            incoming[edge.target_id].append(edge)
    paths_by_group: dict[str, dict[str, Relationship]] = {}
    findings = []
    for requirement in desired.requirements:
        intent = requirement.intent
        if not isinstance(intent, MembershipIntent) or intent.present:
            continue
        member, group = scope.locate(intent.member), scope.locate(intent.group)
        if not member or not group or member.id not in entities or group.id not in entities:
            continue
        if group.id not in paths_by_group:
            paths: dict[str, Relationship] = {}
            queue = deque([group.id])
            while queue:
                for edge in incoming[queue.popleft()]:
                    if edge.source_id != group.id and edge.source_id not in paths:
                        paths[edge.source_id] = edge
                        queue.append(edge.source_id)
            paths_by_group[group.id] = paths
        paths = paths_by_group[group.id]
        if member.id not in paths:
            continue
        nodes = [member.id]
        citations = {member.evidence.id, group.evidence.id}
        while nodes[-1] != group.id:
            edge = paths[nodes[-1]]
            nodes.append(edge.target_id)
            citations.add(edge.evidence_id)
        findings.append({
            "source_id": member.id, "target_id": group.id, "requirement_id": requirement.requirement_id,
            "path": nodes, "evidence_ids": sorted(citations),
        })
    return findings


def simulate_removal(snapshot: Snapshot, change: MembershipRemoval, desired: DesiredState | None, scope_dn: str | None) -> dict:
    entities = {item.id: item for item in snapshot.entities if item.evidence.visibility.usable}
    member = entities.get(change.member_id)
    group = entities.get(change.group_id)
    if not member or member.kind not in {"user", "group", "computer"} or not group or group.kind != "group":
        raise ValueError("Choose an observed principal and directory group")
    membership = snapshot.sections.get("membership")
    if membership and membership.evidence.method == "Get-ADGroupMember / primaryGroupID" and any(
        edge.kind == "member_of" and edge.source_id == member.id and edge.target_id == group.id
        and edge.attributes.get("primary") is True for edge in snapshot.relationships
    ):
        raise ValueError("Refresh discovery to distinguish explicit membership from primary membership")
    reverse = defaultdict(set)
    removed = []
    retained = []
    for index, edge in enumerate(snapshot.relationships):
        if edge.kind == "member_of":
            reverse[edge.target_id].add(edge.source_id)
            if edge.source_id == member.id and edge.target_id == group.id:
                if edge.attributes.get("primary") is not True:
                    removed.append((index, edge))
                    continue
        retained.append(edge)
    if not removed:
        raise ValueError("The snapshot contains no removable direct membership for the selected pair")
    projected = snapshot.model_copy(update={"relationships": retained})
    access, omitted = access_projections(
        snapshot, projected, reachable(member.id, reverse) | {member.id},
        {item.id for item in entities.values() if item.kind == "resource"},
    )
    before = prohibited_memberships(snapshot, desired, scope_dn)
    after = prohibited_memberships(projected, desired, scope_dn)
    restored_edges = retained.copy()
    for index, edge in removed:
        restored_edges.insert(index, edge)
    restored = projected.model_copy(update={"relationships": restored_edges})
    source_digest = digest(snapshot.model_dump(mode="json"))
    return {
        "id": new_id(), "version": 0, "schema_version": 1, "mode": "simulation",
        "created_at": utcnow().isoformat(), "snapshot_id": snapshot.id, "snapshot_version": snapshot.version,
        "snapshot_digest": source_digest, "desired_id": desired.id if desired else None,
        "change": change.model_dump(), "evidence_ids": sorted({edge.evidence_id for _, edge in removed}),
        "access": access, "access_pairs_not_evaluated": omitted,
        "policy_violations_before": before, "policy_violations_after": after,
        "rollback_verified": digest(restored.model_dump(mode="json")) == source_digest,
    }


def access_links(snapshot: Snapshot) -> tuple[list[Relationship], int]:
    result = acl_graph(snapshot)
    return result["relationships"], result["unmapped_acl_entries"]


def graph_context(snapshot: Snapshot, desired: DesiredState | None, scope_dn: str | None) -> dict:
    graph = acl_graph(snapshot)
    mismatches = []
    scope = scope_of(snapshot, scope_dn)
    if scope and desired:
        findings = {item.requirement_id: item for item in compare(snapshot, desired, scope_dn)}
        for item in desired.requirements:
            intent = item.intent
            finding = findings[item.requirement_id]
            if not isinstance(intent, MembershipIntent) or intent.present or finding.observed is not True:
                continue
            member, group = scope.locate(intent.member), scope.locate(intent.group)
            if member and group:
                mismatches.append({
                    "source_id": member.id, "target_id": group.id, "requirement_id": item.requirement_id,
                    "evidence_ids": finding.evidence_ids,
                })
    return graph | {"membership_conflicts": mismatches,
                    "prohibited_memberships": prohibited_memberships(snapshot, desired, scope_dn)}
