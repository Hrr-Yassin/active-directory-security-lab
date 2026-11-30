"""Project observed ACL records and explicit desired-state conflicts into the identity graph."""
from .access import acl_graph
from .models import DesiredState, MembershipIntent, Relationship, Snapshot
from .planning import compare, scope_of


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
    return graph | {"membership_conflicts": mismatches}
