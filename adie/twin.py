"""Project observed ACL records and explicit desired-state conflicts into the identity graph."""
from .models import DesiredState, MembershipIntent, Relationship, Snapshot
from .planning import compare, scope_of


def access_links(snapshot: Snapshot) -> tuple[list[Relationship], int]:
    domain = snapshot.sections.get("domain")
    netbios = str(domain.values.get("netbios", "")).casefold() if domain and domain.evidence.visibility.usable else ""
    by_account = {}
    by_sid = {}
    by_dn = {}
    for entity in snapshot.entities:
        if not entity.evidence.visibility.usable:
            continue
        if entity.sid:
            by_sid[entity.sid.casefold()] = entity.id
        if entity.dn:
            by_dn[entity.dn.casefold()] = entity.id
        account = entity.attributes.get("account")
        if netbios and entity.sid and isinstance(account, str):
            by_account[netbios + "\\" + account.casefold()] = entity.id

    links = []
    unresolved = 0

    def record(entries, target: str | None, kind: str, evidence_id: str):
        nonlocal unresolved
        if not isinstance(entries, list):
            return
        for entry in entries:
            if not isinstance(entry, dict):
                unresolved += 1
                continue
            trustee = str(entry.get("trustee", "")).casefold()
            sid = entry.get("sid")
            principal = by_sid.get(sid.casefold()) if isinstance(sid, str) and sid else by_sid.get(trustee) or by_account.get(trustee)
            if not principal or not target:
                unresolved += 1
                continue
            links.append(Relationship(
                source_id=principal, target_id=target, kind=kind, evidence_id=evidence_id,
                attributes={key: entry[key] for key in (
                    "access", "rights", "permission", "inherited", "inheritance", "object_type", "inherited_object_type",
                ) if key in entry},
            ))

    delegation = snapshot.sections.get("delegation")
    if delegation and (delegation.evidence.visibility.usable or delegation.evidence.visibility == "PARTIALLY_OBSERVED"):
        for row in delegation.values.get("rows", []):
            if isinstance(row, dict) and isinstance(row.get("target"), str):
                record(row.get("entries"), by_dn.get(row["target"].casefold()), "directory_ace", delegation.evidence.id)
    for entity in snapshot.entities:
        if not entity.evidence.visibility.usable:
            continue
        if entity.kind == "resource":
            record(entity.attributes.get("share_access", []), entity.id, "share_ace", entity.evidence.id)
            record(entity.attributes.get("ntfs_acl", []), entity.id, "ntfs_ace", entity.evidence.id)
        elif entity.kind == "gpo":
            record(entity.attributes.get("permissions", []), entity.id, "policy_permission", entity.evidence.id)
    return links, unresolved


def graph_context(snapshot: Snapshot, desired: DesiredState | None, scope_dn: str | None) -> dict:
    links, unresolved = access_links(snapshot)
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
    return {"relationships": links, "unmapped_acl_entries": unresolved, "membership_conflicts": mismatches}
