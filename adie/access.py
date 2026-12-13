"""Resource-side candidate access from observed Windows ACL and identity facts."""

from collections import defaultdict, deque
from dataclasses import dataclass
from functools import cached_property
import re
from typing import Literal

from .models import Entity, Evidence, Relationship, Snapshot, Visibility

SID = re.compile(r"^S-1-\d{1,16}(?:-\d{1,10}){1,15}$", re.I)
WELL_KNOWN = {
    "S-1-1-0": ("Everyone",),
    "S-1-3-0": ("CREATOR OWNER",),
    "S-1-3-1": ("CREATOR GROUP",),
    "S-1-3-4": ("OWNER RIGHTS",),
    "S-1-5-2": ("NT AUTHORITY\\NETWORK", "NETWORK"),
    "S-1-5-4": ("NT AUTHORITY\\INTERACTIVE", "INTERACTIVE"),
    "S-1-5-6": ("NT AUTHORITY\\SERVICE", "SERVICE"),
    "S-1-5-7": ("NT AUTHORITY\\ANONYMOUS LOGON", "ANONYMOUS LOGON"),
    "S-1-5-9": ("NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS", "ENTERPRISE DOMAIN CONTROLLERS"),
    "S-1-5-10": ("NT AUTHORITY\\SELF", "SELF"),
    "S-1-5-11": ("NT AUTHORITY\\Authenticated Users", "Authenticated Users"),
    "S-1-5-15": ("NT AUTHORITY\\This Organization",),
    "S-1-5-18": ("NT AUTHORITY\\SYSTEM", "SYSTEM"),
    "S-1-5-19": ("NT AUTHORITY\\LOCAL SERVICE", "LOCAL SERVICE"),
    "S-1-5-20": ("NT AUTHORITY\\NETWORK SERVICE", "NETWORK SERVICE"),
    "S-1-5-32-544": ("BUILTIN\\Administrators",),
    "S-1-5-32-545": ("BUILTIN\\Users",),
    "S-1-5-32-546": ("BUILTIN\\Guests",),
    "S-1-5-32-548": ("BUILTIN\\Account Operators",),
    "S-1-5-32-549": ("BUILTIN\\Server Operators",),
    "S-1-5-32-550": ("BUILTIN\\Print Operators",),
    "S-1-5-32-551": ("BUILTIN\\Backup Operators",),
    "S-1-5-32-554": ("BUILTIN\\Pre-Windows 2000 Compatible Access",),
    "S-1-5-32-555": ("BUILTIN\\Remote Desktop Users",),
    "S-1-5-32-562": ("BUILTIN\\Distributed COM Users",),
    "S-1-5-32-580": ("BUILTIN\\Remote Management Users",),
}
ALIASES = {name.casefold(): sid for sid, names in WELL_KNOWN.items() for name in names}
ACCESS_FIELDS = (
    "access", "rights", "rights_mask", "permission", "inherited", "inheritance", "inherit_only",
    "object_type", "inherited_object_type",
)


@dataclass(frozen=True)
class ResolvedPrincipal:
    sid: str | None
    entity: Entity | None
    category: str


class PrincipalResolver:
    def __init__(self, snapshot: Snapshot):
        domain = snapshot.sections.get("domain")
        facts = domain.values if domain and domain.evidence.visibility.usable else {}
        self.netbios = str(facts.get("netbios", "")).casefold()
        self.domain_prefixes = {
            item.sid.rpartition("-")[0].upper() for item in snapshot.entities
            if item.sid and item.evidence.visibility.usable and item.kind in {"user", "group", "computer"}
            and item.sid.upper().startswith("S-1-5-21-") and snapshot.base_dn and item.dn
            and item.dn.casefold().endswith("," + snapshot.base_dn.casefold())
        }
        self.by_sid: dict[str, list[Entity]] = defaultdict(list)
        self.by_account: dict[str, list[Entity]] = defaultdict(list)
        for entity in snapshot.entities:
            if entity.sid and entity.evidence.visibility.usable:
                self.by_sid[entity.sid.upper()].append(entity)
                account = entity.attributes.get("account")
                under_domain = snapshot.base_dn and entity.dn and entity.dn.casefold().endswith("," + snapshot.base_dn.casefold())
                if self.netbios and under_domain and isinstance(account, str):
                    self.by_account[f"{self.netbios}\\{account.casefold()}"].append(entity)

    def resolve(self, entry: dict, evidence: Evidence) -> ResolvedPrincipal:
        trustee = str(entry.get("trustee") or "").strip()
        explicit = str(entry.get("sid") or "").strip()
        sid = explicit.upper() if SID.fullmatch(explicit) else trustee.upper() if SID.fullmatch(trustee) else None
        if sid is None:
            alias = ALIASES.get(trustee.casefold())
            accounts = self.by_account.get(trustee.casefold(), [])
            if len(accounts) == 1:
                sid = accounts[0].sid.upper()
            elif alias:
                sid = alias
        observed = self.by_sid.get(sid, [])
        if len(observed) == 1:
            return ResolvedPrincipal(sid, observed[0], "collected_identity")
        if len(observed) > 1:
            return ResolvedPrincipal(sid, None, "ambiguous_collected_sid")
        if sid in WELL_KNOWN:
            category = "builtin_principal" if sid.startswith("S-1-5-32-") else "well_known_principal"
            entity = Entity(
                id=f"principal:{sid}", kind=category, name=WELL_KNOWN[sid][0], sid=sid,
                evidence=evidence, attributes={"resolution": category},
            )
            return ResolvedPrincipal(sid, entity, category)
        if sid and sid.rpartition("-")[0] in self.domain_prefixes:
            reason = "domain_identity_outside_inventory"
        elif sid and sid.startswith("S-1-5-32-"):
            reason = "builtin_identity_unidentified"
        elif trustee and "\\" in trustee and trustee.partition("\\")[0].casefold() != self.netbios:
            source = evidence.source.partition(".")[0].casefold()
            reason = "local_identity_unobserved" if trustee.partition("\\")[0].casefold() == source else "external_identity_unobserved"
        else:
            reason = "sid_unresolved" if sid else "trustee_unresolved"
        return ResolvedPrincipal(sid, None, reason)


def acl_graph(snapshot: Snapshot) -> dict:
    resolver = PrincipalResolver(snapshot)
    by_dn = {item.dn.casefold(): item for item in snapshot.entities if item.dn and item.evidence.visibility.usable}
    edges, unresolved, principals = [], [], {}
    categories: dict[str, int] = defaultdict(int)

    def record(entries, target: str | None, target_label: str, kind: str, evidence: Evidence):
        if not isinstance(entries, list):
            return
        for index, entry in enumerate(entries):
            resolution = resolver.resolve(entry, evidence) if isinstance(entry, dict) else ResolvedPrincipal(None, None, "invalid_entry")
            category = resolution.category if target else "target_outside_inventory"
            categories[category] += 1
            if not resolution.entity or not target:
                unresolved.append({"kind": kind, "target": target_label, "entry": index + 1, "reason": category,
                                   "principal_reason": resolution.category, "evidence_id": evidence.id})
                continue
            if resolution.entity.id.startswith("principal:"):
                principals.setdefault(resolution.entity.id, resolution.entity)
            edges.append(Relationship(
                source_id=resolution.entity.id, target_id=target, kind=kind, evidence_id=evidence.id,
                attributes={key: entry[key] for key in ACCESS_FIELDS if key in entry} | {"resolution": category},
            ))

    delegation = snapshot.sections.get("delegation")
    if delegation and (delegation.evidence.visibility.usable or delegation.evidence.visibility == "PARTIALLY_OBSERVED"):
        for row in delegation.values.get("rows", []):
            if isinstance(row, dict) and isinstance(row.get("target"), str):
                target = by_dn.get(row["target"].casefold())
                record(row.get("entries"), target.id if target else None, row["target"], "directory_ace", delegation.evidence)
    for entity in snapshot.entities:
        if not entity.evidence.visibility.usable:
            continue
        if entity.kind == "resource":
            record(entity.attributes.get("share_access"), entity.id, entity.name, "share_ace", entity.evidence)
            record(entity.attributes.get("ntfs_acl"), entity.id, entity.name, "ntfs_ace", entity.evidence)
        elif entity.kind == "gpo":
            record(entity.attributes.get("permissions"), entity.id, entity.name, "policy_permission", entity.evidence)
    return {"relationships": edges, "principals": list(principals.values()), "unmapped_acl_entries": len(unresolved),
            "acl_resolution": {"total": len(edges) + len(unresolved), "resolved": len(edges),
                               "categories": dict(categories), "unresolved": unresolved}}


def aces_decision(entries, resolver: PrincipalResolver, resource: Entity, token: set[str], operation: str, *,
                  share: bool, possible: set[str]):
    if not isinstance(entries, list) or not share and resource.attributes.get("ntfs_canonical") is not True:
        return "UNKNOWN"
    matched = set()
    unknown = False
    for entry in entries:
        if not isinstance(entry, dict):
            unknown = True
            continue
        if entry.get("inherit_only"):
            continue
        principal = resolver.resolve(entry, resource.evidence)
        if principal.entity is None or principal.sid in {"S-1-3-0", "S-1-3-1", "S-1-3-4"}:
            unknown = True
            continue
        uncertain_membership = principal.sid in possible
        if principal.sid.startswith("S-1-5-32-") and principal.sid not in token and not uncertain_membership:
            unknown |= not (resource.attributes.get("directory_controller_sam") is True
                            and principal.category == "collected_identity")
            continue
        if principal.sid not in token and not uncertain_membership:
            continue
        rights = str(entry.get("rights", "")).casefold()
        mask = entry.get("rights_mask")
        if share:
            eligible = rights in ({"read", "change", "full"} if operation == "list" else {"change", "full"})
            unknown |= rights not in {"read", "change", "full"}
        else:
            eligible = type(mask) is int and bool(mask & (1 if operation == "list" else 2))
            unknown |= type(mask) is not int or bool(mask & 0xF0000000)
        if not eligible:
            continue
        if uncertain_membership:
            unknown = True
            continue
        effect = str(entry.get("access", "")).upper()
        if effect not in {"ALLOW", "DENY"}:
            unknown = True
            continue
        if not share:
            return "UNKNOWN" if unknown else effect
        matched.add(effect)
    if share and "DENY" in matched:
        return "DENY"
    return "UNKNOWN" if unknown else "ALLOW" if "ALLOW" in matched else "DENY"


class AccessEvaluator:
    """Reuse graph indexes and token projections for a single unchanged snapshot."""

    def __init__(self, snapshot: Snapshot):
        self.snapshot = snapshot
        self.entities = {item.id: item for item in snapshot.entities if item.evidence.visibility.usable}
        self._tokens: dict[str, tuple[set[str], set[str], bool]] = {}

    @cached_property
    def _membership_graph(self):
        membership = self.snapshot.sections.get("membership")
        usable = bool(membership and membership.evidence.visibility.usable)
        groups = {item.id: item for item in self.entities.values() if item.kind == "group"}
        outgoing: dict[str, set[str]] = defaultdict(set)
        for edge in self.snapshot.relationships:
            if edge.kind == "member_of":
                outgoing[edge.source_id].add(edge.target_id)
        possible: set[str] = set()
        if membership and membership.evidence.visibility == Visibility.PARTIALLY_OBSERVED:
            missing = membership.values.get("unresolved_member_group_ids")
            # These targets are recorded only when the complete native read lost
            # direct member references while resolving the graph.
            if isinstance(missing, list) and missing and all(isinstance(item, str) for item in missing):
                visited_groups = set(missing)
                pending = deque(sorted(visited_groups))
                usable = True
                while pending:
                    identifier = pending.popleft()
                    group = groups.get(identifier)
                    if not group or not group.sid or not SID.fullmatch(group.sid):
                        usable = False
                        break
                    possible.add(group.sid.upper())
                    parents = outgoing[identifier] - visited_groups
                    visited_groups.update(parents)
                    pending.extend(parents)
        return groups, outgoing, possible, usable

    @cached_property
    def _resolver(self) -> PrincipalResolver:
        return PrincipalResolver(self.snapshot)

    def observed_token(self, principal: Entity) -> tuple[set[str], set[str], bool]:
        if cached := self._tokens.get(principal.id):
            return cached
        groups, outgoing, possible, usable = self._membership_graph
        visited, queue = {principal.id}, deque([principal.id])
        # Denotes an ordinary authenticated SMB session in the snapshot model.
        token = {principal.sid.upper(), "S-1-1-0", "S-1-5-11", "S-1-5-2"}
        while queue:
            for identifier in outgoing[queue.popleft()] - visited:
                visited.add(identifier)
                group = groups.get(identifier)
                if not group or not group.sid or "category" not in group.attributes:
                    usable = False
                elif str(group.attributes["category"]).casefold() == "security":
                    token.add(group.sid.upper())
                    queue.append(identifier)
        rid = principal.attributes.get("primary_group_rid")
        if type(rid) is int:
            sid = f"{principal.sid.rpartition('-')[0]}-{rid}".upper()
            if sid not in token:
                usable = False
        result = token, possible - token, usable
        self._tokens[principal.id] = result
        return result

    def calculate(self, principal_id: str, resource_id: str, operation: Literal["list", "create"]) -> dict:
        principal, resource = self.entities.get(principal_id), self.entities.get(resource_id)
        if not principal or principal.kind != "user" or not resource or resource.kind != "resource":
            raise ValueError("Choose an observed directory user and SMB resource")
        source = {"principal_id": principal_id, "resource_id": resource_id, "operation": operation,
                  "evidence_ids": [principal.evidence.id, resource.evidence.id]}
        if not principal.sid or principal.attributes.get("enabled") is not True:
            return source | {"status": "UNKNOWN", "share": "UNKNOWN", "ntfs": "UNKNOWN",
                             "reason": "A currently enabled principal and its SID are required."}
        token, possible, bounded = self.observed_token(principal)
        if not bounded:
            if membership := self.snapshot.sections.get("membership"):
                source["evidence_ids"].append(membership.evidence.id)
            return source | {"status": "UNKNOWN", "share": "UNKNOWN", "ntfs": "UNKNOWN",
                             "reason": "The observed token membership is incomplete."}
        resolver = self._resolver
        share = aces_decision(resource.attributes.get("share_access"), resolver, resource, token, operation,
                              share=True, possible=possible)
        ntfs = aces_decision(resource.attributes.get("ntfs_acl"), resolver, resource, token, operation,
                             share=False, possible=possible)
        status = "CALCULATED_DENY" if "DENY" in {share, ntfs} else "CALCULATED_ALLOW" if share == ntfs == "ALLOW" else "UNKNOWN"
        return source | {"status": status, "share": share, "ntfs": ntfs, "evidence_ids": [
            *source["evidence_ids"], self.snapshot.sections["membership"].evidence.id,
        ], "reason": ("Unresolved member references can affect this resource's ACL decision. "
                       if possible and "UNKNOWN" in {share, ntfs} else "")
                      + "Candidate for a normal SMB logon using the observed token, share and root directory DACL. "
                        "Live verification is needed for local or dynamic groups, SID history, traversal, restricted tokens and applicable policies."}


def observed_token(snapshot: Snapshot, principal: Entity) -> tuple[set[str], set[str], bool]:
    return AccessEvaluator(snapshot).observed_token(principal)


def calculate(snapshot: Snapshot, principal_id: str, resource_id: str, operation: Literal["list", "create"]) -> dict:
    return AccessEvaluator(snapshot).calculate(principal_id, resource_id, operation)
