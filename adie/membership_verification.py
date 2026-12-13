"""Independently compare observed direct group memberships over LDAPS."""
from collections import defaultdict
from uuid import UUID

from ldap3 import BASE

from .discovery import RawSection, evidence
from .ldap_directory import DirectoryError, open_ldap
from .models import Observation, Snapshot, Visibility, utcnow
from .settings import LdapEndpoint, Settings

SECTION = "verification.membership"
GROUP_LIMIT = 100


def read_entry(connection, dn, attributes):
    connection.search(dn, "(objectClass=*)", search_scope=BASE, attributes=attributes, size_limit=1)
    if connection.result.get("result") != 0:
        return {}
    entries = [row["raw_attributes"] for row in connection.response if row["type"] == "searchResEntry"]
    return entries[0] if len(entries) == 1 else {}


def compare_memberships(snapshot: Snapshot, connection) -> RawSection:
    method = "Independent LDAPS base-object reads"
    root = read_entry(connection, "", ["defaultNamingContext"])
    naming_context = root.get("defaultNamingContext", [])
    if not snapshot.base_dn or len(naming_context) != 1 or naming_context[0].decode().casefold() != snapshot.base_dn.casefold():
        return RawSection(status=Visibility.UNAVAILABLE, method=method, note="LDAP_NAMING_CONTEXT_MISMATCH")
    observed = snapshot.sections.get("membership")
    if not observed or not isinstance(groups_read := observed.values.get("direct_observed_groups"), list):
        return RawSection(status=Visibility.UNAVAILABLE, method=method, note="NO_OBSERVED_DIRECT_MEMBERSHIPS")

    entities = {item.id: item for item in snapshot.entities if item.dn and item.evidence.visibility.usable}
    represented_dns = {item.dn.casefold() for item in entities.values()}
    eligible = {key for key in groups_read if isinstance(key, str) and key in entities and entities[key].kind == "group"}
    members = defaultdict(set)
    for edge in snapshot.relationships:
        if edge.kind == "member_of" and edge.attributes.get("primary") is False and edge.target_id in eligible:
            principal = entities.get(edge.source_id)
            if principal:
                members[edge.target_id].add(principal.dn.casefold())

    matches = []
    differences = []
    inconclusive = []
    outside_inventory = []
    for identifier in sorted(eligible)[:GROUP_LIMIT]:
        group = entities[identifier]
        result = read_entry(connection, group.dn, ["objectGUID", "member"])
        guid = result.get("objectGUID", [])
        if len(guid) != 1 or len(guid[0]) != 16 or str(UUID(bytes_le=guid[0])).casefold() != identifier.casefold():
            inconclusive.append(identifier)
            continue
        # An omitted attribute may be empty or concealed by ACLs. A ranged
        # response also cannot establish the complete membership set.
        if not result.get("member") or any(attr.casefold().startswith("member;") for attr in result):
            inconclusive.append(identifier)
            continue
        actual = {value.decode().casefold() for value in result["member"]}
        outside = actual - represented_dns
        if outside:
            outside_inventory.append({"group_id": identifier, "member_count": len(outside)})
            actual -= outside
        expected = members[identifier]
        if actual == expected and not outside:
            matches.append(identifier)
        elif actual != expected:
            differences.append({"group_id": identifier, "added_count": len(actual - expected),
                                "missing_count": len(expected - actual)})
    omitted = max(0, len(eligible) - GROUP_LIMIT)
    complete = bool(matches) and not (inconclusive or differences or outside_inventory or omitted) and observed.evidence.visibility.usable
    return RawSection(
        status=Visibility.VERIFIED if complete else Visibility.PARTIALLY_OBSERVED
        if matches or differences or outside_inventory else Visibility.UNAVAILABLE,
        method=method,
        values={"eligible_groups": len(eligible), "matched_group_ids": matches, "differences": differences,
                "inconclusive_group_ids": inconclusive, "omitted_groups": omitted,
                "groups_with_outside_members": outside_inventory,
                "compared_evidence_id": observed.evidence.id},
    )


def verify_memberships(snapshot: Snapshot, settings: Settings, endpoint: LdapEndpoint) -> None:
    try:
        with open_ldap(endpoint, settings, read_only=True) as connection:
            section = compare_memberships(snapshot, connection)
    except (DirectoryError, UnicodeError) as error:
        code = error.code if isinstance(error, DirectoryError) else "INVALID_LDAP_VALUE"
        visibility = Visibility.ACCESS_DENIED if code in {"LDAP_BIND_49", "LDAP_INVALID_CREDENTIALS"} else Visibility.UNAVAILABLE
        section = RawSection(status=visibility, method="Independent LDAPS base-object reads", note=code)
    fact = evidence(snapshot, endpoint.host, utcnow(), SECTION, section)
    snapshot.sections[SECTION] = Observation(evidence=fact, values=section.values)
