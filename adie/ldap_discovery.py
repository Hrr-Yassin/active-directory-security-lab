"""Directory inventory through a certificate-validated LDAP reader."""
from uuid import UUID

from ldap3 import BASE, LEVEL, SUBTREE
from ldap3.protocol.formatters.formatters import format_sid
from ldap3.utils.dn import parse_dn

from .discovery import RawInventory, RawLink, RawObject, RawSection, evidence, normalize
from .ldap_directory import DirectoryError, open_ldap
from .membership_verification import read_entry
from .models import Observation, Snapshot, Visibility, utcnow
from .settings import HOST, LDAP_DISCOVERY_SECTIONS, Profile, Settings

METHOD = "LDAPS directory discovery"
FILTERS = {
    "ou": "(objectCategory=organizationalUnit)",
    "user": "(&(objectCategory=person)(objectClass=user))",
    "computer": "(objectCategory=computer)",
    "group": "(objectCategory=group)",
}
ATTRIBUTES = {
    "ou": ["description"],
    "user": ["description", "sAMAccountName", "userAccountControl", "primaryGroupID"],
    "computer": ["dNSHostName", "operatingSystem", "userAccountControl", "primaryGroupID"],
    "group": ["description", "sAMAccountName", "groupType", "member"],
}
PAGE_CONTROL = "1.2.840.113556.1.4.319"
FOREST_DOMAINS = "forest.domains"
DOMAIN_PARTITIONS = "(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=3)(!(enabled=FALSE)))"
POLICY_FIELDS = {
    "minPwdLength": "minimum_length", "pwdHistoryLength": "history",
    "lockoutThreshold": "lockout_threshold", "ms-DS-MachineAccountQuota": "machine_account_quota",
}
POLICY_INTERVALS = {
    "minPwdAge": ("min_age_hours", 36_000_000_000), "maxPwdAge": ("max_age_days", 864_000_000_000),
    "lockoutDuration": ("lockout_minutes", 600_000_000), "lockOutObservationWindow": ("lockout_window_minutes", 600_000_000),
}


def scalar(attributes, name):
    values = attributes.get(name.casefold(), [])
    return values[0].decode("utf-8") if values else None


def rows(connection, base, depth, kind, limit):
    return paged_entries(connection, base, depth, FILTERS[kind],
                         ["objectGUID", "objectSid", "name", *ATTRIBUTES[kind]], limit)


def paged_entries(connection, base, depth, filter_, attributes, limit):
    results = []
    cookie = None
    referred = False
    while len(results) <= limit:
        connection.search(base, filter_, search_scope=depth, attributes=attributes,
                          paged_size=min(500, limit + 1 - len(results)), paged_cookie=cookie, paged_criticality=True)
        code = connection.result.get("result")
        if code != 0:
            return results, Visibility.ACCESS_DENIED if code == 50 else Visibility.UNAVAILABLE
        page = [item for item in connection.response if item["type"] == "searchResEntry"]
        referred = referred or any(item["type"] == "searchResRef" for item in connection.response)
        results.extend(page)
        control = connection.result.get("controls", {}).get(PAGE_CONTROL)
        if not control:
            return results[:limit], Visibility.PARTIALLY_OBSERVED
        next_cookie = control.get("value", {}).get("cookie")
        if len(results) > limit:
            return results[:limit], Visibility.PARTIALLY_OBSERVED
        if not next_cookie:
            return results, Visibility.PARTIALLY_OBSERVED if referred else Visibility.OBSERVED
        if not page:
            return results, Visibility.PARTIALLY_OBSERVED
        cookie = next_cookie
    return results[:limit], Visibility.PARTIALLY_OBSERVED


def domain_name(dn: str | None) -> str | None:
    if not dn:
        return None
    labels = dn.casefold().split(",")
    if any(not label.startswith("dc=") for label in labels):
        return None
    parts = [label[3:] for label in labels]
    name = ".".join(parts)
    valid = len(name) <= 253 and all(len(part) <= 63 and HOST.fullmatch(part) and "." not in part for part in parts)
    return name if valid else None


def forest_domain_observation(connection, root, forest_dn, home, limit) -> RawSection:
    method = "LDAPS forest configuration partition cross-references"
    config = scalar(root, "configurationNamingContext")
    if not config or config.casefold() != f"cn=configuration,{forest_dn.casefold()}":
        return RawSection(status=Visibility.UNAVAILABLE, method=method, note="LDAP_CONFIGURATION_CONTEXT_UNVERIFIED")
    entries, status = paged_entries(connection, f"CN=Partitions,{config}", LEVEL, DOMAIN_PARTITIONS,
                                    ["nCName", "dnsRoot"], limit)
    members = set()
    unresolved = 0
    for item in entries:
        attrs = {key.casefold(): value for key, value in item["raw_attributes"].items()}
        name = domain_name(scalar(attrs, "nCName"))
        dns_root = scalar(attrs, "dnsRoot")
        if name and dns_root and dns_root.casefold() == name:
            members.add(name)
        else:
            unresolved += 1
    required = {home.casefold(), domain_name(forest_dn)}
    if status == Visibility.OBSERVED and (unresolved or not required.issubset(members)):
        status = Visibility.PARTIALLY_OBSERVED
    if members and not status.usable:
        status = Visibility.PARTIALLY_OBSERVED
    return RawSection(status=status, method=method, values={"domains": sorted(members), "unresolved_references": unresolved})


def collect_ldap(connection, profile: Profile, requested: set[str]) -> RawInventory:
    root = {key.casefold(): value for key, value in read_entry(
        connection, "", ["defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext", "dnsHostName"],
    ).items()}
    base_dn = scalar(root, "defaultNamingContext")
    forest_dn = scalar(root, "rootDomainNamingContext")
    domain_dn = ",".join("DC=" + part for part in profile.expected_domain.split("."))
    forest = domain_name(forest_dn)
    if (not base_dn or base_dn.casefold() != domain_dn.casefold() or not forest
            or (profile.expected_forest and forest.casefold() != profile.expected_forest.casefold())):
        raise DirectoryError("LDAP_NAMING_CONTEXT_MISMATCH")
    base = profile.collection_base or base_dn
    parsed_base = parse_dn(base.casefold())
    parsed_domain = parse_dn(base_dn.casefold())
    if parsed_base[-len(parsed_domain):] != parsed_domain:
        raise DirectoryError("LDAP_COLLECTION_BASE_OUTSIDE_DOMAIN")
    depth = {"base": BASE, "one": LEVEL, "subtree": SUBTREE}[profile.collection_depth]
    source = scalar(root, "dnsHostName") or profile.ldap_discovery.host

    domain = {key.casefold(): value for key, value in read_entry(
        connection, base_dn, ["objectGUID", "objectSid", "pwdProperties", *POLICY_FIELDS, *POLICY_INTERVALS],
    ).items()}
    domain_guid = str(UUID(bytes_le=domain["objectguid"][0]))
    sections = {
        "domain": RawSection(status=Visibility.OBSERVED, method=METHOD,
                             values={"name": profile.expected_domain, "dn": base_dn,
                                     "sid": format_sid(domain["objectsid"][0]),
                                     "collection_base": base, "collection_depth": profile.collection_depth}),
        "forest": RawSection(status=Visibility.OBSERVED, method="LDAP RootDSE rootDomainNamingContext",
                             values={"name": forest}),
        FOREST_DOMAINS: forest_domain_observation(connection, root, forest_dn, profile.expected_domain, profile.query_limit),
    }
    forest_id = "forest:" + forest
    entities = [
        RawObject(id=forest_id, section="forest", kind="forest", name=forest),
        RawObject(id=domain_guid, section="domain", kind="domain", name=profile.expected_domain,
                  dn=base_dn, sid=sections["domain"].values["sid"]),
    ]
    links = [RawLink(source=forest_id, target=domain_guid, kind="contains", section="domain")]
    if "authentication" in requested:
        values = {name: int(value) for key, name in POLICY_FIELDS.items() if (value := scalar(domain, key)) is not None}
        for key, (name, divisor) in POLICY_INTERVALS.items():
            if (value := scalar(domain, key)) is not None and int(value) != -(2 ** 63):
                values[name] = abs(int(value)) / divisor
        if (bits := scalar(domain, "pwdProperties")) is not None:
            values.update(complexity=bool(int(bits) & 1), reversible_encryption=bool(int(bits) & 16))
        sections["authentication"] = RawSection(status=Visibility.OBSERVED if values else Visibility.UNAVAILABLE,
                                               method="LDAP default domain password policy", values=values)
    members: dict[str, list[bytes]] = {}
    ranged_groups = 0
    omitted_member_attributes = 0
    by_sid = {}
    principals = []
    for kind in FILTERS:
        if kind not in requested:
            continue
        items, visibility = rows(connection, base, depth, kind, profile.query_limit)
        sections[kind] = RawSection(status=visibility, method=METHOD,
                                    values={"count": len(items), "partial": not visibility.usable})
        for row in items:
            attrs = {key.casefold(): value for key, value in row["raw_attributes"].items()}
            guid = str(UUID(bytes_le=attrs["objectguid"][0]))
            sid = format_sid(attrs["objectsid"][0]) if attrs.get("objectsid") else None
            values = {}
            for ldap_key, key in (("description", "description"), ("sAMAccountName", "account"),
                                  ("dNSHostName", "fqdn"), ("operatingSystem", "os")):
                if (value := scalar(attrs, ldap_key)) is not None:
                    values[key] = value
            if (uac := scalar(attrs, "userAccountControl")) is not None:
                values["enabled"] = not bool(int(uac) & 2)
            if (rid := scalar(attrs, "primaryGroupID")) is not None:
                values["primary_group_rid"] = int(rid)
            if kind == "group":
                if (bits := scalar(attrs, "groupType")) is not None:
                    flags = int(bits)
                    values["category"] = "Security" if flags & 0x80000000 else "Distribution"
                    values["scope"] = {2: "Global", 4: "DomainLocal", 8: "Universal"}.get(flags & 14, "Unknown")
                if sid:
                    by_sid[sid] = guid
                if any(key.startswith("member;range=") for key in attrs):
                    ranged_groups += 1
                elif "member" not in attrs:
                    omitted_member_attributes += 1
                else:
                    members[guid] = attrs["member"]
            item = RawObject(id=guid, section=kind, kind=kind, name=scalar(attrs, "name") or row["dn"],
                             dn=row["dn"], sid=sid, attributes=values)
            entities.append(item)
            if kind in {"user", "computer"}:
                principals.append(item)

    if "membership" in requested:
        missing_primary = 0
        for item in principals:
            if item.sid and type(rid := item.attributes.get("primary_group_rid")) is int:
                target = by_sid.get(f"{item.sid.rpartition('-')[0]}-{rid}")
                if target:
                    links.append(RawLink(source=item.id, target=target, kind="member_of",
                                         section="membership", attributes={"primary": True}))
                else:
                    missing_primary += 1
            else:
                missing_primary += 1
        for target, dns in members.items():
            links.extend(RawLink(source=dn.decode(), target=target, kind="member_of",
                                 section="membership", attributes={"primary": False}) for dn in dns)
        partial = bool(ranged_groups or omitted_member_attributes or missing_primary or base.casefold() != base_dn.casefold()
                       or depth != SUBTREE or any(not sections[key].status.usable for key in ("user", "computer", "group")))
        sections["membership"] = RawSection(
            status=Visibility.PARTIALLY_OBSERVED if partial else Visibility.OBSERVED, method=METHOD,
            values={"groups": len(by_sid), "direct_observed_groups": sorted(members),
                    "ranged_groups": ranged_groups, "omitted_member_attributes": omitted_member_attributes,
                    "missing_primary": missing_primary, "partial": partial},
        )
    return RawInventory(source=source, captured_at=utcnow(), domain=profile.expected_domain, base_dn=base_dn,
                        sections=sections, entities=entities, links=links)


def discover_ldap(settings: Settings, profile: Profile) -> Snapshot:
    endpoint = profile.ldap_discovery
    requested = set(profile.sections or LDAP_DISCOVERY_SECTIONS) | {"domain", "forest"}
    try:
        with open_ldap(endpoint, settings, read_only=True) as connection:
            snapshot = normalize(profile.id, collect_ldap(connection, profile, requested))
    except (DirectoryError, KeyError, ValueError, IndexError) as exc:
        code = exc.code if isinstance(exc, DirectoryError) else "INVALID_LDAP_DISCOVERY_RESPONSE"
        status = Visibility.ACCESS_DENIED if code == "LDAP_BIND_49" else Visibility.UNAVAILABLE
        snapshot = Snapshot(profile=profile.id, mode="native")
        section = RawSection(status=status, method=METHOD, note=code)
        snapshot.sections["connection"] = Observation(
            evidence=evidence(snapshot, endpoint.host, snapshot.collected_at, "connection", section),
        )
    snapshot.expected_sections = sorted(requested | {FOREST_DOMAINS})
    snapshot.native_transport = "ldaps"
    if snapshot.domain and profile.ldap_verification and "membership" in requested:
        from .membership_verification import SECTION, verify_memberships
        snapshot.expected_sections = sorted([*snapshot.expected_sections, SECTION])
        verify_memberships(snapshot, settings, profile.ldap_verification)
    return snapshot
