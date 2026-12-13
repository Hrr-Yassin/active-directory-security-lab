import json
import re
from datetime import datetime
from importlib.resources import files
from typing import Literal
from urllib.parse import quote

import requests
from pypsrp.exceptions import AuthenticationError, WinRMError
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan
from pydantic import Field

from .models import Contract, Entity, Evidence, Observation, Relationship, Snapshot, Visibility, utcnow
from .settings import Endpoint, Profile, Settings

Script = Literal["discover", "endpoint", "controls", "measure"]
ENDPOINT_SECTIONS = (
    "platform", "network", "services", "firewall", "defender", "smb", "lsa", "audit",
    "policy_result", "laps_effective", "sysmon",
)
DIRECTORY_SECTIONS = (
    "forest", "domain", "controller", "site", "replication", "trust", "dns", "ou", "user", "computer",
    "group", "membership", "service_identity", "gpo", "delegation", "resource", "authentication",
    "authentication_objects", "laps", "scope",
)


class ConnectorError(RuntimeError):
    def __init__(self, visibility: Visibility, code: str):
        self.visibility = visibility
        self.code = code
        super().__init__(code)


def invoke(settings: Settings, endpoint: Endpoint, script: Script, options: dict | None = None) -> dict:
    if script not in ("discover", "endpoint", "controls", "measure"):
        raise ValueError("Unknown reviewed script")
    source = files("adie.windows").joinpath(script + ".ps1").read_text(encoding="utf-8")
    try:
        password = settings.secret(endpoint.credential_ref)
    except (PermissionError, ValueError) as exc:
        raise ConnectorError(Visibility.ACCESS_DENIED, "CREDENTIAL_UNREADABLE") from exc
    except OSError as exc:
        raise ConnectorError(Visibility.UNAVAILABLE, "CREDENTIAL_UNAVAILABLE") from exc
    try:
        with WSMan(
            endpoint.host,
            port=endpoint.port,
            username=endpoint.username,
            password=password,
            ssl=endpoint.tls,
            auth=endpoint.auth,
            encryption="always" if not endpoint.tls else "auto",
            cert_validation=str(endpoint.ca_file) if endpoint.ca_file is not None else True,
            connection_timeout=endpoint.timeout,
            operation_timeout=endpoint.timeout,
            read_timeout=endpoint.timeout + 10,
            no_proxy=True,
        ) as connection:
            with RunspacePool(connection, configuration_name=endpoint.configuration_name) as pool:
                ps = PowerShell(pool)
                ps.add_script(source)
                if options is not None:
                    ps.add_parameter("OptionsJson", json.dumps(options, ensure_ascii=False, allow_nan=False))
                results = ps.invoke()
                if ps.had_errors or ps.streams.error:
                    reason = "POWER_SHELL_ERROR"
                    raw = " ".join(str(error) for error in ps.streams.error)
                    if "approved domain" in raw:
                        reason = "ENDPOINT_IDENTITY_MISMATCH"
                    elif any(marker in raw.casefold() for marker in ("access is denied", "permission denied", "unauthorized")):
                        raise ConnectorError(Visibility.ACCESS_DENIED, "POWER_SHELL_ACCESS_DENIED")
                    raise ConnectorError(Visibility.UNAVAILABLE, reason)
    except AuthenticationError as exc:
        raise ConnectorError(Visibility.ACCESS_DENIED, "AUTHENTICATION_FAILED") from exc
    except requests.exceptions.SSLError as exc:
        raise ConnectorError(Visibility.UNAVAILABLE, "TLS_VALIDATION_FAILED") from exc
    except (requests.exceptions.RequestException, WinRMError) as exc:
        raise ConnectorError(Visibility.UNAVAILABLE, "TRANSPORT_UNAVAILABLE") from exc
    try:
        text = "\n".join(str(item) for item in results)
        if len(text) > 32_000_000:
            raise ValueError("Native payload too large")
        value = json.loads(text)
        if not isinstance(value, dict):
            raise ValueError("Native payload must be an object")
        return value
    except ValueError as exc:
        raise ConnectorError(Visibility.UNAVAILABLE, "INVALID_NATIVE_RESPONSE") from exc


class RawSection(Contract):
    status: Visibility
    method: str = "Windows native host measurement"
    values: dict = Field(default_factory=dict)
    note: str | None = None


class RawObject(Contract):
    id: str = Field(min_length=1)
    section: str
    kind: str
    name: str
    dn: str | None = None
    sid: str | None = None
    attributes: dict = Field(default_factory=dict)


class RawLink(Contract):
    source: str
    target: str
    kind: str
    section: str
    attributes: dict = Field(default_factory=dict)


class RawInventory(Contract):
    source: str
    captured_at: datetime
    domain: str
    base_dn: str
    sections: dict[str, RawSection]
    entities: list[RawObject]
    links: list[RawLink]


class RawEndpoint(Contract):
    source: str = Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$")
    captured_at: datetime
    sections: dict[str, RawSection]


def evidence(snapshot: Snapshot, source: str, timestamp: datetime, subject: str, section: RawSection) -> Evidence:
    status = section.status
    if timestamp.tzinfo is None:
        raise ValueError("Evidence timestamp must include a timezone")
    return Evidence(
        id=f"{snapshot.id}/{quote(subject, safe='')}", source=source, collected_at=timestamp,
        subject=subject, method=section.method, visibility=status, note=section.note,
    )


def append_endpoint(snapshot: Snapshot, raw: RawEndpoint) -> None:
    for key in ENDPOINT_SECTIONS:
        if key not in raw.sections:
            continue
        section = raw.sections[key]
        name = f"host.{key}"
        fact = evidence(snapshot, raw.source, raw.captured_at, name, section)
        snapshot.sections[name] = Observation(evidence=fact, values=section.values)
    platform = snapshot.sections.get("host.platform")
    if platform and platform.evidence.visibility.usable:
        snapshot.entities.append(
            Entity(
                id=f"endpoint:{raw.source.casefold()}", kind="endpoint", name=raw.source,
                attributes=platform.values, evidence=platform.evidence,
            )
        )


def parent_dn(dn: str) -> str | None:
    # AD uses backslash-escaped separators inside RDNs.
    for match in re.finditer(r"(\\*)[,]", dn):
        if len(match[1]) % 2 == 0:
            return dn[match.end():]
    return None


def normalize(profile: str, raw: RawInventory, mode: Literal["native", "fixture"] = "native") -> Snapshot:
    snapshot = Snapshot(
        profile=profile, mode=mode, domain=raw.domain, base_dn=raw.base_dn, collected_at=raw.captured_at,
    )
    for key, section in raw.sections.items():
        snapshot.sections[key] = Observation(
            evidence=evidence(snapshot, raw.source, raw.captured_at, key, section), values=section.values,
        )
    lookup: dict[str, str] = {}
    aliases: dict[str, RawObject] = {}
    for item in raw.entities:
        for alias in {item.id.casefold(), *([item.dn.casefold()] if item.dn else [])}:
            if alias in aliases:
                raise ValueError("Duplicate object identity in the snapshot")
            aliases[alias] = item
            lookup[alias] = item.id
        section = raw.sections[item.section]
        item_evidence = evidence(snapshot, raw.source, raw.captured_at, item.id, section)
        # Individual records from a truncated section remain observed.
        if item_evidence.visibility == Visibility.PARTIALLY_OBSERVED:
            item_evidence = item_evidence.model_copy(update={"visibility": Visibility.OBSERVED})
        snapshot.entities.append(
            Entity(
                id=item.id, kind=item.kind, name=item.name, dn=item.dn, sid=item.sid,
                evidence=item_evidence, attributes=item.attributes,
            )
        )

    unresolved: dict[str, int] = {}
    unresolved_member_groups: list[str] = []
    seen: set[tuple] = set()
    for link in raw.links:
        left = lookup.get(link.source.casefold())
        right = lookup.get(link.target.casefold())
        if not left or not right:
            unresolved[link.section] = unresolved.get(link.section, 0) + 1
            if (link.section == "membership" and link.kind == "member_of" and not left and right
                    and link.attributes.get("primary") is False and aliases[link.target.casefold()].kind == "group"):
                unresolved_member_groups.append(right)
            continue
        key = (left, right, link.kind, json.dumps(link.attributes, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        fact = snapshot.sections[link.section].evidence
        snapshot.relationships.append(
            Relationship(source_id=left, target_id=right, kind=link.kind,
                         evidence_id=fact.id, attributes=link.attributes)
        )
    for section, count in unresolved.items():
        fact = snapshot.sections[section]
        fact.values["unresolved_relationships"] = count
        if fact.evidence.visibility.usable:
            if section == "membership" and count == len(unresolved_member_groups):
                fact.values["unresolved_member_group_ids"] = sorted(set(unresolved_member_groups))
            fact.evidence.visibility = Visibility.PARTIALLY_OBSERVED
            fact.evidence.note = "One or more referenced objects were outside the observed inventory."
    for entity in snapshot.entities:
        if entity.dn:
            parent = parent_dn(entity.dn)
            if parent and (parent_id := lookup.get(parent.casefold())):
                key = (parent_id, entity.id, "contains", "{}")
                if key not in seen:
                    snapshot.relationships.append(
                        Relationship(source_id=parent_id, target_id=entity.id, kind="contains", evidence_id=entity.evidence.id)
                    )
    return Snapshot.model_validate(snapshot.model_dump())


def failure_snapshot(profile: Profile, error: ConnectorError) -> Snapshot:
    stamp = utcnow()
    snapshot = Snapshot(profile=profile.id, mode="native", collected_at=stamp)
    section = RawSection(status=error.visibility, method="PowerShell Remoting", note=error.code)
    snapshot.sections["connection"] = Observation(
        evidence=evidence(snapshot, profile.endpoint.host, stamp, "connection", section)
    )
    return snapshot


def discover(settings: Settings, profile: Profile) -> Snapshot:
    if profile.ldap_discovery:
        from .ldap_discovery import discover_ldap
        return discover_ldap(settings, profile)
    requested = set(profile.sections)
    enrolled = {f"native.{item.id}": item for item in profile.windows_controls}
    unexpected = requested - set(DIRECTORY_SECTIONS) - {f"host.{name}" for name in ENDPOINT_SECTIONS} - enrolled.keys()
    if unexpected:
        raise ValueError("Unknown requested discovery section")
    windows_controls = [control for section, control in enrolled.items() if not requested or section in requested]
    directory_sections = requested.intersection(DIRECTORY_SECTIONS)
    host_requested = [key for key in ENDPOINT_SECTIONS if not requested or f"host.{key}" in requested]
    if windows_controls:
        directory_sections.update(("domain", "scope"))
    expected = sorted(
        (directory_sections if requested else set(DIRECTORY_SECTIONS)) | {"domain", "forest"}
        | {f"host.{key}" for key in host_requested} | {f"native.{control.id}" for control in windows_controls}
    )
    verifier = profile.ldap_verification if "membership" in expected else None
    if verifier:
        from .membership_verification import SECTION, verify_memberships
        expected = sorted([*expected, SECTION])
    try:
        raw = RawInventory.model_validate(invoke(settings, profile.endpoint, "discover", {
            "expected_domain": profile.expected_domain, "expected_forest": profile.expected_forest,
            "collection_base": profile.collection_base, "collection_depth": profile.collection_depth,
            "query_limit": profile.query_limit,
            "sections": (sorted(directory_sections) or ["domain", "forest"]) if requested else [],
            "delegation_bases": profile.delegation_bases, "resource_shares": profile.resource_shares,
            "scope_dn": profile.scope_dn,
        }))
        snapshot = normalize(profile.id, raw)
    except ConnectorError as exc:
        return failure_snapshot(profile, exc).model_copy(update={"expected_sections": expected})
    except (ValueError, KeyError):
        error = ConnectorError(Visibility.UNAVAILABLE, "INVALID_INVENTORY")
        return failure_snapshot(profile, error).model_copy(update={"expected_sections": expected})

    snapshot.expected_sections = expected
    if verifier:
        verify_memberships(snapshot, settings, verifier)
    if host_requested:
        try:
            endpoint = RawEndpoint.model_validate(invoke(settings, profile.endpoint, "endpoint"))
            endpoint.sections = {key: value for key, value in endpoint.sections.items() if key in host_requested}
            append_endpoint(snapshot, endpoint)
        except (ConnectorError, ValueError) as exc:
            status = exc.visibility if isinstance(exc, ConnectorError) else Visibility.UNAVAILABLE
            for key in host_requested:
                subject = f"host.{key}"
                section = RawSection(status=status, method="PowerShell Remoting", note="Host measurement unavailable.")
                snapshot.sections[subject] = Observation(
                    evidence=evidence(snapshot, profile.endpoint.host, snapshot.collected_at, subject, section)
                )
    if windows_controls:
        from .windows_controls import collect
        collect(settings, profile, snapshot, windows_controls)
    return snapshot
