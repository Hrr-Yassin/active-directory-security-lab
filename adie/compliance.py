from datetime import datetime, timedelta
from hashlib import sha256
import json
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, JsonValue, model_validator

from .models import BaselineFinding, Contract, Key, Sha256, Snapshot, new_id, utcnow

MICROSOFT = "https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines"
LDAP = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing"
AUDIT = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations"
ANSSI = "https://messervices.cyber.gouv.fr/guides/recommandations-pour-ladministration-securisee-des-si-reposant-sur-ad"
LAB = "https://github.com/Hrr-Yassin/active-directory-security-lab/blob/main/docs/controls.md"
Scope = Literal["directory", "dc", "workstation", "endpoint"]


class Predicate(Contract):
    section: Key
    key: Key
    operator: Literal["eq", "ge", "le", "non_empty", "in"] = "eq"
    value: JsonValue

    @model_validator(mode="after")
    def operand(self) -> "Predicate":
        if self.operator == "in" and (not isinstance(self.value, list) or not self.value):
            raise ValueError("Membership predicates need a non-empty list")
        if self.operator in {"ge", "le"} and type(self.value) not in {int, float}:
            raise ValueError("Threshold predicates need a numeric value")
        if self.value is None:
            raise ValueError("A missing value cannot establish compliance")
        return self


class Control(Contract):
    id: Key
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=1200)
    scope: Scope
    source: str
    severity: Literal["low", "medium", "high"]
    predicates: list[Predicate] = Field(max_length=20)
    recommendation: str = Field(min_length=1, max_length=1200)
    limitation: str = Field(default="Evaluates the selected evidence scope and collection time.", max_length=1600)
    version: int = Field(default=1, ge=1)
    evidence_max_age_hours: int = Field(default=24, ge=1, le=720)

    @model_validator(mode="after")
    def source_link(self) -> "Control":
        source = urlsplit(self.source)
        if source.scheme not in {"http", "https"} or not source.hostname or source.username or source.password:
            raise ValueError("Control sources require an HTTP(S) evidence reference")
        return self


class ExceptionRequest(Contract):
    profile: Key
    control_id: Key
    catalog: str | None = Field(default=None, max_length=95)
    hours: int = Field(ge=1, le=2160)
    rationale: str = Field(min_length=8, max_length=1000, pattern=r"\S")


class ControlException(Contract):
    id: str = Field(default_factory=new_id)
    profile: Key
    control_id: Key
    control_digest: Sha256
    rationale: str
    reviewer: Key
    approved_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime


def control_digest(control: Control) -> str:
    content = json.dumps(control.model_dump(mode="json"), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(content.encode()).hexdigest()


def eq(section, key, expected) -> Predicate:
    return Predicate(section=section, key=key, value=expected)


def threshold(section, key, expected, operator="ge") -> Predicate:
    return Predicate(section=section, key=key, value=expected, operator=operator)


def item(code, title, scope, severity, rules, recommendation, limitation=None, source=LAB):
    args = {"limitation": limitation} if limitation else {}
    return Control(id=code, title=title, description=f"Evaluate {title.lower()} against the selected baseline.",
                   scope=scope, severity=severity, predicates=rules, source=source, recommendation=recommendation, **args)


def audit_guid(number):
    return f"0cce{number}-69ae-11d9-bed3-505054503030"


def legacy_controls():
    auth = "authentication"
    lsa = "host.lsa"
    return [
        item("C01", "Domain password policy", "directory", "high",
             [threshold(auth, "minimum_length", 14), threshold(auth, "history", 24), eq(auth, "complexity", True),
              eq(auth, "reversible_encryption", False), threshold(auth, "min_age_hours", 24)],
             "Review domain and fine-grained password baselines with identity owners.",
             "Measures the default domain policy. A fine-grained policy can override it for a principal."),
        item("C02", "Domain account lockout", "directory", "high",
             [eq(auth, "lockout_threshold", 10), eq(auth, "lockout_minutes", 15), eq(auth, "lockout_window_minutes", 15)],
             "Review the lockout baseline and service-account availability implications."),
        item("C03", "Privileged group and role separation", "directory", "high", [],
             "Compare effective privileged membership against an approved roster and separate operational identities.",
             "Requires an approved privileged roster and independent membership evidence."),
        item("C04", "Default computer creation quota", "directory", "medium", [eq(auth, "machine_account_quota", 0)],
             "Use explicitly delegated computer enrollment."),
        item("C05", "LDAP signing", "dc", "high", [eq(lsa, "ldap_server_signing", 2), eq(lsa, "ldap_client_signing", 2)],
             "Inventory legacy clients before requiring directory signing.", source=LDAP),
        item("C06", "SMB server signing", "dc", "high", [eq("host.smb", "server_signing_required", True)],
             "Require signing after testing approved SMB clients."),
        item("C07", "SMB client signing", "workstation", "high", [eq("host.smb", "client_signing_required", True)],
             "Review SMB client signing across managed endpoints."),
        item("C08", "NTLMv2 and NTLM visibility", "dc", "high",
             [eq(lsa, "ntlm_level", 5), eq(lsa, "ntlm_incoming_audit", 2), eq(lsa, "ntlm_domain_audit", 7)],
             "Inventory legacy NTLM dependencies before applying restrictions."),
        item("C09", "Windows Firewall profiles", "endpoint", "high",
             [eq("host.firewall", "enabled_profiles", 3), eq("host.firewall", "explicit_inbound_block_profiles", 3)],
             "Enable all firewall profiles and review effective inbound policy."),
        item("C10", "Workstation Defender real-time protection", "workstation", "high",
             [eq("host.defender", "antivirus", True), eq("host.defender", "real_time", True)],
             "Restore endpoint protection or document an approved equivalent."),
        item("C11", "Workstation Remote Desktop disabled", "workstation", "medium",
             [eq(lsa, "rdp_denied", 1), eq(lsa, "rdp_listener_count", 0)],
             "Limit remote desktop to an approved management path."),
        item("C12", "Advanced audit policy", "dc", "high",
             [eq("host.audit", audit_guid(guid), 3) for guid in (9215, 9235, 9237, 9240)]
             + [eq(lsa, "advanced_audit_overrides", 1)],
             "Apply the approved audit policy and verify event emission.", source=AUDIT),
        item("C13", "Department share least privilege", "directory", "high", [],
             "Measure positive and negative effective access using designated test identities.",
             "Observed share and NTFS ACLs do not evaluate token construction, deny precedence or business authorization."),
        item("C14", "Scoped help desk delegation", "directory", "high", [],
             "Verify scoped rights and denied access with a dedicated test identity.",
             "Requires an approved delegation matrix and positive and negative native access checks.", source=ANSSI),
        item("C15", "Staged managed service identity", "directory", "medium", [],
             "Review retrievers, encryption and actual use against the approved service design.",
             "An inventory record alone does not prove service usage or approved retriever scope."),
        item("C16", "Encrypted Windows LAPS backup", "workstation", "high",
             [eq("host.laps_effective", "backup_directory", 2), eq("host.laps_effective", "encrypt_password", 1),
              threshold("host.laps_effective", "password_length", 20), eq("host.laps_effective", "successful_ad_backup_event", True)],
             "Verify encrypted backup with a supported domain-joined pilot.",
             "Expiry metadata or policy alone does not prove a successful encrypted backup."),
    ]


def built_in_controls() -> list[Control]:
    controls = legacy_controls()
    rows = [
        ("AD01", "Supported domain functional level for this baseline", "directory", "medium", "domain", "functional_level", "in", ["Windows2016Domain", "Windows2025Domain"]),
        ("AD02", "Supported forest functional level for this baseline", "directory", "medium", "forest", "functional_level", "in", ["Windows2016Forest", "Windows2025Forest"]),
        ("AD03", "Global catalog availability", "directory", "high", "controller", "global_catalogs", "ge", 1),
        ("AD04", "PDC emulator role advertised", "directory", "high", "domain", "pdc", "non_empty", True),
        ("AD05", "RID master role advertised", "directory", "high", "domain", "rid_master", "non_empty", True),
        ("AD06", "Infrastructure master role advertised", "directory", "medium", "domain", "infrastructure_master", "non_empty", True),
        ("AD07", "Schema master role advertised", "directory", "medium", "forest", "schema_master", "non_empty", True),
        ("AD08", "Domain naming master role advertised", "directory", "medium", "forest", "domain_naming_master", "non_empty", True),
        ("AD09", "AD site subnet coverage", "directory", "medium", "site", "subnets", "ge", 1),
        ("AD10", "Modern Windows LAPS schema staged", "directory", "medium", "laps", "modern_schema", "eq", True),
        ("AD11", "LDAPS channel binding required", "dc", "high", "host.lsa", "ldap_channel_binding", "eq", 2),
        ("AD12", "SMB Windows client rejects insecure guest access", "endpoint", "high", "host.smb", "insecure_guest", "eq", False),
        ("AD13", "SMB1 server protocol disabled", "endpoint", "high", "host.smb", "smb1_server", "eq", False),
        ("AD14", "Server-wide SMB encryption", "dc", "medium", "host.smb", "encrypted_server", "eq", True),
        ("AD15", "Defender behavior monitoring", "endpoint", "medium", "host.defender", "behavior_monitor", "eq", True),
        ("AD16", "Defender download and attachment scanning", "endpoint", "medium", "host.defender", "ioav", "eq", True),
        ("AD17", "Defender intelligence freshness", "endpoint", "medium", "host.defender", "signature_age", "le", 7),
        ("AD18", "Security event channel enabled", "endpoint", "high", "host.platform", "security_log_enabled", "eq", True),
        ("AD19", "Sysmon operational channel enabled", "endpoint", "medium", "host.sysmon", "event_channel_enabled", "eq", True),
        ("AD20", "Sysmon configuration material present", "endpoint", "medium", "host.sysmon", "configuration_present", "eq", True),
    ]
    for code, title, scope, severity, section, key, operator, value in rows:
        controls.append(item(
            code, title, scope, severity,
            [Predicate(section=section, key=key, operator=operator, value=value)],
            f"Review {title.lower()} and verify the selected enterprise policy before any remediation.",
            "This is an ADIE baseline check. Announced roles and local settings do not prove service health or business access.",
            source=LDAP if code == "AD11" else MICROSOFT,
        ))
    for number, title, guid, mask in (
        (21, "Credential validation", "923F", 3), (22, "Kerberos authentication service", "9242", 3),
        (23, "Account lockout", "9217", 2), (24, "Logoff", "9216", 1), (25, "Special logon", "921B", 1),
        (26, "Other logon and logoff events", "921C", 3), (27, "Directory service changes", "923C", 1),
        (28, "Directory service access failures", "923B", 2), (29, "Audit policy change", "922F", 1),
        (30, "Authentication policy change", "9230", 1), (31, "Authorization policy change", "9231", 1),
        (32, "Security state change", "9210", 1), (33, "Security system extension", "9211", 1),
        (34, "System integrity", "9212", 3), (35, "Distribution group management", "9238", 1),
        (36, "Computer account management", "9236", 1), (37, "Process creation", "922B", 1),
        (38, "File share activity", "9224", 3), (39, "Detailed file share failures", "9244", 2),
        (40, "Removable storage activity", "9245", 3), (41, "Other system events", "9214", 3),
        (42, "Sensitive privilege use", "9228", 3), (43, "Other object access events", "9227", 3),
        (44, "Plug and play events", "9248", 1),
    ):
        required = [mask] if mask == 3 else [mask, 3]
        controls.append(item(
            f"AD{number}", f"Audit {title.lower()}", "dc", "medium",
            [Predicate(section="host.audit", key=audit_guid(guid).lower(), operator="in", value=required)],
            "Review event volume and enable the approved success or failure audit policy.",
            "Tests the system audit mask. SACLs, event forwarding and actual event emission require separate validation.",
            source=AUDIT,
        ))
    return controls


def evaluate_value(value, operator: str, expected) -> bool | None:
    if value is None:
        return None
    match operator:
        case "eq":
            return type(value) is type(expected) and value == expected
        case "in":
            return value in expected
        case "ge" | "le":
            if type(value) not in (float, int) or type(expected) not in (float, int):
                return None
            return value >= expected if operator == "ge" else value <= expected
        case "non_empty":
            return bool(value)


def control_applicability(snapshot: Snapshot, rule: Control) -> bool | None:
    platform = snapshot.sections.get("host.platform")
    role = platform.values.get("domain_role") if platform and platform.evidence.visibility.usable else None
    if rule.id == "C16" and platform and platform.evidence.visibility.usable:
        if platform.values.get("domain_joined") is False and str(platform.values.get("edition", "")).lower().startswith("core"):
            return False
    return {
        "directory": False if snapshot.mode == "endpoint_import" else True if snapshot.domain else None,
        "dc": role in (4, 5) if role is not None else None,
        "workstation": role in (0, 1) if role is not None else None,
        "endpoint": True if role is not None else None,
    }[rule.scope]


def evaluate(snapshot: Snapshot, catalog: list[Control] | None = None, *, as_of: datetime | None = None,
             exceptions: list[ControlException] | None = None) -> list[BaselineFinding]:
    controls = built_in_controls() if catalog is None else catalog
    results = []
    now = as_of or utcnow()
    approved = {item.control_digest: item for item in reversed(exceptions or []) if item.profile == snapshot.profile
                and item.approved_at <= now < item.expires_at}
    for rule in controls:
        earliest = now - timedelta(hours=rule.evidence_max_age_hours)
        predictions = []
        observed = {}
        references = []
        for predicate in rule.predicates:
            section = snapshot.sections.get(predicate.section)
            value = None
            if section:
                references.append(section.evidence.id)
                if section.evidence.visibility.usable and section.evidence.collected_at >= earliest:
                    value = section.values.get(predicate.key)
            observed[predicate.section + "/" + predicate.key] = value
            predictions.append(evaluate_value(value, predicate.operator, predicate.value))
        applicable = control_applicability(snapshot, rule)
        if applicable is False:
            status = "NOT_APPLICABLE"
        elif applicable is None:
            status = "UNKNOWN"
        elif not predictions:
            status = "NOT_TESTED"
        elif False in predictions:
            status = "NON_COMPLIANT"
        elif None in predictions:
            status = "UNKNOWN"
        else:
            status = "COMPLIANT"
        exception = approved.get(control_digest(rule)) if status == "NON_COMPLIANT" and approved else None
        results.append(BaselineFinding(
            id=rule.id, title=rule.title, description=rule.description, scope=rule.scope, source=rule.source,
            severity=rule.severity, status="APPROVED_EXCEPTION" if exception else status,
            expected=[p.model_dump(mode="json") for p in rule.predicates],
            observed=observed, evidence_id=references[0] if references else None, recommendation=rule.recommendation,
            limitation=rule.limitation, version=rule.version, evidence_ids=list(dict.fromkeys(references)),
            exception_id=exception.id if exception else None,
        ))
    return results
