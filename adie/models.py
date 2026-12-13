from datetime import datetime, timezone
from enum import StrEnum
from pathlib import PureWindowsPath
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StrictBool, StrictInt, StringConstraints, field_validator, model_validator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid4())


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Visibility(StrEnum):
    OBSERVED = "OBSERVED"
    VERIFIED = "VERIFIED"
    PARTIALLY_OBSERVED = "PARTIALLY_OBSERVED"
    ACCESS_DENIED = "ACCESS_DENIED"
    UNAVAILABLE = "UNAVAILABLE"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"

    @property
    def usable(self) -> bool:
        return self in (self.OBSERVED, self.VERIFIED)


class Evidence(Contract):
    id: str
    source: str
    collected_at: datetime
    subject: str
    method: str
    visibility: Visibility
    note: str | None = None


class Observation(Contract):
    evidence: Evidence
    values: dict[str, JsonValue] = Field(default_factory=dict)


class Entity(Contract):
    id: str
    kind: str
    name: str
    dn: str | None = None
    sid: str | None = None
    evidence: Evidence
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class Relationship(Contract):
    source_id: str
    target_id: str
    kind: Literal[
        "contains", "member_of", "linked_policy", "hosts", "trusts",
        "directory_ace", "share_ace", "ntfs_ace", "policy_permission",
    ]
    evidence_id: str
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class Snapshot(Contract):
    schema_version: Literal[1] = 1
    id: str = Field(default_factory=new_id)
    collected_at: datetime = Field(default_factory=utcnow)
    profile: str
    mode: Literal["native", "fixture", "endpoint_import"]
    native_transport: Literal["psrp", "ldaps"] | None = Field(default=None, exclude_if=lambda value: value is None)
    version: int = 0
    domain: str | None = None
    base_dn: str | None = None
    expected_sections: list[str] = Field(default_factory=list)
    sections: dict[str, Observation] = Field(default_factory=dict)
    entities: list[Entity] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)

    @model_validator(mode="after")
    def verify_graph(self) -> "Snapshot":
        ids = {entity.id for entity in self.entities}
        dns = [entity.dn.casefold() for entity in self.entities if entity.dn]
        if len(ids) != len(self.entities) or len(set(dns)) != len(dns):
            raise ValueError("Duplicate object identity in the snapshot")
        for edge in self.relationships:
            if edge.source_id not in ids or edge.target_id not in ids:
                raise ValueError("Relationship endpoint is missing")
        return self

    @property
    def complete(self) -> bool:
        return bool(self.sections) and set(self.expected_sections).issubset(self.sections) and all(
            section.evidence.visibility.usable for section in self.sections.values()
        )

    @property
    def domain_sid(self) -> str | None:
        identity = self.sections.get("domain")
        if identity and identity.evidence.visibility.usable:
            sid = identity.values.get("sid")
            if isinstance(sid, str) and sid:
                return sid.upper()
        return None

    def differs_in_domain_identity(self, other: "Snapshot") -> bool:
        left, right = self.domain_sid, other.domain_sid
        return left is not None and right is not None and left != right


SafeName = Annotated[
    str,
    StringConstraints(
        min_length=1, max_length=20, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*$"
    ),
]
SafePath = Annotated[
    str,
    StringConstraints(
        min_length=1, max_length=104,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,19}(/[A-Za-z0-9][A-Za-z0-9_-]{0,19}){0,4}$",
    ),
]
Key = Annotated[
    str, StringConstraints(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
]
Description = Annotated[str, StringConstraints(max_length=256, pattern=r"^[^\x00-\x1f\x7f]*$")]
ObjectKind = Literal["ou", "group", "user"]


class ObjectRef(Contract):
    kind: ObjectKind
    path: SafePath

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.path.casefold()}"

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def parent(self) -> str:
        return self.path.rpartition("/")[0]


class ObjectIntent(Contract):
    type: Literal["object"] = "object"
    target: ObjectRef
    description: Description | None = None
    disabled: Literal[True] | None = None
    require_existing: bool = False

    @model_validator(mode="after")
    def check_disabled(self) -> "ObjectIntent":
        if self.disabled and self.target.kind != "user":
            raise ValueError("Only users can be disabled")
        if self.require_existing and not self.disabled:
            raise ValueError("An existing-object requirement is only supported for account deactivation")
        return self


class MembershipIntent(Contract):
    type: Literal["membership"] = "membership"
    member: ObjectRef
    group: ObjectRef
    present: bool
    require_existing: bool = False

    @model_validator(mode="after")
    def check_membership(self) -> "MembershipIntent":
        if self.group.kind != "group" or self.member.kind == "ou":
            raise ValueError("Membership requires a user or group and a target group")
        if self.group.key == self.member.key:
            raise ValueError("A group cannot be a member of itself")
        if self.require_existing and not self.present:
            raise ValueError("An existing-membership requirement must request retained access")
        return self


class DesignIntent(Contract):
    type: Literal["design"] = "design"
    category: Literal[
        "forest", "domain", "site", "computer", "resource", "gpo", "delegation", "authentication",
        "audit", "security", "constraint", "naming", "department", "role", "service_identity",
    ]
    subject: Description
    specification: Annotated[str, StringConstraints(min_length=1, max_length=4000)]


BusinessFamily = Literal[
    "ou", "user", "group", "membership", "resource", "gpo", "delegation", "authentication",
    "security", "audit", "lifecycle", "architecture", "service_identity", "other",
]
BusinessTerm = Annotated[str, StringConstraints(min_length=1, max_length=240)]


class BusinessIntent(Contract):
    """Interpreted requirements that need a mapping to a reviewed operation."""

    type: Literal["business"] = "business"
    family: BusinessFamily
    subject: BusinessTerm
    action: BusinessTerm
    actors: list[BusinessTerm] = Field(default_factory=list, max_length=12)
    resource: BusinessTerm | None = None
    effect: Literal["require", "allow", "deny"] = "require"
    modality: Literal["mandatory", "optional", "conditional"] = "mandatory"
    access_level: Literal["read", "change", "full", "unspecified"] = "unspecified"
    constraints: list[BusinessTerm] = Field(default_factory=list, max_length=12)
    exceptions: list[BusinessTerm] = Field(default_factory=list, max_length=12)
    approval_authorities: list[BusinessTerm] = Field(default_factory=list, max_length=12)
    verification: list[BusinessTerm] = Field(default_factory=list, max_length=12)


class AssertionIntent(Contract):
    type: Literal["assertion"] = "assertion"
    section: Key
    attribute: Key
    operator: Literal["eq", "ge", "le"] = "eq"
    expected: str | bool | int | float
    deployment_gate: bool = False

    @model_validator(mode="after")
    def threshold_operand(self) -> "AssertionIntent":
        if self.operator != "eq" and type(self.expected) not in {int, float}:
            raise ValueError("Threshold assertions require a numeric operand")
        if isinstance(self.expected, str) and len(self.expected) > 256:
            raise ValueError("Assertion text exceeds 256 characters")
        return self


Guid = Annotated[str, StringConstraints(pattern=r"^[A-Fa-f0-9]{8}(-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
PilotOuDn = Annotated[
    str, StringConstraints(max_length=512, pattern=r"(?i)^(OU=[a-z0-9 _-]+,)+(DC=[a-z0-9-]+,)*DC=[a-z0-9-]+$"),
]
WindowsValue = StrictBool | StrictInt | None


class GpoControl(Contract):
    gpo_id: Guid
    name: Description = Field(min_length=1)
    pilot_ou: PilotOuDn
    pilot_ou_id: Guid

    @model_validator(mode="after")
    def dedicated_gpo(self) -> "GpoControl":
        if self.gpo_id.casefold() in {"31b2f340-016d-11d2-945f-00c04fb984f9", "6ac1786c-016f-11d2-945f-00c04fb984f9"}:
            raise ValueError("Default domain GPOs cannot be configured through a pilot")
        return self


class GpoRegistryControl(GpoControl):
    kind: Literal["gpo_registry"] = "gpo_registry"
    setting: Literal["pilot_marker", "laps_backup_directory", "laps_password_encryption"]


class GpoLinkControl(GpoControl):
    kind: Literal["gpo_link"] = "gpo_link"


class PilotGroup(Contract):
    guid: Guid
    sid: Annotated[str, StringConstraints(pattern=r"^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{3,10}$")]


class ResourceControl(Contract):
    share: Annotated[str, StringConstraints(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.-]*$")]
    local_path: Annotated[str, StringConstraints(min_length=5, max_length=240)]
    trustee: PilotGroup
    rights: Literal["read", "change"]

    @field_validator("local_path")
    @classmethod
    def absolute_local_path(cls, value: str) -> str:
        path = PureWindowsPath(value)
        if (
            not path.is_absolute() or len(path.drive) != 2 or not path.drive[0].isascii() or not path.drive[0].isalpha()
            or len(path.parts) < 3 or value != str(path)
            or any(part in {".", ".."} or part[-1] in " ." or any(char in ':*?"<>|\x00' or ord(char) < 32 for char in part)
                   for part in path.parts[1:])
        ):
            raise ValueError("Expected the canonical local Windows path of an enrolled directory")
        return value


class ShareControl(ResourceControl):
    kind: Literal["smb_share"] = "smb_share"


class NtfsControl(ResourceControl):
    kind: Literal["ntfs"] = "ntfs"


class DelegationControl(Contract):
    kind: Literal["ou_delegation"] = "ou_delegation"
    pilot_ou: PilotOuDn
    pilot_ou_id: Guid
    trustee: PilotGroup
    right: Literal["reset_password"] = "reset_password"


WindowsTarget = Annotated[
    GpoRegistryControl | GpoLinkControl | ShareControl | NtfsControl | DelegationControl, Field(discriminator="kind"),
]


class WindowsControl(Contract):
    id: Key
    target: WindowsTarget

    def allows(self, value: WindowsValue) -> bool:
        if isinstance(self.target, GpoRegistryControl):
            supported = (0, 2) if self.target.setting == "laps_backup_directory" else (0, 1)
            return value is None or (type(value) is int and value in supported)
        return type(value) is bool or (value is None and isinstance(self.target, GpoLinkControl))

    @property
    def boundary(self) -> tuple[str, ...]:
        target = self.target
        if isinstance(target, GpoRegistryControl):
            return target.kind, target.gpo_id.casefold()
        if isinstance(target, GpoLinkControl):
            return target.kind, target.pilot_ou_id.casefold()
        if isinstance(target, DelegationControl):
            return target.kind, target.pilot_ou_id.casefold()
        if isinstance(target, ShareControl):
            return target.kind, target.share.casefold()
        return target.kind, target.local_path.casefold()


class WindowsIntent(Contract):
    type: Literal["windows_control"] = "windows_control"
    control: Key
    desired: WindowsValue


Intent = Annotated[
    ObjectIntent | MembershipIntent | DesignIntent | BusinessIntent | AssertionIntent | WindowsIntent,
    Field(discriminator="type"),
]


Language = Literal["en", "fr", "mixed", "und"]


class SourceSpan(Contract):
    document_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    reference: str
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    language: Language

    @model_validator(mode="after")
    def valid_range(self) -> "SourceSpan":
        if self.end <= self.start:
            raise ValueError("Source span is empty")
        return self


class RequirementTrace(Contract):
    document_id: str
    source: SourceSpan
    supporting_sources: list[SourceSpan]
    owner: str
    scope: str
    reviewer: str


class DesiredItem(Contract):
    requirement_id: Key
    intent: Intent
    trace: RequirementTrace | None = None


class DesiredState(Contract):
    schema_version: Literal[1] = 1
    id: str = Field(default_factory=new_id)
    version: int = 1
    name: Description
    profile: Key
    approved_by: str
    approved_at: datetime = Field(default_factory=utcnow)
    requirements: Annotated[list[DesiredItem], Field(min_length=1, max_length=300)]


class Finding(Contract):
    requirement_id: str
    status: Literal["MATCH", "DIFFERENT", "MISSING", "UNKNOWN", "UNSUPPORTED"]
    target: str
    expected: JsonValue
    observed: JsonValue = None
    evidence_ids: list[str] = Field(default_factory=list)
    detail: str = ""


class BaselineFinding(Contract):
    id: str
    title: str
    description: str
    source: str
    scope: str
    severity: Literal["low", "medium", "high"]
    status: Literal["COMPLIANT", "NON_COMPLIANT", "APPROVED_EXCEPTION", "NOT_APPLICABLE", "UNKNOWN", "NOT_TESTED"]
    expected: JsonValue
    observed: JsonValue = None
    evidence_id: str | None = None
    recommendation: str
    limitation: str
    version: int = 1
    evidence_ids: list[str] = Field(default_factory=list)
    exception_id: str | None = None


class Operation(Contract):
    id: str
    kind: Literal["create", "describe", "member", "disable"]
    target: ObjectRef
    member: ObjectRef | None = None
    before: JsonValue
    after: JsonValue
    target_id: str | None = None
    member_id: str | None = None
    requirement_id: Key
    privilege: str
    dependencies: list[str] = Field(default_factory=list)
    risk: Literal["low", "medium", "high"]
    verification: str
    rollback: str

    @model_validator(mode="after")
    def check_arguments(self) -> "Operation":
        match self.kind:
            case "create":
                valid = self.member is None and self.before is None and isinstance(self.after, dict)
            case "describe":
                valid = self.member is None and all(
                    value is None or isinstance(value, str) for value in (self.before, self.after)
                )
            case "member":
                valid = (
                    self.member is not None and self.member.kind != "ou"
                    and self.member.key != self.target.key and self.target.kind == "group"
                    and type(self.before) is bool and type(self.after) is bool and self.before != self.after
                )
            case "disable":
                valid = self.member is None and self.target.kind == "user" and self.before is True and self.after is False
        if not valid:
            raise ValueError("Invalid operation arguments")
        return self


class WindowsState(Contract):
    identity: str = Field(min_length=1, max_length=480)
    revision: Sha256
    unrelated: Sha256
    value: WindowsValue
    capture: str = Field(max_length=200_000)


class WindowsRef(Contract):
    kind: Literal["windows_control"] = "windows_control"
    path: Key

    @property
    def key(self) -> str:
        return f"windows:{self.path}"


class WindowsOperation(Contract):
    kind: Literal["windows_control"] = "windows_control"
    id: str
    target: WindowsRef
    control: WindowsControl
    before: WindowsState
    after: WindowsValue
    requirement_id: Key
    privilege: str
    dependencies: list[str] = Field(default_factory=list)
    risk: Literal["high"] = "high"
    verification: str
    rollback: str

    @model_validator(mode="after")
    def check_change(self) -> "WindowsOperation":
        if (
            self.target.path != self.control.id or not self.control.allows(self.before.value)
            or not self.control.allows(self.after) or self.before.value == self.after
        ):
            raise ValueError("Invalid Windows control transition")
        return self


PlanOperation = Annotated[Operation | WindowsOperation, Field(discriminator="kind")]


class Plan(Contract):
    id: str = Field(default_factory=new_id)
    profile: Key
    snapshot_id: str
    desired_id: str
    desired_version: int
    requested_by: str
    created_at: datetime = Field(default_factory=utcnow)
    scope_dn: str
    scope_id: str
    configuration_digest: str = ''
    operations: list[PlanOperation]
    blockers: list[str]
    digest: str


class Approval(Contract):
    plan_id: str
    plan_digest: str
    requester: str
    approver: str
    action: Literal["apply", "rollback"]
    approved_at: datetime
    expires_at: datetime


class Receipt(Contract):
    operation_id: str
    status: Literal["VERIFIED", "DENIED", "FAILED", "UNKNOWN", "ROLLED_BACK"]
    evidence_id: str
    timestamp: datetime = Field(default_factory=utcnow)
    object_id: str | None = None
    member_id: str | None = None
    observed: JsonValue = None
    revision: str | None = None
    previous_account_flags: int | None = None
    account_flags: int | None = None
    code: str | None = None
