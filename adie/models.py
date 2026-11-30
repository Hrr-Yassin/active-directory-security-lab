from datetime import datetime, timezone
from enum import StrEnum
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints, model_validator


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
    version: int = 0
    domain: str | None = None
    base_dn: str | None = None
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
        return bool(self.sections) and all(
            section.evidence.visibility.usable for section in self.sections.values()
        )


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


Intent = Annotated[ObjectIntent | MembershipIntent | DesignIntent | AssertionIntent, Field(discriminator="type")]


class DesiredItem(Contract):
    requirement_id: Key
    intent: Intent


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
    status: Literal["COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE", "UNKNOWN", "NOT_TESTED"]
    expected: JsonValue
    observed: JsonValue = None
    evidence_id: str | None = None
    recommendation: str
    limitation: str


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
    operations: list[Operation]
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
