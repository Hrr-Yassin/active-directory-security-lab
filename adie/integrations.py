import hashlib
import hmac
from typing import Literal

from pydantic import Field

from .models import Contract, Key
from .planning import canonical


class ExchangeItem(Contract):
    kind: Literal["asset", "finding", "evidence_reference", "recommendation"]
    external_id: Key
    review_status: Literal["reviewed", "proposed"]
    evidence_reference: str | None = Field(default=None, pattern=r"^(adie|aria):[A-Za-z0-9_.:-]{1,195}$")
    classification: Literal["sanitized"] = "sanitized"
    category: Key | None = None
    severity: Literal["low", "medium", "high"] | None = None


class Exchange(Contract):
    schema_version: Literal[1] = 1
    origin: Literal["adie"] = "adie"
    artifacts: list[ExchangeItem] = Field(max_length=500)


class ExternalExchange(Contract):
    schema_version: Literal[1] = 1
    origin: Literal["aria"] = "aria"
    artifacts: list[ExchangeItem] = Field(min_length=1, max_length=100)


EVENTS = {
    "discovery.completed": ("discovery", "info"),
    "discovery.partial": ("coverage_gap", "warning"),
    "discovery.failed": ("discovery_unavailable", "warning"),
    "drift.detected": ("configuration_drift", "warning"),
    "compliance.failed": ("control_failure", "warning"),
    "apply.completed": ("configuration_verified", "info"),
    "apply.partial": ("configuration_partial", "warning"),
    "apply.unknown": ("configuration_unverified", "error"),
    "apply.failed": ("configuration_failed", "error"),
    "apply.denied": ("configuration_denied", "warning"),
    "plan.approved": ("configuration_approved", "info"),
    "rollback.rolled_back": ("rollback_verified", "info"),
    "rollback.unknown": ("rollback_unverified", "error"),
    "identity_lifecycle.proposed": ("identity_posture_proposal", "info"),
}


def sanitized_events(audit: list[dict], signing_key: str | None = None) -> list[dict]:
    events = []
    for entry in reversed(audit):
        if entry["action"] not in EVENTS:
            continue
        action, level = EVENTS[entry["action"]]
        payload = {"source": "adie", "schema_version": 1, "sequence": entry["sequence"],
                   "timestamp": entry["at"], "type": action, "severity": level}
        if signing_key:
            payload["signature"] = "sha256=" + hmac.new(
                signing_key.encode(), canonical(payload).encode(), hashlib.sha256
            ).hexdigest()
        events.append(payload)
    return events
