import hashlib
import hmac
from typing import Literal

from .models import Contract
from .planning import canonical


class ExchangeItem(Contract):
    kind: Literal["asset", "finding", "evidence_reference", "recommendation"]
    external_id: str
    review_status: Literal["reviewed", "proposed"]
    evidence_reference: str | None = None
    classification: Literal["sanitized"] = "sanitized"


class Exchange(Contract):
    schema_version: Literal[1] = 1
    origin: Literal["adie"] = "adie"
    artifacts: list[ExchangeItem]


EVENTS = {
    "discovery.completed": ("discovery", "info"),
    "discovery.partial": ("coverage_gap", "warning"),
    "drift.detected": ("configuration_drift", "warning"),
    "compliance.failed": ("control_failure", "warning"),
    "apply.completed": ("configuration_verified", "info"),
    "apply.partial": ("configuration_partial", "warning"),
    "apply.unknown": ("configuration_unverified", "error"),
    "apply.failed": ("configuration_failed", "error"),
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
