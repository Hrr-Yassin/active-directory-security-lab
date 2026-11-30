import hashlib
import hmac
from typing import Literal
from urllib.parse import quote

import httpx
from pydantic import Field

from .documents import strict_json
from .models import Contract, Key, Sha256
from .planning import canonical, digest
from .settings import AriaReadSource, Settings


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


class EventReceiptRequest(Contract):
    sequence: int = Field(gt=0)
    event_id: Sha256
    consumer: Key
    disposition: Literal["accepted", "failed"]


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


def sanitized_events(audit: list[dict], signing_key: str | None = None, *, namespace: tuple = (), version: int = 1) -> list[dict]:
    events = []
    for entry in reversed(audit):
        if entry["action"] not in EVENTS:
            continue
        action, level = EVENTS[entry["action"]]
        payload = {"source": "adie", "schema_version": version, "sequence": entry["sequence"],
                   "timestamp": entry["at"], "type": action, "severity": level}
        if version == 2:
            payload["event_id"] = digest([*namespace, entry["sequence"], entry["at"], action])
        if signing_key:
            payload["signature"] = "sha256=" + hmac.new(
                signing_key.encode(), canonical(payload).encode(), hashlib.sha256
            ).hexdigest()
        events.append(payload)
    return events


def map_aria_findings(payload, session_id: str) -> list[ExchangeItem]:
    rows = payload["findings"]
    if not isinstance(rows, list) or len(rows) > 500:
        raise ValueError("Invalid ARIA finding collection")
    artifacts = []
    for row in rows:
        if not isinstance(row, dict) or row.get("state") not in {"reviewed", "reportable"}:
            continue
        if row.get("verification_current") is not True or not row.get("human_review"):
            continue
        identifier, version = row.get("id"), row.get("revision")
        if not isinstance(identifier, str) or not identifier or type(version) is not int or version < 1:
            raise ValueError("Invalid ARIA finding identity")
        reference = digest([session_id, identifier, version])[:32]
        severity = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}.get(str(row.get("severity", "")).lower())
        artifacts.append(ExchangeItem(
            kind="finding", external_id=reference, review_status="reviewed", evidence_reference=f"aria:finding:{reference}",
            category="reviewed_finding", severity=severity,
        ))
    return artifacts


def read_aria_findings(settings: Settings, source: AriaReadSource) -> list[ExchangeItem]:
    url = source.base_url.rstrip("/") + f"/{quote(source.session_id, safe='')}/findings"
    authorization = {"Authorization": "Bearer " + settings.secret(source.credential_ref)}
    with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as client:
        for attempt in range(2):
            try:
                with client.stream("GET", url, headers=authorization) as response:
                    if response.status_code in {502, 503, 504} and not attempt:
                        continue
                    if response.status_code != 200:
                        raise ValueError("The ARIA read contract is unavailable or access was denied")
                    content = bytearray()
                    for chunk in response.iter_bytes():
                        content.extend(chunk)
                        if len(content) > 8_000_000:
                            raise ValueError("ARIA response exceeds the approved read limit")
                    payload = strict_json(content.decode())
                    return map_aria_findings(payload, source.session_id)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if attempt:
                    raise
    raise ValueError("ARIA service unavailable")
