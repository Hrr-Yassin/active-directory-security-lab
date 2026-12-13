"""Project existing snapshots into a versioned, traceable evidence index."""
from datetime import datetime
from typing import Literal

from pydantic import Field

from .models import Contract, Evidence, Snapshot, Visibility


class EvidenceRecord(Contract):
    evidence: Evidence
    kind: Literal["section", "entity"]
    references: list[str]
    confidence: Literal["independently_verified", "observed", "limited", "unavailable"]


class EvidenceIndex(Contract):
    schema_version: Literal[1] = 1
    snapshot_id: str
    snapshot_version: int
    mode: Literal["native", "fixture", "endpoint_import"]
    collected_at: datetime
    coverage: dict[str, Visibility]
    records: dict[str, EvidenceRecord] = Field(default_factory=dict)
    unresolved_relationships: int


def build_index(snapshot: Snapshot) -> EvidenceIndex:
    confidence = {
        Visibility.VERIFIED: "independently_verified",
        Visibility.OBSERVED: "observed",
        Visibility.PARTIALLY_OBSERVED: "limited",
        Visibility.STALE: "limited",
    }
    records: dict[str, EvidenceRecord] = {}
    coverage = dict.fromkeys(snapshot.expected_sections, Visibility.UNKNOWN)
    for name, section in snapshot.sections.items():
        fact = section.evidence
        coverage[name] = fact.visibility
        records[fact.id] = EvidenceRecord(
            evidence=fact, kind="section", references=[name],
            confidence=confidence.get(fact.visibility, "unavailable"),
        )
    for entity in snapshot.entities:
        fact = entity.evidence
        if fact.id in records:
            records[fact.id].references.append(entity.id)
        else:
            records[fact.id] = EvidenceRecord(
                evidence=fact, kind="entity", references=[entity.id],
                confidence=confidence.get(fact.visibility, "unavailable"),
            )
    return EvidenceIndex(
        snapshot_id=snapshot.id, snapshot_version=snapshot.version, mode=snapshot.mode,
        collected_at=snapshot.collected_at, coverage=coverage, records=records,
        unresolved_relationships=sum(edge.evidence_id not in records for edge in snapshot.relationships),
    )
