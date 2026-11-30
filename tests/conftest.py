from datetime import timedelta

import pytest

from adie.models import DesiredState, Entity, Evidence, Observation, Snapshot, Visibility, utcnow
from adie.planning import managed_dn


@pytest.fixture
def topology():
    def create(domain="atelier.example", profile="directory"):
        base = ",".join("DC=" + part for part in domain.split("."))
        scope = "OU=Managed," + base
        now = utcnow()
        snapshot = Snapshot(profile=profile, mode="fixture", collected_at=now, domain=domain, base_dn=base)

        def evidence(subject, visibility=Visibility.OBSERVED):
            return Evidence(id=f"{snapshot.id}/{subject}", source="directory." + domain, subject=subject,
                            collected_at=now, method="fixture probe", visibility=visibility)

        def observe(subject, values, visibility=Visibility.OBSERVED):
            snapshot.sections[subject] = Observation(evidence=evidence(subject, visibility), values=values)

        def entity(ref, guid, attributes=None, sid=None):
            record = Entity(id=guid, name=ref.name, kind=ref.kind, dn=managed_dn(ref, scope), sid=sid,
                            evidence=evidence(guid), attributes=attributes or {})
            snapshot.entities.append(record)
            return record

        observe("domain", {"collection_base": base, "collection_depth": "subtree"})
        observe("scope", {"exists": True, "dn": scope, "guid": "scope-guid"})
        for kind in ("ou", "user", "group", "membership"):
            observe(kind, {})
        return snapshot, scope, observe, entity

    return create


@pytest.fixture
def desired_state():
    def create(profile, *intents):
        return DesiredState(name="Approved fixture", profile=profile, approved_by="architect",
                            approved_at=utcnow() - timedelta(seconds=1),
                            requirements=[{"requirement_id": f"REQ-{i}", "intent": item} for i, item in enumerate(intents, 1)])
    return create
