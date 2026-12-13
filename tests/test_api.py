import json
import pytest
from fastapi.testclient import TestClient

from adie.api import create_app
from adie.inference import CandidateResponse
from adie.models import MembershipIntent, ObjectRef, Relationship, new_id
from adie.settings import Settings
from adie.storage import Binding

ORIGIN = "http://127.0.0.1:5173"
PROJECT = "/api/v1/projects/directory"
PASSWORD = "synthetic-fixture-passphrase"


@pytest.fixture
def running(tmp_path):
    profile = {
        "id": "directory", "label": "Manufacturing test fixture", "expected_domain": "atelier.example",
        "approved_endpoints": ["dc.atelier.example"],
        "scope_dn": "OU=Managed,DC=atelier,DC=example",
        "endpoint": {"host": "dc.atelier.example", "username": "probe", "credential_ref": "unavailable-fixture"},
    }
    settings = Settings(root=tmp_path / "private", origin=ORIGIN, projects=[
        {"organization": "one", "project": "directory", "profiles": [profile], "model_provider": {
            "id": "local-test", "base_url": "http://127.0.0.1:11434/v1", "model": "stub",
        }},
        {"organization": "one", "project": "restricted", "profiles": [profile]},
        {"organization": "two", "project": "directory", "profiles": [profile]},
    ])
    app = create_app(settings, enable_worker=False)
    store = app.state.store
    store.set_user(Binding("one", "directory"), "operator", PASSWORD, "administrator")
    store.set_user(Binding("one", "directory"), "auditor", PASSWORD, "auditor")
    store.set_user(Binding("one", "directory"), "sync-reader", PASSWORD, "integration_reader")
    store.set_user(Binding("two", "directory"), "external", PASSWORD, "administrator")
    return app, settings


def session(app, name, organization="one"):
    client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    response = client.post("/api/v1/auth/login", json={
        "organization": organization, "username": name, "password": PASSWORD,
    })
    assert response.status_code == 200
    assert "HttpOnly" in response.headers["Set-Cookie"]
    assert "SameSite=strict" in response.headers["Set-Cookie"]
    return client


def upload(client, *, name="spec.md", body=b"REQ R1 | Design | OU Engineering"):
    return client.post(PROJECT + "/documents", content=body, headers={"X-Document-Name": name})


def test_auth_origin_isolation_and_resource_locations(running):
    app, _ = running
    with session(app, "operator") as operator, session(app, "external", "two") as outsider, session(app, "auditor") as auditor:
        assert operator.get("/api/v1/projects/restricted/workspace").status_code == 404
        assert operator.post(PROJECT + "/profiles/directory/discover", headers={"Origin": "http://other.example"}).status_code == 403
        assert auditor.post(PROJECT + "/profiles/directory/discover").status_code == 403
        task = operator.post(PROJECT + "/profiles/directory/discover")
        assert task.status_code == 202
        assert operator.get(task.headers["Location"]).json()["id"] == task.json()["id"]
        assert outsider.get(task.headers["Location"]).status_code == 404
        uploaded = upload(operator)
        assert uploaded.status_code == 201
        location = uploaded.headers["Location"]
        assert operator.get(location).json()["document"]["id"] == uploaded.json()["document"]["id"]
        assert outsider.get(location).status_code == 404
        assert auditor.get(location).status_code == 200
        client = TestClient(app, base_url=ORIGIN)
        assert client.get(location).status_code == 401


def test_graph_access_and_historical_compliance_are_evidence_bound(running, topology, desired_state):
    app, _ = running
    snapshot, _, observe, entity = topology()
    snapshot.mode = "native"
    snapshot.sections["domain"].values["netbios"] = "ATELIER"
    member = entity(ObjectRef(kind="user", path="Worker"), "worker", {"account": "Worker"}, "S-1-5-21-42-42-42-1234")
    group = entity(ObjectRef(kind="group", path="Reviewers"), "reviewers", {"account": "Reviewers"}, "S-1-5-21-42-42-42-1235")
    resource = member.model_copy(update={"id": "resource", "kind": "resource", "sid": None, "dn": None, "attributes": {
        "share_access": [
            {"trustee": "ATELIER\\Reviewers", "access": "Allow", "rights": "Read"},
            {"trustee": "EXTERNAL\\Reviewers", "access": "Allow", "rights": "Full"},
            {"trustee": "ATELIER\\Reviewers", "sid": "S-1-5-21-99-99-99-999", "access": "Allow", "rights": "Full"},
        ],
        "ntfs_acl": [{"trustee": group.sid, "access": "Deny", "rights": "Write"}],
    }})
    snapshot.entities.append(resource)
    snapshot.relationships.append(Relationship(source_id=member.id, target_id=group.id, kind="member_of",
                                               evidence_id=snapshot.sections["membership"].evidence.id))
    observe("authentication", {"lockout_threshold": 5})
    desired = desired_state("directory", MembershipIntent(
        member=ObjectRef(kind="user", path="Worker"), group=ObjectRef(kind="group", path="Reviewers"), present=False,
    ))
    store = app.state.store
    with store.db(write=True) as conn:
        for kind, item in (("snapshot", snapshot), ("desired", desired)):
            store.put(conn, Binding("one", "directory"), kind, item.id, item.model_dump(mode="json"), tag="directory")
    with session(app, "auditor") as auditor, session(app, "external", "two") as outsider:
        path = f"{PROJECT}/snapshots/{snapshot.id}/graph-context"
        context = auditor.get(path).json()
        assert context["unmapped_acl_entries"] == 2
        assert {edge["kind"] for edge in context["relationships"]} == {"share_ace", "ntfs_ace"}
        assert all(edge["source_id"] == group.id and edge["evidence_id"] for edge in context["relationships"])
        assert context["membership_conflicts"][0]["source_id"] == member.id
        assert outsider.get(path).status_code == 404
        history_path = PROJECT + "/profiles/directory/compliance-history"
        history = auditor.get(history_path).json()
        assert len(history) == 1 and history[0]["id"] == snapshot.id and history[0]["counts"]["UNKNOWN"] > 0
        assert outsider.get(history_path).json() == []
        internal = auditor.get(f"{PROJECT}/reports/{snapshot.id}?audience=internal&format=json").json()
        assert len(internal["configured_access_links"]) == 2
        assert internal["unmapped_access_entries"] == 2
        assert "Observed group membership" in auditor.get(f"{PROJECT}/reports/{snapshot.id}?audience=internal").text


def test_upload_limit_and_non_echoing_auth_error(running):
    app, _ = running
    with session(app, "operator") as operator:
        response = upload(operator, name="bad.md", body=b"x" * (5 * 1024 * 1024 + 1))
        assert response.status_code == 413
        response = upload(operator, name="injected.md", body=b"password=synthetic-private-test-value")
        assert response.status_code == 422
        assert "synthetic-private-test-value" not in response.text
        response = operator.post("/api/v1/auth/login", json={"organization": "one", "username": "invalid space", "password": PASSWORD})
        assert response.status_code == 422
        assert PASSWORD not in response.text


def test_model_consent_source_and_draft_adoption(running, monkeypatch):
    app, _ = running
    seen = []

    class FixtureProvider:
        def complete(self, payload):
            seen.append(payload)
            assert "alice@example.com" not in json.dumps(payload)
            return CandidateResponse.model_validate({
                "suggestions": [{"source_id": "s1", "category": "resource", "subject": "Archive",
                                 "summary": "Review archive access", "clarifications": ["Confirm ownership."]}],
            }), (190, 85)

    monkeypatch.setattr("adie.api.provider_for", lambda _config, _settings: FixtureProvider())
    with session(app, "operator") as operator:
        uploaded = upload(operator, body=b"The archive owner alice@example.com must review access.").json()
        document_id = uploaded["document"]["id"]
        path = PROJECT + f"/documents/{document_id}/suggestions"
        assert operator.post(path, json={"consent": False, "references": ["line 1"]}).status_code == 403
        assert operator.post(path, json={"consent": True, "references": ["line 9"]}).status_code == 422
        assert not seen
        response = operator.post(path, json={"consent": True, "references": ["line 1"]})
        assert response.status_code == 201 and len(seen) == 1
        proposal = response.json()[0]
        assert proposal["source_ref"] == "line 1"
        adopted = operator.post(path + f"/{proposal['id']}/adopt").json()
        assert adopted["owner"] is None and adopted["state"] == "NEEDS_CLARIFICATION"
        assert operator.post(PROJECT + "/desired", json={
            "profile": "directory", "name": "Premature", "requirement_ids": [adopted["requirement_id"]],
        }).status_code == 422
        summary = operator.get(PROJECT + "/inference/status").json()["usage"]
        assert {key: summary[key] for key in ("attempts", "tokens", "cost_micros", "estimated_attempts", "completed")} == {
            "attempts": 1, "tokens": 275, "cost_micros": 0, "estimated_attempts": 0, "completed": 1,
        }
        assert summary["duration_ms"] >= 0


def test_publish_requires_cross_document_conflict_resolution(running):
    app, _ = running
    with session(app, "operator") as operator:
        allow = upload(operator, name="access.txt", body=b"Finance staff must have read access to the Forecast share.").json()
        deny = upload(operator, name="policy.txt", body=b"Finance staff must not have read access to the Forecast share.").json()
        left, right = [row["requirements"][0]["requirement_id"] for row in (allow, deny)]
        payload = {"name": "Finance review", "profile": "directory", "requirement_ids": [left]}
        assert operator.post(PROJECT + "/desired", json=payload).status_code == 422
        for identifier in (left, right):
            assert operator.post(PROJECT + f"/requirements/{identifier}/review", json={
                "decision": "approve", "owner": "Control Owner", "scope": "Forecast",
                "note": "Record exact business scope for review.",
            }).status_code == 200
        assert operator.post(PROJECT + "/desired", json=payload).status_code == 422
        path = PROJECT + "/requirements/knowledge"
        assert set(next(iter(operator.get(path).json()["conflicts"].values()))) == {left, right}
        assert operator.post(path, json={
            "source_id": left, "target_id": right, "relation": "supersedes", "reason": "Control owner approved the exception.",
        }).status_code == 201
        result = operator.post(PROJECT + "/desired", json=payload)
        assert result.status_code == 201
        assert result.json()["requirements"][0]["trace"]["source"]["document_sha256"] == allow["document"]["sha256"]


def test_integration_is_scoped_sanitized_and_has_no_write_capability(running):
    app, _ = running
    with app.state.store.db(write=True) as conn:
        app.state.store.audit(conn, Binding("one", "directory"), "private-alias", "drift.detected", "confidential-dn")
    with session(app, "operator") as operator, session(app, "sync-reader") as reader:
        path = PROJECT + "/integrations/events"
        event = reader.get(path).json()["events"][0]
        assert event["type"] == "configuration_drift"
        assert set(event) == {"source", "schema_version", "sequence", "timestamp", "type", "severity"}
        latest = reader.get(path, params={"version": 2})
        assert latest.status_code == 200
        stable = latest.json()["events"][0]
        assert stable["schema_version"] == 2 and stable["event_id"] == reader.get(path + "?version=2").json()["events"][0]["event_id"]
        acknowledgment = {"event_id": stable["event_id"], "sequence": stable["sequence"],
                          "consumer": "fixture-collector", "disposition": "accepted"}
        assert reader.post(path + "/receipt", json=acknowledgment | {"event_id": "0"*64}).status_code == 404
        assert reader.post(path + "/receipt", json=acknowledgment).json()["attempts"] == 1
        assert reader.post(path + "/receipt", json=acknowledgment).json()["attempts"] == 1
        ndjson = reader.get(path + "?format=ndjson")
        assert json.loads(ndjson.text) == event
        assert ndjson.headers["X-ADIE-Next-Sequence"]
        assert reader.get(PROJECT + "/workspace").status_code == 403
        inbox = PROJECT + "/integrations/exchange/inbox?profile=directory"
        artifact = {"schema_version": 1, "origin": "aria", "artifacts": [{
            "kind": "finding", "external_id": "case-1", "review_status": "reviewed",
            "evidence_reference": "aria:record:case-1", "category": "directory", "severity": "medium",
        }]}
        assert reader.post(inbox, json=artifact).status_code == 403
        assert operator.post(inbox, json=artifact).json()["received"] == 1
        assert operator.post(inbox, json=artifact).json()["received"] == 0
        artifact["artifacts"][0]["severity"] = "high"
        assert operator.post(inbox, json=artifact).status_code == 409
        assert len(reader.get(inbox).json()["artifacts"]) == 1


def test_public_reports_strip_directory_identity_and_preserve_counts(running, topology):
    app, _ = running
    snapshot, _, _, _ = topology()
    key = new_id()
    with app.state.store.db(write=True) as conn:
        app.state.store.put(conn, Binding("one", "directory"), "snapshot", key, snapshot.model_dump(mode="json"),
                            tag="directory")
    with session(app, "auditor") as auditor:
        route = PROJECT + f"/reports/{key}?audience=public&format="
        for format in ("html", "json", "csv", "yaml", "pdf"):
            data = auditor.get(route + format)
            assert data.status_code == 200
            assert b"atelier.example" not in data.content
            assert 'adie-public-report.' + format in data.headers["Content-Disposition"]


def test_reconciliation_requires_execution_permission_and_mutation_task(running):
    app, _ = running
    with session(app, "operator") as operator, session(app, "auditor") as auditor, session(app, "external", "two") as external:
        task = operator.post(PROJECT + "/profiles/directory/discover").json()
        route = PROJECT + f"/tasks/{task['id']}/reconciliation"
        assert auditor.get(route).json() == []
        assert auditor.post(route).status_code == 403
        assert external.get(route).status_code == 404
        assert operator.post(route).status_code == 422
