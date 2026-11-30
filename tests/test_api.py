import json
import pytest
from fastapi.testclient import TestClient

from adie.api import create_app
from adie.inference import CandidateResponse
from adie.models import new_id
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
        assert summary == {"attempts": 1, "tokens": 275, "cost_micros": 0, "estimated_attempts": 0}


def test_integration_is_scoped_sanitized_and_has_no_write_capability(running):
    app, _ = running
    with app.state.store.db(write=True) as conn:
        app.state.store.audit(conn, Binding("one", "directory"), "private-alias", "drift.detected", "confidential-dn")
    with session(app, "operator") as operator, session(app, "sync-reader") as reader:
        path = PROJECT + "/integrations/events"
        event = reader.get(path).json()["events"][0]
        assert event["type"] == "configuration_drift"
        assert set(event) == {"source", "schema_version", "sequence", "timestamp", "type", "severity"}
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
