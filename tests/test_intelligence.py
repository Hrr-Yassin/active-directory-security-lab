import httpx

from adie import cloud_reasoning
from adie.api import create_app
from adie.evidence import build_index
from adie.models import MembershipIntent, ObjectRef, Relationship, Visibility
from adie.storage import Binding, Store
from adie.twin import MembershipRemoval, prohibited_memberships, simulate_removal
from test_api import PROJECT, running, session  # Shared authenticated API fixture.


def graph(topology, desired_state):
    snapshot, scope, _, entity = topology()
    member = ObjectRef(kind="user", path="Worker")
    parent = ObjectRef(kind="group", path="Readers")
    entity(member, "worker")
    entity(parent, "readers")
    entity(ObjectRef(kind="group", path="Team"), "team")
    evidence = snapshot.sections["membership"].evidence.id
    for source, target in [("worker", "readers"), ("worker", "team"), ("team", "readers"), ("readers", "team")]:
        snapshot.relationships.append(Relationship(
            source_id=source, target_id=target, kind="member_of", evidence_id=evidence,
        ))
    desired = desired_state(snapshot.profile, MembershipIntent(member=member, group=parent, present=False))
    return snapshot, scope, desired


def test_coverage_and_simulation_preserve_alternative_path(topology, desired_state):
    snapshot, scope, desired = graph(topology, desired_state)
    snapshot.expected_sections = ["membership", "gpo"]
    index = build_index(snapshot)
    assert index.coverage["gpo"] == Visibility.UNKNOWN
    assert index.unresolved_relationships == 0
    assert index.records[snapshot.sections["membership"].evidence.id].confidence == "observed"
    original = snapshot.model_dump_json()
    result = simulate_removal(snapshot, MembershipRemoval(member_id="worker", group_id="readers"), desired, scope)
    assert result["policy_violations_before"][0]["path"] == ["worker", "readers"]
    assert result["policy_violations_after"][0]["path"] == ["worker", "team", "readers"]
    assert result["rollback_verified"]
    assert snapshot.model_dump_json() == original
    assert prohibited_memberships(snapshot, desired, scope) == result["policy_violations_before"]


def test_api_simulation_storage_and_project_isolation(running, topology, desired_state):
    app, _ = running
    snapshot, _, desired = graph(topology, desired_state)
    snapshot.mode = "native"
    store = app.state.store
    binding = Binding("one", "directory")
    with store.db(write=True) as conn:
        for kind, value in (("snapshot", snapshot), ("desired", desired)):
            store.put(conn, binding, kind, value.id, value.model_dump(mode="json"), tag=snapshot.profile)
    path = PROJECT + "/snapshots/" + snapshot.id
    body = {"member_id": "worker", "group_id": "readers"}
    with session(app, "operator") as operator, session(app, "auditor") as auditor, session(app, "external", "two") as external:
        assert operator.get(path + "/evidence").json()["snapshot_version"] == 1
        assert auditor.post(path + "/simulations", json=body).status_code == 403
        assert external.get(path + "/simulations").status_code == 404
        assert external.get(path + "/evidence").status_code == 404
        response = operator.post(path + "/simulations", json=body)
        assert response.status_code == 201, response.text
        assert response.json()["version"] == 1
        assert auditor.get(path + "/simulations").json() == [response.json()]
        assert len(operator.get(path).json()["relationships"]) == 4
        assert operator.get(PROJECT + "/directory-domains").json()["atelier.example"]["profiles"][0]["snapshot_id"] == snapshot.id
        assert auditor.post(PROJECT + "/assistant/cloud-evaluation", json={"case": "below"}).status_code == 403
        assert operator.post(PROJECT + "/assistant/cloud-evaluation",
                             json={"case": "below", "snapshot_id": snapshot.id}).status_code == 422


def test_successful_native_snapshot_survives_more_than_40_failed_attempts(tmp_path, topology):
    snapshot, *_ = topology()
    snapshot.mode = "native"
    store = Store(tmp_path / "workspace")
    binding = Binding("org", "project")
    with store.db(write=True) as conn:
        store.put(conn, binding, "snapshot", snapshot.id, snapshot.model_dump(mode="json"), tag=snapshot.profile)
        for index in range(45):
            store.put(conn, binding, "snapshot", str(index), {"mode": "native", "domain": None}, tag=snapshot.profile)
        assert store.latest_native_snapshot(conn, binding, snapshot.profile)["id"] == snapshot.id
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 5


def test_cloud_rejects_wrong_conclusion_and_model(monkeypatch):
    model = cloud_reasoning.MODEL
    sent = []

    def transport(request):
        sent.append(request)
        return httpx.Response(200, json={"model": model, "choices": [{"finish_reason": "tool_calls", "message": {
            "tool_calls": [{"type": "function", "function": {
                "name": cloud_reasoning.TOOL, "arguments": '{"status":"PASS","evidence_ids":["E1","E2"]}',
            }}],
        }}]})

    client_type = httpx.Client
    monkeypatch.setattr(cloud_reasoning.httpx, "Client",
                        lambda **kwargs: client_type(transport=httpx.MockTransport(transport), **kwargs))
    monkeypatch.setattr(cloud_reasoning, "credential", lambda: "test-fixture")
    result = cloud_reasoning.assess("partial")
    assert result["outcome"] == "REJECTED"
    assert result["status_match"] is False and result["attribution_match"] is True
    assert result["validated_conclusion"] is None
    assert sent[0].url == cloud_reasoning.BASE_URL + "/chat/completions"
    assert b'"allow_fallbacks":false' in sent[0].content
    model = "unrequested"
    assert cloud_reasoning.assess("equal")["outcome"] == "UNEXPECTED_MODEL"


def test_live_password_reasoning_uses_local_evidence(topology):
    snapshot, _, observe, _ = topology()
    observe("authentication", {"minimum_length": 14})
    record = {"id": "case-one", "model": cloud_reasoning.MODEL, "case": "equal", "outcome": "VERIFIED", "at": "now"}
    result = cloud_reasoning.assess_local_policy(snapshot, [record])
    assert result["status"] == "PASS"
    assert result["evidence_id"] == snapshot.sections["authentication"].evidence.id
    assert result["fictional_evaluation"]["id"] == "case-one"
    observe("authentication", {"minimum_length": 14}, Visibility.PARTIALLY_OBSERVED)
    result = cloud_reasoning.assess_local_policy(snapshot, [record])
    assert result["status"] == "UNKNOWN"
    assert result["observed_minimum"] is None and result["fictional_evaluation"] is None


def test_domain_catalog_distinguishes_configured_and_observed_domains(running, topology):
    _, cfg = running
    primary = cfg.projects[0]
    original = primary.profiles[0]
    second = original.model_copy(update={
        "id": "second", "expected_domain": "branch.example", "scope_dn": None,
    })
    multi = primary.model_copy(update={"profiles": [original, second]})
    app = create_app(cfg.model_copy(update={"projects": [multi, *cfg.projects[1:]]}), enable_worker=False)
    snapshot, _, observe, _ = topology()
    snapshot.mode = "native"
    observe("forest", {"name": "atelier.example", "domains": ["atelier.example", "branch.example"]})
    store = app.state.store
    binding = Binding("one", "directory")
    with store.db(write=True) as conn:
        store.put(conn, binding, "snapshot", snapshot.id, snapshot.model_dump(mode="json"), tag=snapshot.profile)
    with session(app, "auditor") as auditor:
        domains = auditor.get(PROJECT + "/directory-domains").json()
        forest = domains["atelier.example"]["reported_forests"]["atelier.example"]
        assert set(forest["members"]) == {"atelier.example", "branch.example"}
        assert forest["sources"] == [{"snapshot_id": snapshot.id, "evidence_id": snapshot.sections["forest"].evidence.id}]
        assert domains["branch.example"]["profiles"][0]["snapshot_id"] is None
        assert not domains["branch.example"]["reported_forests"]


def test_primary_membership_cannot_be_removed(topology, desired_state):
    import pytest

    snapshot, scope, desired = graph(topology, desired_state)
    snapshot.relationships[0].attributes["primary"] = True
    change = MembershipRemoval(member_id="worker", group_id="readers")
    with pytest.raises(ValueError, match="no removable direct membership"):
        simulate_removal(snapshot, change, desired, scope)

    snapshot.relationships.append(snapshot.relationships[0].model_copy(update={"attributes": {"primary": False}}))
    result = simulate_removal(snapshot, change, desired, scope)
    assert result["policy_violations_after"][0]["path"] == ["worker", "readers"]
    assert result["rollback_verified"]


def test_ldaps_membership_verification_binds_to_identity_and_preserves_unknown(topology, desired_state, monkeypatch):
    from uuid import uuid4

    from adie.membership_verification import compare_memberships

    snapshot, _, _ = graph(topology, desired_state)
    group = next(item for item in snapshot.entities if item.id == "readers")
    member = next(item for item in snapshot.entities if item.id == "worker")
    identifier = uuid4()
    group.id = str(identifier)
    observed = snapshot.sections["membership"]
    observed.values["direct_observed_groups"] = [group.id]
    snapshot.relationships = [Relationship(
        source_id=member.id, target_id=group.id, kind="member_of",
        evidence_id=observed.evidence.id, attributes={"primary": False},
    )]
    live_group = {"objectGUID": [identifier.bytes_le], "member": [member.dn.encode()]}
    root = {"defaultNamingContext": [snapshot.base_dn.encode()]}
    monkeypatch.setattr("adie.membership_verification.read_entry",
                        lambda _, dn, attributes: live_group if dn else root)
    matched = compare_memberships(snapshot, None)
    assert matched.status == Visibility.VERIFIED
    assert matched.values["matched_group_ids"] == [group.id]
    live_group["member"] = [group.dn.encode()]
    changed = compare_memberships(snapshot, None)
    assert changed.values["differences"] == [{"group_id": group.id, "added_count": 1, "missing_count": 1}]
    live_group["member"] = [member.dn.encode(), b"CN=Outside"]
    partial = compare_memberships(snapshot, None)
    assert partial.values["groups_with_outside_members"] == [{"group_id": group.id, "member_count": 1}]
    assert partial.values["differences"] == []
    live_group["member;range=0-1499"] = live_group.pop("member")
    incomplete = compare_memberships(snapshot, None)
    assert incomplete.values["inconclusive_group_ids"] == [group.id]
    live_group["member"] = [member.dn.encode()]
    live_group.pop("member;range=0-1499")
    live_group["objectGUID"] = [uuid4().bytes_le]
    assert compare_memberships(snapshot, None).values["inconclusive_group_ids"] == [group.id]
    root["defaultNamingContext"] = [b"DC=not-the-approved-domain"]
    assert compare_memberships(snapshot, None).note == "LDAP_NAMING_CONTEXT_MISMATCH"


def test_ldap_verification_endpoint_must_be_approved_and_distinct_from_writer(running):
    import pytest
    from pydantic import ValidationError

    _, settings = running
    profile = settings.projects[0].profiles[0]
    endpoint = {"host": profile.endpoint.host, "username": "reader", "credential_ref": "reader-ref"}
    configured = profile.model_dump() | {"ldap_verification": endpoint}
    assert type(profile).model_validate(configured).ldap_verification.username == "reader"
    with pytest.raises(ValidationError, match="approved endpoint"):
        type(profile).model_validate(configured | {"ldap_verification": endpoint | {"host": "other.example"}})
    with pytest.raises(ValidationError, match="credentials must be separate"):
        type(profile).model_validate(configured | {"execution": endpoint})


def test_old_collector_primary_duplicate_is_not_directory_drift(topology, desired_state):
    import pytest

    from adie.planning import compare_snapshots

    snapshot, scope, desired = graph(topology, desired_state)
    snapshot.sections["membership"].evidence.method = "Get-ADGroupMember / primaryGroupID"
    snapshot.relationships[0].attributes["primary"] = False
    snapshot.relationships.append(snapshot.relationships[0].model_copy(update={"attributes": {"primary": True}}))
    with pytest.raises(ValueError, match="Refresh discovery"):
        simulate_removal(snapshot, MembershipRemoval(member_id="worker", group_id="readers"), desired, scope)

    current = snapshot.model_copy(deep=True)
    current.sections["membership"].evidence.method = "Get-ADGroup member attribute / primaryGroupID"
    current.relationships.pop(0)
    assert [change["change"] for change in compare_snapshots(snapshot, current)] == ["VISIBILITY_CHANGED"]


def test_native_smb_listing_distinguishes_authentication_failure_from_share_denial():
    from tools.smb_authorization_acceptance import listing_status

    assert listing_status(1, b"session setup failed: NT_STATUS_ACCESS_DENIED") == "AUTHENTICATION_FAILED"
    assert listing_status(1, b"tree connect failed: NT_STATUS_ACCESS_DENIED") == "DENIED"
    assert listing_status(1, b"NT_STATUS_IO_TIMEOUT") == "UNKNOWN"
    assert listing_status(0, b"welcome.txt") == "ALLOWED"


def test_policy_table_validation_and_local_attribution(topology):
    from adie.cloud_policy import PATTERNS, PolicyTable, apply_policy_table, deterministic_result, public_policy_payload, qualified_rows

    snapshot, _, observe, _ = topology()
    private_marker = "organization-private-field"
    observe("authentication", {"minimum_length": 10, "history": 24, "complexity": True,
                               "reversible_encryption": False, "min_age_hours": 24, "private": private_marker})
    rows = [{"states_present": sorted(input_states), "result": deterministic_result(input_states),
             "cite_checks_with_state": deterministic_result(input_states)} for input_states in PATTERNS]
    table = PolicyTable.model_validate({"rows": rows})
    assert qualified_rows(table)["accepted"]
    record = {"id": "public-table", "model": cloud_reasoning.MODEL, "table_version": 1,
              "outcome": "VERIFIED", "table": table.model_dump()}
    result = apply_policy_table(snapshot, record)
    decision = next(item for item in result["controls"] if item["id"] == "C01")
    assert decision["status"] == "NON_COMPLIANT"
    assert decision["basis"] == [{"predicate": "authentication/minimum_length", "state": "FAIL",
                                  "evidence_id": snapshot.sections["authentication"].evidence.id}]
    assert snapshot.domain not in str(public_policy_payload()) and private_marker not in str(public_policy_payload())
    record["table"]["rows"][0]["cite_checks_with_state"] = "PASS" if rows[0]["result"] != "PASS" else "FAIL"
    assert apply_policy_table(snapshot, record)["table_id"] is None


def test_policy_table_endpoint_rejects_snapshot_input_and_auditors(running):
    app, _ = running
    route = PROJECT + "/assistant/policy-table"
    with session(app, "operator") as operator, session(app, "auditor") as auditor:
        assert auditor.post(route).status_code == 403
        assert operator.post(route, json={"snapshot": "private content"}).status_code == 422
