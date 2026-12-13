from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from adie.access import acl_graph, calculate
from adie.api import create_app
from adie.compliance import Control, ControlException, control_digest, evaluate
from adie.documents import build_items, extract, parse_document, review_requirement, Review
from adie.execution import apply, rollback
from adie.greenfield import GreenfieldDesign, design_plan
from adie.inference import Candidate, InferenceError, candidate_data, typed_schema
from adie.integrations import map_aria_findings
from adie.ldap_directory import DirectoryError
from adie.models import Approval, DesiredState, ObjectRef, Relationship, Visibility, WindowsControl, WindowsState, utcnow
from adie.planning import compare, compile_plan, simulate
from adie.recovery import backup, restore
from adie.settings import Profile, Settings
from adie.storage import Binding, Store
from adie.windows_controls import ControlResponse


GPO_ID = "12345678-1234-1234-1234-123456789abc"
OU_ID = "12345678-1234-1234-1234-123456789abd"
TRUSTEE = {"guid": "12345678-1234-1234-1234-123456789abe", "sid": "S-1-5-21-12-23-34-1101"}


@pytest.mark.parametrize("family", ["gpo_registry", "gpo_link", "smb_share", "ntfs", "ou_delegation"])
def test_native_control_contracts_approval_stale_state_and_rollback(topology, family):
    snapshot, scope, observe, _ = topology()
    gpo = {"gpo_id": GPO_ID, "name": "Pilot policy", "pilot_ou": scope, "pilot_ou_id": OU_ID}
    target = {
        "gpo_registry": gpo | {"setting": "pilot_marker"}, "gpo_link": gpo,
        "smb_share": {"share": "Sandbox", "local_path": r"D:\Pilot\Sandbox", "trustee": TRUSTEE, "rights": "read"},
        "ntfs": {"share": "Sandbox", "local_path": r"D:\Pilot\Sandbox", "trustee": TRUSTEE, "rights": "read"},
        "ou_delegation": {"pilot_ou": scope, "pilot_ou_id": OU_ID, "trustee": TRUSTEE},
    }[family]
    control = WindowsControl(id="control-a", target=target | {"kind": family})
    previous = None if family.startswith("gpo") else False
    expected = 1 if family == "gpo_registry" else True
    before = WindowsState(identity="enrolled-target", revision="a"*64, unrelated="b"*64, value=previous, capture="native before")
    after = WindowsState(identity="enrolled-target", revision="c"*64, unrelated="b"*64, value=expected, capture="native after")
    observe("native.control-a", {"state": before.model_dump(mode="json")})
    document = parse_document("windows.txt", f"REQ CONTROL | Pilot Owner | WINDOWS control-a {str(expected).lower()}".encode())
    requirement = review_requirement(extract(document)[0], Review(
        decision="approve", scope="isolated-pilot", note="Reviewed exact target and verification evidence.",
    ), "approver")
    desired = DesiredState(profile=snapshot.profile, name="Windows pilot", approved_by="approver",
                           requirements=build_items([requirement]))
    plan = compile_plan(snapshot, desired, scope, "operator", windows_controls=[control])
    assert len(plan.operations) == 1 and not plan.blockers and plan.operations[0].after == expected
    assert simulate(snapshot, plan).projected_changes[0]["before"] == previous

    class Windows:
        state = before
        writes = 0
        error = None

        def read(self, _operations):
            return ControlResponse.model_validate({"source": "fixture", "captured_at": utcnow(), "controls": [
                {"id": control.id, "status": "OBSERVED", "state": self.state},
            ]})

        def write(self, _operation, current, value, _expires):
            assert self.state == current
            self.writes += 1
            if self.error:
                raise DirectoryError(self.error)
            self.state = after if value == expected else before
            return self.state

    windows, receipts = Windows(), []
    decision = Approval(plan_id=plan.id, plan_digest=plan.digest, requester="operator", approver="approver",
                        action="apply", approved_at=utcnow(), expires_at=utcnow()+timedelta(minutes=5))
    assert apply(None, plan, decision.model_copy(update={"approver": "operator"}), "apply", receipts.append, lambda _: True,
                 windows=windows)[0] == "DENIED"
    windows.state = after
    assert apply(None, plan, decision, "apply", receipts.append, lambda _: True, windows=windows) == (
        "DENIED", "WINDOWS_LIVE_PRECONDITION_CHANGED")
    assert windows.writes == 0 and not receipts
    windows.state = before
    assert apply(None, plan, decision, "apply", receipts.append, lambda _: True, windows=windows)[0] == "COMPLETED"
    restored = []
    assert rollback(None, plan, decision.model_copy(update={"action": "rollback"}), receipts, "undo",
                    restored.append, lambda _: True, windows=windows)[0] == "ROLLED_BACK"
    assert windows.state == before and windows.writes == 2 and restored[0].status == "ROLLED_BACK"
    windows.error = "WINDOWS_OUTCOME_UNKNOWN_TRANSPORT_UNAVAILABLE"
    assert apply(None, plan, decision, "apply", receipts.append, lambda _: True, windows=windows)[0] == "UNKNOWN"
    assert receipts[-1].status == "UNKNOWN"


def test_explicit_scope_and_no_default_group_policy(topology):
    snapshot, scope, *_ = topology()
    gpo = {"kind": "gpo_link", "gpo_id": "31b2f340-016d-11d2-945f-00c04fb984f9",
           "name": "Default Domain Policy", "pilot_ou": scope, "pilot_ou_id": OU_ID}
    with pytest.raises(ValueError, match="Default domain GPO"):
        WindowsControl(id="control", target=gpo)
    gpo |= {"gpo_id": GPO_ID, "pilot_ou": "OU=Unauthorized," + snapshot.base_dn}
    with pytest.raises(ValueError, match="outside the managed root"):
        Profile(id="profile", label="Fixture", expected_domain=snapshot.domain, approved_endpoints=["dc.example.test"],
                endpoint={"host": "dc.example.test", "username": "observer", "credential_ref": "observer"},
                scope_dn=scope, windows_controls=[{"id": "control", "target": gpo}])


def test_nested_access_result_evaluates_windows_share_and_ntfs(topology):
    snapshot, _, _, entity = topology()
    person = entity(ObjectRef(kind="user", path="Reader"), "person", {"enabled": True}, "S-1-5-21-12-23-34-1200")
    team = entity(ObjectRef(kind="group", path="Team"), "team", {"category": "Security"}, "S-1-5-21-12-23-34-1201")
    grant = entity(ObjectRef(kind="group", path="Records"), "grant", {"category": "Security"}, TRUSTEE["sid"])
    snapshot.relationships = [Relationship(source_id=left, target_id=right, kind="member_of",
                                           evidence_id=snapshot.sections["membership"].evidence.id)
                              for left, right in [(person.id, team.id), (team.id, grant.id)]]
    resource = person.model_copy(update={"id": "share", "kind": "resource", "dn": None, "sid": None, "attributes": {
        "share_access": [{"trustee": "Everyone", "access": "Allow", "rights": "Read"}],
        "ntfs_acl": [{"sid": grant.sid, "access": "Allow", "rights_mask": 1, "inherited": True}],
        "ntfs_canonical": True,
    }})
    snapshot.entities.append(resource)
    assert acl_graph(snapshot)["acl_resolution"]["resolved"] == 2
    assert calculate(snapshot, person.id, resource.id, "list")["status"] == "CALCULATED_ALLOW"
    assert calculate(snapshot, person.id, resource.id, "create")["status"] == "CALCULATED_DENY"
    missing_target = entity(ObjectRef(kind="group", path="ExternalMembers"), "gap",
                            {"category": "Security"}, "S-1-5-21-12-23-34-1400")
    ancestor = entity(ObjectRef(kind="group", path="ExternalAncestor"), "ancestor",
                      {"category": "Security"}, "S-1-5-21-12-23-34-1401")
    membership = snapshot.sections["membership"]
    membership.evidence.visibility = Visibility.PARTIALLY_OBSERVED
    snapshot.relationships.append(Relationship(
        source_id=missing_target.id, target_id=ancestor.id, kind="member_of", evidence_id=membership.evidence.id,
    ))
    assert calculate(snapshot, person.id, resource.id, "list")["status"] == "UNKNOWN"
    membership.values["unresolved_member_group_ids"] = [missing_target.id]
    assert calculate(snapshot, person.id, resource.id, "list")["status"] == "CALCULATED_ALLOW"
    resource.attributes["ntfs_acl"].insert(0, {"sid": ancestor.sid, "access": "Deny", "rights_mask": 1})
    assert calculate(snapshot, person.id, resource.id, "list")["status"] == "UNKNOWN"
    resource.attributes["ntfs_acl"].pop(0)
    resource.attributes["ntfs_acl"].insert(0, {"sid": person.sid, "access": "Deny", "rights_mask": 1})
    assert calculate(snapshot, person.id, resource.id, "list")["status"] == "CALCULATED_DENY"
    resource.attributes["ntfs_acl"][0] = {"trustee": "OtherOrg\\Outside", "access": "Deny", "rights_mask": 1}
    assert calculate(snapshot, person.id, resource.id, "list")["status"] == "UNKNOWN"


@pytest.mark.parametrize("domain,profile,root,target", [
    ("spruce.example", "physical", "Operations", "NorthDesk"),
    ("kanto.example", "hyperv", "Field", "Dispatch"),
    ("meridian.example", "vmware", "Treasury", "Reconciler"),
    ("redbay.example", "proxmox", "West", "RegionalOps"),
    ("helix.example", "aws", "Engineering", "Delegated"),
])
def test_distinct_enterprise_models_compile_without_lab_names(topology, desired_state, domain, profile, root, target):
    snapshot, scope, _, entity = topology(domain, profile)
    parent = ObjectRef(kind="ou", path=root)
    entity(parent, "existing-ou")
    desired = desired_state(profile, {"type": "object", "target": {"kind": "group", "path": f"{root}/{target}"}})
    assert compare(snapshot, desired, scope)[0].status == "MISSING"
    plan = compile_plan(snapshot, desired, scope, "fixture-operator")
    assert plan.profile == profile and plan.operations[0].target.path == f"{root}/{target}"
    assert simulate(snapshot, plan).affected_groups == [target]


def test_greenfield_preconditions_and_dependency_order():
    draft = design_plan(GreenfieldDesign(name="New forest"))
    assert draft["status"] == "MISSING_INPUTS" and len(draft["missing"]) == 6
    completed = set()
    for stage in draft["stages"]:
        assert set(stage["dependencies"]) <= completed
        completed.add(stage["id"])
    with pytest.raises(ValueError, match="non|overlap"):
        GreenfieldDesign(name="Conflicting subnets", sites=[{"name": "East", "subnets": ["10.0.0.0/24"]},
                                                          {"name": "West", "subnets": ["10.0.0.0/25"]}])


def test_model_cannot_propose_an_unsourced_directory_target():
    source = parse_document("typed.txt", b"Create the organizational unit Orchard.")
    item = Candidate(
        source_id="s1", source_quote=source.segments[0].text, clarifications=[],
        intent={"type": "object", "target": {"kind": "ou", "path": "Unmentioned"}},
    )
    with pytest.raises(InferenceError, match="PROVIDER_UNVERIFIED_TARGET"):
        candidate_data(item, source, source.segments[0])


def test_model_citations_use_server_owned_excerpts_and_keep_native_guards():
    source = parse_document("typed.txt", "Créez l’unité d’organisation Stock.".encode())
    item = Candidate(source_id="s1", clarifications=[],
                     intent={"type": "object", "target": {"kind": "ou", "path": "Stock"}})
    intent, citation = candidate_data(item, source, source.segments[0])
    assert intent.target.path == "Stock"
    assert citation.reference == "line 1" and citation.language == "fr"
    assert citation.start == 0 and citation.end == len(source.segments[0].text)
    assert citation.document_sha256 == source.sha256
    fields = typed_schema(["s1"])["$defs"]["TypedCandidate"]["properties"]
    assert fields["source_id"]["enum"] == ["s1"] and "source_quote" not in fields
    conditional = parse_document("optional.txt", b"Create the organizational unit Stock only if approved.")
    with pytest.raises(InferenceError, match="PROVIDER_CONDITIONAL_TARGET"):
        candidate_data(item, conditional, conditional.segments[0])
    redacted = parse_document("redacted.txt", b"Review directory identity stock@example.com.")
    with pytest.raises(InferenceError, match="PROVIDER_UNVERIFIED_TARGET"):
        candidate_data(item, redacted, redacted.segments[0])


def test_aria_import_uses_current_human_review_and_opaque_references():
    evidence = {"id": "private-finding", "revision": 2, "state": "reviewed", "verification_current": True,
                "human_review": {"actor": "private-reviewer"}, "severity": "medium", "description": "private details"}
    rows = map_aria_findings({"findings": [evidence, evidence | {"id": "stale", "verification_current": False},
                                         evidence | {"id": "draft", "state": "hypothesis"}]}, "review-session")
    assert len(rows) == 1 and rows[0].severity == "medium"
    assert rows[0].evidence_reference.startswith("aria:finding:")
    assert "private-" not in rows[0].model_dump_json()


def test_compliance_exception_requires_fresh_failure_and_matching_version(topology):
    snapshot, _, observe, _ = topology()
    observe("authentication", {"minimum_length": 10})
    rule = Control(id="MIN", title="Minimum password length", description="Use the reviewed policy baseline",
                   scope="directory", source="https://example.test/policy", severity="high",
                   predicates=[{"section": "authentication", "key": "minimum_length", "operator": "ge", "value": 14}],
                   recommendation="Review the native password settings")
    now = utcnow()
    record = ControlException(profile=snapshot.profile, control_id=rule.id, control_digest=control_digest(rule),
                              rationale="Approved transition period", reviewer="reviewer", approved_at=now - timedelta(hours=1),
                              expires_at=now + timedelta(hours=1))
    assert evaluate(snapshot, [rule], as_of=now, exceptions=[record])[0].status == "APPROVED_EXCEPTION"
    updated = rule.model_copy(update={"version": 2})
    assert evaluate(snapshot, [updated], as_of=now, exceptions=[record])[0].status == "NON_COMPLIANT"
    assert evaluate(snapshot, [rule], as_of=now + timedelta(hours=2), exceptions=[record])[0].status == "NON_COMPLIANT"
    assert evaluate(snapshot, [rule], as_of=now + timedelta(hours=25), exceptions=[record])[0].status == "UNKNOWN"


def test_recovered_workspace_starts_with_grants_and_no_automatic_pending_writes(tmp_path):
    source = tmp_path / "source"
    origin = "http://127.0.0.1:5173"
    binding = Binding("fictional", "enterprise")
    login = {"organization": binding.organization, "username": "reviewer", "password": "fictional-recovery-passphrase"}
    settings = Settings(root=source, origin=origin)
    app = create_app(settings, enable_worker=False)
    store = app.state.store
    store.set_user(binding, login["username"], login["password"], "approver")
    with store.db(write=True) as conn:
        unknown = store.enqueue(conn, binding, "profile", "operator", "apply", "one")
        queued = store.enqueue(conn, binding, "profile", "operator", "apply", "two")
    assert store.claim()["id"] == unknown["id"] and store.start_operation(unknown["id"], "in-flight")
    target = tmp_path / "restored"
    archive = tmp_path / "workspace.zip"
    backup(source, archive)
    measured = restore(archive, target)
    assert measured["queued_mutations_cancelled"] == 1 and measured["records"]["grants"] == 1
    reopened = create_app(Settings(root=target, origin=origin), enable_worker=False)
    with TestClient(reopened, base_url=origin, headers={"Origin": origin}) as client:
        assert client.post("/api/v1/auth/login", json=login).status_code == 200
        assert client.get("/api/v1/session").json()["projects"] == {"enterprise": "approver"}
    with reopened.state.store.db() as conn:
        assert reopened.state.store.task(conn, binding, unknown["id"])["status"] == "UNKNOWN"
        assert reopened.state.store.task(conn, binding, queued["id"])["status"] == "CANCELLED"


def test_access_projection_keeps_original_and_simulated_group_indexes_separate(topology):
    from adie.planning import access_projections

    snapshot, _, _, entity = topology()
    user = entity(ObjectRef(kind="user", path="Reader"), "reader", {"enabled": True}, "S-1-5-21-12-23-34-1200")
    group = entity(ObjectRef(kind="group", path="Group"), "readers", {"category": "Security"}, TRUSTEE["sid"])
    snapshot.relationships.append(Relationship(source_id=user.id, target_id=group.id, kind="member_of",
                                               evidence_id=snapshot.sections["membership"].evidence.id))
    for identifier in ("first", "second"):
        snapshot.entities.append(user.model_copy(update={
            "id": identifier, "kind": "resource", "dn": None, "sid": None,
            "attributes": {
                "share_access": [{"trustee": "Everyone", "access": "Allow", "rights": "Read"}],
                "ntfs_acl": [{"sid": group.sid, "access": "Allow", "rights_mask": 1}],
                "ntfs_canonical": True,
            },
        }))
    projected = snapshot.model_copy(update={"relationships": []})
    rows, omitted = access_projections(snapshot, projected, {user.id}, {"second", "first"})
    assert omitted == 0
    assert [(row["resource_id"], row["before"], row["after"]) for row in rows] == [
        ("first", "CALCULATED_ALLOW", "CALCULATED_DENY"),
        ("second", "CALCULATED_ALLOW", "CALCULATED_DENY"),
    ]
    assert snapshot.relationships[0].target_id == group.id
