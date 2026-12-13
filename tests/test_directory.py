from dataclasses import replace
from datetime import timedelta

import pytest
from pydantic import ValidationError

from adie.analysis import answer
from adie.compliance import evaluate
from adie.discovery import RawInventory, normalize, parent_dn
from adie.execution import apply, approval_error, rollback
from adie.ldap_directory import DirectoryError, DirectoryObject
from adie.models import Approval, Entity, MembershipIntent, ObjectIntent, ObjectRef, Relationship, Visibility, new_id, utcnow
from adie.planning import compare, compare_snapshots, compile_plan, managed_dn, simulate


@pytest.mark.parametrize("domain, parent, role", [
    ("atelier.example", "Berlin", "Archivists"),
    ("south.example.net", "Field", "Site-Operators"),
])
def test_greenfield_logical_rehearsal(topology, desired_state, domain, parent, role):
    snapshot, scope, _, _ = topology(domain)
    ou = ObjectRef(kind="ou", path=parent)
    group = ObjectRef(kind="group", path=f"{parent}/{role}")
    user = ObjectRef(kind="user", path=f"{parent}/Onboarding01")
    desired = desired_state(snapshot.profile, ObjectIntent(target=ou), ObjectIntent(target=group),
                            ObjectIntent(target=user, disabled=True), MembershipIntent(member=user, group=group, present=True))
    plan = compile_plan(snapshot, desired, scope, "operator")
    assert not plan.blockers
    assert [op.kind for op in plan.operations] == ["create", "create", "create", "member"]
    assert plan.operations[3].dependencies == sorted(op.id for op in plan.operations[1:3])
    second = compile_plan(snapshot, desired, scope, "operator")
    assert plan.operations == second.operations
    assert {user.name} == set(simulate(snapshot, plan).affected_users)
    assert managed_dn(user, scope).endswith(scope)


def test_partial_membership_evidence_is_evaluated_per_group(topology, desired_state):
    snapshot, scope, observe, entity = topology()
    user = ObjectRef(kind="user", path="Tester")
    group = ObjectRef(kind="group", path="Reviewers")
    entity(user, "user-1", {"primary_group_rid": 513}, "S-1-5-21-10-20-30-1201")
    entity(group, "group-1", sid="S-1-5-21-10-20-30-1202")
    desired = desired_state(snapshot.profile, MembershipIntent(member=user, group=group, present=True))

    observe("membership", {"unresolved_relationships": 1}, Visibility.PARTIALLY_OBSERVED)
    assert compare(snapshot, desired, scope)[0].status == "UNKNOWN"
    assert not compile_plan(snapshot, desired, scope, "operator").operations

    observe("membership", {"direct_observed_groups": ["group-1"]}, Visibility.PARTIALLY_OBSERVED)
    assert compare(snapshot, desired, scope)[0].status == "DIFFERENT"
    assert compile_plan(snapshot, desired, scope, "operator").operations[0].kind == "member"

    retain = desired_state(snapshot.profile, MembershipIntent(member=user, group=group, present=True, require_existing=True))
    assert not compile_plan(snapshot, retain, scope, "operator").operations
    assert "Existing membership required" in compile_plan(snapshot, retain, scope, "operator").blockers[0]


def test_missing_offboard_target_never_creates_an_account(topology, desired_state):
    snapshot, scope, _, _ = topology()
    ref = ObjectRef(kind="user", path="Former")
    desired = desired_state(snapshot.profile, ObjectIntent(target=ref, disabled=True, require_existing=True))
    assert compare(snapshot, desired, scope)[0].status == "MISSING"
    plan = compile_plan(snapshot, desired, scope, "operator")
    assert not plan.operations
    assert "Existing account required" in plan.blockers[0]


def test_observed_and_unavailable_audit_drift(topology):
    before, _, observe, _ = topology()
    observe("host.audit", {"policy": 3})
    after = before.model_copy(deep=True)
    after.sections["host.audit"].values["policy"] = 1
    changes = compare_snapshots(before, after)
    assert changes[0]["change"] == "SETTING_CHANGED"
    assert changes[0]["fields"] == ["policy"]
    after.sections["host.audit"].evidence.visibility = Visibility.ACCESS_DENIED
    assert compare_snapshots(before, after)[0]["change"] == "VISIBILITY_CHANGED"


def test_forest_membership_drift_requires_coverage_and_a_matching_domain_sid(topology, tmp_path):
    from adie.service import record_snapshot
    from adie.storage import Binding, Store

    before, _, observe, _ = topology()
    before.mode = "native"
    observe("domain", {"sid": "S-1-5-21-1-2-3"})
    observe("forest.domains", {"domains": [before.domain]})
    after = before.model_copy(deep=True, update={"id": new_id()})
    after.sections["forest.domains"].values["domains"] = ["branch.atelier.example", before.domain]
    assert compare_snapshots(before, after)[0]["change"] == "SETTING_CHANGED"
    after.sections["forest.domains"].evidence.visibility = Visibility.PARTIALLY_OBSERVED
    assert compare_snapshots(before, after)[0]["change"] == "VISIBILITY_CHANGED"

    after.sections["domain"].values["sid"] = "S-1-5-21-4-5-6"
    with pytest.raises(ValueError, match="different observed domain SIDs"):
        compare_snapshots(before, after)
    store = Store(tmp_path)
    binding = Binding("lab", "identity")
    with store.db(write=True) as connection:
        record_snapshot(store, connection, binding, before, None, "discovery")
        record_snapshot(store, connection, binding, after, None, "discovery")
        assert store.list(connection, binding, "drift") == []
        event, = [row for row in store.audit_history(connection, binding) if row["action"] == "directory.identity_changed"]
        assert event["target"] == after.id and event["detail"] == {"previous_snapshot_id": before.id}


def test_missing_evidence_is_unknown(topology):
    snapshot, _, observe, _ = topology()
    observe("authentication", {"machine_account_quota": 0}, Visibility.ACCESS_DENIED)
    control = next(item for item in evaluate(snapshot) if item.id == "C04")
    assert control.status == "UNKNOWN"
    assert control.observed == {"authentication/machine_account_quota": None}


def test_native_records_reject_duplicate_guids_and_parse_escaped_dns():
    assert parent_dn(r"CN=Cal\, Team,OU=People,DC=atelier,DC=example") == "OU=People,DC=atelier,DC=example"
    raw = {
        "source": "dc.atelier.example", "captured_at": utcnow(), "domain": "atelier.example",
        "base_dn": "DC=atelier,DC=example",
        "sections": {"user": {"method": "fixture", "status": "OBSERVED", "values": {}}},
        "entities": [
            {"section": "user", "id": "duplicate", "name": "Person1", "kind": "user"},
            {"section": "user", "id": "DUPLICATE", "name": "Person2", "kind": "user"},
        ],
        "links": [],
    }
    with pytest.raises(ValueError, match="Duplicate"):
        normalize("directory", RawInventory.model_validate(raw))


def test_controller_question_uses_controller_records(topology):
    snapshot, _, observe, _ = topology()
    observe("controller", {"count": 1})
    evidence = snapshot.sections["controller"].evidence
    snapshot.entities.extend([
        Entity(id="ou", kind="ou", name="Domain Controllers", evidence=evidence),
        Entity(id="dc", kind="controller", name="DC-01", evidence=evidence),
    ])
    result = answer(snapshot, "Which domain controllers are present?", [])
    assert len(result.facts) == 1 and "DC-01" in result.facts[0]["observed"]
    assert result.facts[0]["evidence_id"] == evidence.id


class DirectoryFixture:
    def __init__(self, scope):
        self.scope = scope
        self.items = {}
        self.writes = 0

    def check_scope(self, scope, guid):
        if scope != self.scope or guid != "scope-guid":
            raise DirectoryError("OUTSIDE_MANAGED_SCOPE")

    def read(self, dn):
        return self.items.get(dn)

    def describe(self, dn, value):
        self.writes += 1
        current = self.items[dn]
        self.items[dn] = replace(current, description=value, revision=str(self.writes))


@pytest.fixture
def sealed(topology, desired_state):
    snapshot, scope, _, entity = topology()
    target = ObjectRef(kind="ou", path="Design")
    entity(target, "target-1", {"description": "before"})
    state = desired_state(snapshot.profile, ObjectIntent(target=target, description="after"))
    plan = compile_plan(snapshot, state, scope, "operator")
    now = utcnow()
    approval = Approval(plan_id=plan.id, plan_digest=plan.digest, requester="operator", approver="reviewer",
                        action="apply", approved_at=now - timedelta(seconds=1), expires_at=now + timedelta(minutes=1))
    directory = DirectoryFixture(scope)
    dn = managed_dn(target, scope)
    directory.items[dn] = DirectoryObject("target-1", "ou", "before", "base")
    return plan, approval, directory, dn


@pytest.mark.parametrize("change, result", [
    ({"expires_at": utcnow() - timedelta(seconds=1)}, "APPROVAL_EXPIRED"),
    ({"approver": "operator"}, "APPROVAL_BINDING_INVALID"),
    ({"plan_digest": "different"}, "APPROVAL_BINDING_INVALID"),
    ({"action": "rollback"}, "APPROVAL_BINDING_INVALID"),
])
def test_approval_boundary(sealed, change, result):
    plan, approval, directory, _ = sealed
    status, detail = apply(directory, plan, approval.model_copy(update=change), "run", lambda r: None, lambda op: True)
    assert (status, detail) == ("DENIED", result)
    assert not directory.writes


def test_apply_rollback_and_stale_precondition(sealed):
    plan, approval, directory, dn = sealed
    receipts = []
    assert apply(directory, plan, approval, "apply", receipts.append, lambda op: True)[0] == "COMPLETED"
    assert directory.read(dn).description == "after"
    assert apply(directory, plan, approval, "repeat", receipts.append, lambda op: True) == (
        "DENIED", "LIVE_PRECONDITION_CHANGED")
    inverse = approval.model_copy(update={"action": "rollback"})
    restored = []
    assert rollback(directory, plan, inverse, receipts, "rollback", restored.append, lambda op: True)[0] == "ROLLED_BACK"
    assert directory.read(dn).description == "before"
    assert restored[0].revision == directory.read(dn).revision == "2"


def test_cancel_before_native_write(sealed):
    plan, approval, directory, _ = sealed
    assert apply(directory, plan, approval, "cancel", lambda receipt: None, lambda op: False)[0] == "CANCELLED"
    assert not directory.writes


def test_scope_relative_path_rejects_absolute_dn():
    with pytest.raises(ValidationError):
        ObjectRef(kind="user", path="CN=External,DC=atelier,DC=example")


def test_normalize_bounds_membership_gaps_only_for_known_direct_group_targets():
    raw = RawInventory.model_validate({
        "source": "dc.atelier.example", "captured_at": utcnow(), "domain": "atelier.example",
        "base_dn": "DC=atelier,DC=example",
        "sections": {kind: {"status": "OBSERVED"} for kind in ("membership", "group")},
        "entities": [{"section": "group", "id": "known", "name": "Known", "kind": "group"}],
        "links": [{"source": "outside", "target": "known", "kind": "member_of", "section": "membership",
                   "attributes": {"primary": False}}],
    })
    membership = normalize("directory", raw).sections["membership"]
    assert membership.evidence.visibility == Visibility.PARTIALLY_OBSERVED
    assert membership.values["unresolved_member_group_ids"] == ["known"]

    raw.links.append(raw.links[0].model_copy(update={"target": "missing-group"}))
    membership = normalize("directory", raw).sections["membership"]
    assert membership.values["unresolved_relationships"] == 2
    assert "unresolved_member_group_ids" not in membership.values


def test_ldap_only_profile_cannot_enroll_mutations_or_other_transports():
    from pydantic import ValidationError

    from adie.settings import Profile

    endpoint = {"host": "dc.atelier.example", "username": "reader", "credential_ref": "reader"}
    profile = {"id": "ldap", "label": "Directory reader", "expected_domain": "atelier.example",
               "approved_endpoints": ["dc.atelier.example"], "ldap_discovery": endpoint}
    assert Profile.model_validate(profile).endpoint is None
    with pytest.raises(ValidationError, match="exactly one discovery transport"):
        Profile.model_validate(profile | {"endpoint": endpoint})
    with pytest.raises(ValidationError, match="cannot enroll execution"):
        Profile.model_validate(profile | {"execution": endpoint})
    with pytest.raises(ValidationError, match="supported by LDAP"):
        Profile.model_validate(profile | {"sections": ["host.audit"]})
    with pytest.raises(ValidationError, match="requires user, computer, and group"):
        Profile.model_validate(profile | {"sections": ["membership"]})


def test_ldap_page_limit_and_missing_completion_cookie_are_conservative():
    from ldap3 import SUBTREE

    from adie.ldap_discovery import PAGE_CONTROL, rows

    class Directory:
        def __init__(self, supports_paging):
            self.supports_paging = supports_paging
            self.page_sizes = []

        def search(self, base, filter_, **options):
            self.page_sizes.append(options["paged_size"])
            self.response = [{"type": "searchResEntry"}] * options["paged_size"]
            self.result = {"result": 0}
            if self.supports_paging:
                self.result["controls"] = {PAGE_CONTROL: {"value": {"cookie": b"continue"}}}

    connection = Directory(True)
    entries, status = rows(connection, "DC=atelier,DC=example", SUBTREE, "user", 500)
    assert len(entries) == 500 and status == Visibility.PARTIALLY_OBSERVED
    assert connection.page_sizes == [500, 1]

    connection = Directory(False)
    assert rows(connection, "DC=atelier,DC=example", SUBTREE, "user", 5)[1] == Visibility.PARTIALLY_OBSERVED


def test_ldap_discovery_rejects_outside_base_and_wrong_forest_before_identity_search(monkeypatch):
    from adie.ldap_directory import DirectoryError
    from adie.ldap_discovery import collect_ldap
    from adie.settings import Profile

    root = {"defaultNamingContext": [b"DC=required,DC=example"],
            "rootDomainNamingContext": [b"DC=required,DC=example"]}
    monkeypatch.setattr("adie.ldap_discovery.read_entry", lambda connection, dn, attributes: root)
    reader = Profile(id="reader", label="Reader", expected_domain="required.example",
                     expected_forest="required.example", approved_endpoints=["dc.required.example"],
                     ldap_discovery={"host": "dc.required.example", "username": "observer",
                                     "credential_ref": "observer"},
                     collection_base="OU=Other,DC=outside,DC=example")
    with pytest.raises(DirectoryError, match="LDAP_COLLECTION_BASE_OUTSIDE_DOMAIN"):
        collect_ldap(None, reader, {"domain", "forest"})
    root["rootDomainNamingContext"] = [b"DC=unapproved,DC=example"]
    with pytest.raises(DirectoryError, match="LDAP_NAMING_CONTEXT_MISMATCH"):
        collect_ldap(None, reader, {"domain", "forest"})


def test_ldap_forest_discovery_reports_cross_references_with_explicit_coverage(monkeypatch):
    from ldap3 import LEVEL

    from adie.ldap_discovery import forest_domain_observation

    forest_dn = "DC=atelier,DC=example"
    config = f"CN=Configuration,{forest_dn}"
    root = {"configurationnamingcontext": [config.encode()]}
    entries = [
        {"raw_attributes": {"nCName": [forest_dn.encode()], "dnsRoot": [b"Atelier.Example"]}},
        {"raw_attributes": {"nCName": [b"DC=independent-tree,DC=example"], "dnsRoot": [b"independent-tree.example"]}},
    ]

    def read_partitions(connection, base, depth, filter_, attributes, limit):
        assert base == f"CN=Partitions,{config}" and depth == LEVEL and limit == 100
        assert "(systemFlags:1.2.840.113556.1.4.803:=3)" in filter_ and "(!(enabled=FALSE))" in filter_
        assert attributes == ["nCName", "dnsRoot"]
        return entries, Visibility.OBSERVED

    monkeypatch.setattr("adie.ldap_discovery.paged_entries", read_partitions)
    observation = forest_domain_observation(None, root, forest_dn, "atelier.example", 100)
    assert observation.status == Visibility.OBSERVED
    assert observation.values["domains"] == ["atelier.example", "independent-tree.example"]

    entries.append({"raw_attributes": {"nCName": [b"CN=Untrusted,DC=atelier,DC=example"], "dnsRoot": [b"wrong.example"]}})
    observation = forest_domain_observation(None, root, forest_dn, "atelier.example", 100)
    assert observation.status == Visibility.PARTIALLY_OBSERVED
    assert observation.values == {"domains": ["atelier.example", "independent-tree.example"], "unresolved_references": 1}

    root = {"configurationnamingcontext": [b"CN=Configuration,DC=other,DC=example"]}
    unavailable = forest_domain_observation(None, root, forest_dn, "atelier.example", 100)
    assert unavailable.status == Visibility.UNAVAILABLE and unavailable.note == "LDAP_CONFIGURATION_CONTEXT_UNVERIFIED"


def test_interrupted_create_observation_does_not_claim_ownership(topology, desired_state):
    from adie.reconciliation import reconcile_object

    snapshot, scope, _, _ = topology()
    ref = ObjectRef(kind="ou", path="Created")
    desired = desired_state(snapshot.profile, ObjectIntent(target=ref))
    plan = compile_plan(snapshot, desired, scope, "operator")
    operation, = plan.operations
    common = {"id": "observation", "task_id": "task", "plan_id": plan.id, "operation_id": operation.id,
              "reviewed_by": "operator", "source": "dc.atelier.example"}
    directory = DirectoryFixture(scope)
    missing = reconcile_object(directory, plan, operation, "apply", common)
    assert missing.observation == "OBJECT_INCONCLUSIVE" and missing.target_id is None
    dn = managed_dn(ref, scope)
    directory.items[dn] = DirectoryObject("pre-existing", "ou", None, "8")
    matching = reconcile_object(directory, plan, operation, "apply", common)
    assert matching.observation == "MATCHING_OBJECT_UNATTRIBUTED" and matching.target_id == "pre-existing"
    directory.items[dn] = DirectoryObject("different", "ou", "Different state", "9")
    assert reconcile_object(directory, plan, operation, "apply", common).observation == "OBJECT_STATE_DIFFERS"
