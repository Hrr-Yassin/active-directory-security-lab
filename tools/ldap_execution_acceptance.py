"""Run ADIE's apply and rollback worker against a scoped, disposable membership fixture."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID

from fastapi.testclient import TestClient

from adie.api import create_app
from adie.ldap_directory import open_ldap
from adie.membership_verification import read_entry
from adie.settings import LdapEndpoint, Profile, load_settings
from adie.storage import Binding

SCOPE = "OU=ADIE-Execution-Fixture,DC=corp,DC=example,DC=test"
GROUP = "CN=AdieApplyGroup," + SCOPE
CONTROL = "CN=AdieControlGroup," + SCOPE
SUBJECT = "CN=AdieApplySubject," + SCOPE
DOMAIN = "corp.example.test"
DC = "192.168.221.10"
ORIGIN = "http://127.0.0.1:5173"
PROJECT = "/api/v1/projects/identity"


def expect(response, status=200):
    if response.status_code != status:
        raise RuntimeError(f"HTTP {response.status_code} for {response.request.method} {response.request.url.path}: {response.json().get('detail')}")
    return response.json()


def call(client, method, path, status=200, **kwargs):
    return expect(client.request(method, PROJECT + path, **kwargs), status)


def wait(client, task):
    deadline = monotonic() + 120
    while task["status"] in {"QUEUED", "RUNNING"}:
        if monotonic() > deadline:
            raise TimeoutError(f"Worker task {task['id']} is still {task['status']}")
        sleep(.25)
        task = call(client, "GET", f"/tasks/{task['id']}")
    return task


def checked_entry(connection, dn, expected, attributes):
    entry = read_entry(connection, dn, ["objectGUID", *attributes])
    if len(ids := entry.get("objectGUID", [])) != 1 or str(UUID(bytes_le=ids[0])) != expected:
        raise RuntimeError("Directory fixture identity differs from the enrollment")
    return entry


def observed_members(settings, endpoint, enrolled, *, revision=None):
    with open_ldap(endpoint, settings, read_only=True) as connection:
        entry = checked_entry(connection, GROUP, enrolled["group_id"], ["member", "uSNChanged"])
        if any(attribute.casefold().startswith("member;") for attribute in entry):
            raise RuntimeError("LDAP returned a ranged membership result for the fixture")
        revisions = entry.get("uSNChanged", [])
        if revision is not None and (len(revisions) != 1 or revisions[0].decode() != revision):
            raise RuntimeError("Receipt revision differs from the independently observed group revision")
        return sorted(dn.decode().casefold() for dn in entry.get("member", []))


def checked_run(client, plan, task):
    record = call(client, "GET", f"/plans/{plan['id']}")
    run = next(item for item in record["runs"] if item["task"]["id"] == task["id"])
    proof = run["verification"]["checks"]
    assert len(proof) == 1 and proof[0]["status"] == "VERIFIED"
    assert len(run["receipts"]) == 1
    return {"task": task, "receipt": run["receipts"][0], "proof": proof[0]}


def draft_membership(author, reviewer, operator, profile, snapshot, enrolled, *, present, supersedes=None):
    directive = "ADD USER AdieApplySubject TO AdieApplyGroup" if present else "REMOVE USER AdieApplySubject FROM AdieApplyGroup"
    name = "ExecutionFixture.md" if present else "ExecutionRestoration.md"
    document = call(author, "POST", "/documents?synthetic=true", 201,
                    headers={"X-Document-Name": name},
                    content=f"REQ MEMBERSHIP | Fictional Lab Owner | {directive}\n")
    requirement, = document["requirements"]
    call(author, "POST", f"/requirements/{requirement['requirement_id']}/review",
         json={"decision": "approve", "note": "Disposable scope, one explicit group membership."})
    if supersedes:
        call(reviewer, "POST", "/requirements/knowledge", 201, json={
            "source_id": requirement["requirement_id"], "target_id": supersedes,
            "relation": "supersedes", "reason": "Restore the disposable group after independent observation of an interrupted write.",
        })
    desired = call(reviewer, "POST", "/desired", 201, json={
        "name": "Disposable group membership", "profile": profile.id,
        "requirement_ids": [requirement["requirement_id"]],
    })
    plan = call(operator, "POST", "/plans", 201, json={
        "profile": profile.id, "desired_id": desired["id"], "snapshot_id": snapshot["id"],
    })["plan"]
    if plan["blockers"]:
        raise RuntimeError(f"Plan is blocked: {plan['blockers']}")
    op, = plan["operations"]
    if (op["kind"] != "member" or op["target_id"] != enrolled["group_id"]
            or op["member_id"] != enrolled["subject_id"] or op["before"] is not (not present) or op["after"] is not present):
        raise RuntimeError("The sealed plan does not match the single enrolled membership change")
    return plan


def exercise(app, passwords, settings, reader, profile, enrolled, output):
    with ExitStack() as stack:
        clients = {}
        for name, password in passwords.items():
            client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})
            if not clients:
                stack.enter_context(client)
            else:
                stack.callback(client.close)
            expect(client.post("/api/v1/auth/login", json={
                "organization": "lab", "username": name, "password": password,
            }))
            clients[name] = client
        author, reviewer, operator = (clients[key] for key in ("author", "reviewer", "operator"))
        baseline = observed_members(settings, reader, enrolled)
        if baseline:
            raise RuntimeError("The disposable target group must start empty")
        task = wait(operator, call(operator, "POST", f"/profiles/{profile.id}/discover", 202))
        assert task["status"] in {"COMPLETED", "PARTIAL"}, task
        snapshot = call(operator, "GET", "/snapshots/" + task["result_id"])
        if snapshot["sections"]["scope"]["values"]["guid"].casefold() != enrolled["scope_id"]:
            raise RuntimeError("Discovery returned a different managed OU")
        plan = draft_membership(author, reviewer, operator, profile, snapshot, enrolled, present=True)
        path = "/plans/" + plan["id"]
        call(operator, "POST", path + "/apply", 403)
        call(operator, "POST", path + "/rollback", 403)
        call(reviewer, "POST", path + "/approve", 403, json={
            "action": "apply", "plan_digest": "0" * 64, "valid_minutes": 10,
        })
        for action in ("apply", "rollback"):
            approval = call(reviewer, "POST", path + "/approve", json={
                "action": action, "plan_digest": plan["digest"], "valid_minutes": 10,
            })
            assert approval["approver"] == "reviewer" and approval["requester"] == "operator"
        apply_task = call(operator, "POST", path + "/apply", 202)
        (output / "checkpoint.json").write_text(json.dumps({"plan_id": plan["id"], "apply_task": apply_task["id"]}))
        applied = wait(operator, apply_task)
        if applied["status"] not in {"COMPLETED", "PARTIAL"}:
            raise RuntimeError(f"Apply requires reconciliation: {applied['id']} {applied['status']} {applied['detail']}")
        try:
            assert applied["status"] == "COMPLETED", applied
            grant = checked_run(operator, plan, applied)
            assert grant["receipt"]["status"] == "VERIFIED"
            granted = observed_members(settings, reader, enrolled, revision=grant["receipt"]["revision"])
            assert granted == [SUBJECT.casefold()]
            call(operator, "POST", path + "/apply", 409)
        finally:
            rolled = wait(operator, call(operator, "POST", path + "/rollback", 202))
            assert rolled["status"] == "ROLLED_BACK", rolled
            restoration = checked_run(operator, plan, rolled)
            assert restoration["receipt"]["status"] == "ROLLED_BACK"
            restored = observed_members(settings, reader, enrolled, revision=restoration["receipt"]["revision"])
            assert restored == baseline
        return {"plan_digest": plan["digest"], "plan_id": plan["id"], "unauthorized_apply_rejected": True,
                "unauthorized_rollback_rejected": True, "wrong_digest_rejected": True, "duplicate_apply_rejected": True,
                "apply": grant, "rollback": restoration, "members_before": len(baseline), "members_applied": len(granted),
                "members_restored": len(restored), "restored": True}


def prepare(enrollment, output, *, enable_worker=True, enable_reader=False):
    enrolled = json.loads(enrollment.read_text())
    for name in ("scope_id", "group_id", "control_id", "subject_id", "writer_id"):
        enrolled[name] = str(UUID(enrolled[name]))
    settings = load_settings()
    binding = Binding("lab", "identity")
    original = settings.profile_map(*binding)
    reference = original["identity-lab"]
    reader = original["lab-ldap-only"].ldap_discovery
    if reference.expected_domain != DOMAIN or reference.endpoint.host != DC or not reader or reader.address != DC:
        raise RuntimeError("This acceptance targets the recovered isolated controller")
    writer = LdapEndpoint.model_validate(reader.model_dump() | {
        "username": "adie-apply-writer@" + DOMAIN, "credential_ref": "lab-apply-writer",
    })
    with open_ldap(writer, settings, read_only=True) as connection:
        fixture = checked_entry(connection, GROUP, enrolled["group_id"], ["allowedAttributesEffective", "sDRightsEffective"])
        control = checked_entry(connection, CONTROL, enrolled["control_id"], ["allowedAttributesEffective", "sDRightsEffective"])
    writes = {value.decode().casefold() for value in fixture.get("allowedAttributesEffective", [])}
    outside = {value.decode().casefold() for value in control.get("allowedAttributesEffective", [])}
    if writes != {"member"} or outside:
        raise RuntimeError("Writer effective LDAP permissions differ from the member-only delegation")
    profile = Profile.model_validate(reference.model_dump() | {
        "id": "native-apply-fixture", "label": "Disposable native execution fixture",
        "scope_dn": SCOPE, "collection_base": SCOPE, "sections": ["domain", "scope", "user", "group", "computer", "membership"],
        "ldap_verification": reader.model_dump() if enable_reader else None, "execution": writer.model_dump(), "interval_seconds": 0,
    })
    project = next(item for item in settings.projects if (item.organization, item.project) == binding)
    cfg = settings.model_copy(update={
        "root": output / "workspace", "secret_directory": settings.secret_directory or settings.root / "secrets",
        "projects": [project.model_copy(update={"profiles": [profile], "model_provider": None})],
        "origin": ORIGIN, "frontend": None, "oidc": [], "secure_cookies": False,
    })
    app = create_app(cfg, enable_worker=enable_worker)
    roles = {"author": "architect", "reviewer": "approver", "operator": "operator"}
    passwords = {name: token_urlsafe(24) for name in roles}
    for name, role in roles.items():
        app.state.store.set_user(binding, name, passwords[name], role)
    return app, cfg, passwords, settings, reader, profile, enrolled, writes, outside


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--enrollment", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    app, _, passwords, settings, reader, profile, enrolled, writes, outside = prepare(args.enrollment, args.output)
    start = monotonic()
    result = exercise(app, passwords, settings, reader, profile, enrolled, args.output)
    result.update(writer_effective_group_attributes=sorted(writes), control_group_effective_attributes=sorted(outside),
                  elapsed_seconds=round(monotonic() - start, 3))
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
