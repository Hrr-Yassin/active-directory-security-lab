"""Validate the approved, disposable ADIE scope through its public HTTP API."""
import argparse
import json
import os
import secrets
import time
from collections import Counter
from pathlib import Path
from urllib.parse import quote

import httpx
from ldap3 import MODIFY_REPLACE

from adie.ldap_directory import DirectoryError, LdapDirectory, open_ldap
from adie.models import ObjectRef
from adie.planning import make_operation, managed_dn
from adie.settings import load_settings

FOLDER = ObjectRef(kind="ou", path="AdieHRLab")
BLUE = ObjectRef(kind="group", path="AdieHRLab/AdieHRBlue")
GOLD = ObjectRef(kind="group", path="AdieHRLab/AdieHRGold")
USER = ObjectRef(kind="user", path="AdieHRLab/AdieHRAvery")
FAIL_OU = ObjectRef(kind="ou", path="AdieNativeFailure")
HEADER = "event,identity,owner,from_group,to_group,decision\n"


class Pilot:
    def __init__(self, args):
        self.args = args
        self.settings = load_settings()
        self.profile = self.settings.profile_map(args.organization, args.project)[args.profile]
        self.endpoint = self.profile.execution
        self.scope = self.profile.scope_dn
        self.saved_scope = json.loads((self.settings.root / "evidence" / "pilot-scope.json").read_text())
        if not self.endpoint or self.scope != self.saved_scope["managed_dn"]:
            raise RuntimeError("Expected the locally recorded ADIE validation scope")
        self.root = f"/api/v1/projects/{args.project}"
        self.results = (
            json.loads(args.output.read_text()) if args.resume_seed_plan and args.output.is_file()
            else {"schema_version": 1, "cases": {}}
        )
        self.created = {}
        self.start = time.monotonic()

    def log(self, case, **details):
        self.results["cases"][case] = details
        self.results["duration_seconds"] = round(time.monotonic() - self.start, 2)
        self.args.output.write_text(json.dumps(self.results, indent=2) + "\n")
        print(f"{case}: {details}", flush=True)

    def call(self, method, path, status=200, *, client=None, **kwargs):
        response = (client or self.operator).request(method, self.root + path, **kwargs)
        if response.status_code != status:
            detail = response.json().get("detail") if "json" in response.headers.get("content-type", "") else None
            raise RuntimeError(f"{method} {path.split('?')[0]} returned {response.status_code}, expected {status}: {detail}")
        return response.json()

    def wait(self, task):
        deadline = time.monotonic() + 125
        current = task["status"]
        while current in {"QUEUED", "RUNNING"} and time.monotonic() < deadline:
            time.sleep(0.6)
            task = self.call("GET", "/tasks/" + task["id"])
            if current != task["status"]:
                current = task["status"]
                print(f"{task['kind']} {current}", flush=True)
        if current in {"QUEUED", "RUNNING"}:
            raise TimeoutError(f"Unfinished {task['kind']} task {task['id']}")
        return task

    def discovery(self):
        task = self.wait(self.call("POST", f"/profiles/{self.profile.id}/discover", status=202))
        assert task["status"] in {"COMPLETED", "PARTIAL"}, task["detail"]
        return self.call("GET", "/snapshots/" + task["result_id"])

    def upload(self, name, content, *, lifecycle=False):
        purpose = "lifecycle" if lifecycle else "requirements"
        return self.call("POST", f"/documents?synthetic=true&purpose={purpose}", 201,
                         headers={"X-Document-Name": quote(name)}, content=content.encode())

    def review(self, requirements):
        ids = []
        for item in requirements:
            key = item["requirement_id"]
            self.call("POST", f"/requirements/{key}/review", json={
                "decision": "approve", "note": "Reviewed fictional identity and scope for the owner-approved pilot.",
            })
            ids.append(key)
        return ids

    def lifecycle(self, event, from_group=None, to_group=None, decision=""):
        row = ",".join([event, USER.path, "Fictional HR owner", from_group or "", to_group or "", decision]) + "\n"
        payload = self.upload(f"adie-{event}.csv", HEADER + row, lifecycle=True)
        assert not payload["document"]["exceptions"], payload["document"]["exceptions"]
        return payload["requirements"]

    def desired(self, name, requirements):
        return self.call("POST", "/desired", 201, json={
            "name": name, "profile": self.profile.id, "requirement_ids": self.review(requirements),
        })

    def compile(self, desired, snapshot):
        result = self.call("POST", "/plans", 201, json={
            "profile": self.profile.id, "desired_id": desired["id"], "snapshot_id": snapshot["id"],
        })
        plan = result["plan"]
        assert not plan["blockers"], plan["blockers"]
        return plan

    def approve(self, plan, action):
        approved = self.call("POST", f"/plans/{plan['id']}/approve", client=self.reviewer, json={
            "action": action, "plan_digest": plan["digest"], "valid_minutes": 30,
        })
        assert approved["approver"] != approved["requester"]

    def run_plan(self, plan, action, expected, verification_count, *, approve=True):
        if approve:
            self.approve(plan, action)
        task = self.wait(self.call("POST", f"/plans/{plan['id']}/{action}", 202))
        report = self.call("GET", "/plans/" + plan["id"])
        execution = next(run for run in report["runs"] if run["task"]["id"] == task["id"])
        assert task["status"] == expected, (task["status"], task["detail"])
        proof = (execution["verification"] or {}).get("checks", [])
        assert len(proof) == verification_count and all(item["status"] == "VERIFIED" for item in proof), proof
        if action == "apply":
            self.remember_creations(plan, execution["receipts"])
        return task, execution

    def remember_creations(self, plan, receipts):
        operations = {item["id"]: item for item in plan["operations"]}
        for receipt in receipts:
            op = operations[receipt["operation_id"]]
            if receipt["status"] == "VERIFIED" and op["kind"] == "create":
                ref = ObjectRef.model_validate(op["target"])
                self.created[ref.key] = receipt["object_id"]

    def dns(self, ref):
        return managed_dn(ref, self.scope)

    def guarded(self, connection):
        directory = LdapDirectory(connection, self.scope)
        directory.check_scope(self.scope, self.saved_scope["managed_id"])
        return directory

    def compare(self, desired, snapshot):
        return self.call("GET", f"/comparison?snapshot_id={snapshot['id']}&desired_id={desired['id']}")

    def with_actor(self, client, name, password):
        response = client.post("/api/v1/auth/login", json={
            "organization": self.args.organization, "username": name, "password": password,
        })
        response.raise_for_status()

    def activate_fixture(self):
        reader = self.profile.endpoint
        with open_ldap(self.endpoint, self.settings, username=reader.username,
                       password=self.settings.secret(reader.credential_ref)) as connection:
            directory = self.guarded(connection)
            dn = self.dns(USER)
            user = directory.read(dn)
            assert user and user.guid == self.created[USER.key] and user.enabled is False
            value = ('"Aa0-' + secrets.token_urlsafe(32) + '"').encode("utf-16-le")
            if not connection.modify(dn, {"unicodePwd": [(MODIFY_REPLACE, [value])]}):
                raise RuntimeError(f"Test account setup returned LDAP {connection.result.get('result')}")
            directory.set_account_flags(dn, user.account_flags & ~2)
            assert directory.read(dn).enabled

    def cleanup_fixtures(self):
        with open_ldap(self.endpoint, self.settings) as connection:
            directory = self.guarded(connection)
            for ref in (USER, BLUE, GOLD, FOLDER, FAIL_OU):
                dn = self.dns(ref)
                current = directory.read(dn)
                if current:
                    if self.created.get(ref.key) != current.guid:
                        raise RuntimeError("Cleanup target differs from the sealed creation receipt")
                    if ref.kind == "user" and current.enabled:
                        raise RuntimeError("Deactivate the pilot account before cleanup")
                    directory.delete_owned(dn, ref, current.guid, current.revision)
            assert all(directory.read(self.dns(ref)) is None for ref in (USER, BLUE, GOLD, FOLDER, FAIL_OU))
        self.log("fixtures_removed", verified_objects=5)

    def run(self, operator, reviewer, passwords):
        self.operator, self.reviewer = operator, reviewer
        self.with_actor(operator, "pilot-operator", passwords["pilot-operator"])
        self.with_actor(reviewer, "pilot-reviewer", passwords["pilot-reviewer"])
        resume = self.args.resume_seed_plan
        with open_ldap(self.endpoint, self.settings) as connection:
            directory = self.guarded(connection)
            if not resume:
                assert all(directory.read(self.dns(ref)) is None for ref in (USER, BLUE, GOLD, FOLDER, FAIL_OU))
            try:
                directory.describe(self.scope, "boundary probe")
            except DirectoryError as exc:
                assert exc.code == "OUTSIDE_MANAGED_SCOPE"
            else:
                raise RuntimeError("The connector accepted its protected root as a write target")
        self.log("native_scope_guard", protected_scope_root=True)

        if resume:
            seeded = self.call("GET", f"/plans/{resume}")
            seed = seeded["plan"]
            assert seed["profile"] == self.profile.id
            execution = next(run for run in seeded["runs"] if run["task"]["kind"] == "apply" and run["task"]["status"] == "COMPLETED")
            assert len(execution["verification"]["checks"]) == 5
            self.remember_creations(seed, execution["receipts"])
            assert set(self.created) == {FOLDER.key, BLUE.key, GOLD.key, USER.key}
            desired = self.call("GET", "/desired/" + seed["desired_id"])
            with open_ldap(self.endpoint, self.settings) as connection:
                directory = self.guarded(connection)
                blue = directory.read(self.dns(BLUE))
                assert blue.guid == self.created[BLUE.key]
                if blue.description == "Temporary native drift probe":
                    directory.describe(self.dns(BLUE), "Calibration role")
                else:
                    assert blue.description == "Calibration role"
        else:
            print("Starting scoped baseline discovery", flush=True)
            snapshot = self.discovery()
            source = self.upload("adie-identity-roles.md", f"""REQ OU | Fictional HR owner | OU {FOLDER.path}: ADIE lifecycle fixture
REQ BLUE | Fictional HR owner | GROUP {BLUE.path}: Calibration role
REQ GOLD | Fictional HR owner | GROUP {GOLD.path}: Engineering role
""")
            desired = self.desired("Lifecycle scope and joiner", source["requirements"] + self.lifecycle("joiner", to_group=BLUE.path))
            seed = self.compile(desired, snapshot)
            assert Counter(op["kind"] for op in seed["operations"]) == {"create": 4, "member": 1}
            self.run_plan(seed, "apply", "COMPLETED", 5)
            self.log("native_joiner", independently_verified=5, staged_disabled=True, plan=seed["id"])
        if resume and "native_stale_and_duplicate_attempts" in self.results["cases"]:
            changed = self.discovery()
        else:
            # Capture the implemented target before the out-of-band change so the
            # history can distinguish modification from creation.
            self.discovery()

            with open_ldap(self.endpoint, self.settings) as connection:
                directory = self.guarded(connection)
                blue = directory.read(self.dns(BLUE))
                assert blue.guid == self.created[BLUE.key] and blue.description == "Calibration role"
                directory.describe(self.dns(BLUE), "Temporary native drift probe")
            changed = self.discovery()
            workspace = self.call("GET", f"/workspace?profile={self.profile.id}")
            event = next(item for item in workspace["drift"] if item["snapshot_id"] == changed["id"])
            item = next(change for change in event["changes"] if change["object"] == blue.guid)
            gap = next(finding for finding in self.compare(desired, changed) if finding["target"] == BLUE.key)
            assert item["change"] == "MODIFIED" and item["evidence"] and gap["status"] == "DIFFERENT"
            stale_plan = self.compile(desired, changed)
            self.approve(stale_plan, "apply")
            with open_ldap(self.endpoint, self.settings) as connection:
                directory = self.guarded(connection)
                assert directory.read(self.dns(BLUE)).guid == blue.guid
                directory.describe(self.dns(BLUE), blue.description)
            stale, execution = self.run_plan(stale_plan, "apply", "DENIED", 0, approve=False)
            assert stale["detail"] == "LIVE_PRECONDITION_CHANGED" and not execution["receipts"]
            self.call("POST", f"/plans/{stale_plan['id']}/apply", 409)
            self.log("out_of_band_drift", detection="MODIFIED", bound_evidence=len(item["evidence"]), restored=True)
            self.log("native_stale_and_duplicate_attempts", stale=stale["detail"], duplicate_http=409)

        previous = self.call("GET", f"/desired?profile={self.profile.id}")
        mover = next((item for item in previous[:1] if item["name"] == "Enterprise role transfer"), None)
        if mover is None:
            mover = self.desired("Enterprise role transfer", self.lifecycle("mover", BLUE.path, GOLD.path))
        move_plan = self.compile(mover, changed)
        assert Counter(op["kind"] for op in move_plan["operations"]) == {"member": 2}
        self.run_plan(move_plan, "apply", "COMPLETED", 2)
        self.log("native_mover", independently_verified=2)

        moved = self.discovery()
        retained = self.desired("Reviewed existing engineering access", self.lifecycle("review", GOLD.path, decision="keep"))
        matched = self.compare(retained, moved)
        assert len(matched) == 1 and matched[0]["status"] == "MATCH"
        assert self.compile(retained, moved)["operations"] == []
        self.log("native_access_review", retained_observed_membership=1, writes=0)

        self.activate_fixture()
        live = self.discovery()
        leaver = self.desired("Offboard the staged validation identity", self.lifecycle("leaver", GOLD.path))
        exit_plan = self.compile(leaver, live)
        assert Counter(op["kind"] for op in exit_plan["operations"]) == {"disable": 1, "member": 1}
        self.run_plan(exit_plan, "apply", "COMPLETED", 2)
        self.log("native_leaver", disabled_verified=1, revocation_verified=1)

        failure_source = self.upload("adie-controlled-failure.md", f"""REQ NEW-OU | Fictional HR owner | OU {FAIL_OU.path}: Disposable partial failure proof
REQ DUPLICATE | Fictional HR owner | GROUP {FAIL_OU.path}/{BLUE.name}: Deliberate conflict within the validation scope
""")
        conflicting = self.desired("Scoped partial failure exercise", failure_source["requirements"])
        failure_plan = self.compile(conflicting, live)
        assert Counter(op["kind"] for op in failure_plan["operations"]) == {"create": 2}
        failed, execution = self.run_plan(failure_plan, "apply", "PARTIAL", 1)
        assert len(execution["receipts"]) == 2 and execution["receipts"][1]["status"] == "FAILED"
        self.run_plan(failure_plan, "rollback", "ROLLED_BACK", 1)
        self.log("native_partial_failure_recovery", failure_code=failed["detail"], completed_before_failure=1,
                 reversals_independently_verified=1)

        events = self.call("GET", "/integrations/events?after=0")
        exchange = self.call("GET", f"/integrations/exchange?profile={self.profile.id}")
        self.call("GET", "/integrations/events?after=0", 403, client=self.reviewer)
        assert events["events"] and exchange["schema_version"] == 1
        assert any(event["type"] == "configuration_drift" for event in events["events"])
        assert all(set(event) == {"source", "schema_version", "sequence", "timestamp", "type", "severity"} for event in events["events"])
        self.log("integration_contracts", sanitized_events=len(events["events"]), exchange_artifacts=len(exchange["artifacts"]),
                 forbidden_without_integration_role=True)
        self.cleanup_fixtures()


def main():
    options = argparse.ArgumentParser()
    options.add_argument("--origin", required=True)
    options.add_argument("--organization", required=True)
    options.add_argument("--project", required=True)
    options.add_argument("--profile", required=True)
    options.add_argument("--actors", type=Path, required=True)
    options.add_argument("--output", type=Path, required=True)
    options.add_argument("--resume-seed-plan", help="Continue after an independently verified joiner plan")
    args = options.parse_args()
    os.umask(0o077)
    pilot = Pilot(args)
    configuration = {"base_url": args.origin, "headers": {"Origin": args.origin}, "timeout": 15, "trust_env": False}
    with httpx.Client(**configuration) as operator, httpx.Client(**configuration) as reviewer:
        pilot.run(operator, reviewer, json.loads(args.actors.read_text()))


if __name__ == "__main__":
    main()
