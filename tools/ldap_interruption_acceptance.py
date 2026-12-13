"""Interrupt a disposable membership write and verify read-only reconciliation."""
import argparse
from contextlib import ExitStack
import json
import multiprocessing
import os
from pathlib import Path
from time import monotonic, sleep

from fastapi.testclient import TestClient

from adie.api import create_app
from adie.ldap_directory import LdapDirectory
from adie.service import run_task
from adie.settings import Settings
from adie.storage import Binding
from tools.ldap_execution_acceptance import (
    GROUP, ORIGIN, SUBJECT, call, checked_run, draft_membership, expect, observed_members, prepare, wait,
)

INTERRUPTED_EXIT = 86


def interrupt_worker(cfg: dict, task_id: str) -> None:
    settings = Settings.model_validate(cfg)
    method = LdapDirectory.set_member

    def write_then_interrupt(directory, group_dn, member_dn, present):
        if group_dn.casefold() != GROUP.casefold() or member_dn.casefold() != SUBJECT.casefold() or present is not True:
            raise RuntimeError("Fault injection refused an unexpected native target")
        method(directory, group_dn, member_dn, present)
        os._exit(INTERRUPTED_EXIT)

    LdapDirectory.set_member = write_then_interrupt
    app = create_app(settings)
    binding = Binding("lab", "identity")
    with TestClient(app):
        for _ in range(150):
            sleep(.2)
            with app.state.store.db() as conn:
                task = app.state.store.task(conn, binding, task_id)
            if task["status"] not in {"QUEUED", "RUNNING"}:
                raise RuntimeError(f"Worker finished before hitting the write fault: {task['status']} {task['detail']}")


def login_clients(app, passwords, stack):
    clients = []
    for username, password in passwords.items():
        client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})
        stack.callback(client.close)
        expect(client.post("/api/v1/auth/login", json={
            "organization": "lab", "username": username, "password": password,
        }))
        clients.append(client)
    return clients


def approve(reviewer, plan, action):
    return call(reviewer, "POST", f"/plans/{plan['id']}/approve", json={
        "action": action, "plan_digest": plan["digest"], "valid_minutes": 10,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--enrollment", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    app, cfg, passwords, settings, reader, profile, enrolled, *_ = prepare(
        args.enrollment, args.output, enable_worker=False, enable_reader=True,
    )
    start = monotonic()
    assert observed_members(settings, reader, enrolled) == []
    with ExitStack() as stack:
        author, reviewer, operator = login_clients(app, passwords, stack)
        baseline = call(operator, "POST", f"/profiles/{profile.id}/discover", 202)
        work = app.state.store.claim()
        assert work["id"] == baseline["id"]
        run_task(app.state.store, cfg, work)
        baseline = wait(operator, baseline)
        snapshot = call(operator, "GET", "/snapshots/" + baseline["result_id"])
        plan = draft_membership(author, reviewer, operator, profile, snapshot, enrolled, present=True)
        for action in ("apply", "rollback"):
            approve(reviewer, plan, action)
        apply_task = call(operator, "POST", f"/plans/{plan['id']}/apply", 202)
        (args.output / "checkpoint.json").write_text(json.dumps({"plan_id": plan["id"], "task_id": apply_task["id"]}))

        child = multiprocessing.get_context("spawn").Process(
            target=interrupt_worker, args=(cfg.model_dump(mode="json"), apply_task["id"]),
        )
        child.start()
        child.join(45)
        if child.is_alive() or child.exitcode != INTERRUPTED_EXIT:
            raise RuntimeError(f"Unexpected fault-injection worker state: {child.exitcode}")
        print("Worker exited immediately after the native LDAP write", flush=True)

        restarted = create_app(cfg)
        stack.enter_context(TestClient(restarted, base_url=ORIGIN, headers={"Origin": ORIGIN}))
        author, reviewer, operator = login_clients(restarted, passwords, stack)
        recovered = wait(operator, apply_task)
        assert recovered["status"] == "UNKNOWN" and recovered["detail"] == "NATIVE_WRITE_INTERRUPTED"
        assert recovered["active_operation"] == plan["operations"][0]["id"]
        original_run = call(operator, "GET", f"/plans/{plan['id']}")["runs"][0]
        assert not original_run["receipts"]
        path = f"/tasks/{recovered['id']}/reconciliation"
        call(author, "POST", path, 403)
        evidence = call(operator, "POST", path, 201)
        assert evidence["observation"] == "POSTCONDITION_OBSERVED" and evidence["membership"] is True
        assert call(operator, "GET", path) == [evidence]
        assert observed_members(settings, reader, enrolled, revision=evidence["revision"]) == [SUBJECT.casefold()]
        (args.output / "interrupted-evidence.json").write_text(json.dumps(evidence, indent=2))
        blocked = wait(operator, call(operator, "POST", f"/plans/{plan['id']}/rollback", 202))
        assert blocked["status"] == "DENIED" and blocked["detail"] == "RECONCILIATION_REQUIRED"

        fresh = wait(operator, call(operator, "POST", f"/profiles/{profile.id}/discover", 202))
        snapshot = call(operator, "GET", "/snapshots/" + fresh["result_id"])
        compensation = draft_membership(author, reviewer, operator, profile, snapshot, enrolled, present=False,
                                        supersedes=plan["operations"][0]["requirement_id"])
        approve(reviewer, compensation, "apply")
        completed = wait(operator, call(operator, "POST", f"/plans/{compensation['id']}/apply", 202))
        assert completed["status"] == "COMPLETED", completed
        restoration = checked_run(operator, compensation, completed)
        assert observed_members(settings, reader, enrolled, revision=restoration["receipt"]["revision"]) == []
        empty_read = call(operator, "POST", path, 201)
        assert empty_read["observation"] == "MEMBERSHIP_INCONCLUSIVE" and empty_read["membership"] is None
        assert call(operator, "GET", path) == [empty_read, evidence]
        assert call(operator, "GET", f"/tasks/{recovered['id']}")["status"] == "UNKNOWN"

    result = {"fault_exit": INTERRUPTED_EXIT, "recovered": recovered, "observation": evidence,
              "automatic_rollback_denied": True, "compensating_apply": restoration, "baseline_restored": True,
              "empty_membership_read": empty_read,
              "elapsed_seconds": round(monotonic() - start, 3)}
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
