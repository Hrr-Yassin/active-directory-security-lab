"""Validate the ADIE console and read-only worker against an existing isolated lab."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
from secrets import token_urlsafe
from shutil import copytree
import socket
import threading
import time
from uuid import UUID

from ldap3.protocol.formatters.formatters import format_sid
from playwright.sync_api import expect, sync_playwright
import uvicorn

from adie.api import create_app
from adie.access import observed_token
from adie.discovery import invoke
from adie.ldap_directory import open_ldap
from adie.membership_verification import read_entry
from adie.models import Snapshot
from adie.recovery import backup, restore
from adie.settings import load_settings
from adie.storage import Binding
from tools.windows_v3_readiness import independently_measure, inventory_facts


def checked(response):
    if not response.ok:
        raise RuntimeError(f"Unexpected HTTP {response.status} at {response.url}")
    return response.json()


def run(page, origin, binding, password, settings, profile, args):
    prefix = f"/api/v1/projects/{binding.project}"
    page.goto(origin)
    page.get_by_label("Organization").fill(binding.organization)
    page.get_by_label("Username").fill("acceptance")
    page.get_by_label("Password").fill(password)
    page.get_by_role("button", name="Sign in").click()
    started = time.monotonic()
    with page.expect_response(lambda response: response.url.endswith("/discover") and response.status == 202) as pending:
        page.locator("section").get_by_role("button", name="Launch discovery", exact=True).click()
    task = checked(pending.value)
    while task["status"] in {"QUEUED", "RUNNING"}:
        if time.monotonic() - started > 180:
            raise TimeoutError("Native discovery exceeded 180 seconds")
        page.wait_for_timeout(750)
        task = checked(page.request.get(f"{prefix}/tasks/{task['id']}"))
    elapsed = time.monotonic() - started
    if task["status"] not in {"COMPLETED", "PARTIAL"} or not task["result_id"]:
        raise RuntimeError(f"Discovery failed ({task['status']}, {task['detail']})")
    print(f"Browser discovery {task['status']} in {elapsed:.2f} seconds", flush=True)

    snapshot_url = f"{prefix}/snapshots/{task['result_id']}"
    snapshot = Snapshot.model_validate(checked(page.request.get(snapshot_url)))
    evidence = checked(page.request.get(snapshot_url + "/evidence"))
    assert evidence["unresolved_relationships"] == 0
    assert all(edge.evidence_id in evidence["records"] for edge in snapshot.relationships)
    (args.output / "snapshot.json").write_text(snapshot.model_dump_json(indent=2))
    if profile.ldap_discovery:
        assert snapshot.native_transport == "ldaps"
        page.goto(origin + "/#settings")
        expect(page.get_by_text("Discovery transport", exact=True)).to_be_visible()
        expect(page.get_by_text("LDAPS", exact=True)).to_be_visible()
        page.screenshot(path=args.output / "ldap-only-profile.png", full_page=True)
        return {
            "task_status": task["status"], "discovery_seconds": round(elapsed, 3),
            "transport": snapshot.native_transport, "objects": len(snapshot.entities),
            "relationships": len(snapshot.relationships), "coverage": dict(Counter(evidence["coverage"].values())),
        }
    ldap_membership = None
    if profile.ldap_verification:
        proof = snapshot.sections["verification.membership"]
        assert proof.values.get("matched_group_ids"), proof.evidence.note
        assert proof.values["compared_evidence_id"] == snapshot.sections["membership"].evidence.id
        assert proof.evidence.id in evidence["records"]
        ldap_membership = {
            "eligible": proof.values["eligible_groups"], "matched": len(proof.values["matched_group_ids"]),
            "different": len(proof.values["differences"]), "inconclusive": len(proof.values["inconclusive_group_ids"]),
            "outside_inventory": len(proof.values["groups_with_outside_members"]),
            "omitted": proof.values["omitted_groups"],
        }

    measured = independently_measure(settings, profile)["facts"]
    observed = inventory_facts(snapshot)
    comparisons = {name: str(measured[name]).casefold() == str(value).casefold()
                   for name, value in observed.items()}
    assert all(comparisons.values()), [name for name, match in comparisons.items() if not match]
    print(f"Independent inventory matched {len(comparisons)} checks", flush=True)

    users = {item.id for item in snapshot.entities if item.kind == "user"}
    group = next(item for item in snapshot.entities if item.kind == "group" and item.name == args.group)
    member_edges = [edge for edge in snapshot.relationships if edge.kind == "member_of" and edge.target_id == group.id]
    member = next(edge.source_id for edge in member_edges if edge.source_id in users)
    direct = {(edge.source_id, edge.target_id) for edge in snapshot.relationships
              if edge.kind == "member_of" and edge.attributes.get("primary") is not True}
    primary = next((edge for edge in snapshot.relationships
                    if edge.kind == "member_of" and edge.attributes.get("primary") is True
                    and (edge.source_id, edge.target_id) not in direct), None)
    if primary:
        rejection = page.request.post(snapshot_url + "/simulations", data={
            "member_id": primary.source_id, "group_id": primary.target_id,
        }, headers={"Origin": origin})
        assert rejection.status == 422, rejection.status
    entities = {item.id: item for item in snapshot.entities}
    expected_members = {entities[edge.source_id].dn.casefold() for edge in member_edges if entities[edge.source_id].dn}
    ldap_token = None
    if profile.ldap_verification:
        observed_user = entities[member]
        with open_ldap(profile.ldap_verification, settings, read_only=True) as connection:
            entry = read_entry(connection, observed_user.dn, ["objectGUID", "tokenGroups"])
        assert str(UUID(bytes_le=entry["objectGUID"][0])) == observed_user.id
        native_token = {format_sid(raw).upper() for raw in entry["tokenGroups"]}
        certain, possible, bounded = observed_token(snapshot, observed_user)
        user_and_session = {observed_user.sid.upper(), "S-1-1-0", "S-1-5-11", "S-1-5-2"}
        candidates = {item.sid.upper() for item in snapshot.entities if item.kind == "group" and item.sid}
        native_groups = native_token & candidates
        assert bounded
        assert (certain - user_and_session) <= native_token
        assert native_groups <= certain | possible
        ldap_token = {"known_graph_groups": len(certain - user_and_session),
                      "possible_graph_groups": len(possible), "native_groups_in_inventory": len(native_groups),
                      "native_groups_outside_inventory": len(native_token - candidates)}

    def native_members():
        document = invoke(settings, profile.endpoint, "measure", {
            "expected_domain": profile.expected_domain, "inventory": False, "targets": [{"dn": group.dn}],
        })
        target, = document["targets"]
        assert target["exists"] and target["guid"].casefold() == group.id.casefold()
        return {dn.casefold() for dn in target["members"]}

    assert native_members() == expected_members
    page.goto(origin + "/#graph")
    page.get_by_label("Graph perspective").select_option("membership")
    page.get_by_label("Direct membership").select_option(json.dumps([member, group.id], separators=(",", ":")))
    with page.expect_response(lambda response: response.url.endswith("/simulations") and response.status == 201) as pending:
        page.get_by_role("button", name="Simulate removal").click()
    simulation = checked(pending.value)
    assert simulation["mode"] == "simulation" and simulation["rollback_verified"]
    expect(page.get_by_label("Saved simulations")).to_have_value(simulation["id"])
    assert checked(page.request.get(snapshot_url)) == snapshot.model_dump(mode="json")
    assert native_members() == expected_members
    page.screenshot(path=args.output / "digital-twin.png", full_page=True)
    print("Simulation round trip verified against the original snapshot and live group", flush=True)

    page.goto(origin + "/#settings")
    expect(page.get_by_role("heading", name="Directory domains")).to_be_visible()
    domains = checked(page.request.get(prefix + "/directory-domains"))
    assert domains[profile.expected_domain]["profiles"][0]["snapshot_id"] == snapshot.id

    cloud = None
    live_policy = None
    explanations = None
    if args.cloud:
        page.goto(origin + "/#assistant")
        page.get_by_label("Evidence case").select_option("equal")
        with page.expect_response(lambda response: response.url.endswith("/cloud-evaluation"), timeout=40_000) as pending:
            page.get_by_role("button", name="Send fictional case to OpenRouter").click()
        cloud = checked(pending.value)
        expect(page.get_by_text("Deterministic result", exact=True)).to_be_visible()
        live_policy = checked(page.request.get(snapshot_url + "/password-length-assessment"))
        assert live_policy["observed_minimum"] == measured["password_minimum"]
        assert live_policy["evidence_id"] in evidence["records"]
        expect(page.get_by_text("Observed domain minimum", exact=True)).to_be_visible()
    if args.policy_cloud:
        page.goto(origin + "/#assistant")
        with page.expect_response(lambda response: response.url.endswith("/policy-table"), timeout=40_000) as pending:
            page.get_by_role("button", name="Generate policy decision table").click()
        policy_table = checked(pending.value)
        if policy_table["outcome"] != "VERIFIED":
            raise RuntimeError(f"OpenRouter policy table returned {policy_table['outcome']}")
        explained = checked(page.request.get(snapshot_url + "/policy-explanations"))
        baseline = {item["id"]: item["status"] for item in checked(page.request.get(snapshot_url + "/compliance"))}
        assert explained["table_id"] == policy_table["id"]
        assert all(item["status"] == baseline[item["id"]] for item in explained["controls"])
        assert all(check["evidence_id"] is None or check["evidence_id"] in evidence["records"]
                   for item in explained["controls"] for check in item["basis"])
        assert {"C01", "C02", "C05", "C06"} <= {item["id"] for item in explained["controls"]}
        page.get_by_label("Control explanation").select_option("C01")
        expect(page.get_by_role("heading", name="Evidence for policy decisions")).to_be_visible()
        page.screenshot(path=args.output / "policy-explanations.png", full_page=True)
        explanations = {"model": policy_table["model"], "validated_patterns": policy_table["validation"],
                        "latency_ms": policy_table["latency_ms"], "live_controls": len(explained["controls"]),
                        "local_baseline_agreement": len(explained["controls"])}

    return {
        "task_status": task["status"], "discovery_seconds": round(elapsed, 3),
        "objects": len(snapshot.entities), "relationships": len(snapshot.relationships),
        "coverage": dict(Counter(evidence["coverage"].values())), "unresolved_evidence_links": 0,
        "independent_inventory": comparisons, "independent_membership_count": len(expected_members),
        "candidate_access_projections": len(simulation["access"]), "simulated_rollback_verified": True,
        "candidate_access_statuses": [{"before": row["before"], "after": row["after"]} for row in simulation["access"]],
        "snapshot_unchanged": True, "native_membership_unchanged": True,
        "native_domains_observed": len(domains), "cloud_console": cloud,
        "ldap_membership": ldap_membership, "primary_membership_removal_rejected": True if primary else None,
        "ldap_token": ldap_token,
        "local_password_assessment": live_policy,
        "policy_explanations": explanations,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--organization", default="lab")
    parser.add_argument("--project", default="identity")
    parser.add_argument("--profile", default="identity-lab")
    parser.add_argument("--group", default="GG-Lab-Finance")
    parser.add_argument("--headed", action="store_true")
    parser.add_argument("--browser", type=Path, help="Use an existing Chromium executable")
    parser.add_argument("--cloud", action="store_true")
    parser.add_argument("--policy-cloud", action="store_true", help="Generate and apply the public policy table")
    args = parser.parse_args()
    os.umask(0o077)
    if not Path("web/dist/index.html").is_file():
        parser.error("Build the web console before running acceptance")
    args.output.mkdir(mode=0o700)
    frontend = Path(copytree("web/dist", args.output / "frontend"))
    settings = load_settings()
    binding = Binding(args.organization, args.project)
    project = next(item for item in settings.projects if (item.organization, item.project) == binding)
    profile = settings.profile_map(*binding)[args.profile].model_copy(update={
        "interval_seconds": 0, "execution": None, "windows_execution": None, "windows_controls": [],
    })
    password = token_urlsafe(24)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        cfg = settings.model_copy(update={
            "root": args.output / "workspace", "secret_directory": settings.secret_directory or settings.root / "secrets",
            "origin": origin, "secure_cookies": False, "frontend": frontend, "oidc": [],
            "projects": [project.model_copy(update={"profiles": [profile], "model_provider": None})],
        })
        app = create_app(cfg)
        app.state.store.set_user(binding, "acceptance", password, "architect")
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="warning", proxy_headers=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("Local acceptance server failed to start")
                time.sleep(0.05)
            errors = []
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=not args.headed, executable_path=args.browser)
                page = browser.new_page(base_url=origin)
                page.on("pageerror", lambda error: errors.append(str(error)))
                result = run(page, origin, binding, password, cfg, profile, args)
                browser.close()
            result["browser_page_errors"] = errors
            assert not errors
        finally:
            server.should_exit = True
            thread.join(timeout=180)
    archive = args.output / "workspace.zip"
    result["backup_schema"] = backup(cfg.root, archive)["database_schema"]
    result["restore"] = restore(archive, args.output / "restored")
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
