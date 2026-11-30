"""Exercise V3 workflows in visible Chromium with the approved read-only native profile."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import threading
from time import monotonic, sleep

from playwright.sync_api import expect, sync_playwright
import uvicorn

from adie.api import create_app
from adie.models import Snapshot
from adie.settings import Settings, load_settings
from adie.storage import Binding
from tools.browser_acceptance import Evidence, api_get, ask_post, discover, login, nav


def select_settings(directory: Path, origin: str):
    original = load_settings()
    profile = max((item for project in original.projects for item in project.profiles), key=lambda item: len(item.sections))
    observed = Snapshot.model_validate_json((original.root / "v3-windows-inventory.json").read_bytes())
    root = next((item.dn for item in observed.entities if item.kind == "ou" and item.name == "IdentityLab"), None)
    return Settings(
        root=directory / "workspace", origin=origin, secret_directory=original.secret_directory or original.root / "secrets",
        frontend=Path("web/dist"), projects=[{"organization": "atelier-demo", "project": "architecture",
            "profiles": [profile.model_dump(mode="json") | {
                "label": "Existing Server 2022 lab", "scope_dn": root,
                "execution": None, "windows_execution": None, "interval_seconds": 0, "sections": [],
            }],
        }],
    )


def upload(page, base, name, text):
    nav(page, "Document intelligence")
    picker = page.get_by_label("Select requirements document")
    picker.set_input_files({"name": name, "mimeType": "text/plain", "buffer": text.encode()})
    flag = page.get_by_label("Fictional demonstration source")
    if not flag.is_checked():
        flag.check()
    with page.expect_response(lambda response: response.request.method == "POST" and "/documents?" in response.url,
                              timeout=15_000) as emission:
        page.get_by_role("button", name="Upload and parse").click()
    assert emission.value.status == 201
    return api_get(page, base + "/documents")[0]


def capture_element(evidence, target, name):
    target.scroll_into_view_if_needed()
    target.screenshot(path=evidence.directory / (name + ".png"), animations="disabled", timeout=15_000)
    evidence.result["images"].append(name)
    evidence.save()


def journey(browser, evidence, origin, profile, passwords, replay=None):
    org = "atelier-demo"
    scope = f"{origin}/api/v1/projects/architecture"
    operator = login(browser, evidence, origin, org, "design-operator", passwords["design-operator"])
    reviewer = login(browser, evidence, origin, org, "independent-reviewer", passwords["independent-reviewer"])
    native_phase = "recorded_native_snapshot" if replay else "native_discovery"
    evidence.start(native_phase)
    result = {"result_id": replay.id, "status": "RECORDED"} if replay else discover(operator, scope, profile)
    latest = api_get(operator, scope + f"/snapshots/{result['result_id']}")
    assert latest["mode"] == "native"
    expect(operator.get_by_text("Snapshot v1", exact=False).first).to_be_visible()
    evidence.passed(native_phase, {"objects": len(latest["entities"]), "status": result["status"]})
    (evidence.directory / "native-snapshot.json").write_text(json.dumps(latest))
    evidence.screenshot(operator, "adie-v3-native-overview")

    evidence.start("bilingual_documents")
    french = upload(operator, scope, "atelier-nova-politique-fr.txt", (
        "Responsable : Coordination Finance\n"
        "Créez l’unité d’organisation Recettes.\n"
        "Les équipes de Finance doivent pouvoir accéder au partage Prévisions, sauf les stagiaires.\n"
        "Toute nouvelle attribution doit être approuvée par la direction financière."
    ))
    french_rows = api_get(operator, scope + "/documents/" + french["id"])["requirements"]
    assert len(french_rows) >= 3 and any(row["source"]["language"] == "fr" for row in french_rows)
    expect(operator.get_by_text("atelier-nova-politique-fr.txt · v1", exact=False).first).to_be_visible()
    evidence.screenshot(operator, "adie-v3-french-requirements")
    operator.get_by_role("button", name=f"Review {french_rows[-1]['requirement_id']}").click()
    expect(operator.get_by_role("heading", name="Requirement review")).to_be_visible()
    capture_element(evidence, operator.get_by_role("dialog"), "adie-v3-source-trace")
    operator.keyboard.press("Escape")
    if operator.get_by_role("dialog").count():
        operator.get_by_role("button", name="Close dialog").click()
    english = upload(operator, scope, "atelier-nova-access-en.txt", (
        "Directory owner: Access Governance\n"
        "Create the organizational unit ReviewOps.\n"
        "Finance staff must have read access to the Forecast share."
    ))
    policy = upload(operator, scope, "atelier-nova-security-en.txt", "Finance staff must not have read access to the Forecast share.")
    detail = api_get(operator, scope + "/documents/" + english["id"])
    deny = api_get(operator, scope + "/documents/" + policy["id"])["requirements"][0]
    create, allow = detail["requirements"]
    assert create["intent"]["target"]["path"] == "ReviewOps"
    evidence.passed("bilingual_documents", {"french": len(french_rows), "english": len(detail["requirements"]) + 1})

    evidence.start("contradictions_and_review")
    expect(operator.get_by_text("resource:finance staff", exact=False).first).to_be_visible()
    evidence.screenshot(operator, "adie-v3-cross-document-review", preserve_scroll=True)
    for item in (create, allow, deny):
        approved = ask_post(reviewer, origin, scope + f"/requirements/{item['requirement_id']}/review", {
            "decision": "approve", "owner": "Access Governance", "scope": "fictional-design",
            "note": "Reviewed the source and documented the fictional pilot boundary.",
        })
        assert approved.status == 200
    decision = ask_post(reviewer, origin, scope + "/requirements/knowledge", {
        "source_id": deny["requirement_id"], "target_id": allow["requirement_id"], "relation": "supersedes",
        "reason": "The fictional data controller approved denial pending resource classification.",
    })
    assert decision.status == 201
    version = ask_post(reviewer, origin, scope + "/desired", {
        "name": "Atelier Nova · reviewed design", "profile": profile,
        "requirement_ids": [create["requirement_id"], deny["requirement_id"]],
    })
    assert version.status == 201
    desired = version.json()
    assert all(row["trace"]["source"]["document_sha256"] for row in desired["requirements"])
    evidence.passed("contradictions_and_review", {"resolved": 1, "published": len(desired["requirements"])})

    evidence.start("compare_and_simulate")
    comparison = api_get(operator, scope + f"/comparison?snapshot_id={latest['id']}&desired_id={desired['id']}")
    assert any(item["status"] == "UNSUPPORTED" for item in comparison)
    nav(operator, "Configuration comparison")
    expect(operator.get_by_text("ReviewOps", exact=False).first).to_be_visible()
    evidence.screenshot(operator, "adie-v3-configuration-comparison")
    planned = ask_post(operator, origin, scope + "/plans", {
        "profile": profile, "snapshot_id": latest["id"], "desired_id": desired["id"],
    })
    if planned.status == 201:
        plan = planned.json()["plan"]
        assert planned.json()["simulation"]["projected_changes"]
        authorization = ask_post(reviewer, origin, scope + f"/plans/{plan['id']}/approve", {
            "action": "apply", "plan_digest": plan["digest"], "valid_minutes": 10,
        })
        evidence.passed("compare_and_simulate", {"operations": len(plan["operations"]), "approval_http": authorization.status})
        nav(operator, "What-if simulator")
        operator.get_by_label("Select plan").select_option(plan["id"])
        expect(operator.get_by_role("heading", name="Calculated effects")).to_be_visible()
        evidence.screenshot(operator, "adie-v3-simulation")
    else:
        evidence.passed("compare_and_simulate", {"comparison": len(comparison), "plan_http": planned.status})

    evidence.start("twin_and_reports")
    nav(operator, "Identity digital twin")
    operator.get_by_label("Graph perspective").select_option("access")
    expect(operator.get_by_text("configured permission entries resolved", exact=False)).to_be_visible()
    evidence.screenshot(operator, "adie-v3-directory-access")
    nav(reviewer, "Architecture designer")
    compiled = ask_post(reviewer, origin, scope + "/greenfield/plans", {
        "name": "Atelier Nova expansion", "desired_id": desired["id"],
    })
    assert compiled.status == 201 and len(compiled.json()["stages"]) == 8
    reviewer.reload(wait_until="domcontentloaded")
    expect(reviewer.get_by_text("Atelier Nova expansion", exact=True)).to_be_visible()
    heading = reviewer.get_by_role("heading", name="Greenfield designer")
    heading.scroll_into_view_if_needed()
    evidence.screenshot(reviewer, "adie-v3-greenfield", preserve_scroll=True)
    nav(operator, "Reports")
    report = operator.request.get(scope + f"/reports/{latest['id']}?format=pdf&audience=public", timeout=16_000)
    assert report.status == 200 and report.body().startswith(b"%PDF-")
    (evidence.directory / "adie-v3-public-report.pdf").write_bytes(report.body())
    evidence.passed("twin_and_reports", {"public_pdf": True, "greenfield": compiled.json()["status"]})
    nav(operator, "Settings")
    expect(operator.get_by_role("heading", name="Operations evidence")).to_be_visible()
    assert api_get(operator, scope + "/operations/status")["database"]["journal"] == "wal"
    evidence.screenshot(operator, "adie-v3-operations")
    operator.set_viewport_size({"width": 430, "height": 880})
    operator.get_by_role("button", name="Open navigation").click()
    nav(operator, "Document intelligence")
    evidence.passed("responsive_navigation")
    evidence.result["page_errors"] = len(evidence.errors)
    assert not evidence.errors
    evidence.result["completed_at"] = datetime.now(timezone.utc).isoformat()
    evidence.save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--chromium", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8097)
    parser.add_argument("--recorded-native", type=Path, help="Replay a preserved native snapshot for UI regression checks")
    args = parser.parse_args()
    os.umask(0o077)
    args.evidence.mkdir(mode=0o700)
    origin = f"http://127.0.0.1:{args.port}"
    settings = select_settings(args.evidence, origin)
    profile = settings.projects[0].profiles[0]
    app = create_app(settings)
    binding = Binding("atelier-demo", "architecture")
    replay = Snapshot.model_validate_json(args.recorded_native.read_bytes()) if args.recorded_native else None
    if replay:
        if replay.mode != "native" or replay.profile != profile.id:
            raise ValueError("Expected a preserved native snapshot for the approved profile")
        with app.state.store.db(write=True) as conn:
            app.state.store.put(conn, binding, "snapshot", replay.id, replay.model_dump(mode="json"), tag=profile.id)
    passwords = {name: "Aa7-" + secrets.token_urlsafe(24) for name in ("design-operator", "independent-reviewer")}
    for name, role in (("design-operator", "administrator"), ("independent-reviewer", "approver")):
        app.state.store.set_user(binding, name, passwords[name], role)
    evidence = Evidence(args.evidence, passwords, resume=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, access_log=False, log_level="warning"))
    service = threading.Thread(target=server.run, daemon=True)
    service.start()
    try:
        deadline = monotonic() + 15
        while not server.started and service.is_alive() and monotonic() < deadline:
            sleep(0.1)
        if not server.started:
            raise RuntimeError("Browser acceptance service did not start")
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=args.chromium, headless=False, args=["--ozone-platform=wayland"])
            try:
                journey(browser, evidence, origin, profile.id, passwords, replay)
            except Exception:
                evidence.failure(browser)
                raise
            finally:
                browser.close()
    finally:
        server.should_exit = True
        service.join(timeout=10)


if __name__ == "__main__":
    main()
