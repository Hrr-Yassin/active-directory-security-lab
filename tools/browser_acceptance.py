"""Exercise the React console in visible Chromium on the approved lab profile."""
import argparse
import json
import os
import re
import time
import traceback
from collections import Counter
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Browser, Page, expect, sync_playwright

FIXTURE = Path("tests/fixtures/enterprise-requirements.md")
ACTION_TIMEOUT = 12_000
HTTP_TIMEOUT = 8_000
NAVIGATION_TIMEOUT = 16_000
TASK_TIMEOUT = 120


class Evidence:
    def __init__(self, directory: Path, passwords: dict, *, resume: bool):
        self.directory = directory
        self.output = directory / "acceptance.json"
        self.passwords = tuple(value for value in passwords.values() if isinstance(value, str) and value)
        self.result = (
            json.loads(self.output.read_text()) if resume and self.output.is_file()
            else {"schema_version": 1, "browser": "Chromium visible", "journey": {}, "metrics": {}, "images": []}
        )
        self.result.pop("failure", None)
        self.result.pop("failure_screenshots", None)
        self.result["diagnostics"] = []
        self.errors = []
        self.phase = "startup"

    def redact(self, message: str) -> str:
        for password in self.passwords:
            message = message.replace(password, "[redacted]")
        return re.sub(r"(?i)(authorization|cookie|password|secret|token)\s*[:=]\s*[^\s,;]+", r"\1=[redacted]", message)

    def save(self):
        temporary = self.output.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.result, indent=2) + "\n")
        temporary.replace(self.output)

    def start(self, phase: str):
        self.phase = phase
        self.result["phase"] = phase
        self.save()
        print(f"[phase] {phase}", flush=True)

    def passed(self, phase: str, value=True):
        self.result["journey"][phase] = value
        self.save()
        print(f"[pass] {phase} {value}", flush=True)

    def record(self, message: str):
        message = self.redact(message)[:400]
        items = self.result["diagnostics"]
        if len(items) == 100:
            items.pop(0)
        items.append(message)
        print(message, flush=True)

    def observe(self, page: Page):
        page.set_default_timeout(ACTION_TIMEOUT)
        page.set_default_navigation_timeout(NAVIGATION_TIMEOUT)

        def response_received(response):
            path = urlsplit(response.url).path
            if path.startswith("/api/v1/") and (response.request.method != "GET" or response.status >= 400):
                self.record(f"[http] {response.request.method} {path} -> {response.status}")

        def request_failed(request):
            if request.failure == "net::ERR_ABORTED":
                return  # navigation can cancel an in-flight workspace refresh
            self.record(f"[request failed] {request.method} {urlsplit(request.url).path} {request.failure}")

        def console_message(message):
            if message.type in {"warning", "error"}:
                self.record(f"[console {message.type}] {message.text}")

        def page_error(error):
            self.errors.append(type(error).__name__)
            self.record(f"[page error] {error}")

        page.on("response", response_received)
        page.on("requestfailed", request_failed)
        page.on("console", console_message)
        page.on("pageerror", page_error)

    def screenshot(self, page: Page, name: str, *, preserve_scroll=False):
        if not preserve_scroll:
            page.evaluate("scrollTo(0,0)")
        page.screenshot(
            path=self.directory / (name + ".png"), animations="disabled", timeout=ACTION_TIMEOUT,
            mask=[page.locator("input[type=password]")],
        )
        if name not in self.result["images"]:
            self.result["images"].append(name)
        self.save()
        print(f"[image] {name}", flush=True)

    def failure(self, browser: Browser):
        self.result["failure"] = self.redact(traceback.format_exc(limit=8))
        images = []
        for context in browser.contexts:
            for page in context.pages:
                name = f"acceptance-failure-{len(images) + 1}.png"
                try:
                    page.screenshot(path=self.directory / name, timeout=4500, mask=[page.locator("input[type=password]")])
                    images.append(name)
                except Exception as exc:
                    self.record(f"[diagnostic screenshot] {type(exc).__name__}")
        self.result["failure_screenshots"] = images
        self.save()
        print(self.result["failure"], flush=True)


def login(browser: Browser, evidence: Evidence, origin: str, organization: str, name: str, password: str):
    context = browser.new_context(viewport={"width": 1920, "height": 1080}, timezone_id="UTC", accept_downloads=True)
    page = context.new_page()
    evidence.observe(page)
    page.goto(origin, wait_until="domcontentloaded")
    page.get_by_label("Organization").fill(organization)
    page.get_by_label("Username").fill(name)
    page.get_by_label("Password").fill(password)
    with page.expect_response(lambda r: urlsplit(r.url).path == "/api/v1/auth/login", timeout=NAVIGATION_TIMEOUT) as signed_in:
        page.get_by_role("button", name="Sign in", exact=True).click()
    assert signed_in.value.ok, f"Sign-in returned HTTP {signed_in.value.status}"
    expect(page.get_by_role("heading", name="Enterprise overview")).to_be_visible()
    assert api_get(page, origin + "/api/v1/session")["username"] == name
    return page


def nav(page: Page, subject: str):
    page.get_by_role("navigation", name="Console navigation").get_by_role("button", name=subject, exact=True).click()
    expect(page.get_by_role("heading", name=subject, exact=False).first).to_be_visible()


def api_get(page: Page, url: str):
    response = page.request.get(url, timeout=HTTP_TIMEOUT)
    try:
        assert response.ok, f"GET {urlsplit(url).path} returned HTTP {response.status}"
        return response.json()
    finally:
        response.dispose()


def ask_post(page: Page, origin: str, endpoint: str, body=None):
    arguments = {"headers": {"Origin": origin}, "timeout": HTTP_TIMEOUT}
    if body is not None:
        arguments["data"] = body
    return page.request.post(endpoint, **arguments)


def click_post(page: Page, base: str, path: str, button, status: int, *, collection: str | None = None):
    root = urlsplit(base)
    target = root.path + path
    with page.expect_response(
        lambda r: urlsplit(r.url).path == target and r.request.method == "POST", timeout=20_000
    ) as pending:
        button.click()
    response = pending.value
    assert response.status == status, f"POST {target} returned HTTP {response.status}, expected {status}"
    if collection is None:
        return None
    # Chromium can drop inspector response bodies. Resolve the durable API
    # resource using headers and a separate bounded request.
    location = response.headers.get("location", "")
    expected = root.path + "/" + collection + "/"
    resource = location.removeprefix(expected)
    if not location.startswith(expected) or not re.fullmatch(r"[a-zA-Z0-9_-]+", resource):
        raise RuntimeError(f"POST {target} returned no valid project resource URL")
    return f"{root.scheme}://{root.netloc}{location}"


def finish(page: Page, url: str):
    deadline = time.monotonic() + TASK_TIMEOUT
    previous = None
    while time.monotonic() < deadline:
        record = api_get(page, url)
        if record["status"] != previous:
            previous = record["status"]
            print(f"[task] {record['kind']} {record['id']} {previous}", flush=True)
        if previous not in {"QUEUED", "RUNNING"}:
            return record
        time.sleep(1)
    raise TimeoutError(f"Task {urlsplit(url).path.rsplit('/', 1)[-1]} still {previous} after {TASK_TIMEOUT} seconds")


def discover(page, base, profile):
    url = click_post(page, base, f"/profiles/{profile}/discover",
                     page.get_by_role("button", name="Launch discovery", exact=True).first, 202, collection="tasks")
    task = finish(page, url)
    assert task["status"] in {"COMPLETED", "PARTIAL"}, (task["status"], task["detail"])
    return task


def capture_inventory(page, evidence: Evidence, snapshot: dict, status: str):
    expect(page.get_by_text(f'Snapshot v{snapshot["version"]}', exact=False).first).to_be_visible()
    metrics = evidence.result["metrics"]
    metrics["initial_objects"] = len(snapshot["entities"])
    metrics["initial_relationships"] = len(snapshot["relationships"])
    metrics["initial_visibility"] = dict(Counter(row["evidence"]["visibility"] for row in snapshot["sections"].values()))
    evidence.passed("native_discovery", status)
    evidence.screenshot(page, "adie-overview")
    page.get_by_role("button", name="Toggle color theme").click()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    evidence.screenshot(page, "adie-overview-dark")
    page.get_by_role("button", name="Toggle color theme").click()

    nav(page, "Infrastructure explorer")
    page.get_by_role("button", name="Domain controllers", exact=True).click()
    expect(page.get_by_text("Global catalog", exact=True)).to_be_visible()
    evidence.screenshot(page, "adie-controller-health")
    page.get_by_role("button", name="Organizational units", exact=True).click()
    expect(page.get_by_role("heading", name="Directory objects")).to_be_visible()
    evidence.screenshot(page, "adie-organizational-units")
    page.get_by_role("button", name="All objects", exact=True).click()
    evidence.screenshot(page, "adie-native-inventory")
    nav(page, "Identity digital twin")
    expect(page.get_by_label("Interactive identity graph").locator("canvas").first).to_be_visible()
    evidence.screenshot(page, "adie-digital-twin")
    evidence.passed("inventory_and_graph")


def review_document(page, evidence: Evidence, base: str, document_id: str | None):
    evidence.start("Document ingestion")
    nav(page, "Document intelligence")
    if document_id:
        url = f"{base}/documents/{document_id}"
    else:
        page.get_by_label("Select requirements document").set_input_files(FIXTURE)
        page.get_by_label("Fictional demonstration source", exact=True).check()
        evidence.screenshot(page, "adie-document-upload")
        url = click_post(page, base, "/documents", page.get_by_role("button", name="Upload and parse"), 201, collection="documents")
    parsed = api_get(page, url)
    document = parsed["document"]
    assert document["sha256"] == sha256(FIXTURE.read_bytes()).hexdigest() and document["origin"] == "synthetic_demo"
    evidence.result["document_id"] = document["id"]
    evidence.save()
    if document_id:
        page.get_by_role("button", name=re.compile(re.escape(document["name"]))).first.click()
    expect(page.get_by_role("heading", name="Extracted requirements")).to_be_visible()
    requirements = parsed["requirements"]
    expect(page.get_by_role("button", name=f'Review {requirements[0]["requirement_id"]}', exact=True)).to_be_visible()
    evidence.screenshot(page, "adie-extracted-requirements")
    metrics = evidence.result["metrics"]
    metrics.setdefault("extracted", len(requirements))
    metrics.setdefault("source_attribution", sum(bool(item["source_ref"]) for item in requirements))
    metrics.setdefault("conflict_flags", sum(any("conflicts" in q for q in item["questions"]) for item in requirements))
    evidence.passed("document_ingestion")

    evidence.start("Requirement review")
    for item in requirements:
        rid = item["requirement_id"]
        if item["state"] in {"APPROVED", "REJECTED"} or not item["intent"] or "-observed-" in rid:
            continue
        print(f"[review] {rid}", flush=True)
        page.get_by_role("button", name=f"Review {rid}", exact=True).click()
        dialog = page.get_by_role("dialog", name="Requirement review")
        if rid.endswith("ACC-02"):
            evidence.screenshot(page, "adie-requirement-conflict", preserve_scroll=True)
            dialog.get_by_label("Clarification note").fill("The approved pilot exception in ACC-01 governs this staged identity.")
            action = "Reject requirement"
        else:
            if not item["owner"]:
                dialog.get_by_label("Business owner").fill("Calibration Archive Owner")
            if not item["scope"]:
                dialog.get_by_label("Approved scope").fill("Northstar pilot design")
            if item["questions"]:
                dialog.get_by_label("Clarification note").fill("Fictional scope and owner confirmed for the authorized directory pilot.")
            action = "Approve requirement"
        click_post(page, base, f"/requirements/{rid}/review", dialog.get_by_role("button", name=action), 200)
        expect(dialog).not_to_be_visible()
    evidence.passed("requirements_review")
    return document["id"]


def select_plan(page, plan_id):
    nav(page, "Deployment center")
    page.get_by_label("Select plan").select_option(plan_id)
    expect(page.get_by_role("heading", name="Operation preview")).to_be_visible()


def approve(page, evidence, base, plan_id, action):
    select_plan(page, plan_id)
    page.get_by_role("button", name=f"Approve {action}", exact=True).click()
    page.get_by_label("I reviewed the exact scope and action.").check()
    if action == "apply":
        evidence.screenshot(page, "adie-independent-approval", preserve_scroll=True)
    click_post(page, base, f"/plans/{plan_id}/approve", page.get_by_role("button", name="Confirm approval"), 200)
    expect(page.get_by_role("dialog")).not_to_be_visible()


def run_operation(page, base, plan_id, action, button):
    select_plan(page, plan_id)
    launch = page.get_by_role("button", name=button, exact=True)
    expect(launch).to_be_enabled()
    launch.click()
    page.get_by_label("I reviewed the exact scope and action.").check()
    return finish(page, click_post(
        page, base, f"/plans/{plan_id}/{action}", page.get_by_role("button", name=f"Confirm {action}"),
        202, collection="tasks",
    ))


def verify_operation(page, evidence, base, plan: dict, task: dict, action: str, expected: str):
    evidence.result[action] = {key: task[key] for key in ("id", "status", "detail")}
    evidence.save()
    detail = next(run for run in api_get(page, f'{base}/plans/{plan["id"]}')["runs"] if run["task"]["id"] == task["id"])
    checks = (detail["verification"] or {}).get("checks", [])
    metrics = evidence.result["metrics"]
    metrics[f"{action}_ldap_receipts"] = dict(Counter(row["status"] for row in detail["receipts"]))
    metrics[f"{action}_native_verification"] = dict(Counter(item["status"] for item in checks))
    evidence.save()
    expect(page.get_by_role("heading", name="Native execution runs")).to_be_visible()
    page.get_by_label("Execution run type").select_option(action)
    run_card = page.locator(".run-card").filter(has=page.get_by_role("heading", name=re.compile(f"^{action} ·", re.I)))
    expect(run_card.get_by_text("Completed" if action == "apply" else "Rolled back", exact=True).first).to_be_visible()
    expect(run_card.locator("td:nth-child(3)").get_by_text("Verified", exact=True)).to_have_count(len(plan["operations"]))
    evidence.screenshot(page, "adie-execution-verification" if action == "apply" else "adie-rollback")
    assert task["status"] == expected, (task["status"], task["detail"])
    assert len(checks) == len(plan["operations"]) and all(item["status"] == "VERIFIED" for item in checks)


def journey(browser, args, actors, evidence: Evidence):
    origin = args.origin.rstrip("/")
    base = f"{origin}/api/v1/projects/{args.project}"
    evidence.start("Operator sign-in")
    page = login(browser, evidence, origin, args.organization, "pilot-operator", actors["pilot-operator"])
    expect(page.get_by_label("Infrastructure profile")).to_have_value(args.profile)
    if args.resume_document:
        snapshot = api_get(page, f"{base}/workspace?profile={args.profile}")["snapshot"]
        assert snapshot and snapshot["mode"] == "native"
        assert evidence.result["journey"].get("inventory_and_graph"), "Resume requires saved inventory evidence"
    else:
        evidence.start("Read-only native discovery")
        first = discover(page, base, args.profile)
        snapshot = api_get(page, f'{base}/snapshots/{first["result_id"]}')
        capture_inventory(page, evidence, snapshot, first["status"])
    evidence.result["snapshot_id"] = snapshot["id"]

    document_id = review_document(page, evidence, base, args.resume_document)
    evidence.start("Publish desired architecture")
    nav(page, "Architecture designer")
    page.get_by_label("Requirement source").select_option(document_id)
    page.get_by_label("Configuration name").fill("Northstar Instruments pilot")
    desired = api_get(page, click_post(
        page, base, "/desired", page.get_by_role("button", name="Publish desired state"), 201, collection="desired",
    ))
    evidence.result["desired_id"] = desired["id"]
    expect(page.get_by_role("heading", name="Declarative configuration")).to_be_visible()
    expect(page.get_by_text("schema_version:", exact=False).first).to_be_visible()
    evidence.screenshot(page, "adie-architecture-and-code")
    evidence.passed("approved_desired_state", len(desired["requirements"]))

    evidence.start("Compare and simulate")
    comparison_path = f'{base}/comparison?desired_id={desired["id"]}&snapshot_id='
    nav(page, "Configuration comparison")
    expect(page.get_by_text("group:instrumentlab/calibration", exact=True)).to_be_visible()
    evidence.screenshot(page, "adie-configuration-comparison")
    evidence.result["metrics"]["initial_comparison"] = dict(Counter(item["status"] for item in api_get(page, comparison_path + snapshot["id"])))
    evidence.passed("configuration_comparison")
    nav(page, "What-if simulator")
    plan = api_get(page, click_post(page, base, "/plans", page.get_by_role("button", name="Run simulation"), 201, collection="plans"))["plan"]
    plan_id = plan["id"]
    evidence.result["plan_id"] = plan_id
    evidence.save()
    assert not plan["blockers"] and plan["operations"], plan["blockers"]
    expect(page.get_by_role("heading", name="Calculated effects")).to_be_visible()
    evidence.screenshot(page, "adie-what-if")
    evidence.passed("deterministic_simulation", len(plan["operations"]))

    evidence.start("Independent approval and scoped deployment")
    select_plan(page, plan_id)
    evidence.screenshot(page, "adie-plan-review")
    denied = ask_post(page, origin, f"{base}/plans/{plan_id}/approve", {
        "action": "apply", "plan_digest": plan["digest"], "valid_minutes": 30,
    })
    no_approval = ask_post(page, origin, f"{base}/plans/{plan_id}/apply")
    assert (denied.status, no_approval.status) == (403, 403)
    evidence.result["metrics"]["browser_negative_authorization"] = "2/2"
    reviewer = login(browser, evidence, origin, args.organization, "pilot-reviewer", actors["pilot-reviewer"])
    approve(reviewer, evidence, base, plan_id, "apply")
    page.reload(wait_until="domcontentloaded")
    task = run_operation(page, base, plan_id, "apply", "Apply approved plan")
    verify_operation(page, evidence, base, plan, task, "apply", "COMPLETED")
    evidence.passed("native_deployment_and_verification")

    evidence.start("Rediscovery and reporting")
    following = discover(page, base, args.profile)
    alignment = api_get(page, comparison_path + following["result_id"])
    evidence.result["metrics"]["after_comparison"] = dict(Counter(item["status"] for item in alignment))
    nav(page, "Drift monitor")
    expect(page.get_by_role("heading", name="Recorded configuration drift")).to_be_visible()
    expect(page.get_by_text("Relationship added", exact=True).first).to_be_visible()
    evidence.screenshot(page, "adie-drift")
    evidence.passed("native_change_detection")

    nav(page, "Compliance center")
    expect(page.get_by_text("Domain password policy", exact=True)).to_be_visible()
    evidence.screenshot(page, "adie-compliance")
    nav(page, "Evidence assistant")
    page.get_by_role("button", name="Which domain controllers are present?", exact=True).click()
    expect(page.get_by_text("is an observed controller.", exact=False).first).to_be_visible()
    evidence.screenshot(page, "adie-evidence-assistant")
    nav(page, "Reports")
    page.get_by_role("button", name="Generate preview").click()
    expect(page.frame_locator('iframe[title="Architecture report preview"]').get_by_role("heading", name="Architecture and posture")).to_be_visible()
    evidence.screenshot(page, "adie-report")
    with page.expect_download(timeout=20_000) as download:
        page.get_by_role("link", name="PDF", exact=True).click()
    download.value.save_as(evidence.directory / "public-report.pdf")
    evidence.passed("compliance_assistant_and_reports")

    evidence.start("Rollback and audit")
    reviewer.reload(wait_until="domcontentloaded")
    approve(reviewer, evidence, base, plan_id, "rollback")
    task = run_operation(page, base, plan_id, "rollback", "Run approved rollback")
    verify_operation(page, evidence, base, plan, task, "rollback", "ROLLED_BACK")
    evidence.passed("native_rollback")
    page.get_by_role("button", name="Audit history", exact=True).click()
    expect(page.get_by_text("plan.approved", exact=True).first).to_be_visible()
    evidence.screenshot(page, "adie-audit-history")
    evidence.passed("audit_history")
    evidence.result["metrics"]["browser_page_errors"] = len(evidence.errors)
    evidence.passed("visible_browser_journey", not evidence.errors)
    assert not evidence.errors


def capture_completed(browser, args, actors, evidence: Evidence):
    record = json.loads(args.capture_completed.read_text())
    origin = args.origin.rstrip("/")
    base = f"{origin}/api/v1/projects/{args.project}"
    assert record["journey"]["visible_browser_journey"], "The source journey must have completed"
    evidence.start("Refresh captures from completed acceptance records")
    page = login(browser, evidence, origin, args.organization, "pilot-operator", actors["pilot-operator"])
    expect(page.get_by_label("Infrastructure profile")).to_have_value(args.profile)
    workspace = api_get(page, f"{base}/workspace?profile={args.profile}")
    assert workspace["snapshot"]["mode"] == "native"
    capture_inventory(page, evidence, workspace["snapshot"], "recorded")
    main_snapshot_id = workspace["snapshot"]["id"]
    context = api_get(page, f"{base}/snapshots/{main_snapshot_id}/graph-context")
    if context["relationships"]:
        page.get_by_label("Graph perspective").select_option("access")
        expect(page.get_by_text("Configured ACL entries", exact=False).first).to_be_visible()
        evidence.result["metrics"]["observed_access_graph_links"] = len(context["relationships"])
        evidence.screenshot(page, "adie-configured-access")
    nav(page, "Compliance center")
    page.get_by_role("button", name="View history", exact=True).click()
    expect(page.get_by_role("columnheader", name="Snapshot · UTC")).to_be_visible()
    evidence.screenshot(page, "adie-compliance")

    plan = api_get(page, f'{base}/plans/{record["plan_id"]}')["plan"]
    select_plan(page, plan["id"])
    page.get_by_role("button", name="Execution & verification", exact=True).click()
    for action, expected in (("apply", "COMPLETED"), ("rollback", "ROLLED_BACK")):
        verify_operation(page, evidence, base, plan, record[action], action, expected)
    nav(page, "Evidence assistant")
    page.get_by_role("button", name="Which domain controllers are present?", exact=True).click()
    expect(page.get_by_text("is an observed controller.", exact=False).first).to_be_visible()
    evidence.screenshot(page, "adie-evidence-assistant")

    endpoint = next((item for item in workspace["snapshots"] if item["mode"] == "endpoint_import"), None)
    if endpoint:
        nav(page, "Infrastructure explorer")
        page.get_by_label("Inventory snapshot").select_option(endpoint["id"])
        page.get_by_role("button", name="Endpoints", exact=True).click()
        page.locator("tbody .text-button").first.click()
        expect(page.get_by_text("domain joined", exact=False).first).to_be_visible()
        evidence.screenshot(page, "adie-windows-endpoint")
    nav(page, "Identity lifecycle")
    expect(page.get_by_role("heading", name="Lifecycle batches")).to_be_visible()
    expect(page.get_by_role("table").get_by_text("Approved", exact=True).first).to_be_visible()
    evidence.screenshot(page, "adie-identity-lifecycle")
    page.set_viewport_size({"width": 390, "height": 844})
    page.get_by_role("button", name="Open navigation").click()
    nav(page, "Overview")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    evidence.passed("mobile_console_navigation")
    evidence.passed("page_errors", len(evidence.errors))
    assert not evidence.errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--origin", default="http://127.0.0.1:5173")
    parser.add_argument("--organization", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--actors", type=Path, required=True)
    parser.add_argument("--chromium", type=Path)
    parser.add_argument("--evidence", type=Path, required=True)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--resume-document", help="Reuse the recorded native snapshot and this previously uploaded fixture")
    source.add_argument("--capture-completed", type=Path, help="Capture completed runs without replaying infrastructure changes")
    args = parser.parse_args()
    os.umask(0o077)
    args.evidence.mkdir(parents=True, exist_ok=True)
    actors = json.loads(args.actors.read_text())
    evidence = Evidence(args.evidence, actors, resume=bool(args.resume_document))
    evidence.start("Launch visible Chromium")
    print(f"[display] {os.getenv('XDG_SESSION_TYPE', '')} DISPLAY={os.getenv('DISPLAY', '')} WAYLAND_DISPLAY={os.getenv('WAYLAND_DISPLAY', '')}", flush=True)
    expect.set_options(timeout=16_000)
    try:
        with sync_playwright() as playwright:
            options = {"headless": False, "chromium_sandbox": True, "timeout": 18_000, "args": ["--window-size=1920,1080"]}
            if args.chromium:
                options["executable_path"] = str(args.chromium)
            browser = playwright.chromium.launch(**options)
            print(f"[browser] Chromium {browser.version}", flush=True)
            try:
                if args.capture_completed:
                    capture_completed(browser, args, actors, evidence)
                else:
                    journey(browser, args, actors, evidence)
            except Exception:
                evidence.failure(browser)
                raise
            finally:
                browser.close()
    except Exception as exc:
        if "failure" not in evidence.result:
            evidence.result["failure"] = evidence.redact(str(exc))
            evidence.save()
            print(evidence.result["failure"], flush=True)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
