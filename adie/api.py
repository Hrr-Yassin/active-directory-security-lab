import fcntl
import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
from collections import Counter
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import unquote, urlsplit

import yaml
import httpx
import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .access import calculate
from .analysis import answer, lifecycle
from .auth import Actor, CAPABILITIES
from .cloud_policy import apply_policy_table, generate_policy_table
from .cloud_reasoning import Case, assess, assess_local_policy
from .compliance import Control, ControlException, ExceptionRequest, built_in_controls, control_digest, evaluate
from .discovery import RawEndpoint, append_endpoint
from .documents import (
    Document, InterpretationProposal, MAX_UPLOAD, Requirement, Review, SECRET_PATTERN, build_items, dependencies,
    extract, review_requirement, validate_upload,
)
from .execution import approval_error
from .evidence import EvidenceIndex, build_index
from .greenfield import GreenfieldDesign, design_plan
from .inference import InferenceError, propose, provider_for
from .integrations import EventReceiptRequest, Exchange, ExchangeItem, ExternalExchange, read_aria_findings, sanitized_events
from .knowledge import LinkReview, enforce_publication, make_link, project_knowledge
from .ldap_discovery import FOREST_DOMAINS
from .ldap_directory import DirectoryError
from .models import Approval, BusinessIntent, Contract, Description, DesiredState, Key, Plan, Snapshot, SourceSpan, Visibility, new_id, utcnow
from . import oidc
from .planning import compare, compare_desired_states, compare_snapshots, compile_plan, digest, simulate
from .reconciliation import Reconciliation, reconcile_directory_write
from .reports import render, report_data
from .service import configuration_digest, current_desired, latest_native, record_snapshot, run_task, schedule, workspace
from .settings import Profile, Settings, load_settings
from .storage import Binding, Store, matches, password_hash, token_hash
from .twin import MembershipRemoval, graph_context, simulate_removal

COOKIE = "adie_session"
OIDC_COOKIE = "adie_oidc"
OIDC_CALLBACK = "/api/v1/auth/oidc/callback"
TTL = 8 * 3600
LOG = logging.getLogger("adie")


class SignIn(Contract):
    organization: Key
    username: Key
    password: str = Field(min_length=1, max_length=512)


class SsoRequest(Contract):
    organization: Key


class Publish(Contract):
    name: Description = Field(min_length=1)
    profile: Key
    requirement_ids: list[Key] = Field(min_length=1, max_length=300)


class DraftPlan(Contract):
    profile: Key
    desired_id: str
    snapshot_id: str


class ApprovalRequest(Contract):
    action: Literal["apply", "rollback"]
    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    valid_minutes: int = Field(default=30, ge=1, le=60)


class Question(Contract):
    text: str = Field(min_length=2, max_length=800)
    snapshot_id: str


class Catalog(Contract):
    name: Key
    controls: list[Control] = Field(min_length=1, max_length=100)
    version: int = Field(default=1, ge=1)


class ExcerptApproval(Contract):
    references: list[Annotated[str, Field(min_length=1, max_length=250)]] = Field(min_length=1, max_length=20)
    consent: bool


class ProviderProbe(Contract):
    consent: bool = False


class CloudCase(Contract):
    case: Case


class PolicyTableRequest(Contract):
    pass


def create_app(settings: Settings | None = None, *, enable_worker=True) -> FastAPI:
    cfg = settings or load_settings()
    store = Store(cfg.root)
    fake_password = password_hash("fallback-hash-for-timing-equality")
    stop = threading.Event()

    def process():
        while not stop.is_set():
            try:
                schedule(store, cfg)
                task = store.claim()
                if task:
                    try:
                        run_task(store, cfg, task)
                    except Exception as exc:
                        LOG.error("Task %s failed (%s)", task["id"], type(exc).__name__)
                        with store.db(write=True) as conn:
                            current = store.task(conn, Binding(task["organization"], task["project"]), task["id"])
                            status = "UNKNOWN" if current["active_operation"] else "FAILED"
                            store.finish(conn, task, status, "WORKER_ERROR")
                    continue
            except Exception as exc:
                LOG.error("Scheduler error (%s)", type(exc).__name__)
            stop.wait(1.0)

    @asynccontextmanager
    async def lifespan(_app):
        if not enable_worker:
            yield
            return
        with (cfg.root / "worker.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("A worker already owns this ADIE runtime") from exc
            store.recover()
            stop.clear()
            worker = threading.Thread(target=process, name="adie-worker", daemon=True)
            worker.start()
            _app.state.worker_thread = worker
            try:
                yield
            finally:
                stop.set()
                worker.join(timeout=3)
                if worker.is_alive():
                    # Keep the lease until the in-flight call exits or the process
                    # stops. The next process will reconcile the durable task.
                    worker.join()

    app = FastAPI(title="Active Directory Intelligence Engine", version="3.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list({
        urlsplit(cfg.origin).hostname, "127.0.0.1", "localhost",
    }))

    @app.middleware("http")
    async def enforce_origin(request: Request, call_next):
        request_origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD", "OPTIONS") and request_origin != cfg.origin:
            return JSONResponse({"detail": "Untrusted request origin"}, status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'"
        )
        if cfg.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, exc):
        fields = ["/".join(str(k)[:80] for k in item["loc"][1:]) for item in exc.errors()]
        return JSONResponse({"detail": "Request validation failed", "fields": fields[:20]}, status_code=422)

    @app.exception_handler(KeyError)
    async def missing_record(_request, _exc):
        return JSONResponse({"detail": "Record unavailable within this project"}, status_code=404)

    @app.exception_handler(ValueError)
    async def reject_domain_rule(_request, exc):
        message = str(exc)
        if len(message) > 450 or "\n" in message or SECRET_PATTERN.search(message):
            message = "The request does not satisfy the workspace rules."
        return JSONResponse({"detail": message}, status_code=422)

    @app.exception_handler(sqlite3.IntegrityError)
    async def conflict(_request, _exc):
        return JSONResponse({"detail": "A conflicting record or task already exists"}, status_code=409)

    def identity(request: Request):
        token = request.cookies.get(COOKIE, "")
        if len(token) > 100:
            raise HTTPException(401, "Sign in to continue")
        current = store.session(token)
        if current is None:
            raise HTTPException(401, "Sign in to continue")
        return current

    def actor(project: str, request: Request) -> Actor:
        principal = identity(request)
        roles = store.permissions(principal["organization"], principal["username"])
        if project not in roles:
            raise HTTPException(404, "Project unavailable")
        return Actor(Binding(principal["organization"], project), principal["username"], roles[project])

    def require(capability):
        def verify(current: Actor = Depends(actor)) -> Actor:
            if not current.can(capability):
                with store.db(write=True) as conn:
                    store.audit(conn, current.binding, current.username, "authorization.denied", capability)
                raise HTTPException(403, "Role does not permit this operation")
            return current
        return verify

    def profile_for(current: Actor, profile_id: str) -> Profile:
        item = cfg.profile_map(*current.binding).get(profile_id)
        if not item:
            raise HTTPException(404, "Infrastructure profile unavailable")
        return item

    def snapshot_for(conn, current, record_id: str) -> Snapshot:
        return Snapshot.model_validate(store.get(conn, current.binding, "snapshot", record_id))

    def review_plan(conn, current, plan_id: str) -> Plan:
        return Plan.model_validate(store.get(conn, current.binding, "plan", plan_id))

    @app.get("/api/v1/health")
    def health():
        return {"status": "ready", "api": 1}

    @app.get("/api/v1/session")
    def session(request: Request):
        user = identity(request)
        return {"organization": user["organization"], "username": user["username"],
                "projects": store.permissions(user["organization"], user["username"]),
                "capabilities": {role: sorted(actions) for role, actions in CAPABILITIES.items()}}

    @app.post("/api/v1/auth/login")
    def signin(payload: SignIn, request: Request, response: Response):
        peer = request.client.host if request.client else "unknown"
        username = payload.username.casefold()
        organization = payload.organization.casefold()
        if not store.quota("auth-ip:" + peer, 30, 600) or not store.quota(
            "auth-account:" + token_hash(f"{organization}/{username}"), 12, 600,
        ):
            raise HTTPException(429, "Too many sign-in attempts. Try again in ten minutes.")
        known = store.password_for(organization, username)
        valid = matches(payload.password, known or fake_password)
        if not known or not valid:
            raise HTTPException(401, "Credentials could not be verified")
        issue_login(request, response, organization, username)
        return {"ok": True}

    def issue_login(request: Request, response: Response, organization: str, username: str):
        if current_cookie := request.cookies.get(COOKIE):
            store.revoke_session(current_cookie[:100])
        token = store.issue_session(organization, username, TTL)
        response.set_cookie(COOKIE, token, max_age=TTL, httponly=True, secure=cfg.secure_cookies,
                            samesite="strict", path="/")

    @app.get("/api/v1/auth/options")
    def auth_options():
        return {"sso_available": bool(cfg.oidc)}

    @app.post("/api/v1/auth/oidc/start")
    def sso_start(payload: SsoRequest, request: Request, response: Response):
        peer = request.client.host if request.client else "unknown"
        if not store.quota("oidc-ip:" + peer, 30, 600):
            raise HTTPException(429, "Too many identity provider sign-in attempts")
        organization = payload.organization.casefold()
        provider = next((item for item in cfg.oidc if item.organization == organization), None)
        if not provider:
            raise HTTPException(404, "Identity provider sign-in is unavailable")
        authorization, browser = oidc.start(store, provider, cfg.origin + OIDC_CALLBACK)
        response.set_cookie(OIDC_COOKIE, browser, max_age=oidc.FLOW_TTL, httponly=True, secure=cfg.secure_cookies,
                            samesite="lax", path=OIDC_CALLBACK)
        return {"authorization_url": authorization}

    @app.get(OIDC_CALLBACK)
    def sso_callback(request: Request, state: Annotated[str, Query(max_length=100)],
                     code: Annotated[str, Query(max_length=2048)]):
        try:
            flow = oidc.consume(store, state, request.cookies.get(OIDC_COOKIE, ""))
            provider = next(item for item in cfg.oidc if item.organization == flow["organization"])
            username = oidc.identity(cfg, provider, flow, code, cfg.origin + OIDC_CALLBACK)
            grants = store.permissions(provider.organization, username)
            if not grants:
                raise ValueError("Identity has no enrolled project access")
        except (ValueError, KeyError, TypeError, StopIteration, OSError, httpx.HTTPError, jwt.PyJWTError):
            response = JSONResponse({"detail": "Identity provider sign-in could not be verified"}, status_code=401)
        else:
            response = RedirectResponse(cfg.origin + "/", status_code=303)
            issue_login(request, response, provider.organization, username)
            with store.db(write=True) as conn:
                for project in grants:
                    store.audit(conn, Binding(provider.organization, project), username, "principal.oidc_signed_in", None)
        response.delete_cookie(OIDC_COOKIE, path=OIDC_CALLBACK, httponly=True, secure=cfg.secure_cookies, samesite="lax")
        return response

    @app.post("/api/v1/auth/logout")
    def signout(request: Request, response: Response):
        store.revoke_session(request.cookies.get(COOKIE, "")[:100])
        response.delete_cookie(COOKIE, path="/", httponly=True, secure=cfg.secure_cookies, samesite="strict")
        return {"ok": True}

    prefix = "/api/v1/projects/{project}"

    def locate(response: Response, current: Actor, collection: str, record_id: str) -> None:
        response.headers["Location"] = f"/api/v1/projects/{current.binding.project}/{collection}/{record_id}"

    def profile_descriptions(profiles):
        return [{
            "id": p.id, "label": p.label, "domain": p.expected_domain, "scope": p.scope_dn,
            "discovery_transport": "LDAPS" if p.ldap_discovery else "PSRP",
            "execution": bool(p.execution or p.windows_execution),
            "connectors": [name for name, configured in (
                ("Certificate-validated LDAPS", p.execution), ("Scoped Windows controls", p.windows_execution),
            ) if configured],
            "windows_controls": [
                {"id": item.id, "family": item.target.kind,
                 "values": [value for value in (None, False, True, 0, 1, 2) if item.allows(value)]}
                for item in p.windows_controls
            ],
            "poll_seconds": p.interval_seconds,
        } for p in profiles]

    @app.get(prefix + "/profiles")
    def get_profiles(current: Actor = Depends(require("read"))):
        return profile_descriptions(cfg.profile_map(*current.binding).values())

    @app.get(prefix + "/directory-domains")
    def directory_domains(current: Actor = Depends(require("read"))):
        profiles = cfg.profile_map(*current.binding)
        domains: dict[str, dict] = {}
        with store.db() as conn:
            for profile in profiles.values():
                domain = domains.setdefault(profile.expected_domain.casefold(), {"profiles": [], "reported_forests": {}})
                snapshot = latest_native(store, conn, current.binding, profile.id)
                if snapshot and snapshot.domain.casefold() != profile.expected_domain.casefold():
                    snapshot = None
                domain["profiles"].append({
                    "id": profile.id, "label": profile.label, "expected_forest": profile.expected_forest,
                    "snapshot_id": snapshot.id if snapshot else None, "observed_at": snapshot.collected_at if snapshot else None,
                    "domain_sid": snapshot.domain_sid if snapshot else None,
                    "latest_discovery": store.latest_discovery(conn, current.binding, profile.id),
                })
                forest = snapshot.sections.get("forest") if snapshot else None
                if forest and forest.evidence.visibility.usable and isinstance(name := forest.values.get("name"), str):
                    record = domain["reported_forests"].setdefault(name.casefold(), {
                        "members": [], "sources": [], "membership_sources": [],
                    })
                    observation = snapshot.sections.get(FOREST_DOMAINS, forest)
                    members = observation.values.get("domains")
                    visibility = observation.evidence.visibility
                    if isinstance(members, list) and (visibility.usable or visibility == Visibility.PARTIALLY_OBSERVED):
                        record["members"] = sorted(set(record["members"]).union(
                            value.casefold() for value in members if isinstance(value, str)
                        ))
                    if observation is not forest or isinstance(members, list):
                        record["membership_sources"].append({
                            "snapshot_id": snapshot.id, "evidence_id": observation.evidence.id, "visibility": visibility,
                        })
                    record["sources"].append({"snapshot_id": snapshot.id, "evidence_id": forest.evidence.id})
        return domains

    @app.get(prefix + "/workspace")
    def get_workspace(profile: str | None = None, known_snapshot: str | None = None,
                      current: Actor = Depends(require("read"))):
        profiles = cfg.profile_map(*current.binding)
        chosen = profile_for(current, profile) if profile else next(iter(profiles.values()), None)
        with store.db() as conn:
            core = workspace(store, conn, current.binding, chosen, known_snapshot)
        return core | {"active_profile": chosen.id if chosen else None, "profiles": profile_descriptions(profiles.values())}

    @app.post(prefix + "/profiles/{profile}/discover", status_code=202)
    def start_discovery(profile: str, response: Response, current: Actor = Depends(require("discover"))):
        item = profile_for(current, profile)
        with store.db(write=True) as conn:
            task = store.enqueue(conn, current.binding, item.id, current.username, "discovery")
        locate(response, current, "tasks", task["id"])
        return task

    @app.get(prefix + "/snapshots/{snapshot_id}")
    def get_snapshot(snapshot_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return snapshot_for(conn, current, snapshot_id)

    @app.get(prefix + "/snapshots/{snapshot_id}/evidence")
    def snapshot_evidence(snapshot_id: str, current: Actor = Depends(require("read"))) -> EvidenceIndex:
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
        return build_index(snapshot)

    @app.get(prefix + "/snapshots/{snapshot_id}/changes")
    def history_diff(snapshot_id: str, previous: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return compare_snapshots(snapshot_for(conn, current, previous), snapshot_for(conn, current, snapshot_id))

    @app.get(prefix + "/snapshots/{snapshot_id}/compliance")
    def compliance(snapshot_id: str, catalog: str | None = None, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
            selected = Catalog.model_validate(store.get(conn, current.binding, "catalog", catalog)) if catalog else None
            exceptions = control_exceptions(conn, current, snapshot.profile)
        return evaluate(snapshot, selected.controls if selected else None, exceptions=exceptions)

    @app.get(prefix + "/snapshots/{snapshot_id}/graph-context")
    def get_graph_context(snapshot_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
            profile = profile_for(current, snapshot.profile)
            desired = current_desired(store, conn, current.binding, profile.id)
        return graph_context(snapshot, desired, profile.scope_dn)

    @app.get(prefix + "/snapshots/{snapshot_id}/access")
    def evaluate_access(snapshot_id: str, principal_id: str, resource_id: str, operation: Literal["list", "create"] = "list",
                        current: Actor = Depends(require("read"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
        return calculate(snapshot, principal_id, resource_id, operation)

    @app.get(prefix + "/snapshots/{snapshot_id}/simulations")
    def simulation_history(snapshot_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            snapshot_for(conn, current, snapshot_id)
            return store.list(conn, current.binding, "membership_simulation", tag=snapshot_id, limit=30)

    @app.post(prefix + "/snapshots/{snapshot_id}/simulations", status_code=201)
    def create_simulation(snapshot_id: str, change: MembershipRemoval, current: Actor = Depends(require("plan"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
            desired = current_desired(store, conn, current.binding, snapshot.profile)
        profile = profile_for(current, snapshot.profile)
        result = simulate_removal(snapshot, change, desired, profile.scope_dn)
        with store.db(write=True) as conn:
            saved = store.put(conn, current.binding, "membership_simulation", result["id"], result, tag=snapshot.id)
            store.audit(conn, current.binding, current.username, "simulation.completed", snapshot.id, {"id": result["id"]})
        return saved

    def control_exceptions(conn, current: Actor, profile: str):
        return [ControlException.model_validate(item) for item in
                store.list(conn, current.binding, "control_exception", tag=profile, limit=-1)]

    @app.get(prefix + "/profiles/{profile}/compliance-history")
    def compliance_history(profile: str, catalog: str | None = None, current: Actor = Depends(require("read"))):
        chosen = profile_for(current, profile)
        with store.db() as conn:
            known = store.list(conn, current.binding, "snapshot", tag=chosen.id, limit=12)
            selected = Catalog.model_validate(store.get(conn, current.binding, "catalog", catalog)) if catalog else None
            exceptions = control_exceptions(conn, current, chosen.id)
        snapshots = [Snapshot.model_validate(value) for value in reversed(known) if value["mode"] == "native"]
        return [{
            "id": snapshot.id, "version": snapshot.version, "collected_at": snapshot.collected_at,
            "counts": Counter(item.status for item in evaluate(
                snapshot, selected.controls if selected else None, as_of=snapshot.collected_at, exceptions=exceptions,
            )),
        } for snapshot in snapshots]

    @app.get(prefix + "/catalogs")
    def catalogs(current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return [item | {"id": item["name"] if item.get("version", 1) == 1 else f"{item['name']}@{item['version']}"}
                    for item in store.list(conn, current.binding, "catalog")]

    @app.post(prefix + "/catalogs", status_code=201)
    def save_catalog(data: Catalog, current: Actor = Depends(require("publish"))):
        if len({item.id for item in data.controls}) != len(data.controls):
            raise ValueError("Control identifiers must be unique")
        with store.db(write=True) as conn:
            key = data.name if data.version == 1 else f"{data.name}@{data.version}"
            result = store.put(conn, current.binding, "catalog", key, data.model_dump(mode="json"), tag=data.name,
                               assign_version=False)
            store.audit(conn, current.binding, current.username, "compliance.catalog_created", key)
        return result | {"id": key}

    @app.get(prefix + "/profiles/{profile}/compliance-exceptions")
    def list_exceptions(profile: str, current: Actor = Depends(require("read"))):
        approved = profile_for(current, profile)
        with store.db() as conn:
            return control_exceptions(conn, current, approved.id)

    @app.post(prefix + "/compliance-exceptions", status_code=201)
    def approve_exception(payload: ExceptionRequest, current: Actor = Depends(require("approve"))):
        profile_for(current, payload.profile)
        if SECRET_PATTERN.search(payload.rationale):
            raise ValueError("Remove potential credential material from the exception")
        with store.db(write=True) as conn:
            selected = Catalog.model_validate(store.get(conn, current.binding, "catalog", payload.catalog)) if payload.catalog else None
            control = next((rule for rule in (selected.controls if selected else built_in_controls()) if rule.id == payload.control_id), None)
            if control is None:
                raise ValueError("Select a control from the approved catalog")
            record = ControlException(
                profile=payload.profile, control_id=control.id, control_digest=control_digest(control),
                rationale=payload.rationale, reviewer=current.username, expires_at=utcnow() + timedelta(hours=payload.hours),
            )
            store.put(conn, current.binding, "control_exception", record.id, record.model_dump(mode="json"), tag=record.profile)
            store.audit(conn, current.binding, current.username, "compliance.exception_approved", record.id, {"control": control.id})
        return record

    async def limited_body(request: Request) -> bytes:
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > MAX_UPLOAD:
                raise HTTPException(413, "The upload exceeds 5 MiB")
            data.extend(chunk)
        return bytes(data)

    @app.post(prefix + "/profiles/{profile}/endpoint-import", status_code=201)
    async def import_endpoint(profile: str, request: Request, current: Actor = Depends(require("discover"))):
        item = profile_for(current, profile)
        raw = RawEndpoint.model_validate_json(await limited_body(request))
        if SECRET_PATTERN.search(raw.model_dump_json()):
            raise ValueError("Remove potential credential material from the endpoint capture")
        fresh = Snapshot(profile=item.id, mode="endpoint_import", collected_at=raw.captured_at)
        append_endpoint(fresh, raw)
        if not fresh.sections:
            raise ValueError("The upload contains no recognized host facts")
        for section in fresh.sections.values():
            section.evidence.method = "Imported local Windows endpoint probe"
        with store.db(write=True) as conn:
            saved = record_snapshot(store, conn, current.binding, fresh, None, current.username)
            store.audit(conn, current.binding, current.username, "endpoint.imported", saved.id)
        return saved

    @app.post(prefix + "/documents", status_code=201)
    async def upload_document(request: Request, response: Response, purpose: Literal["requirements", "lifecycle"] = "requirements",
                              synthetic: bool = False, current: Actor = Depends(require("upload"))):
        name = unquote(request.headers.get("x-document-name", ""))
        data = await limited_body(request)
        validate_upload(name, data)
        try:
            import anyio

            def parse():
                return subprocess.run(
                    [sys.executable, "-m", "adie.parse_worker", name], input=data, capture_output=True, timeout=12,
                    env={"LANG": "C.UTF-8", "PATH": os.defpath}, check=True,
                ).stdout

            document = Document.model_validate_json(await anyio.to_thread.run_sync(parse))
        except (subprocess.SubprocessError, ValueError) as exc:
            raise HTTPException(422, "Document could not be parsed within the resource limits") from exc
        if any(SECRET_PATTERN.search(segment.text) for segment in document.segments):
            raise HTTPException(422, "Remove potential credential material before uploading")
        if synthetic:
            document.origin = "synthetic_demo"
        if purpose == "lifecycle":
            if document.format not in ("csv", "xlsx"):
                raise HTTPException(422, "Lifecycle imports require CSV or XLSX")
            if document.truncated:
                raise HTTPException(422, "Use smaller lifecycle batches so every row can be reviewed")
            result = lifecycle(document)
            requirements, exceptions = result.requirements, result.exceptions
        else:
            requirements, exceptions = extract(document), []

        content_dir = cfg.root / "uploads"
        content_dir.mkdir(mode=0o700, exist_ok=True)
        target = content_dir / document.id
        with target.open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(data)
        value = document.model_dump(mode="json") | {"exceptions": exceptions, "purpose": purpose}
        try:
            with store.db(write=True) as conn:
                saved = store.put(conn, current.binding, "document", document.id, value, tag=document.name.casefold())
                for item in requirements:
                    store.put(conn, current.binding, "requirement", item.requirement_id, item.model_dump(mode="json"), tag=document.id)
                store.audit(conn, current.binding, current.username, "identity_lifecycle.proposed" if purpose == "lifecycle" else "document.ingested",
                            document.id, {"requirements": len(requirements), "exceptions": len(exceptions)})
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        locate(response, current, "documents", document.id)
        return {"document": saved, "requirements": requirements}

    @app.get(prefix + "/documents")
    def documents(current: Actor = Depends(require("read"))):
        with store.db() as conn:
            values = store.list(conn, current.binding, "document", limit=100)
        return [{key: value for key, value in item.items() if key != "segments"} for item in values]

    @app.get(prefix + "/documents/{document_id}")
    def document_details(document_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            document = store.get(conn, current.binding, "document", document_id)
            requirements = list(reversed(store.list(conn, current.binding, "requirement", tag=document_id)))
            suggestions = store.list(conn, current.binding, "model_suggestion", tag=document_id, limit=100)
        return {"document": document, "requirements": requirements, "suggestions": suggestions}

    def knowledge_records(conn, current: Actor):
        requirements = [
            Requirement.model_validate(item) for item in store.current_requirements(conn, current.binding)
        ]
        links = store.list(conn, current.binding, "requirement_link", limit=-1)
        return requirements, links

    @app.get(prefix + "/requirements/knowledge")
    def requirement_knowledge(current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return project_knowledge(*knowledge_records(conn, current))

    @app.post(prefix + "/requirements/knowledge", status_code=201)
    def record_requirement_link(payload: LinkReview, current: Actor = Depends(require("publish"))):
        with store.db(write=True) as conn:
            requirements, links = knowledge_records(conn, current)
            record = make_link(payload, requirements, links, current.username, cfg.requirement_precedence(*current.binding))
            store.put(conn, current.binding, "requirement_link", record["id"], record, tag=payload.source_id)
            store.audit(conn, current.binding, current.username, f"requirement.{payload.relation}",
                        payload.source_id, {"target_id": payload.target_id, "decision_id": record["id"]})
        return record

    @app.get(prefix + "/inference/status")
    def inference_status(current: Actor = Depends(require("assistant"))):
        config = cfg.model_provider(*current.binding)
        if not config:
            return {"configured": False}
        with store.db() as conn:
            usage = store.model_usage(conn, current.binding, config.id)
        return {
            "configured": True, "provider": config.id, "mode": config.mode, "model": config.model,
            "daily_tokens": config.daily_tokens, "daily_cost_micros": config.daily_cost_micros, "usage": usage,
        }

    @app.post(prefix + "/inference/probe")
    def probe_provider(payload: ProviderProbe, current: Actor = Depends(require("assistant"))):
        config = cfg.model_provider(*current.binding)
        if not config:
            raise HTTPException(409, "No provider is configured for this project")
        if config.mode == "remote" and not payload.consent:
            raise HTTPException(403, "Approve contact with the configured remote provider")
        try:
            return {"available": provider_for(config, cfg).available()}
        except InferenceError as exc:
            raise HTTPException(503, exc.code) from exc

    @app.post(prefix + "/documents/{document_id}/suggestions", status_code=201)
    def suggest_requirements(document_id: str, payload: ExcerptApproval, current: Actor = Depends(require("review"))):
        config = cfg.model_provider(*current.binding)
        if not config:
            raise HTTPException(409, "No provider is configured for this project")
        with store.db() as conn:
            value = store.get(conn, current.binding, "document", document_id)
        if value["purpose"] != "requirements":
            raise HTTPException(409, "Model suggestions are available for requirements documents")
        document = Document.model_validate({key: value[key] for key in Document.model_fields if key in value})
        try:
            suggestions = propose(store, current, config, provider_for(config, cfg), document, payload.references,
                                  consent=payload.consent)
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except InferenceError as exc:
            code = 429 if exc.code == "PROVIDER_BUDGET_EXCEEDED" else 503
            raise HTTPException(code, exc.code) from exc
        with store.db(write=True) as conn:
            for item in suggestions:
                store.put(conn, current.binding, "model_suggestion", item["id"], item, tag=document_id)
            store.audit(conn, current.binding, current.username, "model.requirements_proposed", document_id,
                        {"provider": config.id, "excerpts": len(payload.references), "suggestions": len(suggestions)})
        return suggestions

    @app.post(prefix + "/documents/{document_id}/suggestions/{suggestion_id}/adopt")
    def adopt_suggestion(document_id: str, suggestion_id: str, current: Actor = Depends(require("review"))):
        with store.db(write=True) as conn:
            suggestion = store.get(conn, current.binding, "model_suggestion", suggestion_id)
            if suggestion["document_id"] != document_id:
                raise KeyError(suggestion_id)
            if suggestion["state"] == "ADOPTED":
                return store.get(conn, current.binding, "requirement", suggestion["requirement_id"])
            document = store.get(conn, current.binding, "document", document_id)
            source = next(item for item in document["segments"] if item["reference"] == suggestion["source_ref"])
            citation = SourceSpan.model_validate(suggestion["source"]) if suggestion.get("source") else None
            if citation and (citation.document_sha256 != document["sha256"] or citation.reference != source["reference"]
                             or citation.end > len(source["text"])):
                raise ValueError("Suggestion source no longer matches this document")
            requirement = Requirement(
                requirement_id="model-" + suggestion_id, document_id=document_id,
                source_ref=source["reference"], original=source["text"][citation.start:citation.end] if citation else source["text"],
                source=citation, owner=None, intent=suggestion["intent"],
                state="NEEDS_CLARIFICATION", questions=["Confirm the business owner and scope.", *suggestion["clarifications"]],
            )
            requirement.interpretation = InterpretationProposal(
                origin="model", intent=requirement.intent, model_suggestion_id=suggestion_id,
                meaning=requirement.intent if isinstance(requirement.intent, BusinessIntent) else None,
            )
            requirement.dependencies = dependencies(requirement.intent)
            saved = store.put(conn, current.binding, "requirement", requirement.requirement_id,
                              requirement.model_dump(mode="json"), tag=document_id)
            store.update(conn, current.binding, "model_suggestion", suggestion_id,
                         suggestion | {"state": "ADOPTED", "requirement_id": requirement.requirement_id})
            store.audit(conn, current.binding, current.username, "model.suggestion_adopted", requirement.requirement_id)
        return saved

    @app.post(prefix + "/requirements/{requirement_id}/review")
    def review(requirement_id: str, payload: Review, current: Actor = Depends(require("review"))):
        with store.db(write=True) as conn:
            item = Requirement.model_validate(store.get(conn, current.binding, "requirement", requirement_id))
            result = review_requirement(item, payload, current.username)
            store.update(conn, current.binding, "requirement", requirement_id, result.model_dump(mode="json"))
            store.audit(conn, current.binding, current.username, f"requirement.{result.state.lower()}", requirement_id)
        return result

    @app.post(prefix + "/desired", status_code=201)
    def desired_publish(payload: Publish, response: Response, current: Actor = Depends(require("publish"))):
        project_profile = profile_for(current, payload.profile)
        if len(set(payload.requirement_ids)) != len(payload.requirement_ids):
            raise ValueError("Duplicate requirement references")
        with store.db(write=True) as conn:
            requirements = [Requirement.model_validate(store.get(conn, current.binding, "requirement", item))
                            for item in payload.requirement_ids]
            enforce_publication(requirements, project_knowledge(*knowledge_records(conn, current)))
            desired = DesiredState(name=payload.name, profile=project_profile.id, approved_by=current.username,
                                   requirements=build_items(requirements))
            saved = store.put(conn, current.binding, "desired", desired.id, desired.model_dump(mode="json"), tag=project_profile.id)
            store.audit(conn, current.binding, current.username, "desired.published", desired.id, {"version": saved["version"]})
        locate(response, current, "desired", desired.id)
        return saved

    @app.get(prefix + "/desired")
    def all_desired(profile: str, current: Actor = Depends(require("read"))):
        approved = profile_for(current, profile)
        with store.db() as conn:
            return store.list(conn, current.binding, "desired", tag=approved.id, limit=30)

    @app.post(prefix + "/greenfield/plans", status_code=201)
    def greenfield_design(payload: GreenfieldDesign, current: Actor = Depends(require("publish"))):
        with store.db(write=True) as conn:
            desired = DesiredState.model_validate(store.get(conn, current.binding, "desired", payload.desired_id)) if payload.desired_id else None
            plan = design_plan(payload, desired)
            store.put(conn, current.binding, "greenfield_plan", plan["id"], plan)
            store.audit(conn, current.binding, current.username, "greenfield.design_reviewed", plan["id"],
                        {"missing": len(plan["missing"]), "status": plan["status"]})
        return plan

    @app.get(prefix + "/greenfield/plans")
    def greenfield_history(current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return store.list(conn, current.binding, "greenfield_plan", limit=20)

    @app.get(prefix + "/desired/{desired_id}")
    def desired_record(desired_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return store.get(conn, current.binding, "desired", desired_id)

    @app.get(prefix + "/desired/{desired_id}/changes")
    def desired_changes(desired_id: str, previous: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            prior = DesiredState.model_validate(store.get(conn, current.binding, "desired", previous))
            revision = DesiredState.model_validate(store.get(conn, current.binding, "desired", desired_id))
        return compare_desired_states(prior, revision)

    @app.get(prefix + "/desired/{desired_id}/code")
    def desired_code(desired_id: str, format: Literal["json", "yaml"] = "yaml", current: Actor = Depends(require("read"))):
        with store.db() as conn:
            state = store.get(conn, current.binding, "desired", desired_id)
        if format == "json":
            return JSONResponse(state)
        return Response(yaml.safe_dump(state, sort_keys=False, allow_unicode=True), media_type="application/yaml")

    @app.get(prefix + "/comparison")
    def compare_desired(snapshot_id: str, desired_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
            desired = DesiredState.model_validate(store.get(conn, current.binding, "desired", desired_id))
        profile = profile_for(current, desired.profile)
        if snapshot.profile != desired.profile:
            raise ValueError("Snapshot and desired state must use the same profile")
        return compare(snapshot, desired, profile.scope_dn)

    @app.post(prefix + "/plans", status_code=201)
    def draft_plan(payload: DraftPlan, response: Response, current: Actor = Depends(require("plan"))):
        profile = profile_for(current, payload.profile)
        with store.db(write=True) as conn:
            desired = current_desired(store, conn, current.binding, profile.id)
            if not desired or desired.id != payload.desired_id:
                raise HTTPException(409, "Use the currently approved desired state")
            snapshot = snapshot_for(conn, current, payload.snapshot_id)
            if snapshot.mode == "endpoint_import":
                raise ValueError("Imported endpoint reports cannot be used for execution")
            plan = compile_plan(snapshot, desired, profile.scope_dn, current.username,
                                configuration_digest=configuration_digest(profile), windows_controls=profile.windows_controls)
            impact = simulate(snapshot, plan)
            if impact.introduced_cycles:
                from .planning import plan_digest
                plan.blockers.append("Proposed memberships introduce a cycle")
                plan.digest = plan_digest(plan)
            store.put(conn, current.binding, "plan", plan.id, plan.model_dump(mode="json"), tag=profile.id)
            store.put(conn, current.binding, "simulation", plan.id, impact.model_dump(mode="json"), tag=profile.id)
            store.audit(conn, current.binding, current.username, "plan.compiled", plan.id, {"operations": len(plan.operations)})
        locate(response, current, "plans", plan.id)
        return {"plan": plan, "simulation": impact}

    @app.get(prefix + "/plans/{plan_id}")
    def inspect_plan(plan_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            plan = review_plan(conn, current, plan_id)
            impact = store.get(conn, current.binding, "simulation", plan_id)
            approvals = {}
            for action in ("apply", "rollback"):
                try:
                    approvals[action] = store.get(conn, current.binding, "approval", f"{plan_id}:{action}")
                except KeyError:
                    continue
            receipts = []
            for task in store.tasks(conn, current.binding, limit=100):
                if task["reference"] != plan.id:
                    continue
                try:
                    verification = store.get(conn, current.binding, "verification", task["id"])
                except KeyError:
                    verification = None
                try:
                    preflight = store.get(conn, current.binding, "preflight", task["id"])
                except KeyError:
                    preflight = None
                receipts.append({"task": task, "receipts": store.receipts(conn, task["id"]),
                                 "verification": verification, "preflight": preflight,
                                 "reconciliation": store.list(conn, current.binding, "reconciliation", tag=task["id"], limit=30)})
        return {"plan": plan, "simulation": impact, "approvals": approvals, "runs": receipts}

    @app.post(prefix + "/plans/{plan_id}/approve")
    def approve_plan(plan_id: str, payload: ApprovalRequest, current: Actor = Depends(require("approve"))):
        with store.db(write=True) as conn:
            plan = review_plan(conn, current, plan_id)
            stamp = utcnow()
            approval = Approval(plan_id=plan_id, plan_digest=payload.plan_digest, requester=plan.requested_by,
                                approver=current.username, action=payload.action, approved_at=stamp,
                                expires_at=stamp + timedelta(minutes=payload.valid_minutes))
            if code := approval_error(plan, approval, payload.action):
                store.audit(conn, current.binding, current.username, "approval.denied", plan_id, {"code": code})
            else:
                key = f"{plan_id}:{payload.action}"
                value = approval.model_dump(mode="json")
                try:
                    store.get(conn, current.binding, "approval", key)
                    store.update(conn, current.binding, "approval", key, value)
                except KeyError:
                    store.put(conn, current.binding, "approval", key, value, tag=plan_id)
                store.audit(conn, current.binding, current.username, "plan.approved", plan.id,
                            {"action": approval.action, "digest": approval.plan_digest, "expiry": value["expires_at"]})
        if code:
            raise HTTPException(403, code)
        return approval

    @app.post(prefix + "/plans/{plan_id}/{action}", status_code=202)
    def start_plan(plan_id: str, action: Literal["apply", "rollback"], response: Response, current: Actor = Depends(require("execute"))):
        with store.db(write=True) as conn:
            plan = review_plan(conn, current, plan_id)
            profile = profile_for(current, plan.profile)
            denied = None
            if current.username != plan.requested_by:
                denied = "Only the requesting operator can start this plan"
            elif not profile.enabled_for(plan.operations):
                denied = "Execution connector is unavailable"
            try:
                approval = Approval.model_validate(store.get(conn, current.binding, "approval", f"{plan.id}:{action}"))
                denied = denied or approval_error(plan, approval, action)
            except KeyError:
                denied = denied or "Independent approval is required"
            if denied:
                store.audit(conn, current.binding, current.username, f"{action}.denied", plan.id, {"code": denied})
            else:
                result = store.enqueue(conn, current.binding, plan.profile, current.username, action, plan.id)
        if denied:
            raise HTTPException(403, denied)
        locate(response, current, "tasks", result["id"])
        return result

    @app.get(prefix + "/tasks/{task_id}")
    def read_task(task_id: str, current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return dict(store.task(conn, current.binding, task_id))

    @app.get(prefix + "/tasks/{task_id}/reconciliation")
    def read_reconciliation(task_id: str, current: Actor = Depends(require("read"))) -> list[Reconciliation]:
        with store.db() as conn:
            store.task(conn, current.binding, task_id)
            return store.list(conn, current.binding, "reconciliation", tag=task_id, limit=30)

    @app.post(prefix + "/tasks/{task_id}/reconciliation", status_code=201)
    def record_reconciliation(task_id: str, current: Actor = Depends(require("execute"))) -> Reconciliation:
        with store.db() as conn:
            task = dict(store.task(conn, current.binding, task_id))
            if task["kind"] not in ("apply", "rollback"):
                raise ValueError("Reconciliation applies to directory mutation tasks")
            plan = review_plan(conn, current, task["reference"])
        profile = profile_for(current, task["profile"])
        try:
            evidence = reconcile_directory_write(cfg, profile, plan, task, current.username)
        except DirectoryError as exc:
            raise HTTPException(409, exc.code) from exc
        with store.db(write=True) as conn:
            store.put(conn, current.binding, "reconciliation", evidence.id, evidence.model_dump(mode="json"), tag=task_id)
            store.audit(conn, current.binding, current.username, "task.reconciliation_observed", task_id,
                        {"operation_id": evidence.operation_id, "observation": evidence.observation})
        return evidence

    @app.post(prefix + "/tasks/{task_id}/cancel")
    def cancel_task(task_id: str, current: Actor = Depends(require("discover"))):
        with store.db(write=True) as conn:
            task = store.task(conn, current.binding, task_id)
            if current.username != task["actor"] and current.role != "administrator":
                raise HTTPException(403, "Only the requesting actor or administrator can cancel a task")
            store.cancel(conn, current.binding, task_id, current.username)
        return {"ok": True}

    @app.get(prefix + "/audit")
    def audit_history(current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return store.audit_history(conn, current.binding)

    @app.get(prefix + "/operations/status")
    def operations_status(current: Actor = Depends(require("read"))):
        with store.db() as conn:
            tasks = conn.execute("""
                SELECT status,count(*) AS count FROM tasks WHERE organization=? AND project=? GROUP BY status
            """, current.binding).fetchall()
            delivery = store.list(conn, current.binding, "event_receipt", limit=40)
            journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
        worker = getattr(app.state, "worker_thread", None)
        recovery = {}
        for name in ("backup", "restore"):
            path = cfg.root / f"last-{name}.json"
            try:
                if not path.is_symlink() and path.stat().st_size < 16_000:
                    record = json.loads(path.read_text())
                    recovery[name] = {"status": record["status"], "at": record["at"]}
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return {
            "database": {"engine": "SQLite", "journal": journal},
            "worker": "RUNNING" if worker and worker.is_alive() else "UNAVAILABLE",
            "task_counts": {row["status"]: row["count"] for row in tasks},
            "recent_delivery": dict(Counter(item["disposition"] for item in delivery)),
            "recovery": recovery,
        }

    @app.post(prefix + "/assistant")
    def assistant(payload: Question, current: Actor = Depends(require("assistant"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, payload.snapshot_id)
            requirements = [Requirement.model_validate(item) for item in store.list(conn, current.binding, "requirement")]
            desired = current_desired(store, conn, current.binding, snapshot.profile)
        return answer(snapshot, payload.text, requirements, desired, profile_for(current, snapshot.profile).scope_dn)

    @app.post(prefix + "/assistant/cloud-evaluation", status_code=201)
    def cloud_evaluation(case: CloudCase, current: Actor = Depends(require("assistant"))):
        organization, project = current.binding
        if not store.quota(f"cloud-reasoning:{organization}:{project}", 12, 3600):
            raise HTTPException(429, "Cloud evaluation rate limit reached")
        result = assess(case.case) | {"id": new_id(), "at": utcnow().isoformat(), "schema_version": 1}
        with store.db(write=True) as conn:
            store.put(conn, current.binding, "cloud_evaluation", result["id"], result)
            store.audit(conn, current.binding, current.username, "cloud_evaluation.completed", result["id"],
                        {"outcome": result["outcome"], "latency_ms": result["latency_ms"]})
        return result

    @app.get(prefix + "/snapshots/{snapshot_id}/password-length-assessment")
    def password_length_assessment(snapshot_id: str, current: Actor = Depends(require("assistant"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
            evaluations = store.list(conn, current.binding, "cloud_evaluation", limit=100)
        return assess_local_policy(snapshot, evaluations)

    @app.post(prefix + "/assistant/policy-table", status_code=201)
    def create_policy_table(_request: PolicyTableRequest | None = None, current: Actor = Depends(require("assistant"))):
        organization, project = current.binding
        if not store.quota(f"cloud-reasoning:{organization}:{project}", 12, 3600):
            raise HTTPException(429, "Cloud evaluation rate limit reached")
        result = generate_policy_table() | {"id": new_id(), "at": utcnow().isoformat()}
        with store.db(write=True) as conn:
            store.put(conn, current.binding, "cloud_policy_table", result["id"], result, tag=result["outcome"])
            store.audit(conn, current.binding, current.username, "cloud_policy_table.generated", result["id"],
                        {"outcome": result["outcome"], "latency_ms": result["latency_ms"]})
        return result

    @app.get(prefix + "/snapshots/{snapshot_id}/policy-explanations")
    def policy_explanations(snapshot_id: str, current: Actor = Depends(require("assistant"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
            tables = store.list(conn, current.binding, "cloud_policy_table", tag="VERIFIED", limit=1)
            exceptions = control_exceptions(conn, current, snapshot.profile)
        return apply_policy_table(snapshot, tables[0] if tables else None, exceptions=exceptions)

    @app.get(prefix + "/reports/{snapshot_id}")
    def report(snapshot_id: str, format: Literal["html", "json", "csv", "pdf", "yaml"] = "html",
               audience: Literal["internal", "public"] = "public", current: Actor = Depends(require("report"))):
        with store.db() as conn:
            snapshot = snapshot_for(conn, current, snapshot_id)
            current_profile = profile_for(current, snapshot.profile)
            desired = current_desired(store, conn, current.binding, snapshot.profile)
            completed = []
            plans = []
            if audience == "internal":
                plans = store.list(conn, current.binding, "plan", tag=snapshot.profile, limit=12)
                for task in store.tasks(conn, current.binding, limit=40):
                    if task["kind"] not in {"apply", "rollback"} or task["profile"] != snapshot.profile:
                        continue
                    try:
                        verification = store.get(conn, current.binding, "verification", task["id"])
                    except KeyError:
                        verification = None
                    completed.append(task | {"receipts": store.receipts(conn, task["id"]), "verification": verification})
            audit = store.audit_history(conn, current.binding) if audience == "internal" else []
            exceptions = control_exceptions(conn, current, snapshot.profile)
        content, content_type = render(report_data(snapshot, audience == "public", desired, current_profile.scope_dn,
                                                   execution=completed, audit=audit, plans=plans, exceptions=exceptions), format)
        return Response(content, media_type=content_type,
                        headers={"Content-Disposition": f'attachment; filename="adie-{audience}-report.{format}"'})

    @app.get(prefix + "/integrations/events")
    def events(after: Annotated[int, Query(ge=0)] = 0, format: Literal["json", "ndjson"] = "json",
               version: Annotated[int, Query(ge=1, le=2)] = 1,
               current: Actor = Depends(require("integration"))):
        with store.db() as conn:
            rows = conn.execute("""
                SELECT sequence,action,at FROM audit WHERE organization=? AND project=? AND sequence>?
                ORDER BY sequence LIMIT 500
            """, (*current.binding, after)).fetchall()
        ordered = [dict(row) for row in reversed(rows)]
        reference = cfg.event_signing_ref(*current.binding)
        try:
            published = sanitized_events(ordered, cfg.secret(reference) if reference else None,
                                         namespace=current.binding, version=version)
        except OSError as exc:
            raise HTTPException(503, "Integration signing key unavailable") from exc
        next_sequence = rows[-1]["sequence"] if rows else after
        if format == "ndjson":
            import json
            content = "".join(json.dumps(item, separators=(",", ":")) + "\n" for item in published)
            return Response(content, media_type="application/x-ndjson", headers={"X-ADIE-Next-Sequence": str(next_sequence)})
        return {"schema_version": version, "events": published, "next_sequence": next_sequence}

    @app.post(prefix + "/integrations/events/receipt")
    def acknowledge_event(payload: EventReceiptRequest, current: Actor = Depends(require("integration"))):
        with store.db(write=True) as conn:
            row = conn.execute("""
                SELECT sequence,action,at FROM audit WHERE organization=? AND project=? AND sequence=?
            """, (*current.binding, payload.sequence)).fetchone()
            emitted = sanitized_events([dict(row)], namespace=current.binding, version=2) if row else []
            if not emitted or emitted[0]["event_id"] != payload.event_id:
                raise HTTPException(404, "Unknown project event")
            identifier = digest([payload.event_id, current.username, payload.consumer])
            record = payload.model_dump(mode="json") | {"id": identifier, "actor": current.username,
                                                       "at": utcnow().isoformat(), "attempts": 1}
            try:
                previous = store.get(conn, current.binding, "event_receipt", identifier)
            except KeyError:
                store.put(conn, current.binding, "event_receipt", identifier, record, tag=payload.consumer)
            else:
                if previous["disposition"] == "accepted":
                    return previous
                record["attempts"] = previous["attempts"] + 1
                store.update(conn, current.binding, "event_receipt", identifier, record)
            store.audit(conn, current.binding, current.username, "integration.event_" + payload.disposition, identifier)
        return record

    @app.get(prefix + "/integrations/delivery")
    def delivery_history(current: Actor = Depends(require("read"))):
        with store.db() as conn:
            return store.list(conn, current.binding, "event_receipt", limit=40)

    @app.get(prefix + "/integrations/exchange")
    def exchange(profile: str, current: Actor = Depends(require("integration"))):
        config = profile_for(current, profile)
        with store.db() as conn:
            snapshot = latest_native(store, conn, current.binding, config.id)
            desired = current_desired(store, conn, current.binding, config.id)
        if not snapshot:
            return Exchange(artifacts=[])
        snapshot_ref = f"adie:snapshot:{snapshot.id}"
        records = [ExchangeItem(kind="asset", external_id=digest([*current.binding, node.id])[:24],
                                review_status="proposed", evidence_reference=snapshot_ref, category=node.kind)
                   for node in snapshot.entities if node.kind in ("controller", "domain", "endpoint")][:200]
        records.extend(
            ExchangeItem(kind="finding", external_id=digest([snapshot.id, item.id])[:24], review_status="proposed",
                         evidence_reference=snapshot_ref, category=item.id, severity=item.severity)
            for item in evaluate(snapshot) if item.status == "NON_COMPLIANT"
        )
        records.append(ExchangeItem(kind="evidence_reference", external_id=snapshot.id, review_status="proposed",
                                    evidence_reference=snapshot_ref, category=snapshot.mode))
        if desired:
            records.extend(
                ExchangeItem(kind="recommendation", external_id=item.requirement_id, review_status="reviewed",
                             evidence_reference=f"adie:desired:{desired.id}", category=item.intent.type)
                for item in desired.requirements[:100]
            )
        return Exchange(artifacts=records)

    @app.get(prefix + "/integrations/exchange/inbox")
    def exchange_inbox(profile: str, current: Actor = Depends(require("integration"))):
        config = profile_for(current, profile)
        with store.db() as conn:
            return {"schema_version": 1, "artifacts": store.list(conn, current.binding, "external_artifact", tag=config.id)}

    def save_exchange(config: Profile, artifacts: list[ExchangeItem], origin: str, current: Actor):
        processed = []
        with store.db(write=True) as conn:
            for artifact in artifacts:
                if artifact.evidence_reference and not artifact.evidence_reference.startswith("aria:"):
                    raise ValueError("Imported evidence references must use the aria namespace")
                identifier = digest([config.id, origin, artifact.kind, artifact.external_id])
                item = artifact.model_dump(mode="json")
                try:
                    previous = store.get(conn, current.binding, "external_artifact", identifier)
                except KeyError:
                    store.put(conn, current.binding, "external_artifact", identifier,
                              {"id": identifier, "origin": origin, "item": item}, tag=config.id)
                    processed.append(identifier)
                else:
                    if previous["item"] != item:
                        raise HTTPException(409, "An external artifact already exists with different content")
            store.audit(conn, current.binding, current.username, "exchange.received", config.id, {"new": len(processed)})
        return {"schema_version": 1, "received": len(processed)}

    @app.post(prefix + "/integrations/exchange/inbox")
    def receive_exchange(profile: str, payload: ExternalExchange, current: Actor = Depends(require("integration_submit"))):
        return save_exchange(profile_for(current, profile), payload.artifacts, payload.origin, current)

    @app.post(prefix + "/integrations/aria/sync")
    def synchronize_aria(profile: str, current: Actor = Depends(require("integration_submit"))):
        config = profile_for(current, profile)
        source = cfg.aria_source(*current.binding)
        if not source:
            raise HTTPException(409, "No reviewed ARIA source is configured")
        try:
            artifacts = read_aria_findings(cfg, source)
        except (httpx.HTTPError, OSError, ValueError, KeyError, TypeError) as exc:
            with store.db(write=True) as conn:
                store.audit(conn, current.binding, current.username, "integration.aria_read_failed", config.id)
            raise HTTPException(503, "The configured ARIA evidence source is unavailable") from exc
        return save_exchange(config, artifacts, "aria", current)

    if cfg.frontend and (Path(cfg.frontend) / "index.html").is_file():
        app.mount("/", StaticFiles(directory=cfg.frontend, html=True), name="console")
    return app
