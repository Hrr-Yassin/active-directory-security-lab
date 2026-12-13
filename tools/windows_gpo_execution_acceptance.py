"""Qualify an unlinked Windows GPO change through a delegated ADIE writer."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from secrets import token_hex, token_urlsafe
from time import monotonic, sleep

from fastapi.testclient import TestClient
from pypsrp.exceptions import WinRMError
from requests.exceptions import RequestException

from adie.api import create_app
from adie.models import WindowsControl
from adie.settings import Endpoint, Profile, load_settings
from adie.storage import Binding
from tools.ldap_execution_acceptance import DC, DOMAIN, ORIGIN, SCOPE, call, checked_run, wait
from tools.ldap_interruption_acceptance import approve, login_clients
from tools.windows_v3_readiness import management


SCRIPT = Path(__file__).with_suffix(".ps1").read_text(encoding="utf-8")
PING = r"""param([string]$OptionsJson)
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
@{sid=$identity.User.Value; administrator=[Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)} |
    ConvertTo-Json -Compress
"""
SERVICE = r"""param([string]$OptionsJson)
@{ pid = (Get-CimInstance Win32_Service -Filter "Name='WinRM'").ProcessId } | ConvertTo-Json -Compress
"""


def write_json(path, record):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(record, indent=2) + "\n")
    temporary.replace(path)


def baseline(settings, reference, journal):
    result = management(settings, reference, SCRIPT, journal | {"mode": "measure"})
    assert result["value"] is None and result["links"] == 0, result
    assert result["ordinary_group_only"] and result["dedicated_caller_only"] and result["account_enabled"], result
    assert result["permission"] == ["GpoEdit"], result
    remaining = datetime.fromisoformat(result["expires_at"]) - datetime.now(timezone.utc)
    assert timedelta(0) < remaining <= timedelta(hours=24)
    return result


def restart(settings, reference, options):
    before = management(settings, reference, SERVICE, {})["pid"]
    started = monotonic()
    try:
        management(settings, reference, SCRIPT, options | {"mode": "restart"})
    except (IndexError, RuntimeError, RequestException, WinRMError):
        pass  # Restarting WinRM can close the initiating session before it responds.
    while monotonic() - started < 90:
        try:
            after = management(settings, reference, SERVICE, {})["pid"]
            if after and after != before:
                return {"previous_pid": before, "current_pid": after,
                        "elapsed_seconds": round(monotonic() - started, 3)}
        except (RequestException, WinRMError):
            pass
        sleep(2)
    raise RuntimeError("Could not confirm the guest WinRM process changed and the approved reader reconnected")


def run_application(settings, reference, writer, journal, output):
    binding = Binding("lab", "identity")
    project = next(item for item in settings.projects if (item.organization, item.project) == binding)
    control = WindowsControl(id="pilot-marker", target={
        "kind": "gpo_registry", "gpo_id": journal["gpo_id"], "name": journal["gpo_name"],
        "pilot_ou": SCOPE, "pilot_ou_id": journal["scope_id"], "setting": "pilot_marker",
    })
    profile = Profile.model_validate(reference.model_dump() | {
        "id": "gpo-writer-fixture", "label": "Unlinked GPO acceptance", "scope_dn": SCOPE,
        "collection_base": SCOPE, "sections": ["domain", "scope", "native.pilot-marker"],
        "windows_execution": writer.model_dump(), "windows_controls": [control.model_dump()],
        "interval_seconds": 0, "execution": None,
    })
    cfg = settings.model_copy(update={
        "root": output / "workspace", "secret_directory": settings.secret_directory or settings.root / "secrets",
        "projects": [project.model_copy(update={"profiles": [profile], "model_provider": None})],
        "origin": ORIGIN, "frontend": None, "oidc": [], "secure_cookies": False,
    })
    app = create_app(cfg)
    roles = {"author": "architect", "reviewer": "approver", "operator": "operator"}
    passwords = {name: token_urlsafe(24) for name in roles}
    for name, role in roles.items():
        app.state.store.set_user(binding, name, passwords[name], role)
    results = {}
    with ExitStack() as stack:
        stack.enter_context(TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN}))
        author, reviewer, operator = login_clients(app, passwords, stack)
        discovery = wait(operator, call(operator, "POST", f"/profiles/{profile.id}/discover", 202))
        snapshot = call(operator, "GET", f"/snapshots/{discovery['result_id']}")
        observed = snapshot["sections"]["native.pilot-marker"]
        assert observed["evidence"]["visibility"] == "OBSERVED" and observed["values"]["value"] is None
        document = call(author, "POST", "/documents?synthetic=true", 201,
                        headers={"X-Document-Name": "UnlinkedPilot.md"},
                        content="REQ POLICY-01 | Fictional Lab Owner | WINDOWS pilot-marker 1\n")
        requirement, = document["requirements"]
        call(author, "POST", f"/requirements/{requirement['requirement_id']}/review",
             json={"decision": "approve", "scope": profile.id,
                   "note": "One DWORD on the dedicated unlinked policy."})
        desired = call(reviewer, "POST", "/desired", 201, json={
            "name": "Unlinked GPO acceptance", "profile": profile.id,
            "requirement_ids": [requirement["requirement_id"]],
        })
        plan = call(operator, "POST", "/plans", 201, json={
            "profile": profile.id, "desired_id": desired["id"], "snapshot_id": snapshot["id"],
        })["plan"]
        assert not plan["blockers"], plan["blockers"]
        operation, = plan["operations"]
        assert operation["control"] == control.model_dump(mode="json") and operation["before"]["value"] is None
        for action, expected, status, receipt_status in (("apply", 1, "COMPLETED", "VERIFIED"),
                                                          ("rollback", None, "ROLLED_BACK", "ROLLED_BACK")):
            approve(reviewer, plan, action)
            started = monotonic()
            task = wait(operator, call(operator, "POST", f"/plans/{plan['id']}/{action}", 202))
            results[action] = {"task": task, "elapsed_seconds": round(monotonic() - started, 3)}
            write_json(output / "runs.json", results)
            assert task["status"] == status, task
            results[action].update(checked_run(operator, plan, task))
            assert results[action]["receipt"]["status"] == receipt_status
            measurement = management(settings, reference, SCRIPT, journal | {"mode": "measure"})
            assert measurement["value"] == expected and measurement["links"] == 0
            results[action]["independent_gpo_read"] = measurement
            write_json(output / "runs.json", results)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scope-enrollment", type=Path)
    parser.add_argument("--phase", choices=("prepare", "recover", "activate", "exercise", "cleanup"), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    output = args.output.resolve()
    journal_path = output / "enrollment.json"
    settings = load_settings()
    secret_directory = settings.secret_directory or settings.root / "secrets"
    reference = settings.profile_map("lab", "identity")["identity-lab"]
    if reference.expected_domain != DOMAIN or reference.endpoint.host != DC:
        raise RuntimeError("This acceptance targets the recovered isolated controller")
    if args.phase == "prepare":
        if not args.scope_enrollment:
            parser.error("--scope-enrollment is required for prepare")
        scope_id = json.loads(args.scope_enrollment.read_text())["scope_id"]
        output.mkdir(mode=0o700)
        tag = token_hex(6)
        journal = {"tag": tag, "scope_id": scope_id, "credential_ref": "gpo-writer-" + tag}
        password = token_urlsafe(30) + "-w1!Z"
        write_json(journal_path, journal)
        settings.secret(reference.endpoint.credential_ref)
        with (secret_directory / journal["credential_ref"]).open("x") as secret:
            secret.write(password + "\n")
        journal.update(management(settings, reference, SCRIPT, journal | {"mode": "prepare", "password": password}))
        write_json(journal_path, journal)
        print(json.dumps({"gpo_prepared": True, "endpoint_registered": True}))
        return

    journal = json.loads(journal_path.read_text())
    if journal["credential_ref"] != "gpo-writer-" + journal["tag"] or not all(
        character in "0123456789abcdef" for character in journal["tag"]
    ) or len(journal["tag"]) != 12:
        raise RuntimeError("Invalid private pilot enrollment")
    if args.phase == "recover":
        observed = management(settings, reference, SCRIPT, journal | {"mode": "recover"})
        journal.update(observed)
        write_json(journal_path, journal)
        print(json.dumps({"gpo_found": bool(observed["gpo_id"]), "writer_found": bool(observed["writer_sid"]),
                          "endpoint_found": observed["endpoint_found"]}))
    elif args.phase == "activate":
        measurement = baseline(settings, reference, journal)
        write_json(output / "pre-activation.json", measurement)
        result = restart(settings, reference, journal)
        write_json(output / "activation.json", result)
        print(json.dumps({"reader_available": True, "elapsed_seconds": result["elapsed_seconds"]}))
    elif args.phase == "exercise":
        measurement = baseline(settings, reference, journal)
        writer = Endpoint.model_validate(reference.endpoint.model_dump() | {
            "configuration_name": journal["endpoint"], "username": journal["netbios"] + "\\" + journal["writer"],
            "credential_ref": journal["credential_ref"],
        })
        writer_profile = reference.model_copy(update={"endpoint": writer})
        token = management(settings, writer_profile, PING, {})
        assert token["sid"] == journal["writer_sid"] and token["administrator"] is False
        attempt = output / ("application-" + token_hex(4))
        attempt.mkdir(mode=0o700)
        write_json(attempt / "baseline.json", {"measurement": measurement, "writer_token": token})
        result = run_application(settings, reference, writer, journal, attempt)
        write_json(output / "successful-run.json", {"artifact": str(attempt.relative_to(output) / "runs.json")})
        print(json.dumps({action: row["elapsed_seconds"] for action, row in result.items()}))
    else:
        result = management(settings, reference, SCRIPT, journal | {"mode": "cleanup"})
        assert all(result.values()), result
        result["restart"] = restart(settings, reference, journal)
        result["confirmed"] = management(settings, reference, SCRIPT, journal | {"mode": "cleanup"})
        assert all(result["confirmed"].values()), result
        write_json(output / "cleanup.json", result)
        (secret_directory / journal["credential_ref"]).unlink(missing_ok=True)
        print(json.dumps({"cleanup_confirmed": True}))


if __name__ == "__main__":
    main()
