"""Validate an enrolled LDAP-only reader through ADIE's authenticated discovery worker."""
import argparse
import json
import os
from pathlib import Path
from secrets import token_urlsafe
import time

from fastapi.testclient import TestClient
from ldap3.protocol.formatters.formatters import format_sid

from adie.api import create_app
from adie.ldap_directory import open_ldap
from adie.membership_verification import read_entry
from adie.models import Snapshot
from adie.settings import load_settings
from adie.storage import Binding
from tools.windows_v3_readiness import independently_measure

ADMIN_RIDS = {"498", "512", "518", "519", "520", "526", "527"}
BUILTIN_OPERATORS = {"S-1-5-32-" + rid for rid in ("544", "548", "549", "550", "551")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--organization", default="lab")
    parser.add_argument("--project", default="identity")
    parser.add_argument("--profile", default="lab-ldap-only")
    parser.add_argument("--reference-profile", default="identity-lab")
    parser.add_argument("--test-group", default="GG-Lab-Finance")
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    settings = load_settings()
    binding = Binding(args.organization, args.project)
    profiles = settings.profile_map(*binding)
    profile = profiles[args.profile]
    reference = profiles[args.reference_profile]
    assert profile.ldap_discovery and not profile.endpoint and reference.endpoint
    test_profile = profile.model_copy(update={"interval_seconds": 0})
    project = next(p for p in settings.projects if (p.organization, p.project) == binding)
    cfg = settings.model_copy(update={
        "root": args.output / "workspace", "secret_directory": settings.secret_directory or settings.root / "secrets",
        "projects": [project.model_copy(update={"profiles": [test_profile], "model_provider": None})],
        "oidc": [], "frontend": None, "secure_cookies": False, "origin": "http://127.0.0.1:5173",
    })
    app = create_app(cfg)
    password = token_urlsafe(24)
    app.state.store.set_user(binding, "ldap-acceptance", password, "analyst")
    prefix = f"/api/v1/projects/{args.project}"
    started = time.monotonic()
    with TestClient(app, base_url=cfg.origin, headers={"Origin": cfg.origin}) as client:
        login = client.post("/api/v1/auth/login", json={
            "organization": args.organization, "username": "ldap-acceptance", "password": password,
        })
        assert login.status_code == 200
        profiles_response = client.get(f"{prefix}/profiles")
        descriptor, = profiles_response.json()
        assert descriptor["discovery_transport"] == "LDAPS" and not descriptor["execution"]
        response = client.post(f"{prefix}/profiles/{profile.id}/discover")
        assert response.status_code == 202
        task = response.json()
        while task["status"] in {"QUEUED", "RUNNING"}:
            if time.monotonic() - started > 120:
                raise TimeoutError("LDAP-only worker exceeded 120 seconds")
            time.sleep(.2)
            task = client.get(f"{prefix}/tasks/{task['id']}").json()
        if task["status"] not in {"COMPLETED", "PARTIAL"}:
            raise RuntimeError(f"LDAP task ended with {task['status']}: {task['detail']}")
        capture = client.get(f"{prefix}/snapshots/{task['result_id']}")
        snapshot = Snapshot.model_validate(capture.json())
        catalog = client.get(f"{prefix}/snapshots/{snapshot.id}/evidence").json()
    elapsed = round(time.monotonic() - started, 3)
    assert snapshot.native_transport == "ldaps"
    assert catalog["unresolved_relationships"] == 0
    (args.output / "snapshot.json").write_text(snapshot.model_dump_json(indent=2))

    measured = independently_measure(settings, reference)["facts"]
    observed = {kind: snapshot.sections[kind].values["count"] for kind in ("ou", "user", "computer", "group")}
    observed.update(domain=snapshot.domain, forest=snapshot.sections["forest"].values["name"],
                    quota=snapshot.sections["authentication"].values["machine_account_quota"],
                    password_minimum=snapshot.sections["authentication"].values["minimum_length"])
    checks = {key: measured[key] == value for key, value in observed.items()}
    assert all(checks.values()), checks

    reader_account = profile.ldap_discovery.username.split("@", 1)[0].rsplit("\\", 1)[-1].casefold()
    account = next(entity for entity in snapshot.entities if entity.kind == "user"
                   and str(entity.attributes.get("account", "")).casefold() == reader_account)
    group = next(entity for entity in snapshot.entities if entity.kind == "group" and entity.name == args.test_group)
    with open_ldap(profile.ldap_discovery, settings, read_only=True) as connection:
        user = read_entry(connection, account.dn, ["tokenGroups", "memberOf", "primaryGroupID"])
        group_permissions = read_entry(connection, group.dn, ["allowedAttributesEffective", "sDRightsEffective"])
    token_groups = {format_sid(raw).upper() for raw in user["tokenGroups"]}
    primary_group = int(user["primaryGroupID"][0])
    privileged = (token_groups & BUILTIN_OPERATORS) | {
        sid for sid in token_groups if sid.startswith("S-1-5-21-") and sid.rsplit("-", 1)[1] in ADMIN_RIDS
    }
    domain_users = account.sid.rpartition("-")[0] + "-513"
    ordinary_groups = {domain_users, "S-1-5-32-545"}
    assert not privileged and not user.get("memberOf") and primary_group == 513
    assert domain_users in token_groups and token_groups <= ordinary_groups
    member_effective = any(attr.lower() == b"member" for attr in group_permissions.get("allowedAttributesEffective", []))
    rights = group_permissions.get("sDRightsEffective")
    dacl_effective = bool(int(rights[0]) & 4) if rights else None
    assert not member_effective and dacl_effective is False
    result = {
        "worker_status": task["status"], "worker_seconds": elapsed, "transport": snapshot.native_transport,
        "objects": len(snapshot.entities), "relationships": len(snapshot.relationships),
        "independent_inventory": checks, "reader_privileged_groups": len(privileged),
        "reader_explicit_groups": len(user.get("memberOf", [])), "reader_token_group_count": len(token_groups),
        "reader_primary_group_rid": primary_group, "pilot_group_member_attribute_writable": member_effective,
        "pilot_group_dacl_writable": dacl_effective,
        "membership_coverage": snapshot.sections["membership"].values,
    }
    result["membership_coverage"] = {k: len(v) if isinstance(v, list) else v
                                      for k, v in result["membership_coverage"].items()}
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
