"""Independent LDAP and SMB measurements for the disposable native acceptance pilot."""

from collections import Counter
from pathlib import Path
import secrets
import subprocess
from tempfile import NamedTemporaryFile

from ldap3 import BASE, MODIFY_REPLACE

from adie.access import calculate
from adie.discovery import discover
from adie.documents import Review, build_items, extract, parse_document, review_requirement
from adie.ldap_directory import open_ldap
from adie.models import DesiredState, Snapshot
from adie.planning import compare_snapshots, compile_plan, simulate
from adie.settings import LdapEndpoint


def ldaps_endpoint(settings, profile):
    candidates = list(settings.root.rglob("*.pem"))
    snapshot = Snapshot.model_validate_json((settings.root / "v3-windows-inventory.json").read_bytes())
    controllers = [item.name for item in snapshot.entities if item.kind == "controller"
                   and item.name.casefold().endswith("." + profile.expected_domain.casefold())]
    if len(candidates) != 1 or len(controllers) != 1:
        raise RuntimeError("A unique observed controller and existing CA reference are required")
    endpoint = LdapEndpoint(host=controllers[0], address=profile.endpoint.host, username=profile.endpoint.username,
                            credential_ref=profile.endpoint.credential_ref, ca_file=candidates[0])
    with open_ldap(endpoint, settings) as connection:
        if not connection.search("", "(objectClass=*)", BASE, attributes=["defaultNamingContext", "supportedControl"]):
            raise RuntimeError("The approved LDAPS naming context could not be measured")
        values = connection.entries[0].entry_attributes_as_dict
        if values.get("defaultNamingContext") != [snapshot.base_dn]:
            raise RuntimeError("LDAPS is not serving the observed naming context")
    return endpoint, "1.3.6.1.1.12" in values.get("supportedControl", [])


def new_password() -> str:
    return "Aa4!" + secrets.token_urlsafe(27)


def enroll_test_users(settings, endpoint, registered):
    by_role = {item["role"]: item for item in registered["tests"] if "account" in item}
    credentials = {}
    with open_ldap(endpoint, settings) as connection:
        for role, item in by_role.items():
            credential = new_password()
            encoded = f'"{credential}"'.encode("utf-16-le")
            if not connection.modify(item["dn"], {"unicodePwd": [(MODIFY_REPLACE, [encoded])]}):
                raise RuntimeError(f"LDAP_PASSWORD_{connection.result.get('result')}")
            if role in {"member", "outside"}:
                if not connection.modify(item["dn"], {"userAccountControl": [(MODIFY_REPLACE, ["512"])]}):
                    raise RuntimeError(f"LDAP_ENABLE_{connection.result.get('result')}")
            credentials[role] = credential
    return by_role, credentials


def measure_reset(settings, endpoint, profile, subjects, credentials, role):
    principal = subjects["member"]["account"] + "@" + profile.expected_domain
    with open_ldap(endpoint, settings, username=principal, password=credentials["member"]) as connection:
        updated_password = new_password()
        value = f'"{updated_password}"'.encode("utf-16-le")
        if connection.modify(subjects[role]["dn"], {"unicodePwd": [(MODIFY_REPLACE, [value])]}):
            credentials[role] = updated_password
            return "ALLOWED"
        return "DENIED" if connection.result["result"] == 50 else "UNKNOWN"


def measure_share(endpoint, netbios, registered, subjects, credentials):
    results = {}
    for role in ("member", "outside"):
        with NamedTemporaryFile(mode="w", prefix="adie-smb-", encoding="utf-8") as file:
            file.write(f"username = {subjects[role]['account']}\npassword = {credentials[role]}\ndomain = {netbios}\n")
            file.flush()
            try:
                result = subprocess.run([
                    "smbclient", f"//{endpoint.address}/{registered['share']}", "-A", file.name,
                    "-m", "SMB3", "--client-protection=encrypt", "-c", "ls",
                ], stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=15)
                output = result.stdout + result.stderr
                results[role] = "DENIED" if b"NT_STATUS_ACCESS_DENIED" in output else "ALLOWED" if (
                    result.returncode == 0 and b"NT_STATUS_" not in output
                ) else "UNKNOWN"
            except (subprocess.TimeoutExpired, OSError):
                results[role] = "UNKNOWN"
    return results


def snapshot_for_behavior(settings, profile, record, enrollment) -> Snapshot:
    scoped = profile.model_copy(update={
        "scope_dn": record["scope_dn"], "collection_base": None,
        "sections": ["domain", "scope", "ou", "user", "group", "computer", "membership", "resource", "delegation", "gpo",
                     *(f"native.{control.id}" for control, _ in enrollment)],
        "windows_controls": [control for control, _ in enrollment], "resource_shares": [record["share"]],
        "delegation_bases": [record["staff_dn"]],
    })
    result = discover(settings, scoped)
    if result.domain != profile.expected_domain:
        fact = result.sections.get("connection")
        raise RuntimeError(f"DISCOVERY_{fact.evidence.note if fact else 'UNAVAILABLE'}")
    return result


def assessment(snapshot, registered, subjects):
    resource = next(item.id for item in snapshot.entities if item.kind == "resource" and item.name == registered["share"])
    candidates = {}
    for role in ("member", "outside"):
        user = next(item.id for item in snapshot.entities if item.id.casefold() == subjects[role]["guid"].casefold())
        candidates[role] = calculate(snapshot, user, resource, "list")["status"]
    return candidates


def preview(snapshot, scope, enrollment, subjects, resource_name):
    lines = [f"REQ P{index} | Fictional Directory Owner | WINDOWS {control.id} {str(value).lower()}"
             for index, (control, value) in enumerate(enrollment, 1)]
    source = parse_document("windows-pilot-controls.txt", "\n".join(lines).encode())
    items = build_items([review_requirement(requirement, Review(
        decision="approve", scope="disposable-pilot", note="Reviewed enrolled target and expectation.",
    ), "fixture-reviewer") for requirement in extract(source)])
    desired = DesiredState(name="Disposable Windows pilot", profile=snapshot.profile, approved_by="fixture-reviewer",
                           requirements=items)
    plan = compile_plan(snapshot, desired, scope, "fixture-operator", windows_controls=[item for item, _ in enrollment])
    result = simulate(snapshot, plan)
    resource_id = next((item.id for item in snapshot.entities if item.kind == "resource" and item.name == resource_name), "")
    projected = {}
    for role, subject in subjects.items():
        if role in {"member", "outside"}:
            projected[role] = next((item["after"] for item in result.access_projections
                                    if item["principal_id"].casefold() == subject["guid"].casefold()
                                    and item["resource_id"] == resource_id), "UNKNOWN")
    return {"planned": len(plan.operations), "blockers": len(plan.blockers), "predicted": projected,
            "projected_objects": len(result.affected_ids)}


def summarize(before_snapshot, after_snapshot):
    delta = compare_snapshots(before_snapshot, after_snapshot)
    return dict(Counter(item["change"] for item in delta if item["change"] != "VISIBILITY_CHANGED"))
