"""Owner-approved laboratory bootstrap and cleanup. The product server does not invoke this tool."""
import argparse
import json
import os
import secrets
from pathlib import Path

from ldap3 import BASE, MODIFY_REPLACE
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan

from adie.ldap_directory import open_ldap
from adie.settings import load_settings


def scope_transaction(settings, profile, options):
    config = profile.endpoint
    # The existing lab VM exposes PSRP only on its isolated network.
    if config.tls or not config.isolated_lab_network:
        raise SystemExit("This helper is limited to the explicitly configured laboratory profile.")
    with WSMan(config.host, port=config.port, username=config.username, password=settings.secret(config.credential_ref),
               ssl=False, auth=config.auth, encryption="always", no_proxy=True,
               operation_timeout=20, read_timeout=35) as connection:
        with RunspacePool(connection) as pool:
            command = PowerShell(pool)
            command.add_script(Path(__file__).with_suffix(".ps1").read_text()).add_parameter("OptionsJson", json.dumps(options))
            result = command.invoke()
            if command.had_errors or command.streams.error:
                # Error detail is kept private, and this script sends no passwords to PowerShell.
                local = settings.root / "evidence" / "pilot-scope-error.txt"
                local.write_text("\n".join(str(error) for error in command.streams.error))
                raise RuntimeError("Pilot scope transaction failed")
            return json.loads(str(result[0]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("create", "cleanup"))
    parser.add_argument("--organization", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--profile", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    settings = load_settings()
    profile = settings.profile_map(args.organization, args.project)[args.profile]
    endpoint = profile.execution
    if not endpoint or not profile.scope_dn.startswith("OU=Managed,OU=ADIE Validation,"):
        raise SystemExit("Expected an explicitly configured pilot execution endpoint and scope.")
    scope_record = settings.root / "evidence" / "pilot-scope.json"
    credential = settings.root / "secrets" / endpoint.credential_ref
    options = {"action": args.action, "domain": profile.expected_domain, "operator": endpoint.username.split("@")[0]}
    if args.action == "cleanup":
        result = scope_transaction(settings, profile, options | {"expected": json.loads(scope_record.read_text())})
        if result["removed"]:
            credential.unlink(missing_ok=True)
        print(json.dumps(result))
        return

    if scope_record.exists() or credential.exists():
        raise SystemExit("Existing local pilot state must be reviewed first.")
    # Bind on the exact verified LDAPS endpoint and confirm permissions before any guest mutation.
    admin = profile.endpoint.username
    with open_ldap(endpoint, settings, username=admin, password=settings.secret(profile.endpoint.credential_ref)) as conn:
        if not conn.search("", "(objectClass=*)", BASE, attributes=["defaultNamingContext"]):
            raise RuntimeError("Cannot verify the existing server naming context")
        naming_context = conn.response[0]["attributes"]["defaultNamingContext"][0]
        if not profile.scope_dn.casefold().endswith("," + naming_context.casefold()):
            raise RuntimeError("LDAPS naming context differs from the approved scope")
        created = scope_transaction(settings, profile, options)
        scope_record.write_text(json.dumps(created))
        try:
            password = "Aa4!" + secrets.token_urlsafe(30)
            dn = created["operator_dn"]
            value = f'"{password}"'.encode("utf-16-le")
            if not conn.modify(dn, {"unicodePwd": [(MODIFY_REPLACE, [value])]}):
                raise RuntimeError(f"Initial operator password enrollment refused ({conn.result.get('result')})")
            if not conn.modify(dn, {"userAccountControl": [(MODIFY_REPLACE, ["512"])]}):
                raise RuntimeError(f"Pilot operator enablement refused ({conn.result.get('result')})")
            with credential.open("x") as secret:
                secret.write(password + "\n")
            with open_ldap(endpoint, settings) as scoped:
                if not scoped.search(created["managed_dn"], "(objectClass=*)", BASE,
                                     attributes=["allowedChildClassesEffective"]):
                    raise RuntimeError("Cannot measure scoped LDAP capabilities")
                kinds = scoped.response[0]["attributes"]["allowedChildClassesEffective"]
                if not all(kind in kinds for kind in ("organizationalUnit", "group", "user")):
                    raise RuntimeError("Operator lacks an expected scoped class permission")
                scoped.search(naming_context, "(objectClass=*)", BASE, attributes=["allowedChildClassesEffective"])
                outside = scoped.response[0]["attributes"].get("allowedChildClassesEffective", [])
                if any(kind in outside for kind in ("organizationalUnit", "group", "user")):
                    raise RuntimeError("Operator has an unexpected permission at the domain root")
        except BaseException:
            scope_transaction(settings, profile, options | {"action": "cleanup", "expected": created})
            credential.unlink(missing_ok=True)
            raise
    print("Scoped pilot created and delegated. Root-level creation rights are absent.")


if __name__ == "__main__":
    main()
