"""Test SMB listing decisions against the disposable Finance subject on the recovered lab."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import NamedTemporaryFile
from time import monotonic
from uuid import UUID

from adie.access import calculate
from adie.discovery import discover
from adie.ldap_directory import open_ldap
from adie.membership_verification import read_entry
from adie.settings import load_settings
from adie.twin import MembershipRemoval, simulate_removal
from tools.windows_v3_readiness import management

DOMAIN = "corp.example.test"
ADDRESS = "192.168.221.10"
SUBJECT = "adie-smb-pilot"
SUBJECT_DN = "CN=adie-smb-pilot,OU=Finance,OU=People,OU=IdentityLab,DC=corp,DC=example,DC=test"
GROUP_DN = "CN=GG-Lab-Finance,OU=Groups,OU=IdentityLab,DC=corp,DC=example,DC=test"
SHARES = {"Finance": r"C:\IdentityLabShares\Finance", "Operations": r"C:\IdentityLabShares\Operations"}

TOGGLE_MEMBERSHIP = r"""
param([string]$OptionsJson)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$options = ConvertFrom-Json -InputObject $OptionsJson
$dc = $env:COMPUTERNAME
if ((Get-ADDomain -Server $dc).DNSRoot -ne 'corp.example.test') { throw 'Unexpected lab domain' }
$subject = Get-ADUser -Identity ([guid]$options.subject_id) -Server $dc -Properties Description
if ($subject.DistinguishedName -ne 'CN=adie-smb-pilot,OU=Finance,OU=People,OU=IdentityLab,DC=corp,DC=example,DC=test' -or
    $subject.Description -ne 'ADIE isolated SMB authorization fixture') { throw 'Wrong synthetic subject' }
$group = Get-ADGroup -Identity ([guid]$options.group_id) -Server $dc -Properties member
if ($group.DistinguishedName -ne 'CN=GG-Lab-Finance,OU=Groups,OU=IdentityLab,DC=corp,DC=example,DC=test') {
    throw 'Wrong pilot group'
}
$current = $subject.DistinguishedName -in @($group.member)
if ($options.present -and -not $current) {
    Add-ADGroupMember -Identity $group -Members $subject -Server $dc
} elseif (-not $options.present -and $current) {
    Remove-ADGroupMember -Identity $group -Members $subject -Server $dc -Confirm:$false
}
@{ present = $subject.DistinguishedName -in @((Get-ADGroup -Identity $group -Server $dc -Properties member).member) } |
    ConvertTo-Json -Compress
"""


def listing_status(returncode, output):
    lowered = output.lower()
    if b"session setup failed" in lowered or b"nt_status_logon_failure" in lowered:
        return "AUTHENTICATION_FAILED"
    if b"nt_status_access_denied" in lowered:
        return "DENIED"
    if returncode == 0 and b"nt_status_" not in lowered:
        return "ALLOWED"
    return "UNKNOWN"


def measure_share(netbios, share, password):
    if share not in SHARES or any(char in password + netbios for char in "\r\n"):
        raise ValueError("Unsupported SMB acceptance input")
    with NamedTemporaryFile(mode="w", prefix="adie-native-smb-", encoding="utf-8") as auth:
        auth.write(f"username = {SUBJECT}\npassword = {password}\ndomain = {netbios}\n")
        auth.flush()
        try:
            result = subprocess.run([
                "smbclient", f"//{ADDRESS}/{share}", "-A", auth.name, "-m", "SMB3",
                "--client-protection=encrypt", "--use-kerberos=off", "-c", "ls",
            ], stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=15)
        except (subprocess.TimeoutExpired, OSError):
            return "UNKNOWN"
    return listing_status(result.returncode, result.stdout + result.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--enrollment", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    settings = load_settings()
    profiles = settings.profile_map("lab", "identity")
    profile = profiles["identity-lab"]
    independent = profiles["lab-ldap-only"].ldap_discovery
    if profile.expected_domain != DOMAIN or profile.endpoint.host != ADDRESS or independent.address != ADDRESS:
        raise ValueError("Expected the isolated ADIE controller and enrolled read-only LDAP endpoint")
    subject_id = str(UUID(json.loads(args.enrollment.read_text())["guid"]))
    password = settings.secret("lab-smb-pilot")
    profile = profile.model_copy(update={
        "sections": ["domain", "user", "computer", "group", "membership", "resource"],
        "resource_shares": list(SHARES),
    })
    started = monotonic()

    def capture(label):
        snapshot = discover(settings, profile)
        if snapshot.domain != DOMAIN:
            raise RuntimeError(f"Native discovery did not complete for {label}")
        (args.output / f"{label}-snapshot.json").write_text(snapshot.model_dump_json(indent=2))
        return snapshot

    def resource_ids(snapshot):
        return {item.name: item.id for item in snapshot.entities
                if item.kind == "resource" and SHARES.get(item.name) == item.attributes.get("path")}

    def evaluate(snapshot):
        resources = resource_ids(snapshot)
        if set(resources) != set(SHARES):
            raise RuntimeError("Expected only the two approved fixture shares and paths")
        netbios = snapshot.sections["domain"].values["netbios"]
        return {share: {
            "candidate": calculate(snapshot, subject_id, resource, "list")["status"],
            "observed": measure_share(netbios, share, password),
        } for share, resource in resources.items()}

    def group_members():
        with open_ldap(independent, settings, read_only=True) as connection:
            entry = read_entry(connection, GROUP_DN, ["objectGUID", "member"])
        if not entry.get("objectGUID") or str(UUID(bytes_le=entry["objectGUID"][0])) != group.id:
            raise RuntimeError("Independent LDAP returned a different pilot group")
        if not entry.get("member") or any(name.casefold().startswith("member;") for name in entry):
            raise RuntimeError("Independent LDAP could not establish the complete pilot membership")
        return {value.decode().casefold() for value in entry["member"]}

    def toggle(present):
        try:
            result = management(settings, profile, TOGGLE_MEMBERSHIP,
                                {"present": present, "subject_id": subject_id, "group_id": group.id})
        except Exception:
            raise RuntimeError("Pilot membership call failed") from None
        if result["present"] is not present:
            raise RuntimeError("Native membership read-back did not match the request")

    initial = capture("initial")
    group = next(item for item in initial.entities if item.kind == "group" and item.dn.casefold() == GROUP_DN.casefold())
    subject = next(item for item in initial.entities if item.kind == "user" and item.id == subject_id)
    if subject.dn.casefold() != SUBJECT_DN.casefold():
        raise RuntimeError("Capture contains a different synthetic subject")
    initial_members = group_members()
    subject_dn = SUBJECT_DN.casefold()
    if subject_dn in initial_members:
        raise RuntimeError("Synthetic subject must start outside the Finance group")
    results = {"initial": evaluate(initial)}
    if any(row != {"candidate": "CALCULATED_DENY", "observed": "DENIED"} for row in results["initial"].values()):
        raise RuntimeError(f"Initial deny check failed: {results['initial']}")
    print("Initial protected listings denied", flush=True)

    try:
        toggle(True)
        if group_members() != initial_members | {subject_dn}:
            raise RuntimeError("Independent LDAP did not match the single intended membership change")
        granted = capture("granted")
        results["granted"] = evaluate(granted)
        projected = simulate_removal(granted, MembershipRemoval(member_id=subject_id, group_id=group.id), None, None)
        shares_by_id = {value: key for key, value in resource_ids(granted).items()}
        results["projection"] = {shares_by_id[row["resource_id"]]: row["after"] for row in projected["access"]}
        results["simulated_rollback_verified"] = projected["rollback_verified"]
        print("Granted and projected access recorded", flush=True)
    finally:
        toggle(False)
        if group_members() != initial_members:
            raise RuntimeError("Independent LDAP could not verify restoration of the original group membership")
        results["original_membership_restored"] = True

    restored = capture("restored")
    results["restored"] = evaluate(restored)
    results["elapsed_seconds"] = round(monotonic() - started, 3)
    results["authentication_protection"] = "Encrypted SMB3 with a fresh session per listing"
    (args.output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results))
    for stage, allowed_shares in (("initial", set()), ("granted", {"Finance"}), ("restored", set())):
        for share, row in results[stage].items():
            expected_candidate, expected_actual = ("CALCULATED_ALLOW", "ALLOWED") if share in allowed_shares else (
                "CALCULATED_DENY", "DENIED",
            )
            assert row == {"candidate": expected_candidate, "observed": expected_actual}, (stage, share, row)
    assert results["simulated_rollback_verified"]
    assert results["projection"] == {share: row["candidate"] for share, row in results["restored"].items()}


if __name__ == "__main__":
    main()
