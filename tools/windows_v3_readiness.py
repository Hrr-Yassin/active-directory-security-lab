"""Read and sanitize the existing Windows evidence and native prerequisites."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
from time import monotonic

from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan

from adie.discovery import discover, invoke
from adie.settings import load_settings

PROBE = r"""
param([string]$OptionsJson)
$ErrorActionPreference = 'Stop'
$options = ConvertFrom-Json $OptionsJson
Import-Module ActiveDirectory
$domain = Get-ADDomain
if ($domain.DNSRoot -ne $options.domain) { throw 'Wrong approved domain.' }
$syntax = @(
    foreach ($script in $options.scripts) {
        $tokens = $null; $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseInput($script.text, [ref]$tokens, [ref]$errors)
        @{ name = $script.name; errors = @($errors | ForEach-Object Message) }
    }
)
$modules = @('ActiveDirectory','GroupPolicy','SmbShare','LAPS' | Where-Object { Get-Module -ListAvailable -Name $_ })
$registry = $null
if ('GroupPolicy' -in $modules) {
    Import-Module GroupPolicy
    try {
        $null = Get-GPRegistryValue -Guid '31b2f340-016d-11d2-945f-00c04fb984f9' -Key 'HKLM\Software\Policies\ADIE\Pilot'
        $registry = @{ value_found = $true }
    } catch {
        $registry = @{ value_found = $false; error_id = $_.FullyQualifiedErrorId; type = $_.Exception.GetType().FullName
            code = $_.Exception.HResult; inner_code = $_.Exception.InnerException.HResult }
    }
}
$platform = Get-CimInstance Win32_OperatingSystem
$rootDse = Get-ADRootDSE
@{ operating_system = $platform.Caption; build = $platform.BuildNumber; modules = $modules; syntax = $syntax
    ldap_assertion_advertised = '1.3.6.1.1.12' -in @($rootDse.supportedControl)
    registry_absence_probe = $registry; normal_shares = @(Get-SmbShare | Where-Object { -not $_.Special }).Count
    version = $PSVersionTable.PSVersion.ToString(); dc_domain_joined = [bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain
} | ConvertTo-Json -Depth 8 -Compress
"""


def management(settings, profile, script, options):
    endpoint = profile.endpoint
    with WSMan(endpoint.host, port=endpoint.port, username=endpoint.username, password=settings.secret(endpoint.credential_ref),
               ssl=endpoint.tls, auth=endpoint.auth, encryption="always" if not endpoint.tls else "auto", no_proxy=True,
               cert_validation=str(endpoint.ca_file) if endpoint.ca_file else True, connection_timeout=endpoint.timeout,
               operation_timeout=endpoint.timeout, read_timeout=endpoint.timeout + 10) as connector:
        with RunspacePool(connector, configuration_name=endpoint.configuration_name) as pool:
            command = PowerShell(pool).add_script(script).add_parameter("OptionsJson", json.dumps(options))
            result = command.invoke()
            if command.had_errors or command.streams.error:
                details = " | ".join(str(item) for item in command.streams.error)
                raise RuntimeError("Reviewed Windows script did not return evidence") from ValueError(details)
            return json.loads(str(result[0]))


def readiness(settings, profile, paths):
    options = {"domain": profile.expected_domain, "scripts": [
        {"name": path.name, "text": path.read_text(encoding="utf-8")} for path in paths
    ]}
    return management(settings, profile, PROBE, options)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--script", type=Path, action="append", default=[])
    args = parser.parse_args()
    os.umask(0o077)
    settings = load_settings()
    profiles = [profile for project in settings.projects for profile in project.profiles]
    if not profiles:
        raise SystemExit("No Windows discovery profiles")
    profile = max(profiles, key=lambda item: len(item.sections))
    record = readiness(settings, profile, args.script)
    print(json.dumps(record), flush=True)
    if args.inventory:
        started = monotonic()
        snapshot = discover(settings, profile.model_copy(update={"sections": []}))
        with args.inventory.open("x") as artifact:
            artifact.write(snapshot.model_dump_json())
        record["discovery"] = {
            "objects": len(snapshot.entities), "relationships": len(snapshot.relationships),
            "sections": dict(Counter(item.evidence.visibility.value for item in snapshot.sections.values())),
            "latency_seconds": round(monotonic() - started, 3),
        }
        print(json.dumps(record["discovery"]), flush=True)
        independent = invoke(settings, profile.endpoint, "measure", {
            "expected_domain": profile.expected_domain, "targets": [], "inventory": True,
        })
        evidence_path = args.inventory.with_suffix(".independent.json")
        with evidence_path.open("x") as artifact:
            artifact.write(json.dumps(independent))
        record["independent_inventory_captured"] = True
    with args.output.open("x") as artifact:
        artifact.write(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
