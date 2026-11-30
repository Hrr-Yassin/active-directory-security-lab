# Native validation runbook

The Windows lab is a validation environment. Host networking, endpoints and credential references are deployment inputs. The existing historical [lab assessment](../assessment.md) documents its original validation scope.

## Capture before change

1. Verify both VMs remain on the isolated lab bridge, Fedora SELinux is Enforcing, and the existing snapshots are available.
2. Capture discovery and independent native inventory into the private runtime evidence directory. Capture the proposed OU's absence and the parent security descriptor. Back up the AD system state according to the operator's recovery policy before changing an existing directory object. This pilot only creates an isolated, previously absent subtree. Its recovery procedure deletes verified pilot objects and their delegation, which never existed in the baseline.
3. Verify LDAPS server certificate and directory naming context. Confirm the validation scope has no collision and report any shortfall before requesting scope approval.
4. Request explicit approval for the exact validation root, temporary scoped identity, and disposable objects. Preserve evidence and record the created object GUIDs immediately.

## Scoped deployment and cleanup

Use a new protected root OU named `ADIE Validation` with separate `Managed` and `Operators` child OUs. Scope native writes to descendants of the `Managed` OU by distinguished name and GUID. Give the disposable operator only object creation/deletion for the supported classes and write access to description, member, and account-control attributes within `Managed`. Keep directory discovery and approval identities separate from the LDAP write identity.

Inspect the digest-bound plan and capture the reviewed prerequisites. Apply, verify through independent native queries, and rehearse reversal. Verify the write identity cannot modify a target outside the OU. For cleanup, verify object GUIDs and stop on any unexpected object, attribute or dependency. Disable the disposable operator, remove the delegated ACEs with the subtree, and verify that baseline objects and services still match. A VM revert would discard intervening changes such as SOC agent state and must be handled under the lab's separate recovery process.

## Endpoint

Use `adie/windows/endpoint.ps1` on the local Windows 11 console and import the private JSON capture. Keep manual observations and direct remote captures distinguishable. Windows 11 Home has no supported AD domain join. Check the current edition and membership natively before considering domain policies or Windows LAPS applicability.

## Greenfield

Fixture rehearsals can validate cyclic dependencies, policy visibility and directory topology without a new Windows VM. Forest creation, promotion, DNS cutover and real multisite replication require separate native infrastructure and acceptance.

For the November 2026 Windows 11 capture, the workstation executed the [USB evidence wrapper](../../tools/win11_media.ps1) from a temporary read-only image. The wrapper wrote the probe JSON to one disposable volume. The volume was detached and the original optical media restored. The imported probe showed a workgroup configuration and confirmed that the existing Wazuh and Sysmon services were running.

## Visible browser acceptance

Use the repository's Python development dependencies and an installed Playwright Chromium on the workstation's graphical display. Supply the private actor file for the separate operator and reviewer, the approved profile, and a private evidence destination. The automation exercises real deployment. Check the authorized scope before running it in a clean workspace.

```bash
python -m tools.browser_acceptance --organization enterprise --project directory \
  --profile approved-pilot --actors /private/acceptance/actors.json \
  --evidence /private/acceptance/browser
```

Select the separately authorized pilot profile for a deployment campaign. For an existing successful run, add `--capture-completed /private/acceptance/browser/acceptance.json` and give `--evidence` a fresh destination. This mode checks recorded native results without invoking a new apply or rollback. Use `--chromium` to point to an approved existing Chromium executable if it differs from Playwright's managed installation.
