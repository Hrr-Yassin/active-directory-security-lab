# ADIE recovery and validation

The December 13, 2026 campaign restored access to the existing Windows Server 2022 AD DS laboratory. It qualified the new source against one live domain, a bounded local workload and two fictional OpenRouter evaluation runs.

## Fedora and libvirt recovery

| Check | Observation |
| --- | --- |
| System inventory | Six persistent domains. `idlab-dc01` was registered and shut off. `win11` was already running. |
| Session inventory | No domains. The GNOME Boxes storage pool was registered. |
| Virtual Machine Manager | The configured and auto-connected URI was `qemu:///system`. The manager log recorded the existing guest's lifecycle events and showed the `idlab-dc01` details window and SPICE display at 1280×800 after startup. The registered name and powered-off state explain the recovery path. The pre-recovery window layout was unavailable. |
| Hypervisor services | The modular `virtqemud` and `virtnetworkd` units and sockets were active. The desktop user had the libvirt group and system access outside the sandbox. |
| Storage and snapshot | The active server path was `idlab-dc01-soc.qcow2`, backed by `idlab-dc01.qcow2`. The guest also had a read-only scripts ISO and a separate evidence disk. The existing `soc-before-agent` snapshot was listed. |
| Network and guest | The existing `ad-identity-lab` network used `virbr-idlab` with no forwarding element. The running controller replied to ping and accepted TCP on DNS, LDAP, LDAPS and the configured WinRM port. Windows identified itself as Server 2022 Standard Evaluation, build 20348. Its licensing probe returned status 1 and 233,624 evaluation minutes remaining. |

Recovery consisted of starting the registered guest and opening its manager console. The domain definition, disk chain, network and snapshot were preserved. The [Fedora recovery and installation runbook](../deployment.md) documents both the recovery commands and the separate clean-install path.

## Repository baseline and changes

The baseline was Git revision `adc3491`. A clean archive passed 62 Python tests. The integrated source passed 68 Python tests. The Vite production build succeeded before and after the changes. The repository already included a FastAPI control plane, React console, versioned SQLite storage, PSRP discovery, an LDAPS execution connector, document interpretation, OIDC and project RBAC. It contained a configuration compiler, drift and compliance checks, a plan simulator, a durable single-worker execution queue, workspace recovery and historical Windows acceptance results.

| Area | Before | After |
| --- | --- | --- |
| P0 | Evidence objects embedded in sections and entities | A versioned evidence index with source, time, capture-time coverage, categorical confidence and relationship traceability. Existing snapshots remain readable. |
| P1 | Interactive identity graph, SMB candidates, policy and drift views | Approved membership prohibitions also detect nested paths, retain evidence and appear in the graph. Existing effective-access and policy checks remain available. |
| P2 | Optional V3 document model adapter and deterministic evidence assistant | A pinned OpenRouter integration validates the provider's structured fictional conclusions. Live questions remain deterministic and local. [AI evaluation](cloud-evaluation.md) |
| P3 | Plan-based impact simulation | A separate, persisted simulation removes a direct membership from an in-memory projection, recalculates affected SMB and policy findings and checks rollback against the source digest. |
| P4 | Profiles, project authorization, a single worker and SQLite WAL | A domain and forest catalog distinguishes configured profiles from native evidence. An indexed query recovers the latest successful snapshot after an arbitrary run of failures. Migration from the existing workspace was rehearsed on a verified restore before the active workspace upgrade. |

## Measured checks

- The first native discovery ran in 40.54 seconds. It returned 110 objects, 129 relationships and usable observations in 30 of 31 sections. Effective local LAPS measurement remained unavailable.
- The independent Windows reader matched 18 of 18 inventory facts after binding its verification to the configured controller through RootDSE. The initial independent attempt used the remoting identity's current domain and returned `ENDPOINT_IDENTITY_MISMATCH`.
- Visible Chromium exercised authentication, queued native discovery, the identity graph, a saved membership simulation, domain settings and one OpenRouter request. The two successful browser runs finished native discovery as PARTIAL in 82.83 and 80.35 seconds. All 129 original relationships resolved to evidence. The native group retained its single member, and the original snapshot digest matched after simulated rollback. In the final repeat ADIE projected one previously allowed SMB listing as denied and one previously denied listing as still denied. The browser recorded zero uncaught page errors. A workspace restore recovered all four end-to-end records, including the simulation and cloud result. The final local password-length decision matched the independent reading of 14 and linked its native authentication evidence.
- The workspace restore recovered 99 application records and eight document artifacts. It migrated the restored database from schema 2 to schema 5 and cleared 20 restored sessions. The active workspace migration preserved 99 records. The SQLite integrity check passed.
- Two concurrent readers and two writers performed 240 reads and 60 writes in 3.218 seconds using a copy of the native snapshot. All 60 records were present. Eight enqueue attempts for the same mutation produced one task. This measures single-host SQLite and queue behavior at the recorded load.

## Reproduce

Use the existing owner-approved discovery configuration and private runtime paths. On a clean install, create the project environment and build the console using the [operations runbook](operations.md). The browser campaign creates an isolated ADIE workspace with a temporary application account, starts one worker, and uses only native read operations against the configured directory.

~~~bash
.venv/bin/python -m pytest -q --junitxml=.adie/regression.xml
npm --prefix web run build
.venv/bin/python -m tools.intelligence_acceptance --headed --cloud \
  --organization lab --project identity --profile identity-lab \
  --group GG-Lab-Finance --output .adie/intelligence-acceptance
.venv/bin/python -m tools.sqlite_acceptance \
  --snapshot .adie/intelligence-acceptance/snapshot.json \
  --output .adie/sqlite-acceptance.json
~~~

Pass `--browser /path/to/chrome` if the project Playwright version does not have a matching installed browser. Omit `--cloud` to run the native workflow without contacting OpenRouter. The capture directory contains a native snapshot and browser evidence and should remain private.

Project-scoped API inspection uses `GET /api/v1/projects/{project}/snapshots/{snapshot_id}/evidence`, `GET /api/v1/projects/{project}/directory-domains`, and `GET` or `POST` on `/api/v1/projects/{project}/snapshots/{snapshot_id}/simulations`. The POST takes `member_id` and `group_id` for an existing direct relationship and requires plan permissions. Only a dedicated app record is written. ADIE never sends a corresponding write to Windows for this simulation.

## Qualification limits

- The native campaign covers a standalone, existing Server 2022 lab domain and the approved collection scope. A second forest, cross-domain effective permissions, native trust behavior, Server 2025, cloud infrastructure and other hypervisors require separate tests. A regression fixture covers representation of a reported but uncollected domain. The workstation reported 24 GiB free on the libvirt filesystem, below the installation disk minimum for an additional fully backed Windows Server guest. [Microsoft Windows Server hardware requirements](https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements)
- The lab still needs a domain-capable client for current joined-client Group Policy and encrypted LAPS checks. A directory snapshot and a virtual disk snapshot support different recovery operations. The campaign did not revert the DC or make a replacement forest.
- The original campaign exercised SMB and NTFS candidate analysis and simulation. The later isolated Finance pilot verified live listing authorization with a dedicated ordinary account and restored its original group membership. Other operations, resources and domains require separate qualification.
- The original Windows discovery account has an effective Administrators token in the standard PowerShell endpoint. The later LDAP-only pilot qualifies ordinary-account directory inventory separately. Least-privilege Windows host telemetry and independent Windows verification remain open.
- SQLite capacity and recovery were measured locally. Distributed workers, cross-site failures, high availability and production scale remain unqualified.

## Follow-up LDAPS corroboration and simulator correction

The discovery profile can enroll a separate certificate-validated LDAP endpoint for corroborating direct membership reads. Configure it under `[projects.profiles.ldap_verification]` with its approved certificate hostname, optional approved IPv4 address, credential reference and CA file. Use an identity with access to read the managed groups. The configuration rejects reuse of either execution identity. For this lab, the existing discovery identity served both read transports and still has an administrator token. The follow-up establishes protocol independence and leaves least-privilege identity qualification open.

ADIE checks the endpoint naming context against the snapshot and compares directory object GUIDs before comparing membership. It reads up to 100 groups per capture and records matched, divergent, inconclusive and omitted groups as separate counts. Missing attributes can indicate an empty group or restricted visibility. Ranged LDAP results cannot establish a complete set. Members outside the captured graph are reported as incomplete coverage. Corroboration is published as a separate evidence section and preserves the source observation.

The simulator now preserves primary-group links. Its removal operation changes explicit direct membership in the isolated projection. The browser filters primary-only links out of the removal selector, and the API rejects a primary-only removal request.

The LDAPS follow-up compared 55 eligible groups on the live controller. Twelve matched the full returned membership. Four had five LDAP membership references outside the captured graph, and 39 had an inconclusive LDAP attribute read. ADIE found zero discrepancies among represented members and omitted zero groups at the limit. The capture remained partial. The independent Windows inventory again matched all 18 checks. The comparison also exposed overlap between the older Get-ADGroupMember results and the separately projected primary-group edges. The corrected collector reads the native member attribute directly and uses primaryGroupID for primary relationships. In the fresh capture, 24 direct links and 27 primary links had zero pairs in common. Total graph relationships changed from 129 to 101 following the collection correction. Drift analysis treats a legacy direct edge paired with primary membership as ambiguous evidence.

Final acceptance on the corrected collector took 32.56 seconds for native browser discovery. The API rejected removal of a live primary-only membership, and the explicit membership simulation preserved both the snapshot and the live group. Both SMB access projections returned UNKNOWN because token membership coverage was partial. The fictional OpenRouter case passed in 4.049 seconds. The private acceptance workspace restored successfully, the browser recorded zero page errors, the production frontend built, and all 72 regression tests passed.

## Resource-scoped access under incomplete membership

The snapshot records the affected groups when an otherwise complete membership read has unresolved direct member references and every target group is known. ADIE propagates that uncertainty through observed parent groups. ACL evaluation uses the resulting possible trustees along with known trustees, so a gap unrelated to a resource can leave its candidate result determinate. Inconclusive group scope, missing target groups and incomplete primary-group evidence still yield UNKNOWN. Historical snapshots without this coverage detail retain the conservative fallback.

The browser acceptance separately reads the lab user's AD `tokenGroups` attribute over LDAPS and checks its in-inventory group SIDs against the graph's known and possible sets. This verifies the group inference used by the candidate calculation. Live SMB authorization also depends on the resource host, session token and applicable policies.

The bounded-access run matched all four group SIDs returned by AD for the test user. Three other groups remained possible in the graph model, and AD returned no token group outside the captured inventory for that user. The two SMB listing projections changed from UNKNOWN in the earlier workflow to determinate results. The Finance projection changed from candidate allow to candidate deny after simulated removal. The other projection stayed candidate deny. The live group and source snapshot remained unchanged, and the private workspace restored successfully. Discovery took 32.66 seconds, 18 independent inventory checks matched, and all 73 regression tests passed. [Private browser results](../../.adie/validation-dec13/scoped-access-e2e/results.json)

## Least-privilege LDAPS inventory

The isolated controller has a dedicated ordinary reader for the LDAP-only pilot. It was created in the existing lab Service Accounts OU with delegation disabled and a 30-day account expiration. The generated password stays in an owner-only file under `.adie/secrets`. Existing Windows profiles continue to provide host telemetry and the independent inventory reference.

Configure a second profile with a single LDAP discovery transport and a dedicated credential reference.

~~~toml
[[projects.profiles]]
id = "lab-ldap-only"
label = "Isolated lab LDAP reader"
approved_endpoints = ["lab-dc01.corp.example.test", "192.168.221.10"]
expected_domain = "corp.example.test"
expected_forest = "corp.example.test"

[projects.profiles.ldap_discovery]
host = "lab-dc01.corp.example.test"
address = "192.168.221.10"
username = "adie-ldap-reader@corp.example.test"
credential_ref = "lab-ldap-reader"
ca_file = ".adie/lab-ca.pem"
~~~

The worker validates the certificate name and the approved domain and forest naming contexts before collecting identities. It uses a read-only LDAP client, explicit search bounds and no referral following. LDAP-only profiles expose domain and forest identity, default password policy, OUs, users, computers, groups and membership. Empty or hidden member attributes and ranged memberships leave coverage partial. Host telemetry, file permissions and Windows GPO observations still use the Windows profile. The LDAP-only profile cannot enroll execution connectors. Snapshot drift comparisons require the same discovery transport.

Reproduce the authenticated worker check against the enrolled lab profiles with the following command.

~~~bash
.venv/bin/python -m tools.ldap_discovery_acceptance \
  --profile lab-ldap-only --reference-profile identity-lab \
  --output .adie/ldap-discovery-acceptance
~~~

This check compares native counts and policy against the independent Windows reader. It verifies the ordinary account's group token and reads the effective directory permission attributes for the designated Finance group. The acceptance does not attempt a directory mutation.

The enrolled reader expires on January 12, 2027. It has zero explicit group memberships. AD returned only Domain Users and the nested built-in Users group for its token. On the pilot Finance group, the account received no effective `member` write attribute and the effective DACL write flag was clear. The authenticated discovery worker completed in 1.513 seconds with 95 objects and 95 relationships. All eight independently read inventory and default policy facts matched. Coverage stayed partial because 39 group-member attributes were omitted and five direct references could not be resolved. All 76 Python regression tests passed and the production frontend built.

Visible Chromium verified the LDAP-only profile configuration and completed discovery in 1.70 seconds. The capture contained seven observed sections and one partial section. Chromium recorded zero page errors, and the acceptance workspace restored successfully.

## Live SMB authorization and restoration

A dedicated fictional account in the Finance OU was enrolled for 24 hours with the default primary group and delegation disabled. The campaign took 29.74 seconds. It used fresh encrypted SMB3 sessions and issued directory listings against the existing Finance and Operations shares. The only temporary directory change was adding the synthetic subject to the existing Finance role group during the granted stage. A separate ordinary LDAPS identity checked the entire direct membership before, during and after the change. The fixture driver removed its exact membership and verified the original set.

| Stage | Finance candidate and observed listing | Operations candidate and observed listing |
| --- | --- | --- |
| Initial | Deny and denied | Deny and denied |
| Finance membership added | Allow and allowed | Deny and denied |
| Finance membership restored | Deny and denied | Deny and denied |

ADIE predicted the post-removal decisions from the granted snapshot, and both predictions matched the independently measured restored state. Its simulated rollback returned the original snapshot digest. The fixture driver performed the real group change and restoration through the approved Windows endpoint. This campaign verified listing authorization and did not test file creation or ADIE's native apply worker.

For a repeat, the target must be the approved isolated domain with the existing Finance group and shares. Enroll the fictional `adie-smb-pilot` in `OU=Finance,OU=People,OU=IdentityLab` with description `ADIE isolated SMB authorization fixture`, delegation disabled, a short expiry and no explicit memberships. Record only its directory GUID as the `guid` field in a private enrollment JSON. Keep the password in the owner-only `lab-smb-pilot` credential reference. The fixture driver confirms the subject GUID, Finance group GUID, current direct membership and approved share paths before performing any temporary change.

~~~bash
.venv/bin/python -m tools.smb_authorization_acceptance \
  --enrollment .adie/validation-dec13/smb-pilot-enrollment.json \
  --output .adie/smb-authorization-acceptance
~~~

## Native apply and rollback with a delegated LDAP writer

The isolated fixture used a fresh OU, two disposable groups and a disabled synthetic subject. The 24-hour LDAP writer had one explicit property delegation on the target group. The controller returned only `member` in the writer's effective attributes for that group and returned an empty effective attribute set for the control group. The writer was scoped to the fixture and kept separate from the Windows discovery identity and the ordinary LDAP reader.

The acceptance submitted a fictional membership requirement through the authenticated API. An application architect uploaded and reviewed it, an approver published and authorized the digest-bound actions, and the operator requested and ran the sealed plan. Unapproved apply and rollback requests and a mismatched digest returned HTTP 403. A duplicate apply returned HTTP 409.

| Live check | Result |
| --- | --- |
| Apply | Worker completed with a verified membership receipt. |
| Rollback | Worker completed with a rollback receipt. |
| Independent Windows verification | Both operations verified through a separate DirectorySearcher session. |
| Ordinary LDAP verification | The target membership went from 0 to 1 to 0. The original set was restored. |

The measured cycle took 9.32 seconds, including scoped discovery and approval. The test covered one reversible membership operation. Windows control execution, multi-domain writes and failure reconciliation remain separate qualification cases. The initial test driver attempted multiple application lifespans, and the runtime lock rejected the additional worker. The driver now uses three authenticated clients with a single worker.

The [fixture initializer](../../powershell/Initialize-AdieExecutionFixture.ps1) builds the disposable OU on a fresh isolated lab. Supply the dedicated writer password privately and record its JSON enrollment output in owner-only storage. Store the same credential through the local `lab-apply-writer` reference. The acceptance validates the target and control group GUIDs and effective attributes before compiling a plan.

~~~bash
.venv/bin/python -m tools.ldap_execution_acceptance \
  --enrollment .adie/validation-dec13/apply-pilot-enrollment.json \
  --output .adie/native-apply-acceptance
~~~

The next live run corrected an audit detail. Rollback receipts now record the post-rollback directory revision for surviving objects. The approved addition produced revision 36942, and the approved restoration produced revision 36945. An ordinary LDAP reader independently matched both revisions, and Windows DirectorySearcher again verified both outcomes. The native parser reported zero errors in the fixture initializer.

## Interrupted native membership write

The interruption test stopped a dedicated ADIE worker immediately after the disposable group's LDAP membership change and before any operation receipt was persisted. A new worker reused the same SQLite workspace and recovered the task as `UNKNOWN` with its active operation ID intact. ADIE refused the ordinary rollback path because that task had no verified apply receipt.

An operator used the task's reconciliation action to read the current membership with the separately enrolled, ordinary LDAPS verifier. The service checked the sealed profile, OU, group, member and group revision before recording the observation. The reader confirmed the planned membership was present. ADIE preserved the original task's uncertain status and kept the observation as a separate audit record. A fresh discovery and separately approved compensating plan removed the fixture membership, and an independent reader verified restoration. When LDAP omitted the empty `member` attribute, the reconciliation route recorded the result as inconclusive. An omitted attribute can also indicate restricted visibility.

The HTTP endpoints are `GET /api/v1/projects/{project}/tasks/{task_id}/reconciliation` for project readers and `POST` on the same path for execution-capable operators. The deployment timeline exposes the read action for interrupted membership operations. This recovery workflow qualifies the single scoped membership fault tested here. Interrupted create, Windows control changes, and distributed worker recovery need separate qualification.

~~~bash
.venv/bin/python -m tools.ldap_interruption_acceptance \
  --enrollment .adie/validation-dec13/apply-pilot-enrollment.json \
  --output .adie/interrupted-membership-acceptance
~~~

The fault harness is restricted to the disposable lab subject and group. It exits its test worker process after LDAP accepts the write, leaving the production application free of fault-injection hooks.
