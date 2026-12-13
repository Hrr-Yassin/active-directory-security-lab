# Deploy and operate ADIE

Use Python 3.11 and Node.js 22 on a Linux host. For native discovery, provide an approved Windows management endpoint with the AD PowerShell modules. Use a dedicated reader with the permissions needed for the selected sections. Configure site DNS and trust before connecting.

## Install and start locally

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements-adie.txt
install -d -m 700 .adie .adie/secrets
install -m 600 profiles/local.example.toml .adie/settings.toml
npm --prefix web ci
```

Set the profile’s actual approved endpoint, expected domain, and credential reference in `.adie/settings.toml`. Use an owner-only file under `.adie/secrets/` for each reference. Set the credential with a private editor or secret provisioning process. Share references through configuration and keep the values in private storage.

```bash
.venv/bin/python -m adie user enterprise directory operator administrator
.venv/bin/python -m adie user enterprise directory reviewer approver
.venv/bin/python -m adie serve --port 8091
npm --prefix web run dev
```

Run the API and the console in separate terminals. Visit `http://127.0.0.1:5173` and sign in with the workspace account you created. Use separate named operator and approver accounts.

For a private service deployment, build with `npm --prefix web run build` and use the [HTTPS profile template](../../profiles/enterprise.example.toml). Set the exact browser origin and Secure cookies. Serve FastAPI on its loopback listener behind your authenticated HTTPS reverse proxy. Configure request size and timeout limits at the proxy. One process holds the durable worker lease for each state directory.

## Profiles and Windows access

| Setting | Purpose |
| --- | --- |
| `expected_domain`, `expected_forest`, `approved_endpoints` | Bind collection to the approved directory and endpoints. |
| `collection_base`, `collection_depth`, `sections`, `query_limit` | Limit collection scope. Resource shares and directory ACL bases require explicit selection. |
| `endpoint` | Configure PSRP with certificate validation and Negotiate, Kerberos, or NTLM according to the approved service. An isolated-lab profile can use NTLM message encryption to an explicit RFC1918 address. |
| `execution`, `scope_dn` | Optional, distinct LDAPS identity with delegated rights inside a discovered OU. The certificate must match the configured DNS name. |
| `interval_seconds` | Set a discovery interval of at least 60 seconds. Use zero for manual discovery. |

For Windows inventory, run the [reviewed endpoint collector](../../adie/windows/endpoint.ps1) on the local authorized console and import the JSON using Infrastructure Explorer. Imports are evidence of the local probe and are labeled separately from native AD DS snapshots.

## Desired-state inputs

Use a document with source-tagged directives or review extracted prose. For scoped directory changes, paths are relative to the managed OU. Each path component uses up to 20 letters, digits, hyphens or underscores.

```text
REQ ORG-01 | Directory Owner | OU Operations: Operations pilot
REQ IAM-01 | Directory Owner | GROUP Operations/Reviewers: Access review role
REQ HR-01 | People Owner | USER Operations/PilotUser: Staged identity
REQ ACC-01 | Resource Owner | ADD USER Operations/PilotUser TO Operations/Reviewers
REQ POL-01 | Security Owner | ASSERT host.smb/server_signing_required eq true
REQ POL-02 | Security Owner | GATE authentication/machine_account_quota eq 0
```

`ASSERT` compares observed settings. `GATE` also requires a matching live observation before apply. French and English prose and access matrices appear as drafts with source spans. Map a reviewed requirement to an enrolled Windows control when its target and desired value are known. Export approved YAML or JSON from Architecture Designer. Generate contracts with `python -m adie schema --kind desired` or `--kind profile`.

HR batches accept CSV and XLSX with `event,identity,owner,from_group,to_group,decision`. Joiners stage disabled users. Movers compare current and new direct membership. Leavers require an existing account and may remove a listed grant. A review row requires one group and a `keep` or `revoke` decision. Review and approve each proposed action through the usual plan workflow.

## Enrolled Windows operations

Add a separate `windows_execution` endpoint identity and a `windows_controls` list to the selected profile. The endpoint owner must approve the smallest Windows privileges required by the enrolled targets. Configure discovery to include the named control sections, such as `native.pilot-marker`, when using an explicit section allowlist.

| Family | Enrollment identifiers | Supported values |
| --- | --- | --- |
| GPO DWORD | Dedicated GPO GUID and name, pilot OU DN and GUID and an approved setting | Marker 0 or 1. LAPS AD backup 0 or 2. LAPS encryption 0 or 1. Null removes the configured registry value. |
| GPO link | Dedicated GPO GUID and name and one pilot OU DN and GUID | True enables the link, false disables it, and null removes a link when other links retain their order. |
| SMB share and NTFS | Exact share name and canonical path, scoped security group GUID and SID, and read or change rights | True adds the enrolled explicit allow entry. False removes it. |
| OU delegation | Pilot OU DN and GUID and scoped trustee GUID and SID | True adds the descendant-user reset-password ACE. False removes it. |

Use the document review control mapper or an explicit directive such as `REQ POLICY-01 | Pilot Owner | WINDOWS pilot-marker 1`. Publish with the selected approved profile, inspect the AS-IS state, compile the plan and obtain independent authorization for its digest. Preserve the private plan and receipts until rollback and verification finish. Effective policy requires a result from the joined client.

## Enterprise identity and topology

An organization can enroll one exact OIDC issuer with its authorization, token and JWKS endpoints, the confidential client ID and a secret reference. Configure `[[oidc.accounts]]` with the issuer subject and existing ADIE username. The ADIE user still needs explicit local project grants. The callback is `/api/v1/auth/oidc/callback` under the configured console origin. ADIE uses authorization code, PKCE S256, client secret basic and an RS256 ID token. Keep production endpoints on HTTPS. [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

Use one profile per scoped directory endpoint. The [multi-domain example](../../profiles/multisite.example.toml) keeps collection settings and credentials independent. Configure an owner-only `secret_directory` when the service injects credentials separately from the workspace runtime.

Settings shows each profile's last successful observation alongside its latest discovery attempt, including failure details. `GET /api/v1/projects/{project}/directory-domains` returns the observed domain SID, completed snapshot reference and forest membership evidence. A reported forest member needs its own enrolled endpoint for object collection. A rebuilt domain with the same DNS name and a different observed SID starts a separate drift history. [Forest inventory and recovery validation](recovery-validation.md#native-forest-inventory-and-project-isolation)

## Greenfield workflow

Run `python -m adie schema --kind greenfield` for the design contract and `python -m adie greenfield design.json` to compile approved inputs. The console can also preserve a design linked to the desired configuration. Resolve missing inputs before enrolling a machine.

Run the `Assess` stage of [greenfield.ps1](../../adie/windows/greenfield.ps1) to capture eligibility. On a separately authorized dedicated Windows Server, review the exact plan file and SHA-256. Run role installation, the Microsoft prerequisite test and authorized promotion from its local console. The promotion stage obtains the DSRM credential as a secure console input and uses the native reboot. Record the pre-reboot checkpoint and run the `Verify` stage after restart. Apply additional topology and scoped directory configuration through independently approved plans. Reconcile partial promotion against the Windows deployment log before retrying. [Microsoft AD DS deployment](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/install-active-directory-domain-services--level-100)

## Back up and recover

- Run `python -m adie backup /private/backup/adie.sqlite3` with a new destination to make a consistent SQLite backup.
- Use `python -m adie backup-workspace /private/backup/workspace.zip` for the database and its exact referenced source artifacts. Verify the owner-only archive and schedule the associated deployment settings and secret references through the approved secret system.
- Use `python -m adie restore-workspace workspace.zip /private/restore/new-runtime` to verify and reconstruct a separate runtime. The command verifies file digests and record counts, invalidates sessions and cancels queued mutations pending review.
- Capture the runtime settings, source uploads and approved credential references in the same maintenance window. Back up credential values in your existing secret system and protect the copies. Coordinate the application and upload snapshots by pausing the service for a full backup.
- Restore into an owner-only directory with the service stopped. Use SQLite `PRAGMA integrity_check` and confirm the configured endpoint, grants and expected paths before serving.
- A recovered running task is recorded as interrupted. Verify the live target and existing receipts before any new execution. Use independent authorization for a reconciled plan and retain the original audit evidence.

See the [native validation runbook](native-validation.md) for the scoped Fedora lab workflow and the [security policy](../../SECURITY.md) for connector and data boundaries.
