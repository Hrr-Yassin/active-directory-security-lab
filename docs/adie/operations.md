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

`ASSERT` compares observed settings. `GATE` also requires a matching live observation before apply. `DESIGN gpo ...` and other design categories retain scope decisions for a separate pilot. Export the approved YAML or JSON from Architecture Designer. Generate machine-readable contracts with `python -m adie schema --kind desired` or `--kind profile`.

HR batches accept CSV and XLSX with `event,identity,owner,from_group,to_group,decision`. Joiners stage disabled users. Movers compare current and new direct membership. Leavers require an existing account and may remove a listed grant. A review row requires one group and a `keep` or `revoke` decision. Review and approve each proposed action through the usual plan workflow.

## Back up and recover

- Run `python -m adie backup /private/backup/adie.sqlite3` with a new destination to make a consistent SQLite backup.
- Capture the runtime settings, source uploads and approved credential references in the same maintenance window. Back up credential values in your existing secret system and protect the copies. Coordinate the application and upload snapshots by pausing the service for a full backup.
- Restore into an owner-only directory with the service stopped. Use SQLite `PRAGMA integrity_check` and confirm the configured endpoint, grants and expected paths before serving.
- A recovered running task is recorded as interrupted. Verify the live target and existing receipts before any new execution. Use independent authorization for a reconciled plan and retain the original audit evidence.

See the [native validation runbook](native-validation.md) for the scoped Fedora lab workflow and the [security policy](../../SECURITY.md) for connector and data boundaries.
