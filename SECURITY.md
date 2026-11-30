# Security

## Operating boundaries

Use a dedicated read-only discovery identity and separately approved Windows endpoints. Keep LDAPS certificate validation enabled. Enable native writes only for a delegated service identity and a specific, observed OU. The execution worker checks the sealed plan, approval actor, action, expiry, profile, OU GUID and live target state before making supported changes.

Enroll Windows controls by exact GPO, pilot OU, resource path and group SID or GUID. Assign a separate writer with only the privilege required by the selected controls. The handler uses a fixed command set and checks pre-change state, native read-back and the verified rollback revision. Domain-wide policy, default GPOs and live forest promotion require separate operating procedures.

Treat documents, snapshots and execution receipts as sensitive. The document parser has file and extraction limits. Provider calls use explicit project configuration and per-request consent, limited redacted excerpts and a recorded budget. Model output becomes a draft requirement that a reviewer must resolve before publication. The worker consumes typed operations and reviewed code paths.

Remote inference requires an enrolled source digest and the permitted source classification. A provider draft is traceable to the original document and requires local review. Greenfield plans require a dedicated standalone target and separate local authorization based on the exact plan file.

Keep `.adie/`, credential values, original source documents and detailed native evidence in owner-only storage. Configure exact origins, HTTPS and Secure cookies for service deployments. Review management network access and Windows privileges for each profile. Test backup and restore before a consequential deployment. Current multi-organization isolation evidence comes from automated API tests.

OIDC uses a pinned issuer, authorization code with PKCE, browser-bound single-use state and signed identity tokens. Explicit local mappings preserve organization and project grants. Workspace archives include document artifacts and application state and require private storage. Restore invalidates old sessions and holds interrupted or queued native mutations for review.

The [operations runbook](docs/adie/operations.md) covers secret references and recovery. The [architecture](docs/adie/architecture.md) identifies the evidence and execution boundaries.

## Reporting a vulnerability

Use an agreed private channel with the repository owner for security details. Include the affected release and minimal reproduction details, with confidential documents, directory identifiers and credential values removed. Public issues are suitable for documentation defects.
