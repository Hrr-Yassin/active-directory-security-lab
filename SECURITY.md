# Security

## Operating boundaries

Use a dedicated read-only discovery identity and separately approved Windows endpoints. Keep LDAPS certificate validation enabled. Enable native writes only for a delegated service identity and a specific, observed OU. The execution worker checks the sealed plan, approval actor, action, expiry, profile, OU GUID and live target state before making supported changes.

Treat documents, snapshots and execution receipts as sensitive. The document parser has file and extraction limits. Provider calls use explicit project configuration and per-request consent, limited redacted excerpts and a recorded budget. Model output becomes a draft requirement that a reviewer must resolve before publication. The worker consumes typed operations and reviewed code paths.

Keep `.adie/`, credential values, original source documents and detailed native evidence in owner-only storage. Configure exact origins, HTTPS and Secure cookies for service deployments. Review management network access and Windows privileges for each profile. Test backup and restore before a consequential deployment. Current multi-organization isolation evidence comes from automated API tests.

The [operations runbook](docs/adie/operations.md) covers secret references and recovery. The [architecture](docs/adie/architecture.md) identifies the evidence and execution boundaries.

## Reporting a vulnerability

Use an agreed private channel with the repository owner for security details. Include the affected release and minimal reproduction details, with confidential documents, directory identifiers and credential values removed. Public issues are suitable for documentation defects.
