# Active Directory Intelligence Engine

**ADIE discovers Active Directory, translates approved business requirements into versioned configuration, and verifies scoped changes against Windows.**

[![ADIE validation](https://github.com/Hrr-Yassin/active-directory-security-lab/actions/workflows/adie-validation.yml/badge.svg?branch=main)](https://github.com/Hrr-Yassin/active-directory-security-lab/actions/workflows/adie-validation.yml)

[Quick start](#quick-start) · [Verified results](#verified-results) · [Compatibility](#compatibility) · [Screenshot gallery](docs/evidence/README.md)

[![ADIE enterprise overview with native domain controller health, evidence coverage, compliance posture and recorded activity](docs/evidence/screenshots/adie-overview.png)](docs/evidence/screenshots/adie-overview.png)

## How it works

1. **Discover.** Collect read-only directory and Windows observations through an approved infrastructure profile. Explore topology, policy links, access rules, nested membership and source evidence.
2. **Design.** Import business documents, trace extracted requirements back to their source and resolve conflicts. Publish reviewed requirements as a typed YAML or JSON desired state.
3. **Compare and simulate.** Compare the directory with approved intent and a separate baseline. Review changes, affected identities, dependencies and evidence gaps before requesting approval.
4. **Deploy and verify.** A separate approver authorizes an exact plan. A scoped LDAP worker checks live preconditions, records receipts and verifies results through an independent Windows query. Reversible operations have a separately authorized rollback.
5. **Monitor.** Schedule discovery, investigate drift, review joiner and leaver proposals, ask evidence-backed questions and generate audience-specific reports.

| Directory evidence | Design and deployment |
| --- | --- |
| [![Interactive identity graph](docs/evidence/screenshots/adie-digital-twin.png)](docs/evidence/screenshots/adie-digital-twin.png) **Identity digital twin** with topology and policy links | [![Document requirements with cited source lines](docs/evidence/screenshots/adie-extracted-requirements.png)](docs/evidence/screenshots/adie-extracted-requirements.png) **Document intelligence** with owner, source and review status |
| [![ADIE dark theme with the restored lab baseline](docs/evidence/screenshots/adie-overview-dark.png)](docs/evidence/screenshots/adie-overview-dark.png) **Dark theme** on the restored native baseline | [![Seven independently verified operations in ADIE](docs/evidence/screenshots/adie-execution-verification.png)](docs/evidence/screenshots/adie-execution-verification.png) **Native deployment** with an independent verification column |

## Architecture

```mermaid
flowchart LR
    Docs[Enterprise documents] --> Requirements[Source-linked requirements]
    Model[Optional model suggestions] --> Requirements
    Requirements --> Review[Administrator review]
    Review --> Desired[Approved desired state]
    Windows[Windows AD DS] --> Read[Read-only discovery]
    Read --> Actual[Versioned observations]
    Actual --> Compare[Compare and simulate]
    Desired --> Compare
    Compare --> Plan[Deterministic plan]
    Plan --> Approve[Independent digest-bound approval]
    Approve --> Worker[Scoped LDAPS execution]
    Worker --> Windows
    Windows --> Verify[Independent native verification]
    Verify --> History[Receipts and rollback history]
    Actual --> Monitor[Compliance and drift]
    History --> Monitor
    Monitor --> Outputs[Console, reports and optional integrations]
```

The FastAPI control plane and React/TypeScript console use a single durable worker and SQLite. Discovery, planning, execution and verification work offline from any model provider. [Architecture](docs/adie/architecture.md) · [Security](SECURITY.md) · [Integration contracts](docs/adie/integrations.md)

## Verified results

| Campaign | Measured outcome |
| --- | --- |
| Existing Windows Server 2022 | 110 objects and 129 relationships in the restored lab. 30/31 sections observed. Independent Windows results matched **18/18** selected facts. |
| Document to configuration | A fictional enterprise brief produced **13/13** annotated requirements with source references. Both conflicting statements were flagged. Eleven reviewed requirements were published. |
| Compare and deploy | Seven expected scoped gaps were found. After apply, **7/7** supported requirements matched and four design-only requirements remained explicitly unsupported. |
| Verification and rollback | **7/7** applied operations and **7/7** reversals independently verified. A separate partial-failure case reversed its one completed operation. Post-cleanup measurements matched **18/18** baseline facts. |
| Monitoring and integrations | An out-of-band change was detected and restored. The catalog has 60 controls. Wazuh archived **1/1** sanitized rollback event through its existing collector. |
| Windows 11 and browser | Windows 11 Home had **10/11** sections observed and was confirmed unjoined. Visible Chromium exercised the workflow against the real API and native records. |

Follow the demonstrated workflow from the [fictional brief](tests/fixtures/enterprise-requirements.md) to the [approved architecture](docs/evidence/screenshots/adie-architecture-and-code.png), [plan](docs/evidence/screenshots/adie-plan-review.png), [independent verification](docs/evidence/screenshots/adie-execution-verification.png) and [public report](docs/evidence/adie-public-report.pdf). Full campaign results, denominators, limitations and readiness assessment are in the [acceptance report](docs/adie/acceptance.md).

## Quick start

Use Python 3.11, Node.js 22 and a Windows management endpoint with approved access. A read-only profile is sufficient for discovery, comparison and reporting.

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements-adie.txt
install -d -m 700 .adie .adie/secrets
install -m 600 profiles/local.example.toml .adie/settings.toml
npm --prefix web ci
```

Set the actual endpoint, domain and credential reference in the private profile. Create workspace accounts with `python -m adie user`, then start `python -m adie serve --port 8091` and `npm --prefix web run dev` in separate terminals. Open the local console at `http://127.0.0.1:5173`. The [operations runbook](docs/adie/operations.md) covers HTTPS, account roles, scheduling, schemas and backup.

## Compatibility

| Environment or capability | Status |
| --- | --- |
| Existing Windows Server 2022 single-domain AD DS on isolated Fedora KVM/libvirt | VERIFIED for the recorded lab scope |
| Windows 11 Home | PARTIALLY VERIFIED through a native local probe. AD domain join requires a supported edition. |
| Other approved Windows Server deployments on physical hosts, Hyper-V, VMware, Proxmox or in the cloud | IMPLEMENTED BUT UNVERIFIED through the generic Windows and LDAP connector interfaces |
| Additional forests and sites, Windows 11 Pro effective policy, and business access across managed clients | IMPLEMENTED BUT UNVERIFIED for limited collection paths, with no native acceptance in these environments |
| Entra ID and hybrid identity connectors, automatic forest provisioning, and ADIE-driven GPO or ACL writes | NOT SUPPORTED |

The native write envelope covers pilot OUs, global security groups, disabled test identities, descriptions, direct membership and account deactivation. GPO, delegation, authentication and resource settings can be observed or included as design requirements and read-only gates. Effective application access needs separate native verification. See the [native validation runbook](docs/adie/native-validation.md) and [historical lab evidence](evidence/README.md).
