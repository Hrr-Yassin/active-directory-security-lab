![ADIE](assets/hero.svg)

# ADIE

**ADIE turns French and English enterprise requirements into source-linked Active Directory designs, scoped Windows changes and verifiable evidence.**

![Windows controls 5/5 verified](https://img.shields.io/badge/Windows_controls-5/5_verified-2ea44f?style=flat-square) ![extraction recall 35/35](https://img.shields.io/badge/extraction_recall-35/35-1f6feb?style=flat-square) ![test data fictional](https://img.shields.io/badge/test_data-fictional-6e7681?style=flat-square)

[Status and roadmap](#status-and-roadmap) · [Portfolio](https://github.com/Hrr-Yassin) · [LinkedIn](https://linkedin.com/in/yassine-elharran)

## Overview

Identity rules usually live in documents, while the real directory drifts away from them. ADIE closes that gap: **every setting should trace back to a written requirement, a human approval and a verification**.

## Status and roadmap

| Capability | Scope | Status |
| --- | --- | --- |
| **Understand requirements** | Bilingual documents become typed, cited proposals | Verified |
| **Know the directory** | Read-only discovery, access paths and history | Verified |
| **Simulate before changing** | Differences, dependencies and candidate access, with unknowns shown | Partial |
| **Change safely** | Separate approver, live checks, verification and rollback on scoped controls | Partial |
| **Stay compliant** | Scheduled collection and drift detection over long periods | Partial |
| **Manage real clients** | Effective Group Policy and LAPS on a domain-joined endpoint | Planned |
| **Production readiness** | Enterprise sign-on, external secrets, second forest | Planned |

**Verified**: measured in the lab. **Partial**: measured in part. **Planned**: not yet built or proven.

## How it works

1. **Discover.** Collect read-only directory and Windows observations through an approved infrastructure profile. Explore topology, policy links, access rules, nested membership and source evidence.
2. **Design.** Import French and English prose or access matrices. Inspect the original source, review typed proposals and record decisions across document versions. Publish approved YAML or JSON.
3. **Compare and simulate.** Review configuration differences and their dependencies. Inspect nested groups and calculate candidate access from SMB and NTFS evidence.
4. **Deploy and verify.** A separate approver authorizes the exact plan. The worker checks live identities and revisions. Enrolled controls cover pilot GPO values and links, SMB and NTFS permissions, and scoped reset-password delegation. Rollback requires its own authorization.
5. **Monitor.** Schedule discovery, investigate drift, review joiner and leaver proposals, ask evidence-backed questions and generate audience-specific reports.

| Directory evidence | Design and deployment |
| --- | --- |
| [![French source-linked requirements](docs/evidence/screenshots/adie-v3-french-requirements.png)](docs/evidence/screenshots/adie-v3-french-requirements.png) **French document intelligence** | [![Conflicting source requirements](docs/evidence/screenshots/adie-v3-cross-document-review.png)](docs/evidence/screenshots/adie-v3-cross-document-review.png) **Cross-document review** |
| [![Observed directory compared with approved intent](docs/evidence/screenshots/adie-v3-configuration-comparison.png)](docs/evidence/screenshots/adie-v3-configuration-comparison.png) **Configuration comparison** | [![Greenfield prerequisites and deployment stages](docs/evidence/screenshots/adie-v3-greenfield.png)](docs/evidence/screenshots/adie-v3-greenfield.png) **Greenfield designer** |

## Architecture

```mermaid
flowchart LR
    Docs[Enterprise documents] --> Requirements[Source-linked requirements]
    Requirements --> Review[Administrator review]
    Review --> Desired[Approved desired state]
    Windows[Windows AD DS] --> Read[Read-only discovery]
    Read --> Actual[Versioned observations]
    Actual --> Evidence[Typed evidence and coverage]
    Evidence --> Compare[Compare and simulate]
    Evidence --> Graph[Identity graph and isolated projections]
    Evidence --> Domains[Domain and forest catalog]
    Desired --> Compare
    Compare --> Plan[Deterministic plan]
    Plan --> Approve[Independent digest-bound approval]
    Approve --> Worker[Durable execution worker]
    Worker --> LDAP[Scoped LDAPS]
    Worker --> Controls[Enrolled Windows GPO and ACL controls]
    Controls --> Windows
    LDAP --> Windows
    Windows --> Verify[Independent native verification]
    Verify --> History[Receipts and rollback history]
    Actual --> Monitor[Compliance and drift]
    History --> Monitor
    Monitor --> Outputs[Console, reports and optional integrations]
    Graph --> Outputs
    Domains --> Outputs
    Fictional[Fixed fictional evidence] --> Cloud[Nemotron on OpenRouter]
    Cloud --> Validation[Local conclusion and citation validation]
    Validation --> Outputs
```

The FastAPI control plane and React console use a single durable SQLite worker. The active lab profile uses deterministic document interpretation and the pinned OpenRouter evaluation path. Organization and project grants govern uploads, review and execution. Optional OIDC maps verified subjects to existing workspace grants. [Architecture](docs/adie/architecture.md) · [Security](SECURITY.md) · [Integration contracts](docs/adie/integrations.md)

## Measured results

| Campaign | Measured outcome |
| --- | --- |
| Bilingual extraction | Across **20** frozen fictional briefs, deterministic extraction achieved **35/36** precision, **35/35** recall, **35/35** source accuracy and **34/35** typed intent correctness. Both local model trials matched **0/9** labeled requirements on their five-brief subset. |
| Windows configuration | **5/5** configured controls were independently read back and restored on Server 2022. Separate SMB and LDAPS checks confirmed permitted and denied behavior for fictional identities. |
| Directory intelligence | **110** objects, **129** observed relationships, **30/31** observed sections and **18/18** independent post-cleanup inventory matches. Native SID collection resolved **89/89** ACL entries in the measured scope. |
| Operations and recovery | **4/4** scheduled collections finished with partial coverage and zero backlog over **190.6 seconds**. An isolated workspace restore recovered **99/99** application records and **8/8** uploads. |
| Browser | Visible Chromium exercised native discovery, bilingual review, comparison, digest-bound approval, the Digital Twin and public PDF generation through a read-only profile. |

Full results and readiness gates are in the [V3 engineering report](docs/adie/v3-acceptance.md). The earlier V2 LDAP campaign independently verified and reversed **7/7** operations. [V2 acceptance evidence](docs/adie/acceptance.md)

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
| Existing Windows Server 2022 AD DS on KVM/libvirt | **NATIVELY VERIFIED** for measured discovery and isolated configured controls |
| Samba 4.24.3 in rootless Podman | **NATIVELY VERIFIED** for the tested LDAPS inventory, forest catalog and scoped simulation |
| Windows 11 Home | **PARTIALLY VERIFIED** through the endpoint capture. Managed policy and LAPS are **BLOCKED BY INFRASTRUCTURE**. |
| Physical hosts, Hyper-V, VMware, Proxmox, Azure VMs and EC2 | **IMPLEMENTED BUT UNVERIFIED** for the shared Windows and LDAP interfaces. Five fictional models exercise portability. |
| Dedicated greenfield forest | **BLOCKED BY INFRASTRUCTURE** for native forest creation. The designer and gated Windows workflow are available for review. |
| Entra ID and hybrid identity | **NOT SUPPORTED** as directory connectors |

Domain-wide security controls and native service-identity changes require dedicated scope and validation. [V3 compatibility and limitations](docs/adie/v3-acceptance.md#compatibility)

## December 2026 lab recovery

The existing Fedora lab controller was started on its isolated libvirt network, and Virtual Machine Manager opened its SPICE console. This campaign added a typed evidence index, nested membership policy checks, a persisted membership simulation, a domain catalog, and a pinned OpenRouter evaluation path that uses fictional evidence. [Recovery and experimental validation](docs/adie/recovery-validation.md) · [AI evaluation](docs/adie/cloud-evaluation.md)

The forest inventory follow-up validated ordinary-account LDAPS across the Windows lab and a separate Samba directory. It exercised project isolation, replacement of a directory with the same DNS name, recovery from a temporary connection outage and restoration of both domain records. [Forest portability evidence](docs/adie/recovery-validation.md#native-forest-inventory-and-project-isolation)
