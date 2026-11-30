# ADIE architecture

ADIE runs a React console, a FastAPI control plane and one durable worker. SQLite in WAL mode holds project grants, session hashes, versioned documents and snapshots, approved configurations, queued tasks, receipts and audit records. Database access is scoped by organization and project. The worker serializes directory writes on a service instance. The Windows connectors depend on approved DNS, Windows management and LDAP endpoints supplied by the infrastructure profile.

```mermaid
flowchart LR
    UI[React console] --> API[FastAPI and project roles]
    Doc[Business documents] --> Parse[Bounded parser]
    Parse --> Req[Requirements and source references]
    Parse --> Model[Optional model suggestions]
    Model --> Req
    Req --> Review[Administrator review]
    Review --> Desired[Versioned desired state]
    DC[Approved Windows Server] --> Discover[Read-only discovery]
    Endpoint[Local Windows endpoint probe] --> Discover
    Discover --> State[AS-IS evidence snapshots]
    State --> Compare[Comparison and compliance]
    Desired --> Compare
    Compare --> Sim[Simulation and deterministic compiler]
    Sim --> Approve[Independent approval of plan digest]
    Approve --> Worker[Durable execution worker]
    Worker --> LDAP[Scoped certificate-validated LDAPS]
    Worker --> Controls[Enrolled Windows controls]
    Controls --> DC
    LDAP --> DC
    DC --> Verify[Independent Windows DirectorySearcher]
    Verify --> Receipt[Receipts and rollback evidence]
    State --> Drift[Drift history and reports]
    Receipt --> Drift
    Drift --> Export[Sanitized SOC and ARIA contracts]
    API --> State
    API --> Desired
    API --> Receipt
```

## Data and control boundaries

| Stage | Input and outcome |
| --- | --- |
| Discovery | An allowlisted Windows endpoint and credential reference. Forest, domain, topology, directory objects, GPO metadata, configured permissions and effective Windows settings become observations with a source, collection time, method and visibility. |
| Document intelligence | A bounded parser extracts French and English prose, tables and optional directives. Requirements retain exact source spans and a typed interpretation. Project relationships link versions, dependencies, conflicting claims and approved decisions. |
| Digital twin | AS-IS observations, TO-BE requirements and independently evaluated baselines each have their own records. Directory objects use AD GUIDs and SIDs where available. Relationships distinguish direct observations from calculated membership. |
| Planning | Deterministic rules compile scoped LDAP steps and enrolled Windows operations. Typed assertions can act as live deployment gates. The Digital Twin projects membership and ACL changes and records unknown resource access. |
| Execution | The plan digest covers the target, operations, profile and configuration version. A separate approver authorizes apply or rollback with an expiry. The worker checks object GUIDs and state at the write boundary and records per-operation receipts. |
| Verification | A separate native Windows query checks identity, relevant attributes, direct membership or absence. Rollback uses captured values, GUIDs and revision checks. Interrupted or uncertain tasks require reconciliation. |
| Monitoring | Scheduled or manual discovery compares snapshots, records setting and relationship drift and evaluates a baseline with explicit evidence gaps. Reports offer project-scoped technical details and a public summary. |

## Supported write scope

The LDAP write identity uses the trusted CA, approved hostname and independently observed OU. Separate Windows enrollment pins a GPO GUID and pilot OU, an SMB share and canonical local path, or an OU and a scoped trustee. The Windows worker can change a supported pilot DWORD or link, one SMB or NTFS allow entry, or a descendant-user reset-password ACE. The reader inspects the resulting configured state in a fresh session. Generation and simulation work without a model provider.

Review and pilot business access on the resource side. A directory membership path gives candidate access. Effective access also depends on SID history, the live token, nested groups, ACL order, share permissions and the application.

## Infrastructure portability

The collector uses Windows PSRP and the AD modules. The write path uses certificate-validated AD LDAP. Neither connector depends on KVM, the Fedora host or a VM identity. The isolated Fedora lab is the native validation platform. Windows 11 Home was collected using the local endpoint script and a removable evidence path. Additional domains, managed Windows clients, JEA endpoint delegation and high availability require infrastructure-specific acceptance.

The SOC project provided operational patterns for evidence ingestion and archiving. ARIA provided patterns for constrained authorizations, evidence presentation and model budgets. ADIE uses its own implementation and API contracts. [SOC project](https://github.com/Hrr-Yassin/enterprise-soc-lab) · [ARIA](https://github.com/Hrr-Yassin/ARIA)
