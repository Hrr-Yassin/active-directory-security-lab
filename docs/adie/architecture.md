# ADIE architecture

ADIE runs a React console, a FastAPI control plane and one durable worker. SQLite in WAL mode holds project grants, session hashes, versioned documents and snapshots, approved configurations, queued tasks, receipts and audit records. Database access is scoped by organization and project. The worker serializes directory writes on a service instance. The Windows connectors depend on approved DNS, Windows management and LDAP endpoints supplied by the infrastructure profile.

```mermaid
flowchart LR
    UI[React console] --> API[FastAPI and project roles]
    Doc[Business documents] --> Parse[Bounded parser]
    Parse --> Req[Requirements and source references]
    Req --> Review[Administrator review]
    Review --> Desired[Versioned desired state]
    DC[Approved Windows Server] --> Discover[Read-only discovery]
    Endpoint[Local Windows endpoint probe] --> Discover
    Discover --> State[AS-IS evidence snapshots]
    DC --> LdapReader[Ordinary LDAPS directory reader]
    OtherForest[Separately enrolled LDAP forest] --> LdapReader
    LdapReader --> State
    LdapReader --> ForestPartitions[Forest configuration cross-reference evidence]
    DC --> LdapRead[Optional read-only LDAPS corroboration]
    State --> LdapRead
    LdapRead --> Index
    State --> Index[Typed evidence and section coverage]
    Index --> Graph[Identity graph and policy membership checks]
    Index --> Domains[Project domain and forest catalog]
    ForestPartitions --> Domains
    Graph --> Preview[Isolated membership removal]
    Preview --> Proof[Versioned simulation and digest-based rollback check]
    Desired --> Graph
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
    Worker --> Uncertain[Interrupted operation and sealed plan]
    Uncertain --> Reconcile[Independent read-only LDAPS reconciliation]
    DC --> Reconcile
    Reconcile --> Observations[Task observations and audit history]
    State --> Drift[Drift history and reports]
    Receipt --> Drift
    Drift --> Export[Sanitized SOC and ARIA contracts]
    API --> State
    API --> Desired
    API --> Receipt
    API --> Observations
    API --> Proof
    API --> Domains
    API --> Cases[Fixed fictional policy evidence]
    Cases --> OpenRouter[Nemotron 3.5 Lightning on OpenRouter]
    OpenRouter --> Validate[Deterministic conclusion and citation validation]
    Cases --> Validate
    Validate --> CloudAudit[Project-scoped evaluation history]
    CloudAudit --> Calibration[Local policy assessment and fictional calibration]
    Index --> Calibration
    API --> PublicStates[Public policy state combinations]
    PublicStates --> OpenRouter
    Validate --> PolicyTable[Exhaustively validated decision table]
    PolicyTable --> LocalPolicy[Local control explanations]
    Index --> LocalPolicy
```

## Data and control boundaries

| Stage | Input and outcome |
| --- | --- |
| Discovery | An allowlisted Windows endpoint and credential reference. Forest, domain, topology, directory objects, GPO metadata, configured permissions and effective Windows settings become observations with a source, collection time, method and visibility. |
| Evidence index | Snapshot version, source references and confidence derived from observation visibility. Requested sections without measurements appear as UNKNOWN. The index resolves relationship evidence against the input snapshot. |
| Directory domains | Each profile preserves the observed domain SID and forest evidence. RootDSE identifies the forest, and a bounded configuration partition read reports its domain references. Independent profiles collect directory objects for each enrolled domain. |
| Document intelligence | A bounded parser extracts French and English prose, tables and optional directives. Requirements retain exact source spans and a typed interpretation. Project relationships link versions, dependencies, conflicting claims and approved decisions. |
| Digital twin | AS-IS observations, TO-BE requirements and independently evaluated baselines each have their own records. Directory objects use AD GUIDs and SIDs where available. Relationships distinguish direct observations from calculated membership. |
| Membership projection | A stored scenario removes a direct relationship in memory, reevaluates approved membership prohibitions and bounded SMB access, and checks that the inverse restores the snapshot digest. |
| Planning | Deterministic rules compile scoped LDAP steps and enrolled Windows operations. Typed assertions can act as live deployment gates. The Digital Twin projects membership and ACL changes and records unknown resource access. |
| Execution | The plan digest covers the target, operations, profile and configuration version. A separate approver authorizes apply or rollback with an expiry. The worker checks object GUIDs and state at the write boundary and records per-operation receipts. |
| Verification | A separate native Windows query checks identity, relevant attributes, direct membership or absence. Rollback uses captured values, GUIDs and revision checks. An independent LDAP reader can record current state for an interrupted LDAP change while the original task remains unknown. |
| Monitoring | Scheduled or manual discovery compares snapshots, records setting and relationship drift and evaluates a baseline with explicit evidence gaps. Reports offer project-scoped technical details and a public summary. |
| Cloud reasoning evaluation | The cloud request accepts a fixed fictional case ID. A local validator checks the exact model, structured conclusion, deterministic result and evidence attribution. Live snapshots and free-text questions stay inside ADIE. |

## Supported write scope

The LDAP write identity uses the trusted CA, approved hostname and independently observed OU. Separate Windows enrollment pins a GPO GUID and pilot OU, an SMB share and canonical local path, or an OU and a scoped trustee. The Windows worker can change a supported pilot DWORD or link, one SMB or NTFS allow entry, or a descendant-user reset-password ACE. The reader inspects the resulting configured state in a fresh session. Generation and simulation work without a model provider.

Review and pilot business access on the resource side. A directory membership path gives candidate access. When an otherwise complete membership capture loses only direct member references to known groups, the evaluator tracks those groups and their ancestors as possible token members. It evaluates each ACL with that uncertainty and abstains when the missing evidence can change the decision. Effective access also depends on SID history, the live token, nested groups, ACL order, share permissions and the application.

## Infrastructure portability

Windows host and directory collection uses PSRP and the Windows AD modules. A separate LDAP-only profile collects directory identity, forest partition references, membership and default password policy with an ordinary account. The write path uses certificate-validated AD LDAP under separately enrolled Windows profiles. The Fedora campaign verified LDAP discovery against Windows Server 2022 on KVM and an independent Samba 4.24.3 directory in rootless Podman. Windows 11 Home was collected using the local endpoint script and a removable evidence path. Same-forest child domains, managed Windows clients, JEA endpoint delegation and high availability require infrastructure-specific acceptance. [Native forest inventory results](recovery-validation.md#native-forest-inventory-and-project-isolation)

The SOC project provided operational patterns for evidence ingestion and archiving. ARIA provided patterns for constrained authorizations, evidence presentation and model budgets. ADIE uses its own implementation and API contracts. [SOC project](https://github.com/Hrr-Yassin/enterprise-soc-lab) · [ARIA](https://github.com/Hrr-Yassin/ARIA)
