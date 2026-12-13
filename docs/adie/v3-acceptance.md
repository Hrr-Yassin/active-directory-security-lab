# ADIE V3 engineering acceptance

The V3 branch starts at GitHub main `eba1f821ecaaae8b516335e822d0a56795db9ac4`. The initial local V2 tip `f5fba556ce152197346ef35bbaae6cd969001a47` was clean and had the same tree. V2 acceptance remains a historical record. [V2 engineering acceptance](acceptance.md)

## Phase completion

| Phase | Delivered and measured | Remaining qualification |
| --- | --- | --- |
| P0 · Baseline | Verified local and remote revisions. Reused both running guests and the existing backups and isolated network. Fedora reported SELinux Enforcing. | A second native AD DS environment was unavailable. |
| P1 · Documents | Source spans preserve the document hash, exact quotation and language. Typed proposals, ownership, cross-source conflicts, reasoned decisions and source-linked publication run through the product. The held-out deterministic benchmark met its precision, recall and citation targets. | The local model trials fell short. The reviewed authority model supports explicit decisions. Open-ended cross-language coreference and contradiction resolution remain limited. |
| P2 · Configuration | The approved plan engine supports enrolled GPO DWORD settings, a direct GPO link, SMB and NTFS allow entries, and an OU-scoped reset-password ACE. Windows applied and reversed all five configured controls. | Native manual acceptance used an approved administrative credential. A live API deployment with separately delegated Windows writer credentials remains unqualified. Native GPO enrollment is administrative. Domain-wide policy writes and managed identity provisioning remain outside the supported write scope. |
| P3 · Windows client | The existing Windows 11 Home build 26200 remained unjoined. The latest native capture found 10/11 requested sections. The owner elected to keep Home. | Domain join, Kerberos endpoint sign-in, applied user and computer policy, and end-to-end LAPS require a supported joined client. |
| P4 · Digital Twin | Resolved 88/89 ACL rows in the earlier capture and 89/89 after fresh collection supplied native SID evidence for the remaining entry. Independently measured SMB allowed and denied outcomes for fictional identities. | Calculated access produced unknown for both native pilot identities. A larger set of measured Windows tokens and ACL patterns is required for accuracy claims. |
| P5 · Simulation | Plans project operation values and dependency impacts on a copy of the selected model. Access calculations distinguish supported cases and unknown coverage. The native behavior plan compiled 3/3 requested controls. | The native case projected six possibly affected objects. The result lacks a matched native affected-object denominator. Both access predictions stayed unknown. |
| P6 · Greenfield | Typed domain, controller, address, site and recovery prerequisites. Staged Windows role installation, Microsoft prerequisite checks, guarded forest promotion, and post-reboot measurement. | Native creation requires a separately authorized fresh Windows Server. The existing controller is excluded by the standalone target guard. Child domains and later topology changes are review stages. |
| P7 · Portability | Five distinct fictional directory profiles compile, compare and simulate. Real discovery uses Windows and LDAP interfaces. | One native forest and host platform. Cross-domain deployment and alternative hypervisors require their own acceptance. |
| P8 · Compliance and drift | Retained 60 catalog controls. Added version and evidence age fields and approved expiring exceptions. Four scheduled native collections finished. A controlled native pilot produced object and setting drift and restored scoped state. | The short monitoring window does not establish continuous-production availability or drift latency targets. Applied client policy remains gated. |
| P9 · Reliability and governance | Verified a workspace archive including raw document artifacts, role preservation, cancellation of restored queued mutations and unknown outcomes on interrupted native writes. Optional OIDC passed with one isolated loopback provider and signed tokens. | Production throughput, independent security review, external key storage and an enterprise IdP still require qualification. Native AD on this controller did not advertise the LDAP assertion control. |
| P10 · Interoperability | Versioned sanitized events, stable identifiers, reported delivery dispositions and a read-only ARIA client for human-reviewed current findings. | The V2 Wazuh archive receipt remains historical evidence. Live V3 delivery and ARIA exchange need an available collector and authorized peer access. |
| P11 · Console and evidence | Extended the existing React console. Visible Chromium exercised native discovery, French and English review, cross-document decisions, comparison, simulation, approval, graph inspection and a public PDF. | Native apply and rollback were verified separately on Windows. The browser campaign used a read-only profile. |

## Document intelligence

The [frozen corpus](../../tests/fixtures/enterprise-briefs-v3.json) contains 10 English, eight French and two mixed briefs, with 35 independently labeled requirements. Formats include plain text, PDF, DOCX and XLSX. The corpus was committed before evaluation and the primary evaluation uses ordinary prose and tables. [Benchmark runner](../../tools/document_benchmark.py)

| Metric | Deterministic result |
| --- | --- |
| Overall precision and recall | 35/36 (97.2%) and 35/35 (100%) |
| English precision and recall | 17/18 and 17/17 |
| French precision and recall | 14/14 and 14/14 |
| Mixed precision and recall | 4/4 and 4/4 |
| Exact source attribution | 35/35 matched requirements |
| Typed intent correctness | 34/35 matched requirements. English 17/17, French 13/14, mixed 4/4. |
| Business requirements kept outside the executable mapping | 24/24 |
| Contradiction precision and recall | 1/1 and 1/1 |
| Clarifications | 0/33 missed and 0/2 unnecessary on labeled matches |
| Extra extraction | One of 36 predictions. All 36 predictions retained a source span. |
| Unapproved publication | 20/20 draft publication attempts rejected |

The first local run used the installed Qwen3 4B instruct model on five predefined briefs with nine labeled requirements. It produced 0/9 matches, with three timeouts and two schema errors. It recorded 37,709 reserved tokens over five attempts and 228.495 seconds of provider time. The local Ollama transport follow-up on the same subset produced one source-linked draft and 0/9 matches, with four rejected source quotations. It recorded 2,315 reported tokens and 154.323 seconds of provider time. Both runs incurred 0 USD in provider charges. A French approval-attribution fix found during browser QA raised typed correctness to 35/35 in a non-blinded deterministic rerun. The table uses the initial independent result. [Machine-readable results](v3-validation.json)

The deterministic path handles approved native objects and memberships when a statement identifies a supported, unconditional target. Resource, delegation, policy and lifecycle statements retain actors, constraints and approval authority as business intents. A reviewer can map a sourced intent to an enrolled control. A compatible model selects from server-assigned excerpt IDs, and ADIE attaches the original span and checks typed targets against the redacted text shared with the model. A separate smoke test on two new French and English requirements returned 2/2 cited drafts and 0/2 expected typed interpretations in 32.944 seconds using 502 tokens at 0 USD. The held-out results above still measure the earlier provider contract. [Ollama structured responses](https://docs.ollama.com/capabilities/structured-outputs)

## Native campaign results

| Campaign | Evidence |
| --- | --- |
| A · Unstructured requirements | 20 deterministic briefs and five local-model briefs. Cross-document conflicting terms required an explicit decision before publication. |
| B · Group Policy | 2/2 configured changes read back from Windows. The dedicated GPO was backed up. The setting and link were restored, then the disposable GPO was removed. Effective client policy remains infrastructure-gated. |
| C · ACL and NTFS | 2/2 configured ACEs independently read back. Both were restored. Before change, both fictional identities were denied SMB list. After change, the nested member was allowed and the outside identity was denied. |
| D · Delegation | 1/1 scoped reset-password ACE verified and restored. Certificate-validated LDAPS refused reset before change, allowed it inside scope afterward, and refused reset outside scope. |
| E · Access and twin | 89/89 ACL rows resolved after native SID collection. Native SMB produced 2/2 expected outcomes on the post-change identities. Candidate predictions returned 2/2 unknown, so precision and recall over classified native predictions are unavailable. |
| F · What-if | Three supported actions compiled on the scoped behavioral pilot. Windows verified all three configuration changes. Native access evidence remains separate from the two unknown access projections. |
| G · Recovery and concurrency | Five deliberately stale Windows requests failed before writing. An early delegation read-back detected reordering, and reconciliation confirmed the same unrelated ACEs within each priority run before rollback. A fresh pilot verified the corrected change and reversal. Interrupted writes become unknown and require reconciliation. |
| H · Portability | Five fixture directory models and one native forest. No second native environment was available. |
| I · Greenfield | Schema and dependency fixtures passed. Native read-only assessment excluded the existing Server 2022 controller from standalone provisioning. |
| J · Monitoring | 4/4 scheduled collections finished with partial coverage and no queued work after each cycle. The scoped native behavior campaign detected one object modification and one setting change in the observed data. |
| K · Peer integrations | The ARIA health endpoint returned HTTP 200. A scoped read credential for reviewed findings was unavailable. The rootless runtime had no Wazuh manager, and rootful status required host credentials. V3 has no new independent Wazuh receipt. |
| L · Visible Chromium | Fresh native discovery and the document-to-approval browser journey ran on the real control plane. Windows apply, verification and rollback were measured through the isolated native harness. |

The manual Windows campaign used the existing approved laboratory credential and separate Windows sessions to read configuration back. The production connector enforces separate read and write identities, scoped target enrollment and digest-bound application approvals. The native lab did not provide a distinct approved Windows writer for the browser campaign. The browser could record an approval on a read-only profile, while native mutation remained unavailable through that profile.

The December 13 follow-up qualified a live API apply and rollback for one unlinked GPO DWORD using a separate ordinary account and dedicated endpoint. The delegated result is specific to that GPO setting. [Recovery and validation](recovery-validation.md#delegated-windows-gpo-writer)

## Configured operations

| Family | Support and native result |
| --- | --- |
| V2 directory object creation, descriptions, direct memberships and account disable | Historical V2 acceptance verified 7/7 changes and 7/7 reversals. V3 keeps the LDAPS connector and compatibility tests. |
| Pilot GPO registry settings | DWORD marker natively verified. Windows LAPS settings are implemented for the documented Group Policy registry root. End-to-end LAPS remains blocked. [Microsoft LAPS settings](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings) |
| Direct pilot GPO link | Configured and reversed natively. Supports attachment, detachment and enablement on the enrolled OU. Default policies, enforced links and changes that reorder other links are excluded. |
| SMB and NTFS access | One targeted explicit allow entry per descriptor in a plan. SIDs, exact share and local directory binding, scoped trustee and pre-change state are checked. Inherited ACEs remain evidence. |
| OU reset-password delegation | Native allow and deny behavior measured through LDAPS. The supported ACE applies to descendant user objects in the enrolled OU. |
| Domain-wide auth, audit and hardening | Read-only evidence and declarative assertions. Native default policy, domain-wide changes, gMSA secrets and schema writes remain outside this release. |

## Operations and reliability

The 31-section Server 2022 discovery took 81.701 seconds and returned 110 objects and 129 observed relationships. Independent Windows measurement matched 18/18 baseline facts after pilot cleanup. The workstation capture remains a separate 11-section evidence record. The resolver uses collected SIDs, explicit account mappings and Windows well-known names. Unknown external identities and uncollected targets carry reasons and references. [Microsoft well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids)

The scheduled run lasted 190.588 seconds. Individual collections took 6.782–13.895 seconds. Worker CPU time was 0.759 seconds and process peak RSS was 311,188 KiB. The SQLite footprint grew from 118,784 to 512,000 bytes in the isolated runtime. Zero tasks remained queued after each of the four cycles. This exercise supports a single supervised worker.

The restore recovered 99/99 stored application records, 121 audit rows, 26 receipts, 20 task records, three principals, three grants and eight document artifacts. It invalidated 20 restored session tokens. A repeat restore and app initialization took 0.334 seconds. A separate fixture exercised API login, grant preservation, cancellation of queued native writes and interrupted-write classification. With two readers and two writers, a bounded SQLite WAL workload finished 240 reads and 60 snapshot writes in 2.366 seconds. All 60 snapshots were listed, and eight attempts to queue the same mutation produced one task. This workload supports retaining SQLite WAL for the current single-worker deployment. Multi-instance database coordination remains unqualified.

The completed local checkpoint passed 61/61 Python tests, TypeScript and Vite, 4/4 Windows PowerShell syntax checks, and the visible Chromium workflow with zero JavaScript page errors. The resumed run passed 25/25 focused Python tests after the source-citation change, superseding the interrupted run with exit status 143. The browser replay used the preserved native snapshot to verify French attribution, operations evidence and responsive navigation. Nine genuine screenshots and a three-page public report were reviewed for publication. [Evidence gallery](../evidence/README.md)

Native stale checks narrow the race between observation and mutation. The test DC did not advertise the LDAP assertion control. An external write can still occur between the final observation and APIs that lack atomic conditions. Rollback checks the recorded target identity and revision, restores only the approved field or ACE, and requires reconciliation when state differs.

## Compatibility

| Environment or capability | Status | Scope |
| --- | --- | --- |
| Windows Server 2022 with AD DS, RSAT, WinRM and trusted LDAPS on KVM | NATIVELY VERIFIED | One isolated directory, the listed discovery sections and disposable configured pilots |
| Windows 11 Home build 26200 | PARTIALLY VERIFIED | Native local inventory. The workstation remained in its existing workgroup. |
| Joined Windows workstation, effective Group Policy and encrypted LAPS backup | BLOCKED BY INFRASTRUCTURE | Requires a supported Windows client legitimately joined to the approved domain. |
| Physical, Hyper-V, VMware, Proxmox, Azure VM and AWS EC2 | IMPLEMENTED BUT UNVERIFIED | Common Windows and LDAP endpoint prerequisites. Native platform testing remains separate. |
| Five enterprise directory layouts | FIXTURE-VERIFIED | Distinct fictional domains and planning inputs |
| Multi-domain and multi-site architecture | PARTIALLY VERIFIED | Profile-level and greenfield structures. Coordinated cross-domain write operations remain outside scope. |
| Standalone Windows Server 2019 or newer greenfield workflow | BLOCKED BY INFRASTRUCTURE | Versioned plan and reviewed native commands. Requires a fresh separately authorized target. |
| Entra ID and hybrid connectors | NOT SUPPORTED | Separate connector families |
| Enterprise OIDC | PARTIALLY VERIFIED | Isolated loopback issuer with signed tokens and an existing ADIE role. Enterprise tenant acceptance remains open. |
| Live Wazuh and ARIA V3 exchange | IMPLEMENTED BUT UNVERIFIED | Requires a reachable approved collector or authorized reader for an existing ARIA review session. |

## Before and after

| Area | V2 | V3 assessment |
| --- | --- | --- |
| Innovation | Scoped document-to-change pipeline | Adds bilingual source reasoning and resource-side evidence in the same workflow. |
| Architecture | One worker, scoped LDAP | Adds a separate Windows control connector and independent native reads. Runtime remains single-instance. |
| Natural language | Annotated source trial | 35/35 requirements recalled on ordinary fictional material. Small local-model results remain below target. |
| Configuration automation | Seven verified LDAP pilot steps | Five additional native configured controls verified and reversed. |
| GPO support | Observed metadata | Pilot setting and link management read back from Windows. |
| ACL support | Observed permissions | Share and NTFS configured changes plus a measured SMB access boundary. |
| Delegation support | Read-only ACL visibility | Narrow reset-password rights with native inside and outside behavior checks. |
| Effective access intelligence | Membership paths and configured ACLs | Candidate layers, evidence and explicit unknowns. Native prediction coverage remains open. |
| Digital Twin | 68 ACL entries unresolved in V2 | 89/89 resolved after native SID collection in the same laboratory scope. Unavailable identities still carry explicit reasons. |
| Simulation | Target and dependency preview | Versioned ACL and membership projections with unknowns. |
| Greenfield | Architecture guidance | Typed infrastructure design and standalone-server workflow. Native promotion remains gated. |
| Portability | One native lab and fixture domains | Five named fixture models, still one native lab. |
| Reliability | Backup integrity and single-worker task history | Full workspace artifact restore, safer task recovery and short native scheduling evidence. |
| Security | Scoped roles, independent approvals and local sign-in | Adds signed OIDC, document digest controls and reviewed native scopes. Enterprise security review remains open. |
| Compliance | 60 controls and historical snapshots | Versioned controls, expiring exceptions and retained unknown evidence states. |
| Production readiness | Bounded pilot | Broader bounded pilot. Multi-instance recovery, load, and enterprise identity and secret operations remain unqualified. |
| Enterprise adaptability | Profile-based discovery | Bilingual inputs, generic profile fixtures and standalone design. Native portability remains limited. |
| Commercial potential | Reproducible engineering demonstration | Wider pilot capability. Customer operations, external audit and support evidence remain open. |

The 9.8/10 target is unclaimed. The observed gaps in native portability, managed Windows clients, model performance, calculated access and production endurance prevent substantiating that rating.
