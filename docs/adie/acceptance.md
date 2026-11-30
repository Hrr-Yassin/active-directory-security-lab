# ADIE engineering acceptance

This report preserves the V2 acceptance campaign. [ADIE V3 engineering acceptance](v3-acceptance.md)

The starting repository was a single-domain Active Directory Security Lab with provisioning and hardening scripts, original Windows console evidence, and a paired 16-control assessment. It used fictional departments and demonstrated 8/8 controls passing among the eight measured in both phases. The new product retains those records and uses the existing domain as an independent validation environment. [Original assessment](../../evidence/assessment.md)

ADIE adds a project-scoped FastAPI control plane, a React/TypeScript console, versioned evidence and requirements, a deterministic compiler, a durable worker, and separate Windows connectors for discovery, LDAPS execution, and independent verification. The tested profile used the existing lab's Windows Server 2022 and Windows 11 guests. Profile settings supply endpoint identity, trust, credentials, query scope and the approved managed OU. SQLite was selected for a single-workstation deployment. [Architecture](architecture.md)

## Campaigns

| Campaign | Result | Boundary |
| --- | --- | --- |
| **A. Native discovery** | A restored native snapshot recorded 110 entities, 129 directory relationships and 30/31 observed sections. Windows measurements independent of the collector agreed with 18/18 selected forest, topology, identity, ACL, share, policy and agent facts. The original Wazuh and Sysmon services were running. | One existing Server 2022 domain controller. Effective LAPS backup evidence was unavailable. Inventory says what each profile could observe. |
| **B. Document to configuration** | The annotated fictional brief produced 13 correct source-linked entries, two conflicting statements and a missing owner. A human resolved the conflicts and published 11 requirements. The parser suite exercised all eight requested formats. | One annotated end-to-end brief. The measured parser results apply to those source lines. |
| **C. AS-IS versus TO-BE** | Before deployment, five missing and two different findings matched the pilot's expected state. After deployment, 7/7 supported desired items matched. Four approved design items had explicit unsupported outcomes before and after. | The comparison used the authorized OU and evidence linked to the native snapshot. |
| **D. Native deployment** | The browser-driven plan applied 7/7 operations through scoped LDAPS. Independent Windows queries verified 7/7. Supported changes created test OUs, groups and a disabled account and managed its direct membership. | GPO, authorization policy, resource ACL and delegation writes were outside the approved pilot. Their design inputs and native observations remain available. |
| **E. Security, recovery and rollback** | Seven named boundary attempts were rejected, including requester self-approval, execution without approval, expired approval, stale live state, duplicate execution, an out-of-scope target and a failed live gate. Rollback verified 7/7 reversals. A controlled directory conflict following a successful first operation was recorded, reversed and independently checked. Cleanup removed the delegated operator and OU and matched 18/18 pre-pilot facts. | Native post-rollback verification is separate from fixture-based checks of interrupted tasks and organization access. |
| **F. Drift** | An authorized Windows-side description change produced one native object modification with two evidence references. ADIE recorded the change and a remediation recommendation. The test reverted the description. | Drift monitoring is observational. The scheduler was exercised through an automated test and native discovery was started manually through the product. |
| **G. Identity lifecycle** | A fictional joiner plan staged a disabled account and had 5/5 independently verified operations. The mover's old and new grants were verified 2/2. An access review retained one observed grant with zero writes. Offboarding independently verified account disable and grant removal. | One disposable identity. Production HR integration and native password onboarding are outside this release. |
| **H. SOC** | The existing Wazuh JSON collector archived 1/1 sanitized event from the actual rollback workflow. Versioned SOC and ARIA endpoints were also exercised with scoped actors. | The Wazuh configuration and both peer repositories were preserved. The campaign exercised the ARIA contract with an ADIE client. Native ARIA ingestion remains unverified. |
| **I. Portability** | Two logical inventory rehearsals used different domain names, OU layouts and role names. The compiler produced the exact same supported operations for repeated input. Format fixtures and the annotated brief exercised syntax variations. | Rehearsals were fixture-based. Native forest creation and a second AD environment were outside the available lab. |
| **J. Visible browser** | Chromium exercised login, native discovery and graph, document upload, requirement review, desired state, comparison, simulation, independent approval, native LDAP apply, independent verification, compliance, drift, reporting, rollback and audit. Reviewed captures show completed execution records. | The first acceptance run progressed through upload, then the Chromium inspector evicted the response body. The harness now follows the API resource location with finite timeouts and diagnostics. |

## Measured outcomes

| Metric | Result |
| --- | --- |
| Inventory accuracy | 18/18 sampled independently measured facts agreed on Server 2022. Rechecked 18/18 after cleanup. |
| Native discovery coverage | 30/31 requested sections observed on Server 2022. Windows 11 Home build 26200 had 10/11 sections observed, with effective LAPS unavailable and domain membership false. |
| Collection failures | Three native negative cases had the expected result. Invalid credentials and an LDAP-only account without WinRM authorization were denied. An unavailable endpoint reported unavailable. |
| Requirement extraction | Precision 13/13 and recall 13/13 on the annotated fictional source. Source attribution 13/13. Both annotated conflict statements were flagged, with 0/11 false flags among the other entries in that source. |
| Comparison accuracy | Initial outcomes matched the expected classifications for 11/11 approved items, including the four design-only items. Seven supported outcomes matched the native result after apply. Following scope cleanup, 0/7 previously supported requirements falsely appeared compliant. |
| Simulation and deployment | One native plan predicted seven supported operations. LDAP reported success for 7/7 and independent Windows verification confirmed 7/7. Read-only access graph derived 21 links from observed permissions, with 68 entries unresolved to collected principals or targets. |
| Rollback and recovery | 7/7 reversals for the native run, plus 1/1 reversal after the controlled two-operation failure. Independent Windows evidence verified both campaigns. |
| Compliance | 60 catalog controls, including 16 from the lab. The restored DC returned 35 compliant, 15 non-compliant, 2 unknown, 4 not tested and 4 not applicable. A locally measured audit catalog resolved 28/28 referenced audit subcategory identifiers to their Windows labels. |
| Authorization | 7/7 named browser and native safety attempts were rejected. Separate automated tests exercise cross-organization and cross-role boundaries. |
| Task latency | Four completed DC collection attempts took 53.27 to 82.70 seconds on the isolated lab. The seven-operation apply took 7.40 seconds, rollback 7.46 seconds. |
| Resource use | The running single-process API and worker measured approximately 103 MiB RSS at an observed point in the acceptance campaign. These results concern one workstation and one directory. |
| Model usage | The local Ollama trial returned one source-linked draft on two selected fictional excerpts. It used 455 reported tokens and 0 USD in provider charges after explicit consent. Without consent, the API returned HTTP 403. This validates the workflow. Model precision and recall remain unmeasured. |
| Browser acceptance | Visible Chromium 158 on Wayland completed the deployment acceptance journey with zero page errors. The read-only capture mode checked completed receipts, native endpoint details, configured access and mobile navigation. |
| Backup | A native runtime database backup passed SQLite integrity check, retained versioned records and used owner-only permissions. |

The capture denominators count executed cases and selected evidence sections. They do not extrapolate to another directory, another model, or production load. [Sanitized machine-readable results](../evidence/adie-validation.json) · [Reviewed screenshots](../evidence/README.md)

## Support and limits

| Area | Status |
| --- | --- |
| Isolated existing Windows Server 2022 and one AD DS domain | **VERIFIED** for the read and write scope documented here |
| Windows 11 Home | **PARTIALLY VERIFIED** through a native local probe. Domain-join and managed effective policy require a supported Windows edition. |
| Windows discovery on physical, Hyper-V, VMware, Proxmox and cloud hosts | **IMPLEMENTED BUT UNVERIFIED** through Windows management and LDAP interfaces |
| Multi-domain and multisite AD, applied policy on joined member workstations | **IMPLEMENTED BUT UNVERIFIED** for the documented collection paths. Cross-domain execution and consolidated authorization remain outside this release. |
| Model-free evidence assistant and local Ollama provider | **VERIFIED** with real project evidence and one local model call. A remote provider requires configuration, data-sharing approval and its own validation. |
| Wazuh and ARIA | **VERIFIED** for one existing Wazuh collector path and the local versioned exchange contracts. **IMPLEMENTED BUT UNVERIFIED** for a live ARIA consumer. |
| Native GPO, resource ACL and delegation writes, native greenfield forest creation, and Entra ID | **NOT SUPPORTED** |

Effective authorization depends on the resource, token, policy and evaluated permissions. ADIE displays configured entries and observed membership paths with provenance. Enterprise SSO, HA, retention automation, independent tenancy review, ongoing compatibility testing and production recovery objectives remain deployment gates. The Fedora host kept SELinux enforcing, the lab network stayed isolated, and the original VM snapshots were preserved. The live pilot profiles now allow read-only discovery. [Native validation runbook](native-validation.md) · [Security](../../SECURITY.md)

## Readiness assessment

This is a project self-assessment, using equally weighted scores from 0 to 10. Zero means no implemented or evidenced capability, five means a usable lab capability with limited validation, and ten requires independent, release-grade validation at the relevant deployment scope. The target is 9.8/10. The measured evidence supports **8.1/10** for the current bounded portfolio release.

| Criterion | Before | After | Evidence and remaining gate |
| --- | ---: | ---: | --- |
| Innovation | 6 | 9 | Connects sourced business requirements to a native, reversible directory workflow. |
| Architecture | 5 | 9 | Profile-based connectors and durable separated stages. Multi-instance architecture remains open. |
| Active Directory discovery | 3 | 9 | 18/18 selected facts independently matched, with per-section coverage from the two existing guests. |
| Document intelligence | 0 | 8 | Eight formats and annotated extraction, one local model trial, and one annotated native journey. |
| Configuration comparison | 2 | 9 | Versioned desired state, snapshot changes, evidence-backed gaps, and safe unknown states. |
| Configuration automation | 5 | 8 | Seven operations applied and reversed. Broader write families require independent pilots. |
| Real infrastructure integration | 7 | 9 | Two existing guests reused and one actual Wazuh archive receipt. |
| Security | 6 | 8 | Scoped writes with independent approvals, negative checks and cleanup. Independent tenant review remains open. |
| Compliance | 5 | 8 | Sixty evidence-driven controls and historical evaluation. Some client controls remain unavailable. |
| Reliability | 5 | 8 | Durable task history, controlled failure recovery, and verified backup integrity. HA and recovery targets remain open. |
| Frontend quality | 1 | 9 | Browser-tested React console with interactive graph, reports and light and dark themes. |
| Enterprise adaptability | 2 | 7 | Generic native connector, two fixture domains, approved scopes, and optional integration. Second native environment pending. |
| Production readiness | 2 | 6 | Usable bounded pilot with tests and operations docs. External security and scale checks remain open. |
| Commercial potential | 1 | 6 | Reproducible product workflow and deployment boundaries. Customer pilot and support validation remain open. |
