# Progress

## ADIE V3

| Milestone | Current evidence |
| --- | --- |
| P0 revision | GitHub main is `eba1f821ecaaae8b516335e822d0a56795db9ac4`. The initial local V2 branch was clean at `f5fba556ce152197346ef35bbaae6cd969001a47`, the second parent of main with the same tree. The V3 branch starts at main. |
| P0 infrastructure | Fedora SELinux is Enforcing. Both existing guests were running. One DC snapshot and two workstation snapshots were listed. No guest or network configuration changed. |
| P0 implementation | V2 supports scoped OU, global group and disabled user creation, description, direct membership and account disable over LDAPS. GPOs, resource ACLs and delegation have read paths. V2 acceptance is historical evidence. |
| P1 evaluation | Fictional English, French and mixed-language inputs and human-labeled expectations are recorded before V3 extraction is evaluated. |
| P1 deterministic acceptance | 35/36 precision, 35/35 recall, 35/35 source citations and 34/35 correct typed interpretations on 20 frozen briefs. The first five-document model run returned 0/9 labeled requirements. A second local transport run is recorded separately. |
| P2 Windows pilot | Windows Server 2022 independently read back the registry setting, GPO link, SMB share ACE and NTFS ACE after four deliberate stale requests were rejected. Four initial states were independently restored and the pilot assets were removed. Scoped delegation is undergoing native diagnosis. |
| P4 discovery | Fresh native inventory contained 110 objects and 129 relationships across 31 sections. The V3 resolver mapped 88/89 ACL rows from the captured native inventory. One external principal remains unresolved. |
| P6 and P9 | Forest design and gated standalone-server tooling are implemented. Workspace restore recovered all 99 application records and 8/8 uploaded artifacts from a copy of V2 state. Native promotion requires a separately approved fresh server. |

## ADIE V2

| Milestone | Status |
| --- | --- |
| ADIE control plane and React console | Implemented on the dedicated branch starting at `1d8a27b` |
| Native capabilities and acceptance | Extended at `30ea02b`. Independent Windows measurement matched 18 facts before validation and 18 after cleanup. |
| Pilot safety | Verified stale state, live gates, isolated writes, partial recovery and independent rollback. Removed the disposable OU and delegated account. Current profiles allow read-only discovery. |
| Windows 11 and SOC | Imported the Home endpoint probe. Confirmed receipt of one sanitized event in the existing Wazuh archive. |
| Evidence and reproducibility | The [acceptance report](docs/adie/acceptance.md), [gallery](docs/evidence/README.md), and [CI workflow](.github/workflows/adie-validation.yml) record the reviewed delivery. |

Historical work remains in the [original lab evidence index](evidence/README.md). Operational follow-through is in [HANDOFF.md](HANDOFF.md).
