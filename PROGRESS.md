# Progress

## ADIE V3

| Milestone | Current evidence |
| --- | --- |
| P0 revision | GitHub main is `eba1f821ecaaae8b516335e822d0a56795db9ac4`. The initial local V2 branch was clean at `f5fba556ce152197346ef35bbaae6cd969001a47`, the second parent of main with the same tree. The V3 branch starts at main. |
| P0 infrastructure | Fedora SELinux is Enforcing. Both existing guests were running. One DC snapshot and two workstation snapshots were listed. No guest or network configuration changed. |
| P0 implementation | V2 supports scoped OU, global group and disabled user creation, description, direct membership and account disable over LDAPS. GPOs, resource ACLs and delegation have read paths. V2 acceptance is historical evidence. |
| P1 evaluation | Fictional English, French and mixed-language inputs and human-labeled expectations are recorded before V3 extraction is evaluated. |

## ADIE V2

| Milestone | Status |
| --- | --- |
| ADIE control plane and React console | Implemented on the dedicated branch starting at `1d8a27b` |
| Native capabilities and acceptance | Extended at `30ea02b`. Independent Windows measurement matched 18 facts before validation and 18 after cleanup. |
| Pilot safety | Verified stale state, live gates, isolated writes, partial recovery and independent rollback. Removed the disposable OU and delegated account. Current profiles allow read-only discovery. |
| Windows 11 and SOC | Imported the Home endpoint probe. Confirmed receipt of one sanitized event in the existing Wazuh archive. |
| Evidence and reproducibility | The [acceptance report](docs/adie/acceptance.md), [gallery](docs/evidence/README.md), and [CI workflow](.github/workflows/adie-validation.yml) record the reviewed delivery. |

Historical work remains in the [original lab evidence index](evidence/README.md). Operational follow-through is in [HANDOFF.md](HANDOFF.md).
