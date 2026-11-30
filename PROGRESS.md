# Progress

| Milestone | Status |
| --- | --- |
| ADIE control plane and React console | Implemented on the dedicated branch starting at `1d8a27b` |
| Native capabilities and acceptance | Extended at `30ea02b`. Independent Windows measurement matched 18 facts before validation and 18 after cleanup. |
| Pilot safety | Verified stale state, live gates, isolated writes, partial recovery and independent rollback. Removed the disposable OU and delegated account. Current profiles allow read-only discovery. |
| Windows 11 and SOC | Imported the Home endpoint probe. Confirmed receipt of one sanitized event in the existing Wazuh archive. |
| Evidence and reproducibility | The [acceptance report](docs/adie/acceptance.md), [gallery](docs/evidence/README.md), and [CI workflow](.github/workflows/adie-validation.yml) record the reviewed delivery. |

Historical work remains in the [original lab evidence index](evidence/README.md). Operational follow-through is in [HANDOFF.md](HANDOFF.md).
