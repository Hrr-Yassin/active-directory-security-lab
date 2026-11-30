# Progress

## ADIE V3

| Milestone | Current evidence |
| --- | --- |
| P0 revision | GitHub main is `eba1f821ecaaae8b516335e822d0a56795db9ac4`. The initial local V2 branch was clean at `f5fba556ce152197346ef35bbaae6cd969001a47`, the second parent of main with the same tree. The V3 branch starts at main. |
| P0 infrastructure | Fedora SELinux is Enforcing. Both existing guests were running. One DC snapshot and two workstation snapshots were listed. No guest or network configuration changed. |
| P0 implementation | V2 supports scoped OU, global group and disabled user creation, description, direct membership and account disable over LDAPS. GPOs, resource ACLs and delegation have read paths. V2 acceptance is historical evidence. |
| P1 evaluation | Fictional English, French and mixed-language inputs and human-labeled expectations are recorded before V3 extraction is evaluated. |
| P1 document acceptance | 35/36 precision, 35/35 recall, 35/35 source citations and 34/35 correct typed interpretations on 20 frozen briefs. Both earlier local model trials matched 0/9 labeled requirements. A separate smoke test of server-owned citations returned two cited drafts and 0/2 expected typed intents. |
| P2 Windows pilot | Five configured controls were independently read back and restored. All five stale revision requests were rejected. Separate fictional-identity checks verified SMB allow and deny behavior, and LDAPS password reset inside and outside the delegation. |
| P3 workstation | Same-day native evidence confirmed Windows 11 Home build 26200 and workgroup membership. The owner chose to retain Home. |
| P4 and P5 | 110 native objects, 129 relationships, 30/31 observed sections and 18/18 post-cleanup inventory matches. Fresh SID collection resolved 89/89 ACL rows. The two native access predictions stayed unknown. |
| P6 and P7 | Five enterprise models passed fixture checks. The native standalone assessment excluded the existing controller. A new forest needs separately authorized standalone infrastructure. |
| P8 and P9 | Four scheduled read-only collections, an isolated workspace restore with 99/99 records and 8/8 uploads, and an isolated OIDC provider trial. SQLite WAL remained the storage choice. |
| P10 | Versioned event receipts and a reviewed-findings ARIA reader. ARIA health responded. Live scoped peer exchange lacks a reader reference and a reachable verified Wazuh collector. |
| P11 | The completed local checkpoint passed 61 Python tests, the TypeScript build, Windows syntax checks and visible Chromium. A focused resumption run passed 25/25 Python tests, clearing the interrupted run with exit status 143. Nine reviewed V3 screenshots and a public PDF are in the gallery. |

## ADIE V2

| Milestone | Status |
| --- | --- |
| ADIE control plane and React console | Implemented on the dedicated branch starting at `1d8a27b` |
| Native capabilities and acceptance | Extended at `30ea02b`. Independent Windows measurement matched 18 facts before validation and 18 after cleanup. |
| Pilot safety | Verified stale state, live gates, isolated writes, partial recovery and independent rollback. Removed the disposable OU and delegated account. Current profiles allow read-only discovery. |
| Windows 11 and SOC | Imported the Home endpoint probe. Confirmed receipt of one sanitized event in the existing Wazuh archive. |
| Evidence and reproducibility | The [acceptance report](docs/adie/acceptance.md), [gallery](docs/evidence/README.md), and [CI workflow](.github/workflows/adie-validation.yml) record the reviewed delivery. |

Historical work remains in the [original lab evidence index](evidence/README.md). Operational follow-through is in [HANDOFF.md](HANDOFF.md).
