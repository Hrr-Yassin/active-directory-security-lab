# Roadmap

The released write scope follows the [operations runbook](docs/adie/operations.md). Expand it only through a reviewed typed operation, independent verification, and an approved native pilot.

| Follow-up gate | Required validation |
| --- | --- |
| Managed client policy | Observe a supported domain-joined client, inspect effective Group Policy and verify authorized access and encrypted LAPS backup |
| Broader native changes | Review separate GPO, ACL and delegation connectors. Pilot against isolated resources with backups and reversal checks. |
| Infrastructure portability | Exercise fictional test identities on another approved site or domain. Verify partial failure and replication boundaries. |
| Production service | Exercise enterprise SSO, externally reviewed authorization, durable key management, recovery objectives, concurrency and retention |
| Interoperability | Test signed event relay and retries with an authorized consumer. Validate the ARIA contract with a reviewed client. |

See the [measured readiness assessment](docs/adie/acceptance.md#readiness-assessment).
