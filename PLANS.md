# Delivery plan

| Stage | Evidence |
| --- | --- |
| Build the control plane and console | [Architecture](docs/adie/architecture.md), dedicated Git branch |
| Validate the existing domain and endpoint | [Native validation](docs/adie/native-validation.md), independent counts and supported endpoint observations |
| Approve and exercise the temporary pilot | [Campaign results](docs/adie/acceptance.md) for apply, stale and expired attempts, partial failure, rollback and lifecycle |
| Verify monitoring and integrations | Drift capture, compliance catalog, local model consent and actual Wazuh receipt in the acceptance report |
| Review and release | Public evidence, local regression checks, GitHub pull request and passing CI before merge |

The underlying lab's original provisioning and security hardening procedures are available in [historical documentation](docs/deployment.md).
