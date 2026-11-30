# ADIE evidence gallery

## V3 visible Chromium

The browser used the existing read-only Server 2022 connection and fictional French and English documents. The native Windows configuration and rollback results are documented separately in the [V3 engineering report](../adie/v3-acceptance.md).

| View | Capture |
| --- | --- |
| Native discovery dashboard | [Enterprise overview](screenshots/adie-v3-native-overview.png) |
| French source and typed interpretation | [Extracted requirements](screenshots/adie-v3-french-requirements.png) · [Requirement review](screenshots/adie-v3-source-trace.png) |
| English policy and cross-document conflict | [Reviewed sources](screenshots/adie-v3-cross-document-review.png) |
| AS-IS and TO-BE | [Comparison](screenshots/adie-v3-configuration-comparison.png) · [Simulation](screenshots/adie-v3-simulation.png) |
| Native ACL graph | [Configured access and principals](screenshots/adie-v3-directory-access.png) |
| Greenfield workflow | [Prerequisites and design](screenshots/adie-v3-greenfield.png) |
| Operations and reporting | [Runtime evidence](screenshots/adie-v3-operations.png) · [Public PDF](adie-v3-public-report.pdf) |

## V2 evidence

These 1920×1080 images are captures of the running console in visible Chromium. Directory views show Windows measurements from the isolated lab. Source documents and disposable identity names are fictional. Deployment views show retained execution records after cleanup.

| View | Evidence |
| --- | --- |
| Enterprise overview | [Light theme](screenshots/adie-overview.png) · [Dark theme](screenshots/adie-overview-dark.png) |
| Native discovery | [Infrastructure inventory](screenshots/adie-native-inventory.png) · [Domain controller health](screenshots/adie-controller-health.png) · [Organizational units](screenshots/adie-organizational-units.png) · [Windows 11 endpoint](screenshots/adie-windows-endpoint.png) |
| Digital twin | [Directory topology](screenshots/adie-digital-twin.png) · [Configured access graph](screenshots/adie-configured-access.png) |
| Document intelligence | [Upload and parsing](screenshots/adie-document-upload.png) · [Source-linked requirements](screenshots/adie-extracted-requirements.png) · [Conflicts and clarification](screenshots/adie-requirement-conflict.png) |
| Architecture and planning | [Approved architecture and YAML](screenshots/adie-architecture-and-code.png) · [AS-IS and TO-BE comparison](screenshots/adie-configuration-comparison.png) · [What-if simulation](screenshots/adie-what-if.png) |
| Deployment and verification | [Sealed plan](screenshots/adie-plan-review.png) · [Independent approval](screenshots/adie-independent-approval.png) · [Execution and verification](screenshots/adie-execution-verification.png) · [Verified rollback](screenshots/adie-rollback.png) · [Audit history](screenshots/adie-audit-history.png) |
| Ongoing operations | [Configuration drift](screenshots/adie-drift.png) · [Compliance history](screenshots/adie-compliance.png) · [Identity lifecycle](screenshots/adie-identity-lifecycle.png) · [Evidence assistant](screenshots/adie-evidence-assistant.png) |
| Reporting | [Report preview](screenshots/adie-report.png) · [Public PDF](adie-public-report.pdf) · [Sanitized metrics](adie-validation.json) |

[Acceptance report](../adie/acceptance.md) · [Original lab evidence and native PowerShell screenshots](../../evidence/README.md)

The [native Windows 11 PowerShell capture](screenshots/native-win11-platform-and-agents.png) records the Home edition, unjoined state and the running Wazuh and Sysmon services.
