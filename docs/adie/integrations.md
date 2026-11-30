# Optional integrations

Integration identities use scoped ADIE sessions. Use the `integration_reader` role for pull-only clients and `integration_writer` for the reviewed exchange inbox. Authorize each identity for its own organization and project. Use HTTPS for a deployed service.

## SOC and Wazuh

`GET /api/v1/projects/{project}/integrations/events?after={sequence}` returns a versioned envelope and the next cursor. Request `format=ndjson` to write one event per line and read the next cursor from `X-ADIE-Next-Sequence`. Deduplicate by source and sequence for the current project. Advance the cursor after the consumer acknowledges its input. With `event_signing_ref` configured, events carry an HMAC-SHA256 computed over canonical JSON without the signature field.

The payload allowlist covers discovery coverage, drift, compliance, approvals, execution and rollback. It carries the event type, severity, timestamp and sequence. Supply the NDJSON to a collector path already authorized for that feed. This installation verified one event in the existing Wazuh archive via its configured host JSON collector. [Wazuh JSON input documentation](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)

## ARIA

`GET /api/v1/projects/{project}/integrations/exchange?profile={profile}` exports sanitized asset, finding, evidence reference and approved recommendation records. `POST /api/v1/projects/{project}/integrations/exchange/inbox?profile={profile}` receives the corresponding ARIA namespace. The API treats these records as evidence exchange. A replay of the same record is idempotent. A conflicting payload for the same external identity is rejected. Evidence identifiers are opaque references into the source system.

Run `python -m adie schema --kind exchange` and `python -m adie schema --kind external-exchange` for the versioned schemas. Approval and native execution continue through ADIE’s own governance. The exchange tests exercised both directions against the ADIE API. A live ARIA client session remains an integration qualification step.

## Model access

By default the control plane starts without a provider. Configure `[projects.model_provider]` for a loopback or approved HTTPS provider that implements JSON-schema chat completions and model listing. The API requires excerpt selection and consent on each request. Hosts, ordinary directory evidence, credentials and unselected text stay outside the input path. The redaction step strips common identity strings. Review the chosen excerpts before authorizing any external transfer.

```toml
[projects.model_provider]
id = "local-model"
base_url = "http://127.0.0.1:11434/v1"
model = "your-installed-model"
daily_tokens = 30000
timeout = 45
```

External calls require explicit remote configuration. External use of ordinary uploaded documents requires its own setting. Billable providers require an authorized cost ceiling. ADIE reserves the token and cost budget before dispatch, holds estimates for ambiguous attempts and records reported usage when supplied. Provider responses can create proposals for manual review. [Ollama API compatibility](https://docs.ollama.com/api/openai-compatibility)
