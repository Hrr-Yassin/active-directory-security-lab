# Optional integrations

Integration identities use scoped ADIE sessions. Use the `integration_reader` role for pull-only clients and `integration_writer` for the reviewed exchange inbox. Authorize each identity for its own organization and project. Use HTTPS for a deployed service.

## SOC and Wazuh

`GET /api/v1/projects/{project}/integrations/events?after={sequence}` returns a versioned envelope and the next cursor. Request `version=2` to use stable event identifiers, plus `format=ndjson` for line-based collectors. Read the next cursor from `X-ADIE-Next-Sequence`. With `event_signing_ref` configured, events carry an HMAC-SHA256 over canonical JSON without the signature field. A scoped consumer can record accepted or failed delivery through `POST /integrations/events/receipt`. A repeated accepted receipt is idempotent.

The payload allowlist covers discovery coverage, drift, compliance, approvals, execution and rollback. It carries the event type, severity, timestamp and sequence. Supply the NDJSON to a collector path already authorized for that feed. This installation verified one event in the existing Wazuh archive via its configured host JSON collector. [Wazuh JSON input documentation](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)

## ARIA

`GET /api/v1/projects/{project}/integrations/exchange?profile={profile}` exports sanitized asset, finding, evidence reference and approved recommendation records. `POST /api/v1/projects/{project}/integrations/exchange/inbox?profile={profile}` receives the corresponding ARIA namespace. The API treats these records as evidence exchange. A replay of the same record is idempotent. A conflicting payload for the same external identity is rejected. Evidence identifiers are opaque references into the source system.

Run `python -m adie schema --kind exchange` and `python -m adie schema --kind external-exchange` for the versioned schemas. Approval and native execution continue through ADIE’s own governance. The exchange tests exercised both directions against the ADIE API. A live ARIA client session remains an integration qualification step.

An optional `[projects.aria_read]` enrolls an exact ARIA Team API URL, a reviewed session ID and a read credential reference. A scoped integration sender can call `POST /integrations/aria/sync?profile=...`. ADIE reads `GET /api/team/{session_id}/findings` and imports only findings with current evidence and recorded human review. Imported items carry opaque references and reviewed severity categories. The ARIA health endpoint responded during V3 validation. Live findings exchange still requires an approved reader reference for an existing review session.

## OpenRouter reasoning evaluation

The project Evidence assistant sends only fixed fictional policy cases to the pinned Nemotron 3.5 Lightning free endpoint. Use the existing owner-only `.env` credential or provide `OPENROUTER_API_KEY` to the service process. Keep document inference provider blocks out of this deployment. Legacy V3 document suggestions have a separate configuration contract and historical results.

`POST /api/v1/projects/{project}/assistant/cloud-evaluation` requires assistant permission and a body containing a single `case` selector. Valid cases are `below`, `equal`, `above`, `missing`, `partial` and `stale`. The response records the deterministic baseline, the provider response classification, attribution and latency. The accepted conclusion appears only after validation. [Configuration and measured model results](cloud-evaluation.md)

`GET /api/v1/projects/{project}/snapshots/{snapshot_id}/password-length-assessment` requires assistant permission. It returns the local evidence reference, visibility, observed threshold and decision. It joins an analogous fictional evaluation from project history when available. This route performs no network call.
