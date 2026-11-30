# ADIE handoff

- The existing lab is restored. Independent Windows queries matched all 18 recorded baseline facts after cleanup. Both original guests and snapshots remain in place on the isolated network.
- The temporary managed OU and delegated account are gone. The local profiles have write execution disabled. A new write campaign requires a fresh scoped identity and authorization.
- Private runtime state, acceptance captures, generated proof and credentials are under `.adie/` or `.local-lab/` on the workstation. Start with the sanitized [acceptance report](docs/adie/acceptance.md) and [public evidence gallery](docs/evidence/README.md).
- The original Playwright run reached the backend upload and then lost Chromium's cached response body. The harness now follows the API's durable resource location, applies bounded timeouts and records HTTP, console and screenshot diagnostics. Its capture-only mode revisits completed records without executing a deployment again.
- Run `python -m pytest -q` and `npm --prefix web run build` to check an installation. See the [operations runbook](docs/adie/operations.md) for local startup, backup and native configuration. Broader platform acceptance gates are in the [roadmap](ROADMAP.md).
