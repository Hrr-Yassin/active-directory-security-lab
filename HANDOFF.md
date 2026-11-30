# ADIE handoff

## V3 continuation

- Branch `feature/adie-v3-enterprise-engine` starts from the verified GitHub main, `eba1f821ecaaae8b516335e822d0a56795db9ac4`. The working V2 tree was clean and identical at its feature tip.
- Follow the V3 campaign in [PROGRESS.md](PROGRESS.md). The immediate work is bilingual extraction, typed proposals and supported native pilot operations. Keep workstation licensing, effective policy, a second native environment and greenfield promotion gated on actual prerequisites.
- The existing Python environment is under `.local-lab/adie-venv`. Use authorized credential references and save raw Windows and browser captures in private runtime storage.
- The first V3 native pilot restored all four modified controls and removed its disposable objects. Configuration read-back used independent PowerShell sessions with the existing approved administrative reference. Application approvals and a distinct Windows writer identity still require a live campaign.
- Use `python -m tools.document_benchmark` to reproduce the fictional document benchmark. Use `python -m adie backup-workspace` and `restore-workspace` for an isolated recovery check. The backup includes referenced uploads and excludes runtime settings and secret files.

## V2 evidence and recovery

- The existing lab is restored. Independent Windows queries matched all 18 recorded baseline facts after cleanup. Both original guests and snapshots remain in place on the isolated network.
- The temporary managed OU and delegated account are gone. The local profiles have write execution disabled. A new write campaign requires a fresh scoped identity and authorization.
- Private runtime state, acceptance captures, generated proof and credentials are under `.adie/` or `.local-lab/` on the workstation. Start with the sanitized [acceptance report](docs/adie/acceptance.md) and [public evidence gallery](docs/evidence/README.md).
- The original Playwright run reached the backend upload and then lost Chromium's cached response body. The harness now follows the API's durable resource location, applies bounded timeouts and records HTTP, console and screenshot diagnostics. Its capture-only mode revisits completed records without executing a deployment again.
- Run `python -m pytest -q` and `npm --prefix web run build` to check an installation. See the [operations runbook](docs/adie/operations.md) for local startup, backup and native configuration. Broader platform acceptance gates are in the [roadmap](ROADMAP.md).
