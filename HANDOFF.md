# ADIE handoff

## V3 continuation

- Branch `feature/adie-v3-enterprise-engine` starts from the verified GitHub main, `eba1f821ecaaae8b516335e822d0a56795db9ac4`. The working V2 tree was clean and identical at its feature tip.
- The V3 acceptance checkpoint is in [PROGRESS.md](PROGRESS.md). The interrupted Python run exited with status 143. The saved full run passed 61/61 before the source-citation change, and the focused resumption run passed 25/25 afterward.
- The existing Python environment is under `.local-lab/adie-venv`. Use authorized credential references and save raw Windows and browser captures in private runtime storage.
- The V3 pilots restored all five Windows controls and removed their disposable objects. Separate SMB and LDAPS checks confirmed expected allow and deny behavior. The post-cleanup native check matched 18/18 baseline facts. Live API execution through a distinct enrolled Windows writer remains a qualification step.
- Use `python -m tools.document_benchmark` to reproduce the fictional document benchmark. Use `python -m adie backup-workspace` and `restore-workspace` for an isolated recovery check. The backup includes referenced uploads and excludes runtime settings and secret files.
- Two held-out local model runs matched 0/9 labeled requirements each. After the citation transport change, a separate French and English smoke test produced two source-linked drafts with 0/2 correct typed interpretations. Keep deterministic and model measurements separate when extending acceptance.
- GitHub delivery uses the reviewed V3 report, machine-readable validation and the browser gallery. Further native prerequisites include an approved writer identity, a domain-capable client, a standalone forest target, another forest and scoped peer transport. The full scope and evidence are in the [V3 report](docs/adie/v3-acceptance.md).

## V2 evidence and recovery

- The existing lab is restored. Independent Windows queries matched all 18 recorded baseline facts after cleanup. Both original guests and snapshots remain in place on the isolated network.
- The temporary managed OU and delegated account are gone. The local profiles have write execution disabled. A new write campaign requires a fresh scoped identity and authorization.
- Private runtime state, acceptance captures, generated proof and credentials are under `.adie/` or `.local-lab/` on the workstation. Start with the sanitized [acceptance report](docs/adie/acceptance.md) and [public evidence gallery](docs/evidence/README.md).
- The original Playwright run reached the backend upload and then lost Chromium's cached response body. The harness now follows the API's durable resource location, applies bounded timeouts and records HTTP, console and screenshot diagnostics. Its capture-only mode revisits completed records without executing a deployment again.
- Run `python -m pytest -q` and `npm --prefix web run build` to check an installation. See the [operations runbook](docs/adie/operations.md) for local startup, backup and native configuration. Broader platform acceptance gates are in the [roadmap](ROADMAP.md).
