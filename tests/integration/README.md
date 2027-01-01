# Integration Tests (`tests/integration/`)

## What Belongs Here

Multi-component and cross-plane interaction tests verifying `DESIGN.md` wire contracts, IPC framing, and stateful boundaries in isolation from a full host OS:

- NDJSON JSON-RPC transport over ephemeral Unix Domain Sockets (`$OKHAM_RUN_DIR/*.sock`), 1 MiB frame guard, and `SO_PEERCRED` / cgroup path verification (`DESIGN.md` §2.4)
- `objstore` + `databus` interaction: `databus wrap` spilling oversized tool output (`> 16 KiB`) to `objstore` handles (`objstore://q/...`) and secondary `handle.query` drill-down (`DESIGN.md` §3.1–3.2)
- `planbus` seam swaps (`CloneBackend`, `BudgetEnforcer`, `AuditSink`) and SQLite WAL crash-reconciliation (`DESIGN.md` §2.5 ADR-05, §3.3)
- `objstore.changes.since` / `rollback` restore events driving `ctxmgr` note invalidation (`DESIGN.md` §3.5)
- Cross-cutting `@pytest.mark.taint` and `@pytest.mark.security` integration tests: `OKHAM_TAINT_FD` pipeline propagation across `databus` + `ctxmgr`, confused-deputy checks across shared daemons, and `audit-ingestd` / `audit-queryd` credential separation

## Runtime Budget

- **Per test:** `< 2 s`
- **Full `tests/integration/` suite:** `< 60 s`

## Allowed Dependencies

- **Allowed:** Ephemeral UDS sockets inside `tmp_path` / `okham_run_dir`, temporary SQLite WAL databases, local/in-process test daemons or compiled workspace binaries, and loopback `overlayfs` fixtures when on Linux.
- **Skip rule:** Must skip cleanly with an explicit reason whenever the OS capability it needs is missing on the host. The `programs` fixture builds the workspace, so a program that exists is always tested.
- **Forbidden:** Mutating `/etc`, `/usr/bin`, host `/run/okham/`, or running destructive full-machine rollbacks.
