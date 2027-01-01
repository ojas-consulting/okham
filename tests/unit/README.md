# Unit Tests (`tests/unit/`)

## What Belongs Here

Fast, deterministic, strictly isolated tests of pure functions, codecs, validators, and state machines across all planes:

- Canonical prefixed ID generation/parsing (`t-`, `p-`, `s-`, `objstore://q/`, `snap-`, `clone-`, `ctx-`, `kvl-`, `gr-`, `ev-`, `au-`) and `SchemaTag` parsing (`DESIGN.md` §2.4.2)
- Pure taint lattice math (monotonic join, bitmask operations, `caps.taint.v1` normalization; `DESIGN.md` §3.6.3)
- `databus` record/error/summary envelope serialization, exit-code mapping (`124`, `126`, `127`, `137`), ANSI/CR stripping
- `objstore` SQLite read-only authorizer policy & bounded `files` scan validation (`DESIGN.md` §3.1)
- `planbus` schema validation, DAG cycle detection, and submit-time vacuous check linting (`DESIGN.md` §3.3)
- `rollback` scope exclusion validation and `btrfs`/`zfs` argument-list quoting (`DESIGN.md` §3.4)
- `ctxmgr` greedy token-budget packing and tier-transition validation (`DESIGN.md` §3.5)
- `audit` canonical JSON digest, redact-before-sign patterns/entropy rules, and template humanizer rendering (`DESIGN.md` §3.8)
- Cross-cutting `@pytest.mark.property` (Hypothesis invariants) and `@pytest.mark.taint` / `@pytest.mark.security` pure-logic tests

## Runtime Budget

- **Per test:** `< 50 ms`
- **Full `tests/unit/` suite:** `< 5 s`

## Allowed Dependencies

- **Allowed:** Python stdlib, `pytest`, project library code (`okham.*`), in-memory fakes/test doubles, `hypothesis` (for `@pytest.mark.property` tests).
- **Forbidden:** Network sockets, live UDS daemons (`/run/okham/*.sock`), subprocess spawning, `systemd`/D-Bus, `btrfs`/`zfs`, `AppArmor`, GPU hardware, or host state mutation.
