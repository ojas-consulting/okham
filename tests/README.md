# Agent-Native Debian Test Pyramid (`tests/`)

This directory implements the verification pyramid for the Agent-Native Debian project prior to implementation, aligned with [`SPEC.md`](../SPEC.md), [`DESIGN.md`](../DESIGN.md), [`TRD.md`](../TRD.md), and [`STORIES.md`](../STORIES.md).

## Test Pyramid Overview

```text
                    /\
                   /  \      L4: system / E2E (tests/system/)
                  /    \     Full stack on disposable Debian container/VM
                 /------\    Excluded by default; gated by OKHAM_SYSTEM_TESTS=1
                /        \
               /  integr. \  L3: integration (tests/integration/)
              /   (RPC /   \ Cross-plane UDS sockets, WAL, seam swaps
             /   sockets)   \ Skips with reason when component is absent
            /----------------\
           /  story / contract \  L2: story (tests/stories/)
          /  (145 STORIES.md    \ 1:1 gates per story: runs the Rust
         /     acceptance tests) \ graduates to PASSED as stories land
        /-------------------------\
       /          unit             \ L1: unit (tests/unit/)
      /   (fast, pure, zero I/O)    \ Pure helpers, codecs, lattice math, linters
     /_______________________________\

  Cross-cutting markers across layers:
    - property : Hypothesis / fuzz invariants (lattice axioms, bounds, round-trips)
    - taint    : Provenance taint propagation, anti-laundering, command-sink gates
    - security : Confused-deputy, least-privilege sandboxing, redaction, tamper-evidence
```

## Layer Rules & Budgets

| Layer | Directory | Marker | Runtime Budget | Allowed Dependencies | Absent / Gate Behavior |
|---|---|---|---|---|---|
| **Unit** | [`tests/unit/`](unit/README.md) | `@pytest.mark.unit` | `< 50 ms`/test, `< 5 s` total | Python stdlib, `okham.*`, fakes, `hypothesis` (no I/O, sockets, or daemons) | Must always run and pass |
| **Story / Contract** | `tests/stories/` | `@pytest.mark.story` + plane marker | one `cargo test` per story (first one compiles) | `cargo` + the Rust story test `crates/<crate>/tests/st_*.rs` | `SKIPPED` until a Rust story test exists |
| **Integration** | [`tests/integration/`](integration/README.md) | `@pytest.mark.integration` | `< 2 s`/test, `< 60 s` total | Ephemeral UDS sockets, SQLite WAL, local test daemons, Linux loopback fixtures | Skips with explicit reason when component is absent |
| **System / E2E** | [`tests/system/`](system/README.md) | `@pytest.mark.system` | `10 s – 10 min` (+ soak lanes) | Disposable Debian stable container/VM, `systemd`, `cgroups v2`, `btrfs`/`zfs`, `AppArmor`, `auditd` | Excluded by default (`-m "not system"`); skips unless `OKHAM_SYSTEM_TESTS=1` |

Cross-cutting suites (`@pytest.mark.property`, `@pytest.mark.taint`, `@pytest.mark.security`) are placed in the layer matching their dependencies (`unit` for pure lattice/redaction properties, `integration` for cross-daemon `OKHAM_TAINT_FD` / confused-deputy checks, `system` for full-OS escape tests).

## Marker Reference (`strict_markers = true`)

Pytest configuration in [`pyproject.toml`](../pyproject.toml) enforces `--strict-markers` and `--strict-config`. [`tests/conftest.py`](conftest.py) automatically applies directory layer markers and per-plane story markers before `-m` filtering runs.

- **Layer markers:** `unit`, `integration`, `story`, `system`
- **Per-plane story markers (`tests/stories/`):**
  - `core` (`test_core.py`, `ST-CORE.1`, `ST-CORE.2a`–`ST-CORE.2e`, `ST-CORE.3`–`ST-CORE.12`, 16 stories)
  - `databus` (`test_dat.py`, L2 `ST-DAT.1`–`ST-DAT.17`, 17 stories)
  - `objstore` (`test_obj.py`, L1 `ST-OBJ.1`–`ST-OBJ.20`, 20 stories)
  - `compat` (`test_cmp.py`, L7 `ST-CMP.1`–`ST-CMP.11`, 11 stories)
  - `planbus` (`test_pln.py`, L3 `ST-PLN.1`–`ST-PLN.17`, 17 stories)
  - `rollback` (`test_rlb.py`, L4 `ST-RLB.1`–`ST-RLB.19`, 19 stories)
  - `ctxmgr` (`test_ctx.py`, L5 `ST-CTX.1`–`ST-CTX.13`, 13 stories)
  - `caps` (`test_cap.py`, L6 `ST-CAP.1`–`ST-CAP.18`, 18 stories)
  - `audit` (`test_aud.py`, L8 `ST-AUD.1`–`ST-AUD.14`, 14 stories)
- **Cross-cutting markers:** `property`, `taint`, `security`

## `tests/stories/`: how a story passes

The implementation is Rust, so each story's acceptance test is a Rust integration test,
one file per story, and `tests/stories/conftest.py` runs it in place of the Python body:

| Story state | What pytest reports |
|---|---|
| No `crates/<crate>/tests/st_<plane>_<n>.rs` yet | `SKIPPED` — "not started" |
| None, and `STORIES.md` says `*(Dropped` | `SKIPPED` — "dropped" |
| Rust story test exists and passes | `PASSED` |
| Rust story test exists and fails (build error or assertion) | `FAILED` |
| Listed in `tests/stories/known_gaps.json` | `XFAIL` with that reason; `XPASS` fails, so remove the entry once it passes |
| Rust story test says `SKIPPED: reason`, because this machine lacks root or a tool | `SKIPPED` with that reason, "not tested on this machine" |
| Not on Linux | `SKIPPED` — run the testbed instead |

Mapping: `ST-CORE.2a` → `crates/okham-core/tests/st_core_2a.rs`, `ST-OBJ.3` →
`crates/okham-objstore/tests/st_obj_3.rs` (plane → crate table in `tests/stories/conftest.py`).
The bridge runs `cargo test -p <crate> --test <file> -- --include-ignored`, so tests that are
`#[ignore]`d as known gaps (to keep `scripts/check.sh` green) still count against the story.

The Python bodies in `tests/stories/test_*.py` are the original acceptance sketches against a
Python API that was never built; they are kept as references for writing each Rust story test
and are not executed.

To finish a story: write its Rust story test from the criteria in `STORIES.md`, make it pass,
and (if it was a known gap) delete its `known_gaps.json` entry.

**Why this changed:** previously every story test was `xfail(strict=True)` and imported a
Python module that does not exist, so every story — implemented or not, building or not —
reported `XFAIL` and the suite always passed.

## Running the Pyramid (`uvx pytest`)

Run the default suite from the repository root (`unit` + `integration` + `story`; excludes `system` by default via `-m "not system"`):

```bash
uvx pytest
```

Run each pyramid layer individually:

```bash
# L1: Unit tests
uvx pytest -m unit
# or by directory:
uvx pytest tests/unit

# L2: Story/contract tests (all 145 stories)
uvx pytest -m story
# or by directory:
uvx pytest tests/stories

# L3: Integration tests (skips absent components with reason)
uvx pytest -m integration
# or by directory:
uvx pytest tests/integration

# L4: System/E2E tests (skipped unless OKHAM_SYSTEM_TESTS=1)
uvx pytest -m system
```

Run system/E2E tests when targeting a disposable Debian container or VM:

```powershell
# PowerShell
$env:OKHAM_SYSTEM_TESTS = "1"
uvx pytest -m system
```

```bash
# Bash / Debian container
OKHAM_SYSTEM_TESTS=1 uvx pytest -m system
```

Run a single plane's story contracts or a single story:

```bash
uvx pytest -m objstore
uvx pytest -m "story and caps"
uvx pytest tests/stories/test_cap.py -k test_st_cap_10
```

Run cross-cutting suites, list known gaps, and get coverage:

```bash
# Cross-cutting property / taint / security suites
uvx pytest -m property
uvx pytest -m "taint or security"

# List known-gap stories (XFAIL) and not-started stories (SKIPPED)
uvx pytest tests/stories -rxs

# Coverage report (using settings in pyproject.toml)
uvx --with pytest-cov pytest --cov

# List all registered markers
uvx pytest --markers
```

Run every pyramid layer in order with a consolidated report (Windows / PowerShell):

```powershell
.\scripts\run-tests.ps1
# Include live system/E2E execution (sets OKHAM_SYSTEM_TESTS=1 for the run):
.\scripts\run-tests.ps1 -IncludeSystem
```
