# System / E2E Tests (`tests/system/`)

## What Belongs Here

Full-stack, multi-plane end-to-end tests executed inside a **disposable Debian GNU/Linux (stable) container or VM**:

- `DESIGN.md` §4 End-to-End Scenarios:
  - **Scenario A:** Safe package install (`apt-get install nginx`) via `planbus` → `rollback` CoW snapshot → `databus` → `objstore` provenance → `systemd` check → `audit verify`
  - **Scenario B:** External web prompt-injection attempt tagged `external` (`data-only`), preserved across `ctxmgr`, blocked at `caps` command sink, and verified out-of-band via `cap-human`
  - **Scenario C:** Speculative N-way `btrfs`/`zfs` clone race, GPU KV-cache reuse/eviction, winner promotion, and `ctxmgr` post-rollback invalidation
- `TRD.md` OS-level acceptance & chaos gates:
  - Dual CoW backend parity (`btrfs` vs `zfs` loopback pools, `NFR-CMP-003`)
  - `.deb` install/purge lifecycle and `dpkg --verify` zero-modification check (`NFR-CMP-001`, `NFR-MNT-001`)
  - `SIGKILL` daemon recovery, power-loss rollback reconciliation (`NFR-REL-001`, `NFR-REL-003`)
  - Cross-cutting `@pytest.mark.taint` / `@pytest.mark.security` red-team sandbox & grant-attack suites (`NFR-SEC-001..006`)
  - Benchmark & soak targets (`objbench`, round-trip count, `cgroup.kill <= 500 ms`, 24h idle RSS/CPU)

## What Runs Today

Install first: `sh scripts/packages.sh build DIR`, then `sh scripts/packages.sh install DIR` as root.

- `test_installed_planes.py` tests the daemons that exist, as installed: it has to pass.
- `test_e2e_debian_stack.py` needs the whole stack, and passes where `/` is on btrfs or ZFS and the package for that is installed. On ext4 there is no undo: it says `undo not available on ext4`, tests everything else, and tests that a plan which asks for an undo is told that it gets none.

## Runtime Budget

- **Per test / scenario:** `10 s – 10 min` (soak/benchmark suites may take longer in dedicated CI lanes)
- **Default selection:** **Excluded by default** (`-m "not system"` in `pyproject.toml`) and gated behind `OKHAM_SYSTEM_TESTS=1` (or `--run-system`).

## Allowed Dependencies

- **Allowed:** Disposable Debian stable container or QEMU/KVM VM with stock kernel 6.x, `systemd`, `cgroups v2`, `AppArmor`, `libseccomp2`, `nftables`, `auditd`, `btrfs-progs` / `zfsutils-linux`, installed `okham-*` `.deb` packages, and optional GPU runtime.
- **Forbidden:** Running directly on a developer workstation or persistent host outside a disposable test environment.
