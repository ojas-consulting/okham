# From agentos to okham (ADR-103)

The project is called Okham, and so is everything in it since version 0.2.0. This file says what
was renamed, what that means for a machine with the older packages, where the old name stays, and
what was tested.

The older packages were never published, so this matters only to machines from the time of development.

`scripts/rename-to-okham.py` did the rename. It can run again.
With `--check` it names every old name that `scripts/old-name-allowed.txt` does not allow, and a
test does that in every full check.

## Inventory

4,183 mentions on 3,816 lines in 512 of 650 files, and 505 paths.

| What | Before | Now |
|---|---|---|
| Crates, modules, Python | `agentos-core` ..., `agentos_core` ..., `import agentos` | `okham-core`, `okham_core`, `import okham` |
| Errors in Python | `AgentOsRpcError` ... | `OkhamRpcError` ... |
| Programs | `agentosctl`, `agentos-shim` | `okhamctl`, `okham-shim`. All others (`obj`, `plan`, `cap`, `rb`, `ctx`, `databus`, `compat`, `audit`) keep their names |
| Packages | `agentos-*`, `python3-agentos` | `okham-*`, `python3-okham` |
| Users and groups | `agentos-obj`, `-bus`, `-plan`, `-ctx`, `-audit`, `-audit-read` | `okham-...` |
| Directories | `agentos` in `/etc`, `/var/lib`, `/var/log`, `/run`, `/usr/libexec`, `/usr/share`, `/usr/local` | `okham` |
| Sockets | `/run/agentos/*.sock` | `/run/okham/*.sock` |
| Environment | `AGENTOS_*` | `OKHAM_*` |
| Units and slices | `agentos.slice`, `agentos-t...`, `agentosrun-...`, `agentosplan-...` | `okham...`. The daemons keep their names |
| AppArmor, audit rules | `agentos-t...`, keys `agentos-exec` ... | `okham-t...`, `okham-exec` ... |
| btrfs | `@agentos`, `/agentos-rollback`, `/agentos-audit` | `@okham`, `/okham-rollback`, `/okham-audit` |
| ZFS | `POOL/agentos`, `-rollback`, `-audit`, the property `agentos:at` | `POOL/okham` ..., `okham:at`. The snapshots are `@snap-...` as before |
| Tags on files | `security.agentos.taint`, `user.agentos.taint` | `security.okham.taint`, `user.okham.taint` |
| What signatures are for | `agentos caps.grant.v1` ... | `okham caps.grant.v1` ... |
| Syscall profile in manifests | `agentos-default-v1` | `okham-default-v1` |
| Audit log, schemas | nothing: it signs `okham.audit.record.v1` since the first record | the same |

## Decisions

1. **Only for new installations.** There is no upgrade from `agentos-*`. Those systems stay as they
   are, on their last version, 0.1.0.
2. **The new packages stop beside the older ones.** Every package looks for `agentos-*` packages and
   their directories before it is unpacked, names what it found, and changes nothing. They do not
   say `Conflicts:` or `Replaces:`, because `apt` could then remove the older packages, and a purge
   of those deletes notes, plans, keys and all undo points.
3. **The code does not know the old name.** No old variable, command, path, key or signature works.
   That is also true for tags on files: `security.agentos.taint` says nothing here. A file with
   only that tag counts as one without a tag, so as external unless it is part of the system.
4. **History stays.** Old changelog entries keep the old name.

## Where the old name stays

`scripts/old-name-allowed.txt` has the list: this file, the script and its list, the test of it,
ADR-103, the changelog, the note in the README, and the check in the packages.

## Tested on 2026-12-31

In new virtual machines with Debian 13 (6.12), one for each file system. The run of two hours
under load (btrfs) is good: 24 plans and 24 refusals, each in the log, no gap, no service restarted, no
secret in the log, at most 97 MiB of memory for all services together and 0.1 % of a processor. It was the
third start. Two power cuts broke off the first two, after 76 and 93 minutes, both good until then.

| | ext4 | btrfs | ZFS |
|---|---|---|---|
| full check `testbed/ci.sh`, packages, `lintian` | good, once for all | | |
| new installation, upgrade by a plan, purge, installation after that (`packages.sh check`) | good | good | good |
| tests as root (`testbed/root.sh`) | 100 good, 9 need btrfs or ZFS | all 109 | all 109 |
| the whole system | 10 of 10 | 9, and 1 is only for ext4 | 9, and 1 is only for ext4 |
| `testbed/redteam.py` | 87 of 87 stopped | 87 of 87 | 87 of 87 |
| what `obj` says against `ls`, `find` and `sha256sum`; 240 commands against Debian's | as before the rename | the same | the same |
| undo points, clones, undo of a failed step | no undo there | good | good |
| a restart: every service comes back, no record, note, plan or undo point is lost | good | good | good |
| the power cut in the middle of a plan | good, see GAPS.md | the same | the same |
| `okham-*` beside `agentos-*`, by `apt install`, `apt-get -y` and `dpkg -i`; also with only the old log left | stops, no file changed | the same | not tried |
| `audit verify` over the whole log at the end | VERIFIED | VERIFIED | VERIFIED |

One real fault was found and corrected: a plan called a command that failed at once "did not
start". The packages were also built on Ubuntu 24.04, installed on a new one with its own
kernel (ext4), tested with the whole system and the attacks, restarted and purged: good.

Two real power cuts of the host, at 06:58 and 08:39 UTC, met a machine on btrfs twice and one on ext4
once. All services came back by themselves, no unit failed, and `audit verify` passed, also against an
anchor from before the cut. No plan was running then. The cut in the middle of a plan is a test of its own.

On ext4 one root test failed at first, because the test run itself was disturbed; alone it was good.

Not tested: real hardware, `arm64`, an Ubuntu that people already use, and the safeguard on ZFS.
