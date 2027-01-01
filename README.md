# Okham

Okham adds a layer for AI agents to an ordinary Debian: the system answers in SQL, commands give records
instead of terminal output, several steps run as one plan with checks, a change can be undone, a
command can be put in a sandbox, and a signed log says what happened. Debian itself stays as it is: no own
kernel, no fork, nothing in `/bin` or `/usr/bin` is changed.

**This is an experiment, version 0.2.0. Try it in a virtual machine, not on a machine you care about.**
Nobody uses it in production, and nobody outside of the project has reviewed its security.

## Does it make an agent cheaper or faster?

**No, not as far as it was measured.** That was the hope at the beginning. Twice the same agent did the same
tasks on plain Debian and on Debian with Okham, by rules that were written down before:

| | Plain Debian | With Okham |
|---|---|---|
| 2026-12-29, 13 tasks, 3 times each | 36 of 39 solved | 25 of 39 with a long guide for the agent, 32 of 39 without one |
| 2026-12-31, 11 other tasks, 3 times each | 24 of 33 solved | 20 of 33 with a guide of five lines |
| Tokens for each solved task | | 2.2 times as many with the long guide, 1.9 times with the short one |
| Time for each solved task | | 1.9 times as long with the long guide, 1.6 times with the short one |

That fewer tasks were solved with the short guide can be chance. It was one model, one machine and short tasks.
So both guides are off by default. What Okham does offer is in the list below: undo, trial runs, a sandbox,
and a log that shows when somebody has changed it. [`GAPS.md`](GAPS.md) begins with this and has all that is
missing.

## Install it

You need Debian 13 on `amd64`, in a virtual machine that you can throw away. Undo needs `/` on btrfs or ZFS.
On ext4, Debian's default, everything else works. There are no ready packages yet, so you build them, which
takes a few minutes and about 1 GB of disk:

```sh
git clone https://github.com/ojas-consulting/okham.git
cd okham
sh testbed/setup-debian.sh                       # Rust and what else the build needs, with apt
sh scripts/packages.sh build ~/packages
sudo sh scripts/packages.sh install ~/packages
sudo okhamctl doctor                             # asks every service if it is well
```

`doctor` calls `databus` unreachable, which does not run by itself, and on ext4 also `rollback`, because
there is no undo. Then try:

```sh
sudo obj "SELECT name, rss_bytes FROM processes ORDER BY rss_bytes DESC LIMIT 5"
sudo plan dry-run --step='echo hello >/etc/motd'      # what would change, without changing it
sudo plan submit --step='echo hello >/etc/motd' --check='grep hello /etc/motd'
sudo audit tail --prose                          # what happened, in sentences
```

- **Undo:** `sudo /usr/share/okham/rollback/setup-volumes` says what it would set up, and does it with `--apply`.
- **Away with it:** `sudo apt-get purge 'okham-*' python3-okham` removes everything but the audit logs in
  `/var/log/okham`.
- **Ubuntu 24.04** works too, tried less. Build there with `rustc-1.85` and `cargo-1.85`.
- **Only a look, in a container:** [`testbed/README.md`](testbed/README.md) has that, and more to try.

## What works

- **`databus wrap -- COMMAND`** runs a command without a terminal and prints JSON records
  instead of text. Output that is too long is stored and comes back as a handle. Handles
  expire after six hours, or earlier if newer ones need the room. `obj handle pin` keeps one.
- **`obj "SELECT ..."`** asks the running system in SQL: files, processes, packages,
  systemd units and the journal. `objstored` answers, and only reads.
  `obj lineage PATH` says what made a file, as far as dpkg knows or a daemon recorded it.
  Agent tasks see packages, units, their own processes and the files below the paths in
  their manifest, unless `/etc/okham/objstored.conf` opens more. The manifest needs
  `"capabilities": {"ipc_scopes": ["objstore:ro"]}`, next to `fs` and `net`.
- **`cap task run --manifest=FILE -- COMMAND`** runs a command in a sandbox: as a user of
  its own, without the files, processes and network of the machine, except for what the
  manifest names. `cap --help` shows a manifest. What ran, and which hosts it asked for,
  is in `/var/log/okham/caps/audit.jsonl`.
- **`capsd`** gives every such task a signed token (`OKHAM_CAP_TOKEN`) that says what it
  may do. It is good for that one task and only while it runs. `capsd` tells other daemons
  whether a token is good. `cap task run` needs it, or `--without-token`. `objstored`
  refuses tasks without a good token.
- **`plan submit`** runs several commands with checks in one call, and answers
  with one report: what ran, which checks failed and why, and which steps are left. Each
  step is a systemd unit of its own and runs as whoever submitted the plan. Only root may
  submit plans, and users named with `planbusd --allow-user=NAME`; agent tasks cannot yet.
  `plan dry-run` tries a plan in a copy of the system and says what it would change. What
  looks like a password is hidden in every answer, and not kept once the plan has ended. With
  `/` on btrfs or ZFS a step with `"rollback_on_fail": true` is undone when it fails, and
  the answer says what is and is not as before. `plan --help` has examples. For a single lookup, run
  the command itself: a plan only adds to the answer.
- **`rb`** shows the states that `rollbackd` keeps of the system, goes back to one, and makes
  copies to try something in. It needs `/` on btrfs or ZFS and two volumes of their own:
  [`volumes.md`](share/rollback/volumes.md). What left the machine, or is in no file, is
  not undone but named. `rb --help` has the commands.
- **`ctx`** is a memory for agents: `ctx note put` keeps what took effort to find out, and
  `ctx assemble WORDS` gives back what matters for a step, in as many tokens as asked for.
  When a file, package or unit that a note is about changes, the note is outdated. Text
  from outside stays marked as such. `ctxmgrd` keeps the notes of each user and task apart.
  A sandboxed task needs `"ctxmgr:notes"` in `ipc_scopes`. `ctx --help` has the rest.
- **`cap-human`** is for the person: data from outside becomes a command only when a person has
  read the action and allowed it, once. No agent can answer in their place.
- **`audit tail`** says what happened, with `--prose` in sentences for people, and `audit verify` whether
  somebody has changed the log. Secrets are taken out before anything is written. Every record is signed and holds on to the one before it. Only root reads the log, and
  who is named in `/etc/okham/audit-queryd.conf`. `audit-admin` changes the key.
- **Shims** are familiar command names in `/usr/local/okham/bin`. An agent task has them
  first in `PATH`, and so has a shell that sets `OKHAM_SHIMS=1` and reads
  `/usr/local/okham/path.sh`. The agent gets records and a pipe gets the text of the
  command, with the same exit code. `compat list` shows what is different. For the plain
  command use `OKHAM_COMPAT=passthrough ls` or `/usr/bin/ls`: that changes the format
  only, and never what the sandbox allows or what the audit log says. A person who logs in
  gets `OKHAM_MODE=human` and Debian as it is.
- **`libdatabus.so`** and `databus.h` print the same records from C: `cc program.c -ldatabus`.
- **`import okham`** in Python: `okham.obj.query(sql, params)`, `okham.plan.submit(plan)` and
  `okham.ctx.search(query)`, `okham.caps.taint.get(path)`. It needs nothing but Python
  (package `python3-okham`).
- **`okhamctl doctor`** asks every daemon if it is well.
- **`scripts/packages.sh`** makes Debian packages of all this, and installs them. See
  [`testbed/README.md`](testbed/README.md).

## What does not work, or not yet

[`GAPS.md`](GAPS.md) has all of it, what matters most first. In short:

- No saving of tokens or time was shown, see above.
- No undo on ext4. What left the machine is never undone.
- `databus wrap` and `plan` do not use the sandbox: a command has all the rights of whoever starts it.
- Nothing limits what an agent spends on tokens or money.
- It was tried in virtual machines only, on `amd64` only.

143 of the 145 stories in [`STORIES.md`](STORIES.md) are built. Budgets for tokens and money
(ST-CAP.6 and 7) were dropped. Of the model engines in ST-CTX.8 and 9, vLLM and SGLang were only
tested with stand-ins.

Every server identifies its callers through the kernel before it runs anything
(ST-CORE.6). One narrow gap remains until `SO_PEERPIDFD` can be used: see "A gap that
remains" in `crates/okham-core/src/auth.rs`.

The core depends on `rustix` only, `objstore` and `planbus` also on Debian's SQLite and
`caps` on `ed25519-dalek` (`DESIGN.md` ADR-09, ADR-10 and ADR-16).

Each story's acceptance test is a Rust integration test at
`crates/<crate>/tests/st_<plane>_<n>.rs`; `tests/stories/` runs them (see
`tests/README.md`).

## Security problems

Please report them in private, not in an issue: [`SECURITY.md`](SECURITY.md) says how.

## Licence

Apache License 2.0, see [`LICENSE`](LICENSE). Copyright 2026 ojas-consulting.

## The documents

| File | What is in it |
|---|---|
| [`GAPS.md`](GAPS.md) | What is missing, what does not pay, and the limits of safety |
| [`testbed/README.md`](testbed/README.md) | Try it, test it, measure it, attack it |
| [`SPEC.md`](SPEC.md) | The idea at the beginning. Its aims are aims, not results |
| [`DESIGN.md`](DESIGN.md) | How it is built, and every decision with its reason (the ADRs) |
| [`TRD.md`](TRD.md), [`STORIES.md`](STORIES.md), [`TASKS.md`](TASKS.md) | Requirements, stories with their tests, and tasks |
| [`RENAME.md`](RENAME.md) | The project was called agentos-* before 0.2.0 |

## Layout policy: `/bin` and `/usr/bin` are NEVER modified

This workspace builds userland crates only. It never modifies, replaces, diverts,
symlinks over, or writes to anything under `/bin` or `/usr/bin`. Debian's own
binaries in those directories stay untouched so that `apt` and `dpkg` upgrades
and maintainer scripts remain 100% clean. There is no custom kernel, no kernel
module, no custom kernel headers, and no distro fork.

## Workspace layout

```text
.
├── Cargo.toml                 # workspace root manifest (members, edition, MSRV, lints)
├── README.md                  # this file
├── scripts/
│   ├── check.sh               # fmt, clippy, build, doc, test; warnings are errors
│   └── packages.sh            # build, install and try out the Debian packages (ST-CORE.12)
├── debian/                    # what is in which package
├── share/                     # agent-guide.md, agent-reference.md: for an agent, off by default;
│                              # compat/registry.json: what becomes of each command
├── systemd/                   # okham.slice and one unit per daemon (ST-CORE.8)
├── sysusers.d/                # the daemons' users
├── tmpfiles.d/                # /run/okham and the well-known socket paths
├── schemas/                   # JSON Schemas of every record (ST-DAT.4)
├── src/okham/               # the Python package (ST-CMP.8)
└── crates/
    ├── okham-audit/         # audit plane: what happened, for people, and nobody can change it unseen (ST-AUD)
    ├── okham-caps/          # security plane: the sandbox and its tokens, `cap`, `capsd` (ST-CAP)
    ├── okham-compat/        # compatibility plane: the shims and their launcher (ST-CMP)
    ├── okham-databus/       # output plane: the `databus` program (ST-DAT)
    ├── okham-libdatabus/    # output plane for C programs: libdatabus.so
    ├── okham-objstore/      # query plane: `objstored` and `obj` (ST-OBJ)
    ├── okham-planbus/       # interaction plane: `planbusd` and `plan` (ST-PLN)
    ├── okham-rollback/      # reliability plane: `rollbackd` and `rb`, undo and copies (ST-RLB)
    ├── okham-ctxmgr/        # memory plane: `ctxmgrd` and `ctx` (ST-CTX)
    └── okham-core/          # shared cross-plane foundations crate
        ├── Cargo.toml         # one dependency: rustix, on Linux
        ├── tests/             # one acceptance test per story: st_core_<n>.rs
        └── src/
            ├── lib.rs         # crate root + module declarations
            ├── audit_sink.rs  # local JSONL audit log (ST-CORE.10)
            ├── auth.rs        # who is calling: SO_PEERCRED, pidfd, cgroup (ST-CORE.6)
            ├── bin/           # okhamctl
            ├── doctor.rs      # okhamctl doctor (ST-CORE.11)
            ├── health.rs      # health payload + sd_notify (ST-CORE.7)
            ├── ids.rs         # canonical prefixed ids, ULIDs (ST-CORE.2a-2e)
            ├── ipc.rs         # NDJSON UDS JSON-RPC transport (ST-CORE.5)
            ├── packaging.rs   # empty; ST-CORE.12 lives in debian/
            ├── schema.rs      # timestamps + schema tags (ST-CORE.3)
            ├── seams.rs       # clone, budget and audit traits + mocks (ST-CORE.9)
            ├── systemd.rs     # empty; ST-CORE.8 lives in systemd/
            ├── taint.rs       # caps.taint.v1 lattice (ST-CORE.4)
            ├── time.rs        # empty; ST-CORE.3 lives in schema.rs
            └── workspace.rs   # stub (ST-CORE.1 check target)
```

## Edition and MSRV

- `edition = "2021"` (pinned in `[workspace.package]`).
- `rust-version = "1.74"` — the oldest stable rustc that supports
  `[workspace.lints]`. Stock Debian stable ships `rustc`/`cargo` at or above
  this version from its own packages, so a clean build and unit-test run exit
  `0` on stock Debian stable with no nightly toolchain and no custom kernel
  headers.

## Running the check target

```sh
chmod +x scripts/check.sh   # first time only
./scripts/check.sh
```

The runner performs format lint (`cargo fmt --check`), lint (`cargo clippy`),
a clean debug build (`cargo build --all`), and the unit tests (`cargo test --all`).
`rustfmt` and `clippy` are skipped with a note when they are not installed, so
the build and unit-test steps still exit `0` on a minimal Debian stable host.
With `CI` set in the environment, a missing one fails the run instead.

The tests that need root and real btrfs and ZFS pools are not in it. `testbed/root.sh` runs them, and
has to before a larger merge: see [`testbed/README.md`](testbed/README.md).
