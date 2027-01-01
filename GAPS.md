# What is missing

As of 2027-01-01, with phases 1 to 6 built. The goal is that an agent does its work on Debian at
lower cost and faster, so the list begins with what decides that. [`STORIES.md`](STORIES.md) has
the state of each story.

## 1. Whole tasks do not get cheaper or faster

**This is the most important gap.** On 2026-12-29 the same agent did the same 13 tasks three times on
plain Debian and three times with okham. By the rule written before it: **no saving shown**. With
the guide in its instruction the agent solved 25 of 39 instead of 36, with 2.2 times the tokens
and 1.9 times the time per solved task. Without the guide it solved 32 of 39, which can be chance, and never
called okham by itself. One model, one machine, short tasks. A second comparison two days later, with
a short guide and 11 tasks, was no better (section 5). The raw results are not in this repository.

The measurements of parts from before are mixed:

| Part | Measured | What it means |
|---|---|---|
| Plans | Three jobs of five steps with checks: 1 call instead of 10. Bytes 2,100 instead of 3,339 for a web site, but 1,227 instead of 967 for a daily job. Time on the machine 0.3 to 0.4 s more | Saves round trips. An agent that puts all of it into one shell script has one call, too: then the gain is the report and the undo |
| Records instead of text | 17 common commands: 51,934 bytes instead of 56,365 (8 % less). 7 are shorter, 10 longer: `systemctl list-units` half, `lsblk` twice as long | Next to no gain by itself. The gain is in what follows |
| Long output | 50,000 lines become the first and last ones and a handle | The largest sure gain, but only above 16 KiB |
| Memory (`ctx`) | Six small tasks: 57 % more uncached tokens and 59 % more time than without it (ADR-88) | Costs more where the answer is a few commands away. Not measured for long work over several sessions, which it is made for |
| Leases on a model engine | Going on with a conversation 0.6 s instead of 13 s, but the engine does that by itself. Leases add nothing to llama.cpp as it is set up by default | The gain is in how a prompt is built, not in the lease |
| Running likely steps ahead | Waste stays below 10 % if every guess is wrong | How often a real agent guesses right is not known |

Since then the guide is off by default, and one of five lines was tried on new tasks. That did harm, too
(section 5). *Next step:* Okham without any guide, on new tasks and with a second model.

## 2. Built, but the gain does not reach everybody

- **A sandboxed agent cannot submit plans** (ADR-84), and so has neither the one call for many steps
  nor the undo. `databus wrap` and `plan` in turn do not use the sandbox. Today one has to choose
  between safe and fast.
- **vLLM and SGLang were tested only with stand-ins** made from their documentation. They serve many
  requests at once, so there leases could gain most, and there nothing is measured. Real engines
  so far: llama.cpp and Strata, on one card with 8 GB. How leases make room was tested only with a
  stand-in.
- **No undo on ext4**, which Debian installs by default. There are only copies to try something in.
- **About 15 commands become records with fields.** All others stay lines of text.
- **Notes that a sandboxed task writes count as untrusted**, so they can make no rules.
- **Nothing limits what an agent spends** on tokens or money. This was decided (`ST-CAP.6`, `ST-CAP.7`).

## 3. Costs that okham adds

- Each step of a plan takes about 40 ms more than the plain command.
- Each step before which a state is kept: 45 ms on btrfs, 80 ms on ZFS (median of
  200 rounds on small disks). An undo takes 0.2 to 0.3 s there.
- A plan with one step writes three audit records, about 3 KB. Nothing is written while nothing happens.
- All daemons together use about 17 MiB and less than 0.1 % of a processor when idle (30 minutes
  on ZFS).
- The run of 24 hours (`ST-AUD.13`) lasted **23 h 35 min**: on 2026-12-29 the power
  failed. By the rules written before it, a run that was cut off does not count. It
  was accepted as it is. Until then all 277 plans that were looked at had succeeded, with three
  records each, no daemon had started again, and nothing was missing in the log. After the restart
  the log was whole.
- The fixes to the records (section 6) came after that run. The version with them ran for 2 hours: 24 of 24 plans, at most 96 MiB, 0.08 % of a processor. So **the fixes
  never ran for a whole day**.
- With a plan every five minutes the memory of the daemons grows by about 16 MiB an hour, up to
  399 MiB at the end. About 12 MiB of that are their own. Nearly all the rest is file cache of
  `rollbackd`, which the kernel can take back. This was tried on another machine
  (btrfs, 4 GiB): asked for 1 GiB, 1,815 MiB became 268, and `rollbackd` went on. A run much longer than
  a day would pass the 512 MiB of `NFR-RES-003`, which counts the cache.
- The free disk space fell by about 13 MB an hour, or 1 MB a plan. Most likely these are the states
  for undo: there were about a thousand snapshots. `rollbackd` clears them after 7 days,
  after one day if the plan failed, and when the disk is 85 % full. The audit log grew by 1.2 MB a day.
  *Proposal, not built:* with 12 plans an hour, 7 days are about 2,000 plans and 2 GB. With 100
  an hour they are about 17,000 and 17 GB, and files that change much need more. So a small disk stays
  near 85 % for good. A second limit would prevent that: keep the states of the newest 500 plans, or 5 % of the
  disk, whichever is reached first, and never less than one day.

## 4. Limits of safety

- On a full btrfs or ZFS every plan is refused, also one that would clean up, until root has made
  room by hand (ADR-99).
- What left the machine cannot be undone, and neither can `/boot` and volumes in no snapshot. It is named.
- Root can read the key of the audit log and write a new log. Only an anchor that is kept elsewhere
  shows that, and sending it there is left to the administrator.
- A password that is an ordinary word, in the middle of a sentence, is not recognised as a secret.
- A password in the command of a plan is hidden in every answer, event and log, and in the database of
  `planbusd` once the plan has ended. **Until then the database has the real one**, readable by root
  only: a plan that waits for `plan confirm` or is checked again after a restart needs it. While a step
  runs, `ps` shows its command line like any other. Two copies are out of reach: a snapshot of `/var`
  that was taken meanwhile, until it is removed, and output too long for the answer, which
  `objstored` keeps as it was printed, for 6 hours, behind its handle. Better: let the command read
  the password from a file. Whoever goes back to older packages and then upgrades again keeps what
  the older ones wrote: an old database is cleaned only once.
- Between the look at a caller and its answer there is a narrow gap until `SO_PEERPIDFD` can be used
  (`crates/okham-core/src/auth.rs`).
- `objstored` still maps the index of its provenance database, which on a full btrfs can end it, as
  it ended `planbusd`. systemd starts it again.

## 5. Small gaps

- Fixed: `obj` showed `/tmp` and `/var/tmp` as empty, always, because `objstored` had folders of its
  own there (ADR-100). What it still cannot see, `/dev` above all, it names in `denied_paths`.
- **`cwd` in `processes` is NULL for nearly every process** (172 of 174), and a search by `cwd` finds
  next to nothing. Only a right to look into every process would change that. The answer now names the
  column, the number of rows and the command that root can use instead. The same goes for `pid` in
  `sockets` and `sha256` in `files`.
- Where `/proc` is mounted with `hidepid`, which Debian does not do, `processes` would have only those of
  `objstored`, and the answer would not say so.
- The record of a step in the audit log names neither the handle of its output nor the state before
  it. `plan status` has both.
- `audit-ingestd` answers no question about its health. `okhamctl doctor` sees only that it is there.
- How fast each daemon is back after `SIGKILL` was measured for `planbusd` (1.4 s) and not for all.
- Tried on Debian 13 and, with less, on Ubuntu 24.04 (ext4 only), `amd64`, in virtual machines. No
  real hardware, no `arm64`.
- A plan that names `/proc` itself (`ls /proc`) is taken for one made from outside data, because some
  files in there can be written by everybody. It waits for a person, and a dry run refuses it.
- `testbed/root.sh` is not part of the check on every push: it needs a machine that may break.
- Of the early stories, some were tried on a real machine only together (see `STORIES.md`).
- When a task in the sandbox uses up its memory, `systemctl --failed` can list `init.scope` until the
  next start. The kernel then also killed a helper that systemd had just started inside of the task.
  systemd itself goes on. Seen twice in the root tests, on ext4 and on ZFS.

### Open after the comparison of 2026-12-29

- **The search for more answers that look complete and are not** was done by reading the tables of `obj`
  once, not by testing each. Found and named in the answer: `processes.cwd`, `sockets.pid`, `files.sha256`,
  `dirs.entry_count`, places with other mounts. To do: the same query as root and as `okham-obj` for
  every column on a real machine, and a comparison; `hidepid` (above); `/proc`, `/sys` and `/dev`,
  which a search of the whole disk leaves out without a word; the other daemons.
- **A repeated query** gets its whole answer again. Why, and what it would save: ADR-102. Left to
  try: whether a hint in the program that runs the agent stops an agent that asks in circles.
- **The short guide has been measured, and did harm** (second comparison, 2026-12-31): 20 of 33 runs solved, against 24 on plain Debian, with 1.9 times
  the tokens and 1.6 times the time for each solved one. The extra cost is in runs that query `obj` a lot,
  which the guide asks for. It stays off by default. Not measured: Okham without any guide, on those tasks.
- **An answer that `obj` keeps back shows no rows, only a handle.** No agent in that comparison read one.
  They asked again instead. To try: show the first rows with it.

### Open after the rename of 2026-12-30

The rename to okham (ADR-103) was tested on 2026-12-31. [RENAME.md](RENAME.md) has the results. Seen
there, and left as it is:

- **After a power cut the step that ran is not undone by itself**, also not with `rollback_on_fail`.
  That is so on purpose (nobody knows how far it came), and the plan says so. But its `next` names
  `plan cancel ID --rollback`, and that then undoes nothing. Only its answer names the undo point,
  with which `rb snap restore SNAP --force` brings the state back. `next` should name that at once.
- **On Ubuntu 24.04 the packages do not build with its own Rust (1.75)**, although `Cargo.toml` says
  1.74: a crate in `Cargo.lock` that only Windows needs has a manifest for 1.85. They build with
  `rustc-1.85` and `cargo-1.85` from Ubuntu's archive. Either the lock file or `rust-version` is wrong.
- When `apt` was refused beside the older packages, `dpkg` still notes that `libc-bin` has a trigger to
  run. No file differs, and the next `apt` or `dpkg --configure -a` clears it.
- A log that was copied without its file flags (`tar`, most backups) can be cut again in its older
  files: `audit-ingestd` marks only the file it writes to. `audit verify` finds the cut.

## 6. Wrong facts in the records of `databus`

Found on 2026-12-28 with commands that no test had used. All were **present since phase 1**.

- Fixed: `du -h`, `free -h` and `ls -lh` lost the unit of a size, or gave a rounded one as exact
  bytes. `w` lost the line with the load, and its columns moved. A wide character in the source of a
  file system moved the columns of `df`. `dpkg` called a trigger an installation, and a removal
  without settings a purge. `findmnt --verify`, and `findmnt -t ext4` where there is none, ended with 1
  instead of 0. `systemctl show --value`, `systemctl --version` and `ip -V` gave an error although
  nothing was wrong.
- Fixed, and the worst: `id -u`, `id -Gn`, `timedatectl show` and `timedatectl list-timezones` gave an
  **empty answer and exit code 0**. `id ann bob` named only bob. `ss -m` and `du -0` gave nonsense.
  `jc` was asked for every call of a program, whatever its options were. Now it is asked only for
  calls that it can read, and an empty answer of `jc` never stands for text.
- Fixed: the records of `du` and `free` say that they are in KiB. `systemctl list-timers` gave its
  times in microseconds, and `left` was the time of the next run, not the time that is left. Now
  `next` and `last` are dates, and `left` and `passed` are gone.
- Records that say nothing never stand for something that was printed. A test in every check goes
  over all shims and all parsers.
- Still there: the records of `vmstat` name no units, as `vmstat` itself.
- Fixed: the records of `lsof` did not say whether a socket is TCP or UDP, and `last` gave "still" as
  the time of a logout and "logged" as the duration. `jc` reads neither any more; their lines go out
  as they are.
- What `jc` reads was compared word by word with Debian's text for about 300 calls, `arp`, `netstat`
  and `route` among them.

## 7. Left out on purpose

An encrypted vault for what was redacted (ADR-90), a TPM for the key, prose for the audit log by a
language model, a hint against screenshots, a hook for `dpkg`, and the measurement of a graphics card
that several share (`NFR-PERF-005`).
