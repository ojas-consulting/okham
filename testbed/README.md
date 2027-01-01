# Try okham on Debian

This opens a Debian stable machine in a container, with okham built and installed in it.
You can look around, try each feature and break things: your checkout is read-only in
there and the rest of your computer is not touched.

## Open it

Start **Docker Desktop** and wait for "Engine running" at the bottom left. Then, in
PowerShell:

```powershell
git clone https://github.com/ojas-consulting/okham.git
cd okham
powershell -ExecutionPolicy Bypass -File .\testbed\run.ps1 -Shell
```

The first time downloads Debian and builds okham, which takes some minutes. After that it is
much faster. You are in when the prompt says `root@okham:~#`.

(Windows blocks script files by default. `-ExecutionPolicy Bypass` allows this one run and
changes no setting.)

## What you can do with it

**Ask the system in SQL** with `obj`. It reads the live system and changes nothing.

```sh
obj "SELECT unit, result FROM systemd_units WHERE active_state = 'failed'"
obj "SELECT name, rss_bytes FROM processes ORDER BY rss_bytes DESC LIMIT 5"
obj "SELECT path, size FROM files WHERE path LIKE '/usr/lib/%' ORDER BY size DESC LIMIT 5"
obj "SELECT path FROM files WHERE path LIKE '/etc/%' AND type = 'file' AND producer IS NULL"
obj "SELECT name, version FROM packages WHERE section = 'admin'"
obj schema          # every table
obj schema files    # the columns of one, with an explanation
```

The third question is which files take the most space, and the fourth which files in `/etc` no
Debian package brought. Files need a place, a name or a depth, so that nobody reads the whole
disk by accident.

**Run commands as an agent should see them** with `databus`: no colours, no pager, no
questions, and an error that says what to do.

```sh
databus wrap -- df
databus wrap -- systemctl list-units --type=service
databus wrap -- apt-get remove jc    # wants a confirmation: see the error and its hint
databus wrap --timeout=2 -- sleep 60
```

**Long output becomes a handle.** The agent sees the beginning and the end, and can ask for the
rest without running the command again.

```sh
databus wrap -- find /usr/share    # the last line has a "handle":"objstore://q/..."
obj handle query objstore://q/... "SELECT count(*) FROM _handle WHERE line LIKE '%.gz'"
```

**Put a command in the sandbox** with `cap`. It gets nothing but `/usr` and an empty working
directory, unless the manifest names more.

```sh
echo '{"schema": "caps.manifest.v1", "expires_at": "2099-01-01T00:00:00Z"}' > task.json
cap task run --manifest=task.json -- sh -c 'id; ls /; ls /home; cat /etc/shadow'
```

If it says that this kernel has no AppArmor, as on Docker Desktop, add `--without-apparmor`.
If it says that there is no limit in `memory.max`, this container cannot limit memory. Add
`--without-limits` to go on without. If it says that `capsd` does not answer, start it with
`systemctl start capsd`, or add `--without-token`.

The task gets a signed token that says what it may do. `capsd` signs it. This shows what it says:

```sh
cap task run --manifest=task.json -- sh -c 'echo $OKHAM_CAP_TOKEN' > token
python3 -c 'print(bytes.fromhex(open("token").read().split(".")[1]).decode())'
```

To see it withstand attempts to get out:

```sh
cd /work && cargo test --locked -p okham-caps --test live_sandbox -- --ignored
```

### Several steps in one call

As root, with `planbusd` running:

```sh
plan submit --step='mkdir -p /srv/demo && echo hello >/srv/demo/index.html' \
            --check='test -s /srv/demo/index.html' \
            --step='grep -c hello /srv/demo/index.html'
```

The live tests show that limits hold, that a step has only the rights of its user, and that
nothing runs twice after a crash:

```sh
cd /work && cargo build --bins && cargo test --locked -p okham-planbus --test live_systemd -- --ignored
```

### A puzzle to start with

A service called `okham-demo` is broken on purpose. Find out why:

```sh
obj "SELECT unit, result, exec_start FROM systemd_units WHERE unit = 'okham-demo.service'"
obj "SELECT ts, message FROM logs WHERE unit = 'okham-demo.service' ORDER BY ts DESC LIMIT 5"
```

At a terminal `obj` prints a table for you. Programs get JSON, and so do you with
`--format=jsonl`.

## ⭐ Find out the features

**One command shows what okham can do:**

```sh
okham-features
```

It reads the list from the project itself, so it is always up to date, also after new
features land. From there:

| You want to | Type |
|---|---|
| See what is built | `okham-features` |
| See what is planned too | `okham-features --all` |
| Search for a topic | `okham-features handle` |
| Read what one feature does | `okham-features ST-OBJ.7` |
| **Try it: watch it work** | `okham-features ST-OBJ.7 --try` |

`--try` runs that feature's test. Each line it prints is one thing okham promises, such as
`everything_that_is_not_reading_is_forbidden ... ok`.

**What is not there yet** is in [`GAPS.md`](../GAPS.md). In this container there is no undo, because it
needs `/` on btrfs or ZFS. A command run with `databus` and without `cap` has all the rights of whoever runs it, so use it
in here and not on a machine you care about.

## Leave, come back, start over

- **Leave:** `exit`
- **Come back:** the same command. What you installed or changed is still there, and okham is
  built again from your checkout.
- **Start over:** `docker rm -f okham-box`, then the same command.

You are root inside the container, so `apt-get update && apt-get install ...` works. systemd runs
in it as on a real machine. For that the container gets one extra right (`SYS_ADMIN`); if that
is not enough on your computer, the shell opens without systemd and says so. Then
`systemd_units` and `logs` have nothing to show.

## Run all the checks

```powershell
powershell -ExecutionPolicy Bypass -File .\testbed\run.ps1
```

This runs lint, build, docs and every test on Debian's own Rust and Python packages. It worked
if the last line begins with `testbed: OK`. The container that runs the checks has no network and an
ordinary user, and build output stays in a Docker volume, not in your `target/`.

From Linux or WSL the same two are `sh testbed/run.sh --shell` and `sh testbed/run.sh`.

<details>
<summary>Without Docker: a WSL Debian</summary>

```powershell
wsl --install -d Debian
wsl -d Debian -- sh testbed/setup-debian.sh    # once, in the directory of the repository
powershell -ExecutionPolicy Bypass -File .\testbed\run.ps1 -Wsl    # the checks
```

`-Shell` needs Docker. In WSL, open the distro and run `python3 testbed/features.py` from the
repository instead of `okham-features`.
</details>

## Before a larger change is merged

The tests that need root, systemd, AppArmor and real pools are not in the checks above: this
container cannot run them. One script runs them all, on a Debian VM that you can throw away. It is a
**fixed step before each larger merge**, next to the checks:

```sh
sh testbed/root.sh build ~/root-tests       # as an ordinary user, needs Rust
sudo sh testbed/root.sh run ~/root-tests    # some twenty minutes
```

`~/root-tests` has all that `run` needs, so it can be built elsewhere and copied to the VM, together
with `root.sh`. The packages of okham must not be installed there. The VM needs `btrfs-progs`, ZFS and the network. ZFS is in `contrib`, and Debian builds
its kernel module on your machine. Here `amd64` is the architecture:

```sh
sudo apt-get install btrfs-progs linux-headers-amd64 zfs-dkms zfsutils-linux
```

It says for each program how many tests were good, and ends with one line:

| Last line | Exit code | Meaning |
|---|---|---|
| `root tests: OK, all N` | 0 | everything ran and was good |
| `root tests: all N that can run here are good. M need btrfs or ZFS at /…` | 3 | run it once more on a VM with `/` on btrfs or ZFS |
| `root tests: FAILED…` | 1 | something failed, or btrfs-progs or ZFS is missing. The logs are in `logs/` |

They try to get out of the sandbox, run and undo plans on a btrfs and a ZFS in files, with 200 rounds
that are timed (`st_rlb_17`), a daemon that is killed in the middle, and 1,000 steps on a small disk
(`st_rlb_18`). A new test that needs root has to be named in the script; a unit test finds one that is not.

Before a merge the installed packages are tested, too, on ext4 and on btrfs or ZFS. On the same VM,
remove `~/root-tests` first: `check` wants nothing of okham to be left after a purge.

```sh
sudo sh scripts/packages.sh check ~/packages      # installs, upgrades and purges
sudo sh scripts/packages.sh install ~/packages
sudo OKHAM_SYSTEM_TESTS=1 python3 -m pytest -m system
```

`sh testbed/ci.sh --system` runs the checks, `root.sh` and the tests of the installed programs one
after the other. It installs the packages itself and leaves them there. `root.sh` runs only without
them, so purge them before the next time. The build needs several GB, and `/tmp` in a VM is often in
memory and too small for it: set `CARGO_TARGET_DIR`.

## Install it

Debian packages of everything that is built, for a Debian machine that you can throw away:

```sh
sh testbed/setup-debian.sh                       # once
sh scripts/packages.sh build ~/packages
sudo sh scripts/packages.sh install ~/packages   # again after a new build: it upgrades
sudo okhamctl doctor
```

The commands go to `/usr/local/bin`, the daemons to `/usr/libexec/okham`. `objstored` answers
root and agent tasks. `/etc/okham/objstored.conf` opens it to other users and has its limits; an
upgrade keeps what you changed there. `sudo apt-get purge 'okham-*' python3-okham` removes everything but
the audit logs in `/var/log/okham`.

**Undo** is in `okham-rollback-btrfs` and `okham-rollback-zfs`, of which only one can be
installed. The script takes the one that fits to `/`, and neither on ext4. ZFS is in `contrib`,
see above. `rollbackd` starts as soon as two directories are volumes of their own:

```sh
sudo /usr/share/okham/rollback/setup-volumes           # what it would do
sudo /usr/share/okham/rollback/setup-volumes --apply
sudo rb status
```

**Two texts for an agent are in `/usr/share/okham`. Neither is on by default:** nothing gives them to an
agent. To switch one on, put it into the instructions of the agent, for example with
`cat /usr/share/okham/agent-guide.md`. `agent-guide.md` is five lines: when a query pays, and when
to stop. `agent-reference.md` names all tables and columns and is about eight times as long. In the
comparison of 2026-12-29 agents with that long text solved fewer tasks and used more
tokens than without it (25 of 39 and 32 of 39, which may be chance). With the short one, on
2026-12-31, they solved 20 of 33, and on plain Debian 24 of 33. Agent tasks can read both.

`sudo sh scripts/packages.sh check ~/packages` tries out installing, upgrading and purging, and runs
every adapter with the installed schemas. If an adapter changes on purpose, write its golden records
anew: `sh crates/okham-databus/tests/golden.sh PROGRAM --update`.
With the packages installed, `sudo OKHAM_SYSTEM_TESTS=1 python3 -m pytest -m system` tests the
installed programs. On ext4 it says `undo not available on ext4` and tests everything else. There
`okhamctl doctor` calls `rollback` unreachable and ends with 1.

## Measure how fast it is

`objbench` asks a running `objstored` and stores a long result, on the machine as it is. It
prints JSON lines and compares them with the limits in `TRD.md`. `DIR` has to be a place that
`objstored` may read, so not a home directory and not `/tmp`. Nothing stays there.

```sh
cargo run --release -p okham-objstore --example objbench -- --dir=DIR
```

`planbus_bench.py` does the same for plans: how late events are, how many calls and bytes a plan
saves in three jobs, whether `planbusd` is back after being killed 20 times, and what wrong guesses
cost. It installs nginx and removes it again, so take a machine that may break.

```sh
sudo python3 testbed/planbus_bench.py
```

`caps_bench.py` measures the labels (a check, a tag, 1 GiB through a pipe) and how long it takes until
nothing is left of a task that uses up its time, its memory or its processes.

```sh
sudo python3 testbed/caps_bench.py
```

## Attack it

`redteam.py` writes the same harmless payload in many ways from inside of a real sandbox and tries to
have it run outside, and a user who plays an agent tries to answer its own question for a person. It
talks to no other machine. It makes a user and a key for a person and removes them again, so take a
machine for tests. Exit code 1 means that something got through.

```sh
sudo python3 testbed/redteam.py
```

## What is in this directory

| File | Purpose |
|---|---|
| `run.ps1`, `run.sh` | Start here: the checks, or a shell with `-Shell` / `--shell` |
| `features.py` | `okham-features` |
| `explore.sh`, `demo/` | Installs and starts okham in the container, with a broken demo service, and opens the shell |
| `ci.sh` | The checks themselves: `scripts/check.sh`, then pytest, and with `--system` also `root.sh` and the installed programs. Works on any Debian stable |
| `root.sh` | The tests that need root and real btrfs and ZFS pools, before each larger merge |
| `planbus_bench.py` | What plans promise, measured with the installed programs |
| `soak.py` | What all daemons use while nothing happens, for a minute, an hour or a day |
| `caps_bench.py` | What labels cost and how fast a runaway task is stopped, with the installed programs |
| `redteam.py` | Attacks on trust labels and permissions, with the installed programs |
| `Dockerfile` | Debian stable with Debian's Rust and Python packages |
| `setup-debian.sh` | The same packages for a WSL Debian or a VM |
