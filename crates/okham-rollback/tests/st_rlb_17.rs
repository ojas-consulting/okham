//! ST-RLB.17 — the same on btrfs and on ZFS, and how long it takes.
//!
//! Acceptance criteria (STORIES.md):
//! - 100% of `rollback` Must-FR tests pass on both `btrfs` and `zfs` pools.
//! - Benchmark reports p50/p95 across 200 snapshot/restore/clone cycles on each backend.
//! - Skips cleanly with explicit message only when loopback tools/privileges are absent in
//!   unprivileged dev shells.
//!
//! | Requirement | Test |
//! |---|---|
//! | `FR-RLB-001` one interface for both | all of them: what they saw has to be the same |
//! | `FR-RLB-002` dry run and difference | `a_dry_run_says_what_would_change_and_changes_nothing` |
//! | `FR-RLB-003` snapshots, audit log | `a_step_is_seen_and_taken_back_and_the_audit_log_stays` |
//! | `FR-RLB-004` undo after a failure | `a_plan_whose_check_fails_leaves_everything_as_it_was` |
//! | `FR-RLB-006` clones and races | `a_clone_…`, `the_best_of_three_becomes_real_…` |
//! | `FR-RLB-007` clean-up | `a_full_disk_is_emptied_and_what_is_pinned_stays` |
//! | `FR-RLB-008` what nobody can undo | `a_step_that_cannot_be_undone_says_so` |
//!
//! Each of them has a real disk in a file, a real `rollbackd` and the systemd of this machine.
//! `OKHAM_SYSTEM_TESTS=1` turns what would be skipped into a failure.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/daemon.rs"]
mod daemon;
#[path = "common/pools.rs"]
mod pools;

use daemon::{both, does, program, request, say, sh, text, traces, valid, Daemon};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::seams::{CloneBackend, CloneDiff, SeamError};
use okham_databus::wrap::{Spill, Stored};
use okham_planbus::engine::Engine;
use okham_planbus::plan::Plan;
use okham_planbus::runner::{SystemdRunner, User};
use okham_planbus::store::{PlanRow, PlanState, Store as Plans};
use okham_rollback::clones::Clones;
use okham_rollback::dry_run::DryRun;
use okham_rollback::race::{Approach, Ended, Race};
use okham_rollback::runner::System;
use okham_rollback::scope::Scopes;
use okham_rollback::snapshot::Kind;
use okham_rollback::undo::Wanted;
use pools::{run, Machine};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ROOT: User = User { uid: 0, gid: 0 };
const MB: u64 = 1 << 20;

/// Added, modified and removed.
fn names(diff: &CloneDiff) -> [Vec<PathBuf>; 3] {
    [&diff.added, &diff.modified, &diff.removed].map(|paths| {
        let mut paths = paths.clone();
        paths.sort();
        paths
    })
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_step_is_seen_and_taken_back_and_the_audit_log_stays() {
    both("seen", 512, |machine| {
        let daemon = Daemon::start(machine);
        let before = machine.sum();
        let id = daemon.snapshot();
        machine.bad_step();
        machine.write("var/log/okham/audit/seg.1", "later");
        machine.write("var/lib/okham/state", "later");
        assert_ne!(machine.sum(), before);

        let wanted = [
            ("base_id", id.as_str().into()),
            ("target_id", "live".into()),
        ];
        let answer = daemon.good("snapshot.diff", json_object(wanted));
        let diff = answer.get("diff").unwrap();
        valid("rollback.diff.v1", diff);
        let files = to_json_string(diff.get("list").unwrap());
        for name in [
            "~/etc/hosts",
            "+/etc/new",
            "-/srv/site",
            "-/etc/app/old.conf",
        ] {
            assert!(files.contains(name), "no {name} in {files}");
        }
        assert!(!files.contains("okham"), "{files}");

        let undo = daemon.undo(&id, None);
        assert_eq!(undo.get("complete"), Some(&true.into()));
        assert_eq!(machine.sum(), before);
        assert_eq!(machine.read("var/log/okham/audit/seg.1"), "later");
        assert_eq!(machine.read("var/lib/okham/state"), "later");
        files
    });
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn what_somebody_else_changed_since_is_not_thrown_away() {
    both("others", 512, |machine| {
        let daemon = Daemon::start(machine);
        let id = daemon.snapshot();
        machine.write("etc/hosts", "of the step");
        let after = daemon.snapshot();
        machine.write("etc/hosts", "of somebody");
        let now = machine.sum();
        let wanted = [
            ("snapshot_id", id.as_str().into()),
            ("after_id", after.as_str().into()),
        ];
        let answer = daemon.call("snapshot.restore", json_object(wanted));
        valid("databus.error.v1", &answer);
        assert_eq!(machine.sum(), now);
        let error = answer.get("error").unwrap();
        let said = text(error, "message");
        assert!(said.contains("/etc/hosts"), "{said}");
        (text(error, "code"), said)
    });
}

/// The names of files that an answer leaves out.
type Rows = Arc<Mutex<Vec<Json>>>;

struct Kept(Rows);

impl Spill for Kept {
    fn add(&mut self, rows: Vec<Json>) -> Result<(), String> {
        self.0.lock().unwrap().extend(rows);
        Ok(())
    }
    fn finish(self: Box<Self>) -> Result<Stored, String> {
        let handle = "objstore://q/0123456789ab".to_string();
        Ok(Stored { handle, rows: 0 })
    }
}

/// `Clones` in this process. Its units run the real program.
fn clones(machine: &Machine, rows: &Rows) -> Clones {
    let home = machine.dir.join("state/clones");
    fs::create_dir_all(&home).unwrap();
    let rows = Arc::clone(rows);
    let shelf = move |_: &str| Ok(Box::new(Kept(Arc::clone(&rows))) as Box<dyn Spill>);
    let driver = Some((machine.driver(), Scopes::default()));
    let runner = Arc::new(SystemdRunner::default());
    Clones::open(&home, runner, &program(), driver, Arc::new(shelf)).unwrap()
}

fn steps(steps: &str) -> Plan {
    let plan = format!("{{\"steps\": [{steps}]}}");
    Plan::read(&parse_json(&plan).unwrap()).unwrap()
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_dry_run_says_what_would_change_and_changes_nothing() {
    both("dry", 512, |machine| {
        let rows = Rows::default();
        let clones = clones(machine, &rows);
        let before = machine.sum();
        let step = steps(
            r#"{"cmd": "echo two >/etc/hosts; rm /srv/site; mkdir /srv/new; echo x >/srv/new/a"}"#,
        );
        let program = program();
        let dry = DryRun::new(&clones, &System, program);
        let answer = dry.run(&step.steps[0], ROOT, true, &|| false).unwrap();
        valid("rollback.preview.v1", &answer);
        assert_eq!(text(&answer, "how"), "clone");
        let said = to_json_string(&answer);
        assert_eq!(answer.get("ok"), Some(&true.into()), "{said}");
        assert_eq!(machine.sum(), before);
        assert_eq!(traces(machine), [""; 0]);
        let files = to_json_string(&Json::Array(rows.lock().unwrap().clone()));
        for name in ["/etc/hosts", "/srv/site", "/srv/new/a"] {
            assert!(files.contains(name), "no {name} in {files}");
        }
        files
    });
}

/// `planbusd` with the daemon of a machine. `@` in a plan is the root of the machine.
struct Planner {
    engine: Arc<Engine>,
    root: String,
}

impl Planner {
    fn new(machine: &Machine, daemon: &Daemon) -> Self {
        let plans = Plans::open(&machine.dir.join("plans.db")).unwrap();
        let engine = Engine::new(plans, Box::<SystemdRunner>::default(), program());
        Self {
            engine: Arc::new(engine.with_undo(Arc::new(daemon.clones()))),
            root: machine.dir.join("root").display().to_string(),
        }
    }

    fn run(&self, plan: &str) -> PlanRow {
        let plan = parse_json(&plan.replace('@', &self.root)).unwrap();
        let key = self.engine.submit("uid:0", ROOT, &plan).unwrap();
        let row = self.engine.get(&key, Duration::from_secs(60)).unwrap();
        if row.state != PlanState::AwaitingConfirm {
            return row;
        }
        self.engine.confirm_plan(&key, ROOT).unwrap();
        self.engine.get(&key, Duration::from_secs(60)).unwrap()
    }
}

/// A service that only a test uses.
struct Unit(String);

impl Unit {
    fn new(machine: &Machine) -> Self {
        let name = format!("{}.service", machine.name);
        let text = "[Service]\nExecStart=/usr/bin/sleep 1d\n";
        fs::write(format!("/run/systemd/system/{name}"), text).unwrap();
        run("systemctl", &["daemon-reload"]);
        Self(name)
    }

    fn state(&self) -> String {
        run("systemctl", &["show", "-P", "ActiveState", &self.0])
    }
}

impl Drop for Unit {
    fn drop(&mut self) {
        let _ = Command::new("systemctl").args(["stop", &self.0]).status();
        let _ = fs::remove_file(format!("/run/systemd/system/{}", self.0));
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_plan_whose_check_fails_leaves_everything_as_it_was() {
    both("check", 512, |machine| {
        let daemon = Daemon::start(machine);
        let planner = Planner::new(machine, &daemon);
        let unit = Unit::new(machine);
        let before = machine.sum();
        let row = planner.run(&format!(
            "{{\"steps\": [{{\"cmd\": \"echo two >@/etc/hosts; rm -r @/srv/data; \
             echo x >@/etc/new; echo later >@/var/log/okham/audit/seg.1; \
             systemctl start {0}; systemctl is-active {0}\", \
             \"checks\": [\"false\"], \"rollback_on_fail\": true}}]}}",
            unit.0
        ));
        let result = &row.steps[0].result;
        assert_eq!(row.state, PlanState::Failed);
        assert!(row.steps[0].is_undone(), "{}", to_json_string(result));
        assert_eq!(machine.sum(), before);
        assert_eq!(machine.read("var/log/okham/audit/seg.1"), "later\n");
        assert_eq!(unit.state().trim(), "inactive");
        let undo = result.get("undo").unwrap();
        valid("rollback.undo.v1", undo);
        let took = undo.get("took_back").unwrap();
        let files = took.get("list").map(to_json_string);
        let units = undo.get("units").map(to_json_string);
        let units = units.unwrap().replace(&machine.name, "");
        assert!(units.contains("stopped"), "{units}");
        (files, units)
    });
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_step_that_cannot_be_undone_says_so() {
    both("mail", 512, |machine| {
        let daemon = Daemon::start(machine);
        let planner = Planner::new(machine, &daemon);
        let row = planner.run(
            r#"{"steps": [{"cmd": "echo sent >@/etc/hosts; exit 1", "non_snapshot_atomic": true,
                "rollback_on_fail": true}]}"#,
        );
        assert_eq!(row.state, PlanState::Failed);
        let result = &row.steps[0].result;
        assert_eq!(result.get("rolled_back"), Some(&false.into()));
        assert!(!row.steps[0].is_undone());
        text(result, "warning")
    });
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_clone_of_an_older_state_becomes_real_and_goes_again() {
    both("clone", 512, |machine| {
        let daemon = Daemon::start(machine);
        let clones = daemon.clones();
        let old = daemon.snapshot();
        machine.write("etc/hosts", "two");
        let before = machine.sum();

        // It has the older state, and nobody outside sees what it does.
        let made = clones.create(&request(Some(&old))).unwrap().remove(0);
        assert!(!made.degraded);
        let clone = made.clone_id;
        assert_eq!(does(&clones, &clone, "cat /etc/hosts").trim(), "one");
        does(&clones, &clone, "rm /srv/site; echo x >/etc/of-the-clone");
        let only_old = names(&clones.diff(&clone).unwrap());
        assert_eq!(machine.sum(), before);
        clones.destroy(&clone).unwrap();
        assert_eq!(traces(machine), [""; 0]);
        assert!(matches!(
            clones.exec(&clone, &sh("true")),
            Err(SeamError::UnknownClone(_))
        ));

        // This one becomes the system.
        let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
        does(
            &clones,
            &clone,
            "rm /srv/site; echo x >/etc/of-the-clone; echo three >/etc/hosts",
        );
        let diff = names(&clones.diff(&clone).unwrap());
        assert_eq!(machine.sum(), before);
        let params = [("clone_id", clone.as_str().into())];
        let promoted = daemon.good("clone.promote", json_object(params));
        assert_eq!(machine.read("etc/hosts"), "three\n");
        assert_eq!(machine.read("etc/of-the-clone"), "x\n");
        assert!(!machine.at("srv/site").exists());
        clones.destroy(&clone).unwrap();
        assert_eq!(traces(machine), [""; 0]);
        let safety = text(&promoted, "pre_promote_snapshot_id");
        let after = text(&promoted, "after_id");
        let undo = daemon.undo(&safety, Some(&after));
        assert_eq!(undo.get("complete"), Some(&true.into()));
        assert_eq!(machine.sum(), before);
        (only_old, diff)
    });
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn the_best_of_three_becomes_real_and_nothing_stays_of_the_others() {
    both("race", 512, |machine| {
        let clones = clones(machine, &Rows::default());
        let mut keeper = machine.keeper();
        let driver = machine.driver();
        driver.settle().unwrap();
        let free = driver.usage().unwrap().free;
        let approach = |name: &str, step: &str| Approach {
            name: name.to_string(),
            steps: steps(step).steps,
        };
        // Those that lose write a lot.
        let big =
            "for n in 1 2 3 4 5 6 7 8 9; do cat /usr/bin/* /var/lib/dpkg/status >/srv/big-$n; done";
        let approaches = [
            approach("wrong", &format!(r#"{{"cmd": "{big}; exit 1"}}"#)),
            approach(
                "right",
                r#"{"cmd": "sleep 1; echo good >/etc/hosts", "checks": ["grep -x good /etc/hosts"]}"#,
            ),
            approach("slow", &format!(r#"{{"cmd": "{big}; sleep 300"}}"#)),
        ];
        let program = program();
        let units = || {
            let list = ["list-units", "--all", "--plain", "--no-legend"];
            run("systemctl", &[&list[..], &["okhamplan-*"]].concat())
        };
        let units_before = units();
        let race = Race {
            clones: &clones,
            program: &program,
            user: ROOT,
            cancelled: &|| false,
        };
        let wanted = Wanted {
            kind: Kind::Manual,
            task_id: None,
            plan_id: None,
            step_id: None,
        };
        let raced = race.run(&mut keeper, "uid:0", wanted, &approaches).unwrap();
        assert_eq!(raced.winner, Some(1), "{:?}", raced.tried);
        let ended: Vec<_> = raced
            .tried
            .iter()
            .map(|tried| tried.ended.clone())
            .collect();
        assert_eq!(ended, [Ended::Failed, Ended::Passed, Ended::Stopped]);
        assert_eq!(raced.left, [""; 0]);
        let promoted = raced.promoted.unwrap().unwrap();
        assert!(promoted.safety_id.is_some());
        assert_eq!(machine.read("etc/hosts"), "good\n");
        assert!(!machine.at("srv/big-1").exists());

        assert_eq!(traces(machine), [""; 0]);
        assert_eq!(units(), units_before);
        driver.settle().unwrap();
        let gone = free.saturating_sub(driver.usage().unwrap().free);
        // Each of them wrote more than 40 MB. The two states of the system need some, too.
        println!("{gone} bytes more are in use");
        assert!(gone < 20 * MB, "{gone} bytes more are in use");
        promoted.became.files
    });
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_full_disk_is_emptied_and_what_is_pinned_stays() {
    both("full", 1024, |machine| {
        let daemon = Daemon::start(machine);
        let pin = |id: &str| {
            let pin = [("snapshot_id", id.into()), ("pinned", true.into())];
            daemon.good("snapshot.pin", json_object(pin));
        };
        // Each step writes one file anew, so the old content is only in a snapshot.
        let big = machine.at("srv/big").display().to_string();
        let write = || {
            let noise = "head -c 40000000 /dev/urandom >\"$0\"; sync \"$0\"";
            run("sh", &["-c", noise, &big]);
        };
        let there = || {
            let list = [("limit", 500_u32.into())];
            to_json_string(&daemon.good("snapshot.list", json_object(list)))
        };
        write();
        let pinned = daemon.snapshot();
        pin(&pinned);
        let (mut most, mut emptied) = (0.0_f64, None);
        for _ in 0..40 {
            write();
            let full = 100.0 - daemon.free_pct();
            let id = daemon.snapshot();
            daemon.mark(&id, "passed");
            most = most.max(full);
            if full < 80.0 {
                continue;
            }
            // It does so by itself, a moment later.
            let since = Instant::now();
            while emptied.is_none() && since.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(50));
                let now = 100.0 - daemon.free_pct();
                emptied = Some(now).filter(|now| *now <= 71.0);
            }
            println!("{full} % full, {emptied:?} % after the snapshot");
            break;
        }
        assert!(emptied.is_some(), "it was never emptied");
        assert!((80.0..85.0).contains(&most), "{most}");
        assert!(there().contains(&pinned));

        // Now nobody may remove anything.
        let refused = (0..40).find_map(|_| {
            write();
            let answer = daemon.call("snapshot.create", json_object([("pin", true.into())]));
            answer.get("error").cloned()
        });
        let refused = refused.expect("it was never refused");
        let before = (machine.sum(), there());
        let again = daemon.call("snapshot.create", json_object([]));
        assert_eq!(text(again.get("error").unwrap(), "code"), "RLB_POOL_FULL");
        assert_eq!((machine.sum(), there()), before);
        let full = 100.0 - daemon.free_pct();
        assert!((91.0..100.0).contains(&full), "{full}");
        // The disk has room for the system itself.
        machine.write("etc/hosts", "still works");
        text(&refused, "code")
    });
}

/// The value that so many percent are not above.
fn percentile(sorted: &[Duration], pct: usize) -> f64 {
    let rank = (sorted.len() * pct).div_ceil(100);
    sorted[rank - 1].as_secs_f64() * 1000.0
}

#[test]
fn a_percentile_is_a_value_that_was_measured() {
    let times: Vec<_> = (1..=200).map(Duration::from_millis).collect();
    assert_eq!(percentile(&times, 50), 100.0);
    assert_eq!(percentile(&times, 95), 190.0);
    assert_eq!(percentile(&times[..1], 95), 1.0);
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn two_hundred_rounds_are_as_fast_as_promised() {
    const ROUNDS: usize = 200;
    both("fast", 4096, |machine| {
        let daemon = Daemon::start(machine);
        let clones = daemon.clones();
        let mut times: [Vec<Duration>; 3] = Default::default();
        let mut measured = |what: usize, since: Instant| times[what].push(since.elapsed());
        for round in 0..ROUNDS {
            let since = Instant::now();
            let id = daemon.snapshot();
            measured(0, since);

            // Until the first command in it has run.
            let since = Instant::now();
            let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
            does(&clones, &clone, "true");
            measured(1, since);
            clones.destroy(&clone).unwrap();

            for file in ["etc/hosts", "srv/site", "usr/bin/tool"] {
                machine.write(file, &round.to_string());
            }
            let since = Instant::now();
            let undo = daemon.undo(&id, None);
            measured(2, since);
            assert_eq!(undo.get("complete"), Some(&true.into()));
            assert_eq!(machine.read("etc/hosts"), "one");
        }
        let kind = if machine.zfs { "zfs" } else { "btrfs" };
        let limits = [("snapshot", 250.0), ("clone", 1000.0), ("restore", 2000.0)];
        let mut slow = Vec::new();
        for ((what, limit), mut times) in limits.into_iter().zip(times) {
            let last = times[ROUNDS - 1].as_secs_f64() * 1000.0;
            times.sort();
            let [p50, p95, max] = [50, 95, 100].map(|pct| percentile(&times, pct));
            say(&format!(
                "{kind} {what}: p50 {p50:.0} ms, p95 {p95:.0} ms, max {max:.0} ms, last \
                 {last:.0} ms, limit {limit} ms, {ROUNDS} rounds"
            ));
            if p95 > limit {
                slow.push(what);
            }
        }
        assert_eq!(slow, [""; 0], "{kind}");
    });
}
