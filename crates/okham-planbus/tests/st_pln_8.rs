//! ST-PLN.8 — package steps wait for each other.
//!
//! Acceptance criteria (STORIES.md):
//! - Two concurrent simulated `apt-get` plans execute strictly sequentially with zero overlap.
//! - Non-package steps continue running concurrently without waiting on the `dpkg` queue.
//! - Timeout waiting for lock returns `PLAN_RESOURCE_BUSY`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, json, list, plan, text, Daemon, Dir, Plain};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_databus::registry::Registry;
use okham_planbus::packages::{changes_packages, Packages};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// With an `apt-get` that writes down when it begins and ends. It ends when the file that it
/// is told to wait for is there.
struct Place {
    daemon: Daemon,
    apt: String,
}

impl Place {
    fn new(name: &str, patience: Duration, locks: &[PathBuf]) -> Self {
        let dir = Dir::new(name);
        let apt = dir.0.join("apt-get");
        let log = dir.0.join("log");
        let script = format!(
            "#!/bin/sh\necho \"begin $2\" >>{0}\nsleep 0.2\n\
             while [ -n \"$3\" ] && [ ! -e \"$3\" ]; do sleep 0.02; done\necho \"end $2\" >>{0}\n",
            log.display()
        );
        std::fs::write(&apt, script).unwrap();
        std::fs::set_permissions(&apt, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plain = Plain::new(&dir.0);
        let engine = engine_with(&dir, Box::new(plain.clone()));
        let engine = engine.with_packages(Packages::new(locks.to_vec(), patience));
        // As if a planbusd that was killed had left it.
        std::fs::write(dir.0.join("busy"), "").unwrap();
        let engine = engine.with_busy(dir.0.join("busy"));
        Self {
            daemon: Daemon::of(dir, plain, engine),
            apt: apt.display().to_string(),
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.daemon.dir.0.join("log")).unwrap_or_default()
    }

    /// Submit without waiting for the end. Gives back the name.
    fn start(&self, cmd: &str) -> String {
        let plan = json(&format!(r#"{{"steps": [{{"cmd": "{cmd}"}}]}}"#));
        let report = self
            .daemon
            .call("plan.submit", json_object([("plan", plan)]));
        text(&report, "plan_id").to_string()
    }

    fn call(&self, method: &str, id: &str) -> Json {
        let params = json_object([("plan_id", id.into()), ("wait_s", 20.into())]);
        self.daemon.call(method, params)
    }

    fn until(&self, wanted: &str) {
        let start = Instant::now();
        while !self.log().contains(wanted) {
            assert!(start.elapsed() < Duration::from_secs(10), "{}", self.log());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

const LONG: Duration = Duration::from_secs(20);

#[test]
fn two_package_plans_never_run_at_the_same_time() {
    let place = Place::new("apt-two", LONG, &[]);
    let ids: Vec<_> = (1..=4)
        .map(|n| place.start(&format!("{} install p{n}", place.apt)))
        .collect();
    for id in &ids {
        assert_eq!(text(&place.call("plan.get", id), "state"), "succeeded");
    }
    let log = place.log();
    let lines: Vec<_> = log.lines().collect();
    assert_eq!(lines.len(), 8, "{log}");
    for pair in lines.chunks(2) {
        assert_eq!(pair[0].replace("begin", "end"), pair[1], "{log}");
    }
}

/// `restart-planbusd` looks for this file. Units would not do: a plan that waits for its
/// first step has none.
#[test]
fn a_file_says_that_a_plan_runs_or_waits() {
    let place = Place::new("apt-busy", LONG, &[]);
    let busy = place.daemon.dir.0.join("busy");
    assert!(!busy.exists(), "nothing runs yet");
    let go = place.daemon.dir.0.join("go");
    let slow = place.start(&format!("{} install slow {}", place.apt, go.display()));
    place.until("begin slow");
    let next = place.daemon.dir.0.join("next");
    let waits = place.start(&format!("{} install next {}", place.apt, next.display()));
    assert!(busy.exists());
    // It is there until the last plan is over.
    place.call("plan.cancel", &slow);
    assert!(busy.exists());
    std::fs::write(next, "").unwrap();
    assert_eq!(text(&place.call("plan.get", &waits), "state"), "succeeded");
    assert!(!busy.exists());
}

#[test]
fn other_steps_do_not_wait() {
    let place = Place::new("apt-other", LONG, &[]);
    let go = place.daemon.dir.0.join("go");
    let slow = place.start(&format!("{} install slow {}", place.apt, go.display()));
    place.until("begin slow");
    // Also those that only ask about packages.
    let looks = place.daemon.submit(&format!(
        r#"{{"steps": [{{"cmd": "echo here"}}, {{"cmd": "{} -s look"}}]}}"#,
        place.apt
    ));
    assert_eq!(text(&looks, "state"), "succeeded");
    assert!(!place.log().contains("end slow"));
    std::fs::write(&go, "").unwrap();
    assert_eq!(text(&place.call("plan.get", &slow), "state"), "succeeded");
}

#[test]
fn who_waits_too_long_is_told_so_and_nothing_was_run() {
    let place = Place::new("apt-busy", Duration::from_millis(300), &[]);
    let go = place.daemon.dir.0.join("go");
    let slow = place.start(&format!("{} install slow {}", place.apt, go.display()));
    place.until("begin slow");
    let report = place.daemon.submit(&format!(
        r#"{{"steps": [{{"cmd": "{} install late"}}, {{"cmd": "echo after"}}]}}"#,
        place.apt
    ));
    assert_eq!(text(&report, "state"), "failed");
    let step = &list(&report, "steps")[0];
    assert_eq!(text(step, "code"), "PLAN_RESOURCE_BUSY");
    let why = text(step, "why");
    assert!(why.contains(&slow) && why.contains("not run"), "{why}");
    let registry = Registry::load(None).unwrap();
    let schema = registry.get("planbus.report.v1").unwrap();
    schema.check(&report).unwrap();
    assert!(!place.log().contains("late"));
    assert!(
        to_json_string(&report).len() < 700,
        "{}",
        to_json_string(&report)
    );
    // The other one never noticed, and the next has its turn.
    std::fs::write(&go, "").unwrap();
    assert_eq!(text(&place.call("plan.get", &slow), "state"), "succeeded");
    let next = place.start(&format!("{} install next", place.apt));
    assert_eq!(text(&place.call("plan.get", &next), "state"), "succeeded");
}

#[test]
fn a_plan_that_waits_can_be_cancelled() {
    let place = Place::new("apt-cancel", LONG, &[]);
    let go = place.daemon.dir.0.join("go");
    let slow = place.start(&format!("{} install slow {}", place.apt, go.display()));
    place.until("begin slow");
    let waits = place.start(&format!("{} install waits", place.apt));
    // Until it is in the queue. Before that it would never get there.
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    let report = place.call("plan.cancel", &waits);
    assert_eq!(text(&report, "state"), "cancelled");
    assert!(start.elapsed() < Duration::from_secs(2));
    std::fs::write(&go, "").unwrap();
    place.call("plan.get", &slow);
    assert!(!place.log().contains("waits"));
}

/// Debian installs updates by itself, and an administrator may run `apt`, too.
#[test]
fn a_lock_that_someone_else_holds_is_waited_for() {
    let dir = Dir::new("apt-lock");
    let file = dir.0.join("lock-frontend");
    let hold = "import fcntl, sys\nf = open(sys.argv[1], 'w')\nfcntl.lockf(f, fcntl.LOCK_EX)\n\
                print('held', flush=True)\nsys.stdin.read()";
    let mut holder = Command::new("python3")
        .args(["-c", hold, file.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(holder.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();

    let missing = dir.0.join("no-such-lock");
    let locks = [missing, file];
    let hasty = Place::new("apt-hasty", Duration::from_millis(300), &locks);
    let report = hasty.daemon.submit(&format!(
        r#"{{"steps": [{{"cmd": "{} install x"}}]}}"#,
        hasty.apt
    ));
    let step = &list(&report, "steps")[0];
    assert_eq!(text(step, "code"), "PLAN_RESOURCE_BUSY");
    let why = text(step, "why");
    let who = format!("process {} (python3)", holder.id());
    assert!(why.contains(&who), "{why}");

    let place = Place::new("apt-patient", LONG, &locks);
    let id = place.start(&format!("{} install x", place.apt));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(place.log(), "");
    drop(holder.stdin.take());
    holder.wait().unwrap();
    assert_eq!(text(&place.call("plan.get", &id), "state"), "succeeded");
}

#[test]
fn it_is_known_which_commands_change_packages() {
    let step = |fields: &str| {
        plan(&format!(r#"{{"steps": [{{{fields}}}]}}"#))
            .steps
            .remove(0)
    };
    let cmd =
        |cmd: &str| changes_packages(&step(&format!(r#""cmd": {}"#, to_json_string(&cmd.into()))));
    for yes in [
        "apt-get install -y nginx",
        "apt-get -y -q install nginx",
        "apt-get -o Dpkg::Options::=--force-confold install nginx",
        "apt update && apt upgrade -y",
        "DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get purge nginx",
        "cd /tmp; (dpkg -i x.deb)",
        "sudo dpkg --configure -a",
        "dpkg -l nginx || apt-get install nginx",
        "if ! dpkg -s nginx; then\napt install nginx\nfi",
        "yes | aptitude install nginx",
        "dpkg-reconfigure locales",
        "sh -c 'apt-get install nginx'",
    ] {
        assert!(cmd(yes), "{yes}");
    }
    for no in [
        "echo hello",
        "apt list --installed",
        "apt-cache policy nginx",
        "apt-get -s install nginx",
        "apt-get install --dry-run nginx",
        "apt-get download nginx",
        "dpkg -l | grep nginx",
        "dpkg --print-architecture",
        "dpkg-query -W",
        "cat /var/log/apt/history.log",
        "ls /etc/apt",
        "systemctl restart nginx",
    ] {
        assert!(!cmd(no), "{no}");
    }
    assert!(changes_packages(&step(
        r#""argv": ["apt-get", "install", "a b"]"#
    )));
    assert!(changes_packages(&step(
        r#""cmd": "./setup.sh", "impact_class": "system_package""#
    )));
}

#[test]
fn the_queue_keeps_its_order_and_frees_its_place() {
    let packages = Arc::new(Packages::new(Vec::new(), LONG));
    let first = packages.enter("p-1", &|| false).unwrap();
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let threads: Vec<_> = (2..6)
        .map(|n| {
            let (inside, log) = (Arc::clone(&packages), Arc::clone(&order));
            let thread = std::thread::spawn(move || {
                let _turn = inside.enter(&format!("p-{n}"), &|| false).unwrap();
                log.lock().unwrap().push(n);
            });
            while packages.waiting() < n {
                std::thread::yield_now();
            }
            thread
        })
        .collect();
    drop(first);
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(*order.lock().unwrap(), [2, 3, 4, 5]);
    assert_eq!(packages.waiting(), 0);
}
