//! Plans on a real system: `planbusd`, `plan`, systemd and the kernel.
//!
//! Needs root and systemd, and starts and stops units. Run it on a machine that may break:
//!
//! ```sh
//! cargo build --bins && cargo test -p okham-planbus --test live_systemd -- --ignored
//! ```

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{error_code, list, text, Dir};
use okham_core::ids::TaskId;
use okham_core::ipc::{parse_json, Json};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const NOBODY: &str = "65534";

/// One test at a time. They look at all units of the machine for what a plan left behind, and
/// would find the running plans of each other.
static MACHINE: Mutex<()> = Mutex::new(());

struct Live {
    child: Child,
    dir: Dir,
    socket: PathBuf,
    plan: PathBuf,
    _machine: MutexGuard<'static, ()>,
}

fn planbusd(dir: &Dir, socket: &PathBuf) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_planbusd"));
    command
        .arg(format!("--socket={}", socket.display()))
        .arg(format!("--state-dir={}", dir.0.display()))
        .arg("--objstore=/nowhere")
        .arg("--allow-user=nobody");
    let child = command.spawn().expect("start planbusd");
    let start = Instant::now();
    while UnixStream::connect(socket).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "planbusd did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    child
}

impl Live {
    fn new(name: &str) -> Self {
        // A test that failed says so itself.
        let machine = MACHINE.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = Dir::new(name);
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Where `nobody` can run it, too.
        let plan = dir.0.join("plan");
        std::fs::copy(env!("CARGO_BIN_EXE_plan"), &plan).unwrap();
        let socket = dir.0.join("planbus.sock");
        let child = planbusd(&dir, &socket);
        Self {
            child,
            dir,
            socket,
            plan,
            _machine: machine,
        }
    }

    fn finish(&self, mut command: Command) -> (i32, Json) {
        let output = command
            .env("OKHAM_PLANBUS_SOCKET", &self.socket)
            .current_dir("/")
            .stdin(Stdio::null())
            .output()
            .expect("run plan");
        let text = String::from_utf8(output.stdout).unwrap();
        let json = parse_json(text.trim()).unwrap_or_else(|_| panic!("not JSON: {text}"));
        (output.status.code().unwrap(), json)
    }

    fn root(&self, args: &[&str]) -> (i32, Json) {
        let mut command = Command::new(&self.plan);
        command.args(args);
        self.finish(command)
    }

    fn nobody(&self, args: &[&str]) -> (i32, Json) {
        let mut command = Command::new("setpriv");
        let user = [format!("--reuid={NOBODY}"), format!("--regid={NOBODY}")];
        command
            .args(user)
            .arg("--clear-groups")
            .arg(&self.plan)
            .args(args);
        self.finish(command)
    }

    fn submit(&self, plan: &str) -> (i32, Json) {
        let file = self.dir.0.join("plan.json");
        std::fs::write(&file, plan).unwrap();
        self.root(&["submit", file.to_str().unwrap()])
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn output(report: &Json, step: usize) -> &str {
    text(&list(report, "steps")[step], "output")
}

fn why(report: &Json) -> &str {
    text(&list(report, "steps")[0], "why")
}

fn processes(command_line: &str) -> usize {
    let found = Command::new("pgrep")
        .args(["-fxc", command_line])
        .output()
        .unwrap();
    String::from_utf8_lossy(&found.stdout)
        .trim()
        .parse()
        .unwrap()
}

fn units() -> String {
    let args = [
        "list-units",
        "--all",
        "--plain",
        "--no-legend",
        "okhamplan-*",
    ];
    let found = Command::new("systemctl").args(args).output().unwrap();
    String::from_utf8_lossy(&found.stdout).into_owned()
}

#[test]
#[ignore = "needs root and systemd"]
fn a_step_is_its_user_and_nothing_more() {
    let live = Live::new("user");
    let (code, report) = live.nobody(&[
        "submit",
        "--step=id -u; id -g; id -G",
        "--step=cat /proc/self/cgroup",
        // Neither systemd nor systemd-run may put anything into the command.
        "--step=x=5; echo \"$x %n %% ${x}\" '$HOME'",
        "--step=touch /root/planbus-was-here",
    ]);
    assert_eq!(code, 1);
    assert_eq!(
        output(&report, 0),
        format!("{NOBODY}\n{NOBODY}\n{NOBODY}\n")
    );
    assert!(
        output(&report, 1).contains("/okhamplan.slice/okhamplan-"),
        "{report:?}"
    );
    assert_eq!(output(&report, 2), "5 %n %% 5 $HOME\n");
    assert!(output(&report, 3).contains("Permission denied"));
    // Plans of others are not there.
    let id = text(&report, "plan_id");
    let (code, other) = live.root(&["status", id]);
    assert_eq!((code, error_code(&other)), (1, "PLAN_NOT_FOUND"));
}

#[test]
#[ignore = "needs root and systemd"]
fn a_change_with_a_service_is_one_call() {
    let live = Live::new("service");
    let unit = "planbus-live-test.service";
    let file = format!("/run/systemd/system/{unit}");
    let dir = live.dir.0.join("www");
    let (code, report) = live.submit(&format!(
        r#"{{"steps": [
            {{"cmd": "mkdir {dir} && echo hello >{dir}/index.html", "checks":
                [{{"type": "file_exists_hash", "path": "{dir}/index.html"}}]}},
            {{"cmd": "printf '[Service]\\nWorkingDirectory={dir}\\nExecStart=/usr/bin/python3 -m http.server 18099\\n' >{file}",
              "checks": ["systemd-analyze verify --man=no {file}"]}},
            {{"cmd": "systemctl daemon-reload"}},
            {{"cmd": "systemctl start {unit}; for i in $(seq 100); do ss -ltn | grep -q :18099 && break; sleep 0.2; done",
              "checks": [{{"type": "systemd_active", "unit": "{unit}"}}]}},
            {{"cmd": "echo ready", "checks":
                [{{"type": "http", "url": "http://127.0.0.1:18099/index.html"}},
                 {{"type": "http", "url": "http://127.0.0.1:18099/missing", "status": 404}}]}}]}}"#,
        dir = dir.display()
    ));
    let _ = Command::new("systemctl").args(["stop", unit]).status();
    let _ = std::fs::remove_file(&file);
    let _ = Command::new("systemctl").arg("daemon-reload").status();
    assert_eq!(code, 0, "{report:?}");
    assert_eq!(
        text(&report, "summary"),
        "5 steps succeeded and 5 checks passed."
    );
}

#[test]
#[ignore = "needs root and systemd"]
fn a_service_that_fails_says_why_in_the_same_answer() {
    let live = Live::new("failing");
    let unit = "planbus-live-failing.service";
    let file = format!("/run/systemd/system/{unit}");
    let (code, report) = live.submit(&format!(
        r#"{{"steps": [{{"cmd": "printf '[Service]\nExecStart=/bin/sh -c \"echo port 80 is taken; exit 4\"\n' >{file}; systemctl daemon-reload; systemctl start {unit}; sleep 3",
            "checks": [{{"type": "systemd_active", "unit": "{unit}"}}]}}]}}"#
    ));
    // Also when `systemctl start` fails already.
    let (_, early) = live.submit(&format!(
        r#"{{"steps": [{{"cmd": "echo Type=oneshot >>{file}; systemctl daemon-reload; systemctl start {unit}",
            "checks": ["true", {{"type": "systemd_active", "unit": "{unit}"}}]}}]}}"#
    ));
    let _ = std::fs::remove_file(&file);
    let _ = Command::new("systemctl")
        .args(["reset-failed", unit])
        .status();
    let _ = Command::new("systemctl").arg("daemon-reload").status();
    assert_eq!(code, 1);
    let check = &list(&list(&report, "steps")[0], "checks_failed")[0];
    assert_eq!(text(check, "why"), "the unit is failed");
    assert!(
        text(check, "output").contains("port 80 is taken"),
        "{report:?}"
    );
    assert_eq!(why(&early), "Exit code 1.");
    let checks = list(&list(&early, "steps")[0], "checks_failed");
    assert_eq!(checks.len(), 1, "other checks do not run: {early:?}");
    assert!(text(&checks[0], "output").contains("port 80 is taken"));
}

#[test]
#[ignore = "needs root and systemd"]
fn limits_are_kept_by_the_kernel() {
    let live = Live::new("limits");
    // The second process ignores signals and has a session of its own. It ends anyway.
    let start = Instant::now();
    let (code, report) = live.submit(
        r#"{"steps": [{"cmd": "echo begun; setsid sleep 7331 & trap '' TERM; sleep 7332; sleep 7332",
                       "budget": {"time_s": 3}}]}"#,
    );
    assert_eq!(code, 1);
    assert!(why(&report).contains("still ran after 3 s"), "{report:?}");
    assert_eq!(output(&report, 0), "begun\n");
    assert!(start.elapsed() < Duration::from_secs(30));
    assert_eq!((processes("sleep 7331"), processes("sleep 7332")), (0, 0));

    let (_, report) = live.submit(
        r#"{"steps": [{"cmd": "echo begun; tail /dev/zero", "budget": {"mem_mb": 50, "time_s": 100}}]}"#,
    );
    assert!(why(&report).contains("stopped at the 50 MiB"), "{report:?}");
    assert_eq!(output(&report, 0), "begun\n");

    let (_, report) = live.submit(
        r#"{"steps": [{"cmd": "for i in $(seq 50); do sleep 5 & done; wait", "budget": {"pids": 10}}]}"#,
    );
    assert!(output(&report, 0).contains("fork"), "{report:?}");
    assert_eq!(units(), "", "nothing is left behind");
}

#[test]
#[ignore = "needs root and systemd"]
fn what_ends_a_step_is_told_apart() {
    let live = Live::new("ends");
    let one = |step: &str| live.submit(&format!(r#"{{"steps": [{step}]}}"#)).1;
    assert_eq!(why(&one(r#"{"cmd": "exit 7"}"#)), "Exit code 7.");
    assert_eq!(why(&one(r#"{"cmd": "exit 200"}"#)), "Exit code 200.");
    assert_eq!(
        why(&one(r#"{"cmd": "kill -SEGV $$"}"#)),
        "Signal 11 ended it."
    );
    assert_eq!(
        why(&one(r#"{"argv": ["no-such-program"]}"#)),
        "Exit code 127."
    );
    // Also when it ends at once, systemd can tell that from a step that never started.
    for _ in 0..5 {
        assert_eq!(
            why(&one(r#"{"argv": ["sh", "-c", "exit 203"]}"#)),
            "Exit code 203."
        );
    }
    let report = one(r#"{"cmd": "true", "cwd": "/no/such/place"}"#);
    assert!(
        why(&report).contains("working directory is not there"),
        "{report:?}"
    );
    let report = one(r#"{"cmd": "sleep 7333 & echo ok"}"#);
    assert_eq!(text(&report, "state"), "succeeded");
    assert_eq!(processes("sleep 7333"), 0, "it ends with its step");
}

#[test]
#[ignore = "needs root and systemd"]
fn a_plan_can_be_cancelled() {
    let live = Live::new("cancel");
    let (code, report) = live.root(&["submit", "--wait=0", "--step=sleep 7334"]);
    assert_eq!(code, 0, "{report:?}");
    let id = text(&report, "plan_id").to_string();
    let start = Instant::now();
    while processes("sleep 7334") == 0 {
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    let (code, _) = live.root(&["status", "--wait=1"]);
    assert_eq!(code, 75, "it is still running");
    let (code, report) = live.root(&["cancel", &id]);
    assert_eq!((code, text(&report, "state")), (0, "cancelled"));
    assert_eq!(processes("sleep 7334"), 0);
    assert_eq!(units(), "", "nothing is left behind");
}

/// NFR-REL-001.
#[test]
#[ignore = "needs root and systemd"]
fn a_killed_planbusd_repeats_nothing() {
    let mut live = Live::new("killed");
    let log = live.dir.0.join("log");
    let step = format!("--step=echo ran >>{}; sleep 7335", log.display());
    let (_, report) = live.root(&[
        "submit",
        "--wait=0",
        "--step=true",
        &step,
        "--step=echo never",
    ]);
    let id = text(&report, "plan_id").to_string();
    let start = Instant::now();
    while processes("sleep 7335") == 0 {
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    live.child.kill().unwrap();
    live.child.wait().unwrap();
    live.child = planbusd(&live.dir, &live.socket);
    let (code, report) = live.root(&["status", &id]);
    assert_eq!((code, text(&report, "state")), (1, "failed"));
    assert!(
        text(&report, "summary").contains("how far it came is not known"),
        "{report:?}"
    );
    assert!(
        text(&report, "summary").contains("Done and not undone: s-01"),
        "{report:?}"
    );
    assert_eq!(processes("sleep 7335"), 0, "the step does not go on alone");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "ran\n");
    assert_eq!(units(), "", "nothing is left behind");
}

#[test]
#[ignore = "needs root and systemd"]
fn an_agent_task_cannot_leave_its_sandbox_with_a_plan() {
    let live = Live::new("task");
    let slice = okham_core::auth::task_slice(&TaskId::generate());
    let mut command = Command::new("systemd-run");
    command
        .args(["--quiet", "--pipe", "--wait", "--collect"])
        .arg(format!("--slice={slice}"))
        .arg(format!(
            "--setenv=OKHAM_PLANBUS_SOCKET={}",
            live.socket.display()
        ))
        .arg(&live.plan)
        .args(["submit", "--step=id"]);
    let (code, answer) = live.finish(command);
    assert_eq!((code, error_code(&answer)), (126, "PLAN_TASK_UNSUPPORTED"));
}
