//! ST-PLN.16 — what the interaction plane promises, measured.
//!
//! Acceptance criteria (STORIES.md):
//! - Event latency benchmark asserts median ≤ 50 ms and p99 ≤ 200 ms.
//! - 5-step provisioning test counts ≤ 2 round trips vs baseline ≥ 10.
//! - `SIGKILL` chaos test and 0%-hit speculative workload both pass cleanly.
//!
//! These run without systemd. `testbed/planbus_bench.py` measures the same on a real system.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, json, list, text, until, Dir, Plain, Served};
use okham_core::ids::{CloneId, SnapshotId};
use okham_core::ipc::{json_object, to_json_string, IpcClient, Json};
use okham_core::seams::mock::InMemoryCloneBackend;
use okham_core::seams::{
    CloneBackend, CloneCommand, CloneDiff, CloneInfo, CloneRequest, ExecOutcome, SeamError,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> f64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs_f64()
}

/// Seconds since 1970 of `2026-12-26T18:57:22.622568647Z`, within its day.
fn time_of_day(ts: &str) -> f64 {
    let time = ts.split_once('T').unwrap().1.trim_end_matches('Z');
    let parts = time.split(':').map(|part| part.parse::<f64>().unwrap());
    parts.fold(0.0, |sum, part| sum * 60.0 + part)
}

/// NFR-PERF-003: from the change of a step to the subscriber.
#[test]
fn a_thousand_events_arrive_in_time() {
    let served = Served::new("st16-latency");
    let mut client = IpcClient::connect(&served.socket).unwrap();
    let reader = std::thread::spawn(move || {
        let params = json(r#"{"since_seq": 0, "wait_s": 100}"#);
        let mut late = Vec::new();
        client
            .stream("plan.events.subscribe", Some(params), &mut |event| {
                let day = 86_400.0;
                let ms = (now() % day - time_of_day(text(&event, "ts"))) * 1000.0;
                late.push(if ms < -1000.0 { ms + day * 1000.0 } else { ms });
                late.len() < 1000
            })
            .unwrap();
        late
    });
    // 2 events for each step and 2 for the plan.
    let steps = vec![r#"{"argv": ["true"]}"#; 50].join(", ");
    for _ in 0..10 {
        let report = served.submit(&format!(r#"{{"steps": [{steps}]}}"#));
        assert_eq!(text(&report, "state"), "succeeded");
    }
    let mut late = reader.join().unwrap();
    late.sort_by(f64::total_cmp);
    assert_eq!(late.len(), 1000);
    let (median, p99) = (late[499], late[989]);
    println!("events: median {median:.2} ms, p99 {p99:.2} ms");
    assert!(late[0] >= 0.0, "a time that cannot be: {}", late[0]);
    assert!(median <= 50.0, "median {median} ms");
    assert!(p99 <= 200.0, "p99 {p99} ms");
}

/// Five steps with their checks, as somebody would do them one after another.
const WORK: [(&str, [(&str, &str); 5]); 3] = [
    (
        "a site",
        [
            ("mkdir -p site/html", "test -d site/html"),
            ("echo hello >site/html/index", "grep hello site/html/index"),
            ("echo root=html >site/conf", "grep root= site/conf"),
            ("chmod 640 site/conf", "test $(stat -c %a site/conf) = 640"),
            ("ln -s ../site/conf site/live", "test -L site/live"),
        ],
    ),
    (
        "a changed setting",
        [
            ("printf 'port=80\\nlog=no\\n' >app.conf", "test -s app.conf"),
            ("cp app.conf app.conf.old", "cmp app.conf app.conf.old"),
            ("sed -i s/80/81/ app.conf", "grep port=81 app.conf"),
            ("sed -i s/=no/=yes/ app.conf", "grep log=yes app.conf"),
            ("cp app.conf running", "cmp app.conf running"),
        ],
    ),
    (
        "a backup",
        [
            ("mkdir data backup", "test -d backup"),
            ("seq 1000 >data/all", "test $(wc -l <data/all) = 1000"),
            ("tar cf backup/data.tar data", "tar tf backup/data.tar"),
            (
                "cd backup && sha256sum data.tar >sums",
                "cd backup && sha256sum -c sums",
            ),
            ("rm -r data", "! test -e data"),
        ],
    ),
];

fn files(dir: &Path) -> String {
    let look = "find . ! -name plan.json -printf '%p %y %m %l\\n' | sort; \
                find . -type f ! -name plan.json ! -name '*.tar' ! -name sums | sort | xargs sha256sum";
    let out = Command::new("sh")
        .args(["-c", look])
        .current_dir(dir)
        .output();
    String::from_utf8(out.unwrap().stdout).unwrap()
}

/// NFR-CTX-002.
#[test]
fn five_steps_take_one_round_trip_and_not_ten() {
    for (what, steps) in WORK {
        let (alone, together) = (Dir::new("st16-alone"), Dir::new("st16-together"));
        let mut calls = 0;
        for line in steps.iter().flat_map(|(cmd, check)| [cmd, check]) {
            let mut shell = Command::new("bash");
            shell.args(["-c", line]).current_dir(&alone.0);
            assert!(shell.output().unwrap().status.success(), "{line}");
            calls += 1;
        }

        let served = Served::new("st16-trips");
        let step = |(cmd, check): &(&str, &str)| {
            json_object([
                ("cmd", (*cmd).into()),
                ("checks", Json::Array(vec![(*check).into()])),
            ])
        };
        let steps = Json::Array(steps.iter().map(step).collect());
        let plan = to_json_string(&json_object([("steps", steps)]));
        std::fs::write(together.0.join("plan.json"), plan).unwrap();
        // One call, and its answer leaves nothing to ask.
        let out = Command::new(env!("CARGO_BIN_EXE_plan"))
            .args(["submit", "plan.json"])
            .current_dir(&together.0)
            .env("OKHAM_PLANBUS_SOCKET", &served.socket)
            .output()
            .unwrap();
        let report = json(&String::from_utf8(out.stdout).unwrap());
        assert_eq!(
            text(&report, "summary"),
            "5 steps succeeded and 5 checks passed."
        );
        assert!(report.get("next").is_none());
        assert_eq!(files(&together.0), files(&alone.0), "{what}");
        assert!(calls >= 10, "{what}: {calls} calls without planbus");
    }
}

const PLACE: &str = "OKHAM_TEST_CHAOS";

/// Does not outlive a test that fails.
struct Daemon(Child);

impl Daemon {
    fn kill(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Not a test: `planbusd` for the next one, in a process that can be killed.
#[test]
#[ignore = "only for the_chaos_monkey_finds_nothing"]
fn a_daemon_to_kill() {
    let Some(place) = std::env::var_os(PLACE) else {
        return;
    };
    let dir = Dir(PathBuf::from(place));
    let _ = std::fs::remove_file(dir.0.join("planbus.sock"));
    let engine = engine_with(&dir, Box::new(Plain::new(&dir.0)));
    let served = Served::of(dir, engine);
    served.engine.reconcile().unwrap();
    std::fs::write(served.dir.0.join("ready"), "").unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// NFR-REL-001: killed at any moment it is back within 5 s, and nothing ran twice.
#[test]
fn the_chaos_monkey_finds_nothing() {
    let dir = Dir::new("st16-chaos");
    let start = || {
        let _ = std::fs::remove_file(dir.0.join("ready"));
        let daemon = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_daemon_to_kill", "--ignored", "--nocapture"])
            .env(PLACE, &dir.0)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let daemon = Daemon(daemon);
        until(|| dir.0.join("ready").exists());
        daemon
    };
    let call = |method: &str, params: Json| {
        let mut client = IpcClient::connect(&dir.0.join("planbus.sock")).unwrap();
        client.call(method, Some(params)).unwrap()
    };
    let mut daemon = start();
    let mut unfinished = 0;
    for round in 0..16u64 {
        let id = format!("p-{round}");
        let log = dir.0.join(format!("log-{round}"));
        // It takes about 150 ms.
        let step = |n: usize| {
            let line = format!("echo {n} >>{}; sleep 0.02", log.display());
            json_object([
                ("cmd", line.into()),
                ("checks", Json::Array(vec!["true".into()])),
            ])
        };
        let steps = Json::Array((1..=5).map(step).collect());
        let plan = json_object([("plan_id", id.as_str().into()), ("steps", steps)]);
        call("plan.submit", json_object([("plan", plan)]));
        std::thread::sleep(Duration::from_millis((round / 2) * 20));
        daemon.kill();
        let killed = Instant::now();
        daemon = start();
        let asked = json_object([("plan_id", id.as_str().into()), ("wait_s", 10.into())]);
        let report = call("plan.get", asked);
        assert!(killed.elapsed() < Duration::from_secs(5));

        std::thread::sleep(Duration::from_millis(50));
        let ran = std::fs::read_to_string(&log).unwrap_or_default();
        let ran: Vec<usize> = ran.lines().map(|line| line.parse().unwrap()).collect();
        assert_eq!(ran, (1..=ran.len()).collect::<Vec<_>>(), "{report:?}");
        let summary = text(&report, "summary");
        if text(&report, "state") == "succeeded" {
            assert_eq!(ran.len(), 5, "{summary}");
            continue;
        }
        unfinished += 1;
        if text(&report, "state") == "cancelled" {
            // Before it had begun.
            assert!(
                ran.is_empty() && summary.contains("planbusd was restarted"),
                "{summary}"
            );
            continue;
        }
        assert_eq!(text(&report, "state"), "failed", "{report:?}");
        let all = list(&report, "steps");
        let failed = text(all.last().unwrap(), "step_id");
        let failed: usize = failed.trim_start_matches("s-").parse().unwrap();
        // All before that one have run, none after it, and nobody claims to know about itself.
        assert!(
            (failed - 1..=failed).contains(&ran.len()),
            "{ran:?}: {summary}"
        );
    }
    daemon.kill();
    assert!(unfinished >= 4, "only {unfinished} plans were interrupted");
}

/// Copies in which everything takes as long as it may.
#[derive(Default)]
struct Slow {
    inner: InMemoryCloneBackend,
    spent: Mutex<Vec<Duration>>,
}

impl CloneBackend for Slow {
    fn create(&self, request: &CloneRequest) -> Result<Vec<CloneInfo>, SeamError> {
        self.inner.create(request)
    }

    fn exec(&self, clone: &CloneId, command: &CloneCommand) -> Result<ExecOutcome, SeamError> {
        let limit = Duration::from_secs(command.limits.time_s.expect("a limit"));
        std::thread::sleep(limit);
        self.spent.lock().unwrap().push(limit);
        self.inner.exec(clone, command)
    }

    fn diff(&self, clone: &CloneId) -> Result<CloneDiff, SeamError> {
        self.inner.diff(clone)
    }

    fn promote(&self, clone: &CloneId, scope: &Path) -> Result<Option<SnapshotId>, SeamError> {
        self.inner.promote(clone, scope)
    }

    fn destroy(&self, clone: &CloneId) -> Result<u64, SeamError> {
        self.inner.destroy(clone)
    }
}

/// NFR-RES-002: an agent that is always wrong.
#[test]
fn guesses_that_are_never_right_cost_a_fifth_at_most_and_end_after_ten() {
    let dir = Dir::new("st16-waste");
    let slow = Arc::new(Slow::default());
    let engine = engine_with(&dir, Box::new(Plain::new(&dir.0)));
    let clones: Arc<dyn CloneBackend> = Arc::clone(&slow) as _;
    let served = Served::of(dir, engine.with_clones(clones));
    let plan = r#"{"speculative": true, "steps": [{"cmd": "true", "budget": {"time_s": 6}}],
        "candidates": [{"branch_id": "wrong", "confidence": 0.99, "steps": [{"cmd": "false"}]}]}"#;
    let mut allowed = Duration::ZERO;
    for n in 1..=14 {
        let report = served.submit(plan);
        allowed += Duration::from_secs(6);
        let tried = slow.spent.lock().unwrap().len();
        if n <= 10 {
            assert!(tried < n);
            until(|| slow.spent.lock().unwrap().len() == n);
            until(|| misses(&served) == n);
            let spent: Duration = slow.spent.lock().unwrap().iter().sum();
            assert!(spent <= allowed / 5, "{spent:?} of {allowed:?}");
        } else {
            let warnings = to_json_string(report.get("warnings").unwrap());
            assert!(warnings.contains("0 of the last 10"), "{warnings}");
        }
    }
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(slow.spent.lock().unwrap().len(), 10);
}

fn misses(served: &Served) -> usize {
    let params = r#"{"since_seq": 0, "wait_s": 0, "events": ["speculative.miss"]}"#;
    served.events(params).0.len()
}
