//! ST-OBJ.19 — `objbench` measures how long queries and stored results take.
//!
//! - Reports p50/p95/p99 for `packages`, `processes`, `systemd_units`, and scoped `files`
//!   (≤ 1k entries) checking p95 ≤ `100 ms`.
//! - Measures spill throughput checking ≥ `100 MB/s` on NVMe reference hardware. (The format
//!   is `jsonl.gz`, ADR-11.)
//! - Cleans up all synthetic files on exit.
//!
//! These tests check the benchmark. How fast it is on this machine is for the benchmark.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use common::Dir;
use okham_core::ipc::{parse_json, Json};
use okham_objstore::bench::{percentile, run, Options};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

fn small(daemon: &Daemon, dir: &Dir) -> Options {
    Options {
        socket: daemon.socket.clone(),
        dir: dir.0.clone(),
        files: 500,
        samples: 4,
        spill_bytes: 3 << 20,
        ..Options::default()
    }
}

fn lines(options: &Options) -> (bool, Vec<Json>) {
    let mut out = Vec::new();
    let passed = run(options, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    (
        passed,
        text.lines().map(|line| parse_json(line).unwrap()).collect(),
    )
}

fn float(json: &Json, key: &str) -> f64 {
    match json.get(key) {
        Some(Json::Number(number)) => *number,
        Some(Json::Integer(number)) => *number as f64,
        other => panic!("{key} is {other:?} in {json:?}"),
    }
}

fn is_empty(dir: &Dir) -> bool {
    std::fs::read_dir(&dir.0).unwrap().next().is_none()
}

#[test]
fn it_reports_every_table_and_the_throughput_and_cleans_up() {
    let daemon = Daemon::start("bench");
    let dir = Dir::new("bench-dir");
    let (_, lines) = lines(&small(&daemon, &dir));
    let queries: Vec<_> = lines.iter().filter(|l| l.get("p95_ms").is_some()).collect();
    let names: Vec<_> = queries
        .iter()
        .map(|line| text(line, "through") + " " + &text(line, "table"))
        .collect();
    assert_eq!(
        names,
        [
            "daemon packages",
            "daemon processes",
            "daemon systemd_units",
            "daemon files",
            "fixture packages",
            "fixture systemd_units",
        ]
    );
    for line in &queries {
        // In a container there is no systemd. That is said, and is no fast answer.
        if line.get("error").is_some() {
            assert_eq!(text(line, "table"), "systemd_units");
            continue;
        }
        let [p50, p95, p99] = ["p50_ms", "p95_ms", "p99_ms"].map(|key| float(line, key));
        assert!(0.0 < p50 && p50 <= p95 && p95 <= p99, "{line:?}");
        assert_eq!(line.get("pass"), Some(&(p95 <= 100.0).into()));
        assert_eq!(line.get("samples"), Some(&4.into()));
    }
    let rows = |at: usize| queries[at].get("rows_read").cloned();
    assert_eq!(rows(3), Some(50.into()), "one of ten directories");
    assert_eq!((rows(4), rows(5)), (Some(500.into()), Some(200.into())));
    let spill = lines.iter().find(|l| l.get("mb_per_s").is_some()).unwrap();
    assert!(float(spill, "bytes") >= 3e6 && float(spill, "mb_per_s") > 0.0);
    assert_eq!(
        spill.get("pass"),
        Some(&(float(spill, "mb_per_s") >= 100.0).into())
    );
    assert!(is_empty(&dir));
}

#[test]
fn a_limit_that_is_not_met_is_a_failure() {
    let daemon = Daemon::start("bench-slow");
    let dir = Dir::new("bench-slow-dir");
    let (passed, lines) = lines(&Options {
        limit_ms: 0.0,
        ..small(&daemon, &dir)
    });
    assert!(!passed);
    assert_eq!(lines[0].get("pass"), Some(&false.into()));
    assert_eq!(lines.last().unwrap().get("pass"), Some(&false.into()));
}

#[test]
fn a_daemon_that_cannot_answer_is_not_a_fast_one() {
    let dir = Dir::new("bench-none");
    let options = Options {
        socket: PathBuf::from("/nonexistent.sock"),
        dir: dir.0.clone(),
        files: 10,
        samples: 1,
        ..Options::default()
    };
    assert!(run(&options, &mut Vec::new()).is_err());
    assert!(is_empty(&dir), "also after an error");
}

#[test]
fn percentiles_are_values_that_were_measured() {
    let hundred: Vec<f64> = (1..=100).rev().map(f64::from).collect();
    assert_eq!(
        [50, 95, 99].map(|p| percentile(&hundred, p)),
        [50.0, 95.0, 99.0]
    );
    assert_eq!(
        [50, 95, 99].map(|p| percentile(&[7.0, 3.0], p)),
        [3.0, 7.0, 7.0]
    );
}

const CHILD: &str = "OBJBENCH_TEST_DIR";
const SOCKET: &str = "OBJBENCH_TEST_SOCKET";

/// Does nothing unless the next test starts it.
#[test]
fn child_that_is_killed() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    let options = Options {
        socket: std::env::var_os(SOCKET).unwrap().into(),
        dir: dir.into(),
        files: 500,
        samples: 1_000_000,
        ..Options::default()
    };
    run(&options, &mut Vec::new()).unwrap();
}

#[test]
fn it_cleans_up_when_it_is_killed() {
    let daemon = Daemon::start("bench-kill");
    let dir = Dir::new("bench-killed");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_that_is_killed"])
        .env(CHILD, &dir.0)
        .env(SOCKET, &daemon.socket)
        .spawn()
        .unwrap();
    let start = Instant::now();
    let wait = |done: &dyn Fn() -> bool| {
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(20), "too late");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait(&|| !is_empty(&dir));
    child.kill().unwrap();
    child.wait().unwrap();
    wait(&|| is_empty(&dir));
}
