//! ST-AUD.13 — what all daemons together use when nothing happens (`testbed/soak.py`).
//!
//! - Emits structured JSONL RSS/CPU report sampled from cgroup stats (`memory.current`,
//!   `cpu.stat`).
//! - Reference 24-hour run stays ≤ `512 MiB` RSS and < `2%` of 1 CPU core.
//! - Short `--duration=60s` smoke mode executes cleanly in CI.
//!
//! The run of 24 hours needs a machine where all of it is installed. This tests the harness, on
//! control groups that are made up: a tool that always says yes would be worth nothing.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::Dir;
use okham_core::ipc::{parse_json, Json};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const DAEMONS: [&str; 8] = [
    "objstored",
    "planbusd",
    "rollbackd",
    "ctxmgrd",
    "capsd",
    "audit-bridge",
    "audit-ingestd",
    "audit-queryd",
];
const MIB: u64 = 1 << 20;

/// The numbers of one daemon, as the kernel writes them.
fn set(root: &Path, daemon: &str, rss: u64, cpu_us: u64) {
    let dir = root.join(format!("{daemon}.service"));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: String| {
        // As a whole, because the harness reads at any time.
        std::fs::write(dir.join("new"), text).unwrap();
        std::fs::rename(dir.join("new"), dir.join(name)).unwrap();
    };
    write("memory.current", format!("{}\n", rss + 5 * MIB));
    write(
        "memory.stat",
        format!(
            "anon {}\nfile {}\nfile_mapped {MIB}\nslab 4096\n",
            rss - MIB,
            9 * MIB
        ),
    );
    write(
        "cpu.stat",
        format!("usage_usec {cpu_us}\nuser_usec 1\nsystem_usec 1\n"),
    );
}

struct Said {
    code: i32,
    samples: Vec<Json>,
    summary: Json,
}

/// Run the harness for `ms`, and call `meanwhile` with how many milliseconds have passed.
fn soak(root: &Path, more: &[&str], ms: u64, meanwhile: impl Fn(u64)) -> Said {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testbed/soak.py");
    let mut child = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg(format!("--cgroups={}", root.display()))
        .arg(format!("--duration={ms}ms"))
        .arg("--interval=100ms")
        .args(more)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        meanwhile(start.elapsed().as_millis() as u64);
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let mut lines: Vec<Json> = text.lines().map(|line| parse_json(line).unwrap()).collect();
    let summary = lines.pop().unwrap();
    Said {
        code: output.status.code().unwrap(),
        samples: lines,
        summary,
    }
}

fn number(json: &Json, name: &str) -> f64 {
    match json.get(name) {
        Some(Json::Integer(number)) => *number as f64,
        Some(Json::Number(number)) => *number,
        other => panic!("{name}: {other:?} in {json:?}"),
    }
}

fn problems(said: &Said) -> String {
    format!("{:?}", said.summary.get("problems").unwrap())
}

#[test]
fn eight_small_daemons_pass_and_every_number_is_there() {
    let dir = Dir::new("aud13-good");
    let cpu = |ms: u64| {
        for daemon in DAEMONS {
            // A thousandth of a processor each.
            set(&dir.0, daemon, 20 * MIB, 5_000 + ms);
        }
    };
    cpu(0);
    let said = soak(&dir.0, &[], 1_000, cpu);
    assert_eq!(said.code, 0, "{:?}", said.summary);
    assert!(said.samples.len() >= 8, "{}", said.samples.len());
    for sample in &said.samples {
        assert_eq!(
            sample.get("schema").and_then(Json::as_str),
            Some("audit.soak.v1")
        );
        assert_eq!(number(sample, "rss_bytes"), (160 * MIB) as f64);
        assert_eq!(number(sample, "memory_bytes"), (200 * MIB) as f64);
        let daemon = sample.get("daemons").unwrap().get("audit-queryd").unwrap();
        assert_eq!(number(daemon, "rss_bytes"), (20 * MIB) as f64);
        assert!(number(daemon, "cpu_usec") >= 5_000.0);
    }
    assert_eq!(said.summary.get("ok"), Some(&true.into()));
    assert_eq!(number(&said.summary, "max_rss_mib"), 160.0);
    let cpu = number(&said.summary, "cpu_percent");
    assert!((0.4..1.6).contains(&cpu), "{cpu}");
    assert!(number(&said.summary, "duration_s") >= 0.9);
}

#[test]
fn too_much_memory_and_too_much_work_fail() {
    let dir = Dir::new("aud13-bad");
    let large = |ms: u64| {
        for daemon in DAEMONS {
            // Only for a moment, in the middle.
            let rss = if (400..700).contains(&ms) { 70 } else { 20 };
            set(&dir.0, daemon, rss * MIB, 5_000);
        }
    };
    large(0);
    let said = soak(&dir.0, &[], 1_000, large);
    assert_eq!(said.code, 1);
    assert!(problems(&said).contains("512 MiB"), "{}", problems(&said));
    let busy = |ms: u64| {
        for daemon in DAEMONS {
            let cpu = if daemon == "capsd" { ms * 40 } else { 0 };
            set(&dir.0, daemon, 20 * MIB, cpu);
        }
    };
    busy(0);
    let said = soak(&dir.0, &[], 1_000, busy);
    assert_eq!(said.code, 1);
    assert!(problems(&said).contains("2%"), "{}", problems(&said));
}

#[test]
fn a_daemon_that_is_missing_or_was_restarted_is_no_success() {
    let dir = Dir::new("aud13-gone");
    let some = |ms: u64| {
        for daemon in DAEMONS.into_iter().filter(|daemon| *daemon != "ctxmgrd") {
            let cpu = if daemon == "capsd" && ms > 500 {
                10
            } else {
                90_000
            };
            set(&dir.0, daemon, 20 * MIB, cpu);
        }
    };
    some(0);
    let said = soak(&dir.0, &[], 1_000, some);
    assert_eq!(said.code, 1);
    let why = problems(&said);
    assert!(why.contains("ctxmgrd is not there"), "{why}");
    assert!(why.contains("capsd was started again"), "{why}");
    assert!(!why.contains("objstored"), "{why}");
}

#[test]
fn growth_shows_what_a_short_run_can_only_guess() {
    let dir = Dir::new("aud13-growth");
    let log = dir.0.join("log");
    std::fs::create_dir(&log).unwrap();
    let leak = |ms: u64| {
        for daemon in DAEMONS {
            let rss = if daemon == "objstored" {
                20 * MIB + ms * 10_000
            } else {
                20 * MIB
            };
            set(&dir.0, daemon, rss, 5_000);
        }
        std::fs::write(log.join("audit.seg.1.jsonl"), vec![b'x'; ms as usize]).unwrap();
    };
    leak(0);
    let said = soak(&dir.0, &[&format!("--log={}", log.display())], 1_200, leak);
    assert!(
        number(&said.summary, "rss_growth_mib") > 2.0,
        "{:?}",
        said.summary
    );
    let growth = said.summary.get("growth_mib").unwrap();
    assert!(number(growth, "objstored") > 2.0, "{growth:?}");
    assert!(number(growth, "capsd").abs() < 0.1, "{growth:?}");
    // A thousand bytes in a second are 86 MB in a day.
    let day = number(&said.summary, "log_mb_per_day");
    assert!((40.0..130.0).contains(&day), "{day}");
}
