//! ST-CAP.17 — What the labels cost, and how fast a task that runs away is stopped.
//!
//! Acceptance criteria (STORIES.md):
//! - Small-ingest taint check/tag achieves p99 ≤ `1 ms`.
//! - 1 GiB streaming pipe overhead is ≤ `5%`.
//! - All 4 runaway fixtures terminate ≤ `500 ms` post-breach with zero lingering PIDs.
//!
//! The first one is here. The others need root and the whole system, so `testbed/caps_bench.py`
//! measures them with the installed programs, and the first one again. There are three runaway
//! programs: one that uses up tokens has nothing to run into, because `ST-CAP.7` is dropped.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_caps::sink::{taint, Action};
use okham_caps::taint::{Tagger, ATTRIBUTE};
use okham_core::ids::TaskId;
use okham_core::ipc::parse_json;
use okham_core::taint::{Taint, TaintLevel};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Anybody can write this one, so the test needs no root.
const OWN: &str = "user.okham.taint";
const FILES: usize = 1000;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The best p99 of three rounds, because other tests run at the same time.
fn p99(mut one: impl FnMut(usize)) -> Duration {
    let round = |_| {
        let time = |n| {
            let start = Instant::now();
            one(n);
            start.elapsed()
        };
        let mut times: Vec<_> = (0..FILES).map(time).collect();
        times.sort();
        times[FILES * 99 / 100]
    };
    (0..3).map(round).min().unwrap()
}

#[test]
fn a_small_file_is_tagged_and_checked_within_a_millisecond() {
    let name = format!("st-cap-17-{}", TaskId::generate().body());
    let dir = Dir(std::env::temp_dir().join(name));
    std::fs::create_dir(&dir.0).unwrap();
    let file = |size: usize, n: usize| dir.0.join(format!("{size}-{n}"));
    let tagger = Tagger::with_attribute(OWN);
    let external = Taint::from_level(TaintLevel::External).with_source("web");
    let lookup = |path: &Path, name: &str, buffer: &mut [u8]| {
        let name = if name == ATTRIBUTE { OWN } else { name };
        rustix::fs::lgetxattr(path, name, buffer)
    };
    for size in [1, 4 << 10, 64 << 10] {
        for n in 0..FILES {
            std::fs::write(file(size, n), vec![b'x'; size]).unwrap();
        }
        let tag = p99(|n| {
            tagger.tag(&file(size, n), &external).unwrap();
        });
        let check = p99(|n| {
            let what = format!(r#"{{"cmd":"sh {}"}}"#, file(size, n).display());
            let what = parse_json(&what).unwrap();
            let action = Action::new("planbus.step.cmd", "uid:0", &what).unwrap();
            let level = taint(&action, &[], &lookup).unwrap().level();
            assert_eq!(level, TaintLevel::External);
        });
        println!("{size} bytes, p99: tag {tag:?}, check {check:?}");
        let most = Duration::from_millis(1);
        assert!(tag <= most && check <= most, "{size}: {tag:?} {check:?}");
    }
}
