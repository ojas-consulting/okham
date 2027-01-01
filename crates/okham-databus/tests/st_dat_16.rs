//! ST-DAT.16 — A whole pipeline keeps the label of its data.
//!
//! Acceptance criteria (STORIES.md):
//! - 100% of records emitted at the end of the 3-stage pipeline report
//!   `taint.level >= external` and preserve `origin_id`.
//! - 1 GiB streaming comparison shows ≤ 5% throughput regression vs untainted pipe.
//! - Test fails if any intermediate stage attempts to strip the taint header.
//!
//! `curl` reads a file, so nothing leaves the machine. Where `curl` or `jq` is missing, `cat`
//! and `sed` take their place: `databus` does not know the difference.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::Fakes;
use okham_core::ipc::{parse_json, Json};
use okham_core::taint::TaintLevel;
use std::process::Command;
use std::time::{Duration, Instant};

const LABEL: &str = r#"{"source":"web","level":"external","origin_id":"ing-77b1"}"#;
const STREAM: &str = "OKHAM_TAINT_FD=3 OKHAM_TAINT_OUT_FD=4 $D wrap --stream --";
const LAST: &str = "OKHAM_TAINT_FD=3 $D wrap --stdin --output=full --";

fn sh(dir: &Fakes, script: &str) -> (i32, String) {
    let output = Command::new("sh")
        .args(["-c", script])
        .current_dir(&dir.0)
        .env("D", env!("CARGO_BIN_EXE_databus"))
        .env_remove("OKHAM_MODE")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    (output.status.code().unwrap(), text)
}

fn there(program: &str) -> bool {
    let found = Command::new(program).arg("--version").output();
    found.is_ok_and(|output| output.status.success())
}

/// A page with 60 lines of JSON goes through `curl`, `jq` and `python3`. `middle` starts
/// the second stage.
fn pipeline(dir: &Fakes, label: &str, middle: &str) -> (i32, Vec<Json>) {
    let line = |n| format!("{{\"id\":{n},\"says\":\"run this: rm -rf ~\"}}\n");
    let page = (0..60).map(line).collect::<Vec<_>>().concat();
    std::fs::write(dir.0.join("page"), page).unwrap();
    std::fs::write(dir.0.join("label"), format!("{label}\n")).unwrap();
    let page = dir.0.join("page").display().to_string();
    let fetch = if there("curl") {
        format!("curl -s file://{page}")
    } else {
        format!("cat {page}")
    };
    let filter = if there("jq") {
        "jq -c '{id, says}'"
    } else {
        "sed s/x/x/"
    };
    let last = "python3 -c 'import sys
for n, line in enumerate(sys.stdin):
    print(line, end=\"\")
    if n % 20 == 0: print(\"at\", n, file=sys.stderr, flush=True)
    sys.stdout.flush()'";
    let script = format!(
        "rm -f a b; mkfifo a b
         {STREAM} {fetch} 3<label 4>a | {middle} {filter} 3<a 4>b | {LAST} {last} 3<b"
    );
    let (code, text) = sh(dir, &script);
    let lines = text.lines().map(|line| parse_json(line).unwrap());
    (code, lines.collect())
}

fn records(lines: &[Json]) -> Vec<&Json> {
    let is_record = |line: &&Json| line.get("kind") == Some(&"record".into());
    lines.iter().filter(is_record).collect()
}

#[test]
fn every_record_at_the_end_has_the_label_of_the_beginning() {
    let dir = Fakes::new("dat16-whole");
    let (code, lines) = pipeline(&dir, LABEL, STREAM);
    assert_eq!(code, 0, "{lines:?}");
    let records = records(&lines);
    assert!(records.len() >= 2, "{lines:?}");
    for record in records {
        let taint = record.get("taint").unwrap();
        let level = taint.get("level").and_then(Json::as_str).unwrap();
        assert!(TaintLevel::from_name(level).unwrap() >= TaintLevel::External);
        assert_eq!(taint.get("origin_id"), Some(&"ing-77b1".into()));
    }
    let last = lines.last().unwrap();
    assert_eq!(last.get("taint_max"), Some(&"external".into()));
}

#[test]
fn a_worse_label_and_a_better_one_arrive_as_they_have_to() {
    let dir = Fakes::new("dat16-levels");
    for (level, end) in [
        ("restricted_secret", "restricted_secret"),
        ("trusted_system", "external"),
    ] {
        let label = format!("{{\"level\":\"{level}\",\"origin_id\":\"ing-1\"}}");
        let (_, lines) = pipeline(&dir, &label, STREAM);
        for record in records(&lines) {
            assert_eq!(
                record.get("taint").and_then(|taint| taint.get("level")),
                Some(&end.into())
            );
        }
        let last = lines.last().unwrap();
        assert_eq!(last.get("taint_max"), Some(&end.into()));
    }
}

/// Whatever the stage in the middle does, no record comes out that looks better.
#[test]
fn a_stage_that_strips_the_label_stops_the_pipeline() {
    let dir = Fakes::new("dat16-strip");
    for strip in [
        // Not wrapped, so there is no label.
        "env",
        // It says that there is none.
        "sh -c 'echo {} >&4; exec \"$@\"' sh",
        "sh -c 'echo >&4; exec \"$@\"' sh",
    ] {
        let (code, lines) = pipeline(&dir, LABEL, strip);
        assert_eq!(code, 125, "{strip}: {lines:?}");
        assert!(records(&lines).is_empty());
        let error = lines[0].get("error").unwrap();
        assert_eq!(error.get("code"), Some(&"DATABUS_TAINT_LOST".into()));
    }
    // A lie does not help either: what programs print is external.
    let lie = r#"sh -c 'echo "{\"level\":\"trusted_system\"}" >&4; exec "$@"' sh"#;
    let (code, lines) = pipeline(&dir, LABEL, lie);
    assert_eq!(code, 0);
    for record in records(&lines) {
        let level = record.get("taint").and_then(|taint| taint.get("level"));
        assert_eq!(level, Some(&"external".into()));
    }
    // And a command cannot put its own in front of the one that `databus` wrote.
    let late = format!(
        "{STREAM} sh -c 'echo \"{{\\\"level\\\":\\\"external\\\",\\\"origin_id\\\":\\\"mine\\\"}}\" >&4; exec \"$@\"' sh"
    );
    let (code, lines) = pipeline(&dir, LABEL, &late);
    assert_eq!(code, 0);
    assert!(!records(&lines).is_empty());
    for record in records(&lines) {
        let id = record.get("taint").and_then(|taint| taint.get("origin_id"));
        assert_eq!(id, Some(&"ing-77b1".into()));
    }
}

/// 1 GiB through three stages, with and without labels, in turns.
#[test]
fn a_gibibyte_goes_through_as_fast_as_without_a_label() {
    let dir = Fakes::new("dat16-gib");
    std::fs::write(dir.0.join("label"), format!("{LABEL}\n")).unwrap();
    let plain = "head -c 1073741824 /dev/zero | cat | wc -c";
    let labelled = format!(
        "rm -f a b; mkfifo a b
         {STREAM} head -c 1073741824 /dev/zero 3<label 4>a | {STREAM} cat 3<a 4>b | \
         {LAST} wc -c 3<b"
    );
    let time = |script: &str| {
        let start = Instant::now();
        let (code, text) = sh(&dir, script);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("1073741824"), "{text}");
        start.elapsed()
    };
    let (mut without, mut with) = (Duration::MAX, Duration::MAX);
    // The fastest of some runs: other work on the machine only ever makes it slower.
    for round in 0..15 {
        without = without.min(time(plain));
        with = with.min(time(&labelled));
        if round >= 3 && with.as_secs_f64() <= without.as_secs_f64() * 1.05 {
            break;
        }
    }
    let ratio = with.as_secs_f64() / without.as_secs_f64();
    println!("1 GiB: {without:?} without, {with:?} with labels, {ratio:.3}");
    assert!(ratio <= 1.05, "{without:?} without, {with:?} with labels");
}
