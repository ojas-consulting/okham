//! ST-DAT.15 — The label of data on its way through a pipeline.
//!
//! Acceptance criteria (STORIES.md):
//! - Missing/corrupt sideband fd on a tainted-marked invocation fails closed rather than
//!   defaulting to `trusted_system`.
//! - Output records carry the lattice join of incoming sideband taint and stage taint.
//! - Unit benchmark verifies per-chunk overhead stays minimal. No chunk passes through
//!   `databus`: after the label is on its way, it becomes the command.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::Fakes;
use okham_core::ipc::{parse_json, Json};
use okham_core::taint::{Taint, TaintLevel};
use okham_databus::taint::parse_taint;
use std::process::Command;
use std::time::{Duration, Instant};

const SECRET: &str = r#"{"level":"restricted_secret","origin_id":"ing-99","labels":["secret"]}"#;

struct Ran {
    code: i32,
    out: String,
    err: String,
}

impl Ran {
    fn first(&self) -> Json {
        parse_json(self.out.lines().next().unwrap_or("")).unwrap_or(Json::Null)
    }

    fn code_of_error(&self) -> String {
        let line = format!("{}{}", self.out, self.err);
        let line = parse_json(line.lines().next().unwrap_or("")).unwrap_or(Json::Null);
        let code = line.get("error").and_then(|error| error.get("code"));
        code.and_then(Json::as_str).unwrap_or("").to_string()
    }
}

/// `$D` is `databus`, `$1` the first of `args`.
fn sh(script: &str, args: &[&str]) -> Ran {
    let output = Command::new("sh")
        .args(["-c", script, "sh"])
        .args(args)
        .env("D", env!("CARGO_BIN_EXE_databus"))
        .env("OKHAM_OUTPUT", "full")
        .env_remove("OKHAM_MODE")
        .env_remove("OKHAM_TAINT_FD")
        .output()
        .unwrap();
    Ran {
        code: output.status.code().unwrap(),
        out: String::from_utf8(output.stdout).unwrap(),
        err: String::from_utf8(output.stderr).unwrap(),
    }
}

/// Run `command` of `databus` with `label` in a pipe.
fn with_label(label: &str, command: &str) -> Ran {
    let script = format!(
        "printf '%s\\n' \"$1\" | {{ exec 3<&0 </dev/null; OKHAM_TAINT_FD=3 $D {command}; }}"
    );
    sh(&script, &[label])
}

fn level(line: &Json) -> &str {
    let level = line.get("taint").and_then(|taint| taint.get("level"));
    level.and_then(Json::as_str).unwrap_or("")
}

// 1. A label that does not arrive.

#[test]
fn without_the_label_that_should_be_there_nothing_runs() {
    let dir = Fakes::new("dat15-lost");
    let ran = dir.0.join("ran");
    let touch = format!("wrap -- touch {}", ran.display());
    for label in [
        "",
        "{corrupt",
        "{}",
        "[]",
        r#"{"level":"harmless"}"#,
        r#"{"level":9}"#,
        r#"{"level":"external","labels":["new"]}"#,
        r#"{"level":"external","origin_id":7}"#,
    ] {
        let lost = with_label(label, &touch);
        assert_eq!(lost.code_of_error(), "DATABUS_TAINT_LOST", "{label:?}");
        assert_eq!(lost.code, 125, "{label:?}");
    }
    for fd in ["9", "0", "1", "2", "-1", "x", "''"] {
        let script = format!("OKHAM_TAINT_FD={fd} $D {touch}");
        let lost = sh(&script, &[]);
        assert_eq!(lost.code_of_error(), "DATABUS_TAINT_LOST", "{fd}");
        let script = format!("OKHAM_TAINT_OUT_FD={fd} $D {touch}");
        let lost = sh(&script, &[]);
        assert_eq!(lost.code_of_error(), "DATABUS_TAINT_LOST", "to {fd}");
        let script = format!("echo x | OKHAM_TAINT_FD={fd} $D fmt");
        let lost = sh(&script, &[]);
        assert_eq!(lost.code_of_error(), "DATABUS_TAINT_LOST", "fmt {fd}");
    }
    assert!(!ran.exists());
}

#[test]
fn a_label_that_is_endless_or_never_comes_is_not_waited_for() {
    let start = Instant::now();
    let never = sh(
        "sleep 8 | { exec 3<&0 </dev/null; OKHAM_TAINT_FD=3 $D wrap -- echo x; }",
        &[],
    );
    assert_eq!(never.code_of_error(), "DATABUS_TAINT_LOST");
    assert!(never.out.contains("it did not come"), "{}", never.out);
    assert!(start.elapsed() < Duration::from_secs(20));
    let endless = sh(
        "yes | tr -d '\\n' | { exec 3<&0 </dev/null; OKHAM_TAINT_FD=3 $D wrap -- echo x; }",
        &[],
    );
    assert_eq!(endless.code_of_error(), "DATABUS_TAINT_LOST");
}

#[test]
fn nobody_downstream_means_that_nothing_runs() {
    let ran = sh(
        "{ exec 4>&1 >&2; sleep 0.3; OKHAM_TAINT_OUT_FD=4 $D wrap --stream -- echo ran; } | true",
        &[],
    );
    assert_eq!(ran.code_of_error(), "DATABUS_TAINT_LOST", "{}", ran.err);
    assert!(!ran.err.contains("\nran"));
}

#[test]
fn a_stage_that_has_ended_leaves_its_label_behind() {
    let dir = Fakes::new("dat15-ended");
    let pipe = dir.0.join("pipe");
    let script = "mkfifo $1; printf '%s\\n' \"$2\" more >$1 & exec 3<$1; wait; \
                  OKHAM_TAINT_FD=3 timeout 5 $D wrap -- echo x";
    let ran = sh(script, &[pipe.to_str().unwrap(), SECRET]);
    assert_eq!(level(&ran.first()), "restricted_secret", "{}", ran.out);
}

// 2. The label of what comes out.

#[test]
fn records_have_the_worst_of_the_label_and_the_stage() {
    for (label, joined) in [
        (r#"{"level":"trusted_system"}"#, "external"),
        (r#"{"level":0,"origin_id":"pkg-1"}"#, "external"),
        (r#"{"level":"external"}"#, "external"),
        (r#"{"level":4}"#, "restricted_secret"),
        (SECRET, "restricted_secret"),
    ] {
        for command in ["wrap -- echo one", "wrap --stdin -- echo one"] {
            let ran = with_label(label, command);
            assert_eq!(ran.code, 0, "{}", ran.out);
            assert_eq!(level(&ran.first()), joined, "{label}");
            assert!(ran.out.contains(&format!("\"taint_max\":\"{joined}\"")));
        }
    }
    let taint = with_label(SECRET, "wrap -- echo one").first();
    let taint = taint.get("taint").unwrap().clone();
    assert_eq!(taint.get("origin_id"), Some(&"ing-99".into()));
    assert_eq!(
        taint.get("labels"),
        Some(&vec!["secret".to_string()].into())
    );
}

#[test]
fn every_record_has_it_also_in_the_short_form_and_from_fmt() {
    let run = with_label(SECRET, "wrap --output=jsonl -- sh -c 'echo a; echo b >&2'");
    let fmt = format!(
        "printf '%s\\n' '{SECRET}' | {{ exec 3<&0; printf '{{\"a\":1}}\\n{{\"b\":1}}\\n' | OKHAM_TAINT_FD=3 $D fmt --to=jsonl; }}"
    );
    for ran in [run, sh(&fmt, &[])] {
        assert_eq!(ran.out.lines().count(), 2, "{}", ran.out);
        for line in ran.out.lines().filter_map(|line| parse_json(line).ok()) {
            assert_eq!(line.get("taint"), Some(&"restricted_secret".into()));
            assert_eq!(line.get("origin_id"), Some(&"ing-99".into()));
            assert_eq!(line.get("labels"), Some(&vec!["secret".to_string()].into()));
        }
    }
    // Without a label nothing is longer than before.
    let plain = sh("$D wrap --output=jsonl -- echo a", &[]);
    assert_eq!(plain.out, "{\"lines\":[\"a\"],\"exit\":0}\n");
}

#[test]
fn what_is_too_long_is_stored_with_its_label() {
    // Nobody listens there, but the error of a result that is lost has to come.
    let ran = with_label(SECRET, "wrap --objstore=/nowhere -- seq 20000");
    assert_eq!(level(&ran.first()), "restricted_secret");
    assert!(ran.out.contains("DATABUS_SPILL_UNAVAILABLE"));
}

// 3. To the next stage.

#[test]
fn the_next_stage_gets_the_joined_label_before_any_data() {
    for (command, output) in [
        ("wrap --stream -- echo data", "data\n"),
        ("wrap --output=text -- echo data", "data\n"),
    ] {
        let script = format!(
            "printf '%s\\n' \"$1\" | {{ exec 3<&0 </dev/null 5>&1; {{ OKHAM_TAINT_FD=3 \
             OKHAM_TAINT_OUT_FD=4 $D {command}; }} 4>&1 >&5; }} 5>&1 | cat"
        );
        let label =
            r#"{"level":"trusted_system","origin_id":"ing-7","url":"https://example.invalid/"}"#;
        let ran = sh(&script, &[label]);
        let mut lines = ran.out.lines();
        let passed = parse_taint(lines.next().unwrap()).unwrap();
        assert_eq!(passed.level(), TaintLevel::External, "{}", ran.out);
        assert_eq!(passed.origin_id(), Some("ing-7"));
        assert_eq!(passed.url(), Some("https://example.invalid/"));
        assert_eq!(lines.collect::<Vec<_>>(), [output.trim_end()]);
    }
}

#[test]
fn a_stage_that_streams_is_the_command_itself() {
    // Both are the same process, so nothing stands between the pipes and the command.
    let ran = sh(
        "exec 4>/dev/null 3<<'X'\n{\"level\":3}\nX\n echo $$; exec env OKHAM_TAINT_FD=3 OKHAM_TAINT_OUT_FD=4 $D wrap --stream -- \
         sh -c 'echo $$; echo ${OKHAM_TAINT_FD-no}${OKHAM_TAINT_OUT_FD-no}; exit 7'",
        &[],
    );
    let lines: Vec<_> = ran.out.lines().collect();
    assert_eq!(lines[0], lines[1]);
    assert_eq!(
        lines[2], "nono",
        "the label was read, and is not for others"
    );
    assert_eq!(ran.code, 7);
}

#[test]
fn a_stage_that_streams_needs_someone_to_tell() {
    let ran = sh("$D wrap --stream -- echo x", &[]);
    assert_eq!(
        (ran.code, ran.code_of_error().as_str()),
        (2, "DATABUS_USAGE")
    );
    let ran = sh(
        "exec 4>/dev/null; OKHAM_TAINT_OUT_FD=4 $D wrap --stream -- not-installed",
        &[],
    );
    assert_eq!(ran.code, 127);
    // The next stage takes stdout for data.
    assert_eq!(ran.out, "");
    assert_eq!(ran.code_of_error(), "DATABUS_COMMAND_NOT_FOUND");
}

#[test]
fn a_command_that_wraps_others_does_not_give_its_label_away() {
    let inner = "wrap --output=text -- sh -c '$D wrap -- echo x'";
    let ran = with_label(SECRET, inner);
    assert!(ran.out.contains("\"kind\":\"record\""), "{}", ran.out);
}

#[test]
fn a_command_reads_the_pipe_only_when_it_is_told_to() {
    let ran = sh("echo in | $D wrap --output=text --stdin -- cat", &[]);
    assert_eq!(ran.out, "in\n");
    let ran = sh("echo in | $D wrap --output=text -- cat", &[]);
    assert_eq!(ran.out, "");
}

// 4. The origin in a joined label.

#[test]
fn the_origin_of_the_worst_part_stays() {
    let a = parse_taint(r#"{"level":"external","origin_id":"ing-1"}"#).unwrap();
    let b = parse_taint(r#"{"level":"user_human","origin_id":"zz-2"}"#).unwrap();
    assert_eq!(a.join(&b).origin_id(), Some("ing-1"));
    assert_eq!(b.join(&a), a.join(&b));
    let joined = a.join(&Taint::from_level(TaintLevel::External));
    assert_eq!(joined.origin_id(), Some("ing-1"));
    assert_eq!(parse_taint(&joined.to_json()), Some(joined));
}
