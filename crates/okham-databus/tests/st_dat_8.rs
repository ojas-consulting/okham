//! ST-DAT.8 — `databus wrap`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::Json;
use std::time::Instant;

#[test]
fn lines_come_as_one_record_with_a_summary() {
    let run = wrap_sh("echo one; echo two");
    assert_eq!(run.lines.len(), 2, "{}", run.text);
    assert_eq!(run.raw("stdout"), ["one", "two"]);
    let summary = run.last();
    assert_eq!(summary.get("schema"), Some(&"databus.summary.v1".into()));
    assert_eq!(summary.get("exit_code"), Some(&0.into()));
    assert_eq!(summary.get("records_emitted"), Some(&2.into()));
    assert_eq!(summary.get("handle"), Some(&Json::Null));
}

#[test]
fn both_streams_are_told_apart_and_stay_in_order() {
    let run =
        wrap_sh("echo a; sleep 0.1; echo b >&2; sleep 0.1; echo c; sleep 0.1; printf '{\"x\"' >&2");
    let streams: Vec<_> = run
        .items("raw.lines.v1")
        .iter()
        .map(|item| item.get("stream").unwrap().as_str().unwrap().to_string())
        .collect();
    assert_eq!(streams, ["stdout", "stderr", "stdout", "stderr"]);
    assert_eq!(
        run.raw("stderr"),
        ["b", "{\"x\""],
        "half JSON in the output cannot break the frame"
    );
    assert_eq!(run.last().get("stderr_bytes"), Some(&6.into()));
}

#[test]
fn exit_codes_pass_through() {
    for code in [0, 1, 2, 124, 126, 127, 137] {
        let run = wrap_sh(&format!("exit {code}"));
        assert_eq!(run.code, code);
        let ok = run.last().get("ok") == Some(&true.into());
        assert_eq!(ok, code == 0);
        if code != 0 {
            assert_eq!(run.error("exit_code"), code.into());
        }
    }
    assert_eq!(wrap_sh("kill -9 $$").code, 137);
}

#[test]
fn a_program_that_is_not_there_or_cannot_run() {
    let run = wrap(&["--", "surely-not-installed", "x"], &[]);
    assert_eq!(
        (run.code, run.error("code")),
        (127, "DATABUS_COMMAND_NOT_FOUND".into())
    );
    let run = wrap(&["--", "/etc/passwd"], &[]);
    assert_eq!(
        (run.code, run.error("code")),
        (126, "DATABUS_COMMAND_NOT_EXECUTABLE".into())
    );
}

#[test]
fn a_command_that_does_not_end_is_stopped_with_all_its_children() {
    let start = Instant::now();
    let marker = format!("{}", 7000 + std::process::id() % 1000);
    let run = wrap(
        &[
            "--timeout=1",
            "--",
            "sh",
            "-c",
            &format!("echo started; sleep {marker} & sleep {marker}"),
        ],
        &[],
    );
    assert!(start.elapsed().as_secs() < 8);
    assert_eq!(
        (run.code, run.error("code")),
        (124, "DATABUS_COMMAND_TIMEOUT".into())
    );
    assert_eq!(
        run.raw("stdout"),
        ["started"],
        "what it said before is kept"
    );
    let left = std::process::Command::new("pgrep")
        .args(["-f", &format!("^sleep {marker}")])
        .output();
    if let Ok(left) = left {
        assert!(
            left.stdout.is_empty(),
            "still running: {}",
            String::from_utf8_lossy(&left.stdout)
        );
    }
}

#[test]
fn a_daemon_left_behind_does_not_keep_it_waiting() {
    let start = Instant::now();
    let run = wrap_sh("echo done; sleep 20 &");
    assert_eq!((run.code, run.raw("stdout")), (0, vec!["done".to_string()]));
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
}

#[test]
fn a_declared_schema_is_checked_and_a_mismatch_keeps_every_byte() {
    let good = r#"{"ts":"2026-12-19T06:15:12Z","message":"hi"}"#;
    let run = wrap(&["--schema=journal.entry.v1", "--", "echo", good], &[]);
    assert_eq!(run.items("journal.entry.v1").len(), 1, "{}", run.text);

    let run = wrap(
        &[
            "--schema=journal.entry.v1",
            "--",
            "printf",
            "%s\\nnot json\\n",
            good,
        ],
        &[],
    );
    assert_eq!(run.raw("stdout"), [good, "not json"]);
    let codes: Vec<_> = run
        .lines
        .iter()
        .filter_map(|l| l.get("error")?.get("code"))
        .collect();
    assert_eq!(codes, [&"DATABUS_PARSE_ERROR".into()]);
    assert_eq!(run.code, 0, "the command itself went well");

    let run = wrap(&["--schema=nobody.knows.v1", "--", "true"], &[]);
    assert_eq!(
        (run.code, run.error("code")),
        (125, "DATABUS_SCHEMA_UNKNOWN".into())
    );
}

#[test]
fn a_stream_cut_off_in_the_middle_is_marked() {
    let run = wrap_sh("printf 'whole\\nhal'; kill -9 $$");
    let codes: Vec<_> = run
        .lines
        .iter()
        .filter_map(|l| l.get("error")?.get("code"))
        .collect();
    assert_eq!(
        codes,
        [
            &"DATABUS_TRUNCATED_STREAM".into(),
            &"DATABUS_COMMAND_KILLED".into()
        ]
    );
    let marker = run.lines.iter().find_map(|l| l.get("error")).unwrap();
    assert_eq!(
        marker.get("details").unwrap().get("offset"),
        Some(&6.into())
    );
    assert_eq!(run.raw("stdout"), ["whole", "hal"]);
}

#[test]
fn text_mode_gives_the_text() {
    let run = databus(
        &[
            "wrap",
            "--output=text",
            "--",
            "sh",
            "-c",
            "printf '\\033[1mbold\\033[0m\\n'",
        ],
        &[],
    );
    assert_eq!(run.text, "bold\n");
}

#[test]
fn too_much_output_without_a_place_to_put_it_fails_and_stays_small() {
    let run = wrap(
        &["--objstore=/nonexistent.sock", "--", "seq", "1", "100000"],
        &[],
    );
    assert_eq!(
        (run.code, run.error("code")),
        (125, "DATABUS_SPILL_UNAVAILABLE".into())
    );
    assert_eq!(
        run.error("details").get("command_exit_code"),
        Some(&0.into())
    );
    assert!(run.text.len() <= 16 * 1024, "{}", run.text.len());
    let lines = run.raw("stdout");
    assert_eq!(
        (lines[0].as_str(), lines.last().unwrap().as_str()),
        ("1", "100000")
    );
}

#[test]
fn wrong_usage_is_an_error_record_too() {
    for args in [
        vec!["wrap"],
        vec!["wrap", "--nope", "--", "true"],
        vec!["frobnicate"],
        vec![],
    ] {
        let run = databus(&args, &[]);
        assert_eq!(run.code, 2, "{args:?}");
        assert_eq!(run.error("category"), "validation".into());
    }
}

#[test]
fn only_stderr_explains_a_failure() {
    // Like `systemctl status` of a unit whose log says that a file is missing.
    let run = wrap_sh("echo 'cat: x: No such file or directory'; exit 9");
    assert_eq!(run.error("category"), "internal".into());
    let run = wrap_sh("echo 'cat: x: No such file or directory' >&2; exit 9");
    assert_eq!(run.error("category"), "not_found".into());
    let fakes = Fakes::new("dat8-status");
    fakes.add(
        "systemctl",
        "echo 'cat: x: No such file or directory' >&2; exit 3",
    );
    let run = wrap(
        &["--", "systemctl", "status", "x"],
        &[("PATH", &fakes.path())],
    );
    assert!(
        run.error("hint").as_str().unwrap().contains("not active"),
        "{}",
        run.text
    );
}
