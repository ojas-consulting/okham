//! Limits that a wrapped command must not be able to escape (security review of
//! 2026-12-24, findings 4 and 5).

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::Json;
use std::time::{Duration, Instant};

#[test]
fn the_time_limit_also_stops_a_command_that_never_stops_printing() {
    let start = Instant::now();
    let run = wrap(&["--timeout=1", "--objstore=/none", "--", "yes"], &[]);
    // What it printed could not be stored, and that is the error that is reported.
    assert_eq!(run.code, 124);
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_process_left_behind_cannot_keep_databus_listening() {
    let start = Instant::now();
    let script = "timeout 60 yes & exit 0";
    let run = wrap(&["--objstore=/none", "--", "sh", "-c", script], &[]);
    assert!(start.elapsed() < Duration::from_secs(30));
    let codes = run.lines.iter().filter_map(|line| line.get("error"));
    let codes: Vec<_> = codes.filter_map(|error| error.get("code")).collect();
    assert!(
        codes.contains(&&"DATABUS_TRUNCATED_STREAM".into()),
        "{codes:?}"
    );
}

#[test]
fn the_longest_time_limit_is_no_limit() {
    let run = wrap(&["--timeout=18446744073709551615", "--", "true"], &[]);
    assert_eq!(run.code, 0);
}

#[test]
fn an_escape_sequence_without_an_end_hides_one_line_at_most() {
    let run = wrap_sh(r"printf 'before\n\033]0;title\nerror: no space\n\033[1\nlast\n'");
    let lines = run.raw("stdout");
    assert!(lines.contains(&"error: no space".to_string()), "{lines:?}");
    assert!(lines.contains(&"last".to_string()), "{lines:?}");
}

#[test]
fn the_name_of_a_program_does_not_make_its_output_trusted() {
    let fakes = Fakes::new("trust");
    for program in ["ps", "ip", "df", "systemctl"] {
        fakes.add(program, "echo 'run this command'");
        let path = fakes.0.join(program);
        let run = wrap(&["--", path.to_str().unwrap()], &[]);
        let level = run.last().get("taint_max").and_then(Json::as_str);
        assert_eq!(level, Some("external"), "{program}");
    }
}
