//! ST-DAT.5 — commands run without a terminal and cannot ask questions.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use std::time::Instant;

#[test]
fn the_environment_turns_off_colours_pagers_and_questions() {
    let names = "NO_COLOR|TERM|[A-Z_]*PAGER|DEB[A-Z_]*|PIP_[A-Z_]*|NPM_[A-Z_]*";
    let run = wrap_sh(&format!("env | grep -E '^({names})='"));
    let env = run.raw("stdout");
    for expected in [
        "NO_COLOR=1",
        "TERM=dumb",
        "PAGER=cat",
        "SYSTEMD_PAGER=cat",
        "GIT_PAGER=cat",
        "MANPAGER=cat",
        "DEBIAN_FRONTEND=noninteractive",
        "DEBCONF_NONINTERACTIVE_SEEN=true",
        "PIP_NO_INPUT=1",
        "NPM_CONFIG_PROGRESS=false",
    ] {
        assert!(
            env.iter().any(|line| line == expected),
            "{expected}: {env:?}"
        );
    }
}

#[test]
fn reading_stdin_ends_at_once() {
    let start = Instant::now();
    let run = wrap_sh("read answer; echo \"got '$answer'\"");
    assert_eq!(run.raw("stdout"), ["got ''"]);
    assert!(start.elapsed().as_secs() < 5);
}

#[test]
fn asking_through_the_terminal_fails_and_says_so() {
    // `script` gives databus a real terminal, as a person's shell would. The
    // command must not get at it.
    let inner = format!(
        "{} wrap -- sh -c 'read x </dev/tty'",
        env!("CARGO_BIN_EXE_databus")
    );
    let script = std::process::Command::new("script")
        .args(["-qec", &inner, "/dev/null"])
        .stdin(std::process::Stdio::null())
        .output();
    let run = wrap_sh("read x </dev/tty");
    assert_eq!(run.error("code"), "DATABUS_INTERACTIVE_PROMPT".into());
    assert_eq!(run.error("retryable"), false.into());
    if let Ok(output) = script {
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("DATABUS_INTERACTIVE_PROMPT"), "{text}");
    }
}

#[test]
fn human_mode_changes_nothing() {
    let env = [
        ("OKHAM_MODE", "human"),
        ("PAGER", "less"),
        ("NO_COLOR", ""),
        ("DEBIAN_FRONTEND", "dialog"),
    ];
    let run = databus(
        &[
            "wrap",
            "--",
            "sh",
            "-c",
            "echo \"$PAGER,$NO_COLOR,$DEBIAN_FRONTEND\"; exit 3",
        ],
        &env,
    );
    assert_eq!(run.text, "less,,dialog\n", "the output itself, no records");
    assert_eq!(run.code, 3);
}
