//! ST-CMP.4 — records for the agent, text for a pipe.
//!
//! Acceptance criteria (STORIES.md):
//! - Standalone invocation in `OKHAM_MODE=agent` emits JSONL valid against
//!   `databus.short.v1`, and `databus.record.v1` with `OKHAM_OUTPUT=full` (ADR-43).
//! - Piped invocation (`cmd | awk ...`) without structured flag emits raw POSIX text.
//! - `OKHAM_COMPAT=passthrough` and `--json` override behavior cleanly while preserving
//!   exit codes.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_okham-shim");
const AGENT: (&str, &str) = ("OKHAM_MODE", "agent");

/// A directory with shims, and a directory `data` with the files `one` and `two`.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let place = std::env::temp_dir().join(format!("compat4-{}-{n}", std::process::id()));
        std::fs::create_dir_all(place.join("data")).unwrap();
        std::fs::create_dir(place.join("bin")).unwrap();
        for name in ["ls", "sh", "seq", "stat", "printenv"] {
            symlink(LAUNCHER, place.join("bin").join(name)).unwrap();
        }
        for name in ["one", "two"] {
            std::fs::write(place.join("data").join(name), "x").unwrap();
        }
        Self(place)
    }

    fn command(&self, program: &str, env: &[(&str, &str)]) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(self.0.join("data"))
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.0.join("bin").display()),
            )
            .env("OKHAM_OBJSTORE_SOCKET", "/nonexistent.sock")
            .envs(env.iter().copied());
        command
    }

    /// Call a shim as a harness does that starts programs without a shell.
    fn shim(&self, name: &str, args: &[&str], env: &[(&str, &str)]) -> Output {
        let shim = self.0.join("bin").join(name);
        let mut command = self.command(shim.to_str().unwrap(), env);
        command.args(args).output().unwrap()
    }

    /// Run a line as a harness does that has a shell tool.
    fn line(&self, line: &str, env: &[(&str, &str)]) -> Output {
        let output = self.command("/bin/sh", env).args(["-c", line]).output();
        output.unwrap()
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join("data").join(name)).unwrap()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn is_records(text: &str) -> bool {
    text.starts_with("{\"lines\":[") || text.starts_with("{\"schema\":\"file.entry.v1\"")
}

const PLAIN: &str = "one\ntwo\n";

// 1. Alone.

#[test]
fn a_command_alone_gives_records_in_agent_mode() {
    let place = Place::new();
    for output in [
        place.shim("ls", &[], &[AGENT]),
        place.line("ls", &[AGENT]),
        place.line("true; ls; true", &[AGENT]),
        place.line("/bin/sh -c 'ls; true'; true", &[AGENT]),
        place.line("ls", &[AGENT, ("OKHAM_SHIM_DEPTH", "0")]),
        // The value that is the default anyway.
        place.line("ls", &[AGENT, ("OKHAM_OUTPUT", "jsonl")]),
    ] {
        let text = text(&output);
        assert!(is_records(&text), "{output:?}");
        assert!(text.contains("one") && text.contains("two"), "{text}");
        assert_eq!(output.status.code(), Some(0));
    }
}

#[test]
fn without_agent_mode_a_command_gives_its_text() {
    let place = Place::new();
    for env in [&[][..], &[("OKHAM_MODE", "human")], &[("OKHAM_MODE", "")]] {
        assert_eq!(text(&place.shim("ls", &[], env)), PLAIN, "{env:?}");
    }
}

#[test]
fn output_that_a_harness_collects_in_a_file_is_records() {
    let place = Place::new();
    let file = std::fs::File::create(place.0.join("data/three")).unwrap();
    let mut command = place.command("/bin/sh", &[AGENT]);
    command.args(["-c", "ls; true"]).stdout(file);
    assert!(command.status().unwrap().success());
    assert!(is_records(&place.file("three")), "{}", place.file("three"));
}

#[test]
fn the_records_have_every_field_if_that_is_asked_for() {
    let place = Place::new();
    let full = [AGENT, ("OKHAM_OUTPUT", "full")];
    let long = text(&place.line("ls", &full));
    assert!(
        long.starts_with("{\"ok\":true,\"schema\":\"databus.record.v1\""),
        "{long}"
    );
    // It is about the form, and does not ask for records where text is right.
    assert_eq!(text(&place.line("ls | cat", &full)), PLAIN);
}

// 2. For another program.

#[test]
fn a_pipe_gets_the_text() {
    let place = Place::new();
    for line in [
        "ls | cat",
        "ls | awk '{print $1}'",
        "ls | while read -r name; do echo \"$name\"; done",
        "{ true; ls; } | cat",
        "(ls) | cat | cat",
        "names=$(ls); echo \"$names\"",
        "echo \"`ls`\"",
        "for name in $(ls); do echo $name; done",
    ] {
        // Again and again, because the reader may start after the shim.
        for _ in 0..10 {
            assert_eq!(text(&place.line(line, &[AGENT])), PLAIN, "{line}");
        }
    }
}

#[test]
fn a_file_gets_the_text() {
    let place = Place::new();
    // A shell may send its own output there for as long as the command runs.
    let line = "ls > ../list; { ls; true; } >> ../list; cat ../list";
    for shell in ["/bin/sh", "/bin/bash"] {
        let output = place.command(shell, &[AGENT]).args(["-c", line]).output();
        assert_eq!(text(&output.unwrap()), PLAIN.repeat(2), "{shell}");
    }
    std::fs::write(place.0.join("script"), "exec > ../log\nls\n").unwrap();
    let output = place.line("/bin/sh ../script; cat ../log", &[AGENT]);
    assert_eq!(text(&output), PLAIN);
}

#[test]
fn a_program_that_the_agent_runs_and_that_reads_a_command_gets_the_text() {
    let place = Place::new();
    let line = "awk 'BEGIN { while ((\"ls\" | getline name) > 0) print name }'";
    // The shell becomes the program, or waits for it.
    for line in [format!("exec {line}"), format!("{line}; true")] {
        assert_eq!(text(&place.line(&line, &[AGENT])), PLAIN, "{line}");
    }
}

#[test]
fn a_pipe_gets_records_if_they_are_asked_for() {
    let place = Place::new();
    for (line, env) in [
        ("ls --json | cat", ("NOTHING", "")),
        ("ls -l --json | cat", ("NOTHING", "")),
        ("ls --json | cat", ("OKHAM_OUTPUT", "text")),
        ("ls | cat", ("OKHAM_STRUCTURED_PIPE", "1")),
    ] {
        let output = place.line(line, &[AGENT, env]);
        assert!(is_records(&text(&output)), "{line} {env:?}: {output:?}");
    }
    let output = place.line("ls | cat", &[AGENT, ("OKHAM_OUTPUT", "json")]);
    assert!(text(&output).starts_with('['), "{output:?}");
}

#[test]
fn what_is_not_a_request_for_records_does_not_count_as_one() {
    let place = Place::new();
    for env in [
        ("OKHAM_STRUCTURED_PIPE", "0"),
        ("OKHAM_STRUCTURED_PIPE", ""),
        ("OKHAM_OUTPUT", "jsonl"),
        ("OKHAM_OUTPUT", "nonsense"),
    ] {
        let output = place.line("ls | cat", &[AGENT, env]);
        assert_eq!(text(&output), PLAIN, "{env:?}");
    }
    // A file with that name.
    std::fs::write(place.0.join("data/--json"), "x").unwrap();
    let output = place.line("ls -- --json | cat", &[AGENT]);
    assert_eq!(text(&output), "--json\n");
}

// 3. The switches, and exit codes.

#[test]
fn passthrough_and_text_leave_a_command_as_it_is() {
    let place = Place::new();
    for env in [
        ("OKHAM_COMPAT", "passthrough"),
        ("OKHAM_OUTPUT", "text"),
        ("OKHAM_SHIM_DEPTH", "1"),
    ] {
        assert_eq!(
            text(&place.shim("ls", &[], &[AGENT, env])),
            PLAIN,
            "{env:?}"
        );
    }
    let all = [
        AGENT,
        ("OKHAM_COMPAT", "passthrough"),
        ("OKHAM_OUTPUT", "json"),
        ("OKHAM_STRUCTURED_PIPE", "1"),
    ];
    assert_eq!(text(&place.shim("ls", &[], &all)), PLAIN);
    // `ls` itself has no such option.
    let output = place.shim("ls", &["--json"], &all);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn json_works_without_agent_mode_too() {
    let place = Place::new();
    let output = place.shim("ls", &["--json"], &[]);
    assert!(is_records(&text(&output)), "{output:?}");
}

#[test]
fn exit_codes_are_the_same_in_every_mode() {
    let place = Place::new();
    let modes: [&[(&str, &str)]; 4] = [
        &[AGENT],
        &[AGENT, ("OKHAM_COMPAT", "passthrough")],
        &[AGENT, ("OKHAM_OUTPUT", "json")],
        &[],
    ];
    for env in modes {
        for code in [0, 1, 2, 100, 124, 125, 126, 127] {
            let output = place.shim("sh", &["-c", &format!("exit {code}")], env);
            assert_eq!(output.status.code(), Some(code), "{env:?}");
        }
        let output = place.shim("ls", &["/nonexistent"], env);
        assert_eq!(output.status.code(), Some(2), "{env:?}");
        // As the shell of the agent sees it.
        let output = place.line("sh -c 'kill -9 $$'; echo $? >&2", env);
        assert!(output.stderr.ends_with(b"137\n"), "{env:?}: {output:?}");
    }
}

#[test]
fn long_output_that_cannot_be_stored_does_not_change_the_exit_code() {
    let place = Place::new();
    let output = place.shim("seq", &["1", "100000"], &[AGENT]);
    let text = text(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("DATABUS_SPILL_UNAVAILABLE"), "{text}");
    assert!(text.contains("OKHAM_MAX_INLINE_BYTES"), "{text}");
    assert!(text.len() <= 16 * 1024);
}

#[test]
fn what_a_command_starts_below_records_is_below_a_shim() {
    let place = Place::new();
    let output = place.shim("printenv", &["OKHAM_SHIM_DEPTH"], &[AGENT]);
    assert!(text(&output).contains("\"1\""), "{output:?}");
}
