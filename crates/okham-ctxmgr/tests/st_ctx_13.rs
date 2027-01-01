//! ST-CTX.13 — the Debian package `okham-ctxmgr`.
//!
//! - `okham-ctxmgr` installs cleanly, starts non-root, and passes
//!   `okhamctl doctor --only=ctxmgr`.
//! - `dpkg --verify` reports zero modified Debian base binaries.
//! - `apt-get purge` removes unit and temp state cleanly.
//!
//! `scripts/packages.sh check` does all that on a real Debian. This file checks what goes into
//! the package, its configuration, and what an agent is told.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;

use common::Dir;
use okham_ctxmgr::cli::USAGE;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn has(rel: &str, line: &str) {
    assert!(read(rel).lines().any(|l| l == line), "no {line} in {rel}");
}

#[test]
fn the_package_has_everything_that_ctxmgrd_needs() {
    for line in [
        "target/release/ctx usr/local/bin",
        "target/release/ctxmgrd usr/libexec/okham",
        "systemd/ctxmgrd.service usr/lib/systemd/system",
        "etc/ctxmgrd.conf etc/okham",
    ] {
        has("debian/okham-ctxmgr.install", line);
    }
    let unit = "systemd/ctxmgrd.service";
    has(unit, "EnvironmentFile=-/etc/okham/ctxmgrd.conf");
    has(unit, "User=okham-ctx");
    let unit = read(unit);
    let start = unit.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
    assert!(start.ends_with(" $CTXMGRD_OPTIONS"), "{start}");
    let users = read("sysusers.d/okham.conf");
    assert!(users.lines().any(|line| line.starts_with("u okham-ctx ")));
}

/// Otherwise `objstored` would keep them for good, and nobody would know what they are.
#[test]
fn a_purge_takes_the_archives_out_of_objstored() {
    let script = read("debian/okham-ctxmgr.postrm");
    let calls: Vec<_> = script
        .lines()
        .filter(|line| line.contains("obj handle"))
        .collect();
    assert_eq!(calls.len(), 2);
    for call in calls {
        // apt-get runs it without /usr/local/bin in PATH.
        assert!(call.contains("runuser -u okham-ctx -- /usr/local/bin/obj handle"));
    }
}

/// `ctxmgrd` with these options, as systemd splits them.
fn ctxmgrd(dir: &Dir, options: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ctxmgrd"));
    command
        .arg(format!("--socket={}", dir.path.join("s").display()))
        .arg(format!("--state-dir={}", dir.path.display()))
        .args(options.split_whitespace())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_packaged_configuration_changes_nothing_and_its_examples_work() {
    let text = read("etc/ctxmgrd.conf");
    let value = |line: &str| {
        let value = line.strip_prefix("CTXMGRD_OPTIONS=")?;
        Some(value.trim_matches('"').to_string())
    };
    let real: Vec<_> = text.lines().filter_map(value).collect();
    assert_eq!(real, [""]);
    let examples = text.lines().filter_map(|line| line.strip_prefix('#'));
    let examples: Vec<_> = examples.filter_map(value).collect();
    let all = examples.join(" ");
    for option in ["--allow-user=", "--quota=", "--tokenizer=", "--engine="] {
        assert!(all.contains(option), "no example of {option}");
    }
    for example in examples {
        let dir = Dir::new("ctx13");
        let engine = dir.path.join("engine.json");
        std::fs::write(&engine, r#"{"url": "http://127.0.0.1:8080"}"#).unwrap();
        // A user and a program that every system has.
        let example = example
            .replace("/etc/okham/engine.json", engine.to_str().unwrap())
            .replace("alice", "nobody")
            .replace("/usr/local/bin/count-tokens", "/bin/true");
        let mut running = Running(ctxmgrd(&dir, &example).spawn().unwrap());
        let start = Instant::now();
        while !dir.path.join("s").exists() {
            assert!(running.0.try_wait().unwrap().is_none(), "{example}");
            assert!(start.elapsed() < Duration::from_secs(10), "{example}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// The journal is all that an administrator has then.
#[test]
fn a_mistake_in_the_configuration_is_named() {
    for (wrong, named) in [
        ("--allow-user=no-such-user", "no-such-user"),
        ("--quota=much", "--quota"),
        ("--engine=/nonexistent", "/nonexistent"),
        ("--verbose", "--verbose"),
    ] {
        let out = ctxmgrd(&Dir::new("ctx13"), wrong).output().unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success(), "{wrong}");
        assert!(said.contains(named), "{wrong}: {said}");
    }
}

#[test]
fn an_agent_is_told_when_a_note_pays_and_when_not() {
    let guide = read("share/agent-reference.md");
    let line = guide.lines().find(|line| line.starts_with("- ctx "));
    let line = line.expect("the guide does not name ctx");
    // Measured: for what a few commands show, a memory costs more than it saves.
    for word in ["later session", "do not use it", "ctx --help"] {
        assert!(line.contains(word), "{word}");
    }
    assert!(USAGE.contains("several sessions"));
    // Every agent reads it at the start, also one that never makes a note.
    assert!(line.len() < 200, "{}", line.len());
}

#[test]
fn the_check_on_a_real_system_includes_the_memory() {
    let script = read("scripts/packages.sh");
    assert!(script.contains("for daemon in objstored capsd planbusd ctxmgrd"));
    assert!(script.contains("--only=ctxmgr"));
    assert!(script.contains("-o -name 'ctxmgrd*'"));
}
