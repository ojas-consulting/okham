//! ST-OBJ.20 — the Debian package `okham-objstore`.
//!
//! Acceptance criteria (STORIES.md):
//! - Package installs cleanly, starts `objstored`, and responds to
//!   `okhamctl doctor --only=objstore`.
//! - `dpkg --verify` reports zero modified Debian base binaries.
//! - `apt-get purge` removes unit and temp state cleanly.
//!
//! `scripts/packages.sh check` does all that on a real Debian. This file checks what goes
//! into the package, and that `objstored` understands its default configuration.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::Dir;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CONFIG: &str = "/etc/okham/objstored.conf";

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The values of `OBJSTORED_OPTIONS` in the packaged file: the one that counts, and those
/// in comments, which an administrator may copy.
fn options() -> (Vec<String>, Vec<String>) {
    let text = read("etc/objstored.conf");
    let value = |line: &str| {
        let value = line.strip_prefix("OBJSTORED_OPTIONS=")?;
        Some(value.trim_matches('"').to_string())
    };
    let real = text.lines().filter_map(value).collect();
    let examples = text.lines().filter_map(|line| line.strip_prefix('#'));
    (real, examples.filter_map(value).collect())
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn objstored(dir: &Dir, options: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_objstored"));
    command
        .arg(format!("--socket={}", dir.0.join("s").display()))
        .arg(format!("--state-dir={}", dir.0.join("state").display()))
        .args(options)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

/// Starts it as systemd would, which splits the value at spaces.
fn starts_with(name: &str, options: &str) {
    let dir = Dir::new(name);
    let options: Vec<_> = options.split_whitespace().collect();
    let mut running = Running(objstored(&dir, &options).spawn().unwrap());
    let start = Instant::now();
    while !dir.0.join("s").exists() {
        let ended = running.0.try_wait().unwrap();
        assert!(ended.is_none(), "{options:?}: objstored ended");
        assert!(start.elapsed() < Duration::from_secs(10), "{options:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_package_has_the_daemon_the_command_the_unit_and_a_configuration() {
    let install = read("debian/okham-objstore.install");
    for line in [
        "target/release/obj usr/local/bin",
        "target/release/objstored usr/libexec/okham",
        "systemd/objstored.service usr/lib/systemd/system",
        "etc/objstored.conf etc/okham",
    ] {
        assert!(install.lines().any(|l| l == line), "no {line}");
    }
    assert!(read("sysusers.d/okham.conf").contains("okham-obj"));
}

#[test]
fn the_unit_reads_the_configuration_and_starts_without_it_too() {
    let unit = read("systemd/objstored.service");
    let line = format!("EnvironmentFile=-{CONFIG}");
    assert!(unit.lines().any(|l| l == line), "no {line}");
    let start = unit.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
    // Without braces: only then systemd splits it into several options.
    assert!(start.ends_with(" $OBJSTORED_OPTIONS"), "{start}");
}

#[test]
fn the_packaged_configuration_changes_nothing() {
    assert_eq!(options().0, [""]);
}

#[test]
fn objstored_accepts_every_example_in_the_configuration() {
    let (_, examples) = options();
    let all = examples.join(" ");
    for option in [
        "--allow-uid=",
        "--task-tables=",
        "--handle-ttl=",
        "--handle-quota=",
        "--handle-free=",
    ] {
        assert!(all.contains(option), "no example of {option}");
    }
    for (index, example) in examples.iter().enumerate() {
        starts_with(&format!("conf-{index}"), example);
    }
}

#[test]
fn a_mistake_in_the_configuration_names_the_option() {
    // The journal is all that an administrator has then.
    for (index, wrong) in [
        "--allow-uid=alice",
        "--handle-ttl=6h",
        "--handle-quota=4G",
        "--handle-free=110",
        "--handle-free=ten",
        "--task-tables=nothing",
        "--alow-uid=1000",
        "--allow-uid",
    ]
    .iter()
    .enumerate()
    {
        let dir = Dir::new(&format!("wrong-{index}"));
        let mut running = Running(objstored(&dir, &[wrong]).spawn().unwrap());
        let start = Instant::now();
        let status = loop {
            if let Some(status) = running.0.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{wrong} starts");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(!status.success(), "{wrong}");
        let mut said = String::new();
        std::io::Read::read_to_string(running.0.stderr.as_mut().unwrap(), &mut said).unwrap();
        assert!(said.contains(wrong), "{wrong}: {said}");
    }
}

#[test]
fn who_is_refused_reads_where_that_can_be_changed() {
    // Only root may, so the hint is for the user behind the agent.
    assert!(okham_objstore::cli::REFUSED_HINT.contains(CONFIG));
}
