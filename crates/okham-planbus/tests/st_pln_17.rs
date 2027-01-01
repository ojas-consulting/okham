//! ST-PLN.17 — the Debian package `okham-planbus`.
//!
//! Acceptance criteria (STORIES.md):
//! - Package installs cleanly, starts `planbusd`, and passes
//!   `okhamctl doctor --only=planbus`.
//! - D-Bus policy restricts `StartTransientUnit` delegation to `okham.slice`.
//! - `apt-get purge` leaves zero orphaned units or slices.
//!
//! There is no D-Bus policy, because nobody gets a right that needs one: `planbusd` is root,
//! and nothing runs as the user `okham-plan` (`DESIGN.md` ADR-25). What is left of the second point
//! is that everything `planbusd` starts is in `okhamplan.slice` (`st_pln_6.rs`).
//!
//! `scripts/packages.sh check` does the rest on a real Debian, with an upgrade by a plan and
//! a purge while a plan runs. This file checks what goes into the package.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;

use common::Dir;
use okham_core::ids::Ulid;
use okham_planbus::runner::step_unit;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CONFIG: &str = "/etc/okham/planbusd.conf";

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn planbusd(dir: &Dir, options: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_planbusd"));
    command
        .arg(format!("--socket={}", dir.0.join("s").display()))
        .arg(format!("--state-dir={}", dir.0.display()))
        // As systemd splits it.
        .args(options.split_whitespace())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

#[test]
fn the_package_has_everything_that_planbusd_needs() {
    let install = read("debian/okham-planbus.install");
    for line in [
        "target/release/plan usr/local/bin",
        "target/release/planbusd usr/libexec/okham",
        "systemd/planbusd.service usr/lib/systemd/system",
        "crates/okham-planbus/apt.conf usr/share/okham/planbus",
        "etc/planbusd.conf etc/okham",
        "scripts/restart-planbusd usr/share/okham/planbus",
        "etc/needrestart/planbusd.service etc/needrestart/restart.d",
    ] {
        assert!(install.lines().any(|l| l == line), "no {line}");
    }
    let unit = read("systemd/planbusd.service");
    let line = format!("EnvironmentFile=-{CONFIG}");
    assert!(unit.lines().any(|l| l == line), "no {line}");
    let start = unit.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
    assert!(start.ends_with(" $PLANBUSD_OPTIONS"), "{start}");
}

/// `needrestart` runs after every `apt-get`, and restarts what still uses an old library.
/// A plan that upgrades `libc6` would lose its own planbusd.
#[test]
fn everyone_who_restarts_planbusd_waits_for_the_plans() {
    let script = "/usr/share/okham/planbus/restart-planbusd";
    for file in [
        "debian/okham-planbus.postinst",
        "etc/needrestart/planbusd.service",
    ] {
        let text = read(file);
        assert!(text.contains(script), "{file}");
        assert!(!text.contains("try-restart"), "{file}");
    }
    let script = read("scripts/restart-planbusd");
    assert!(script.contains("/run/okham/planbus/busy"));
    // The check on a real system runs it while a plan runs.
    assert!(read("scripts/packages.sh").contains("/etc/needrestart/restart.d/planbusd.service"));
}

/// A step or a task that is restarted runs its command a second time.
#[test]
fn needrestart_leaves_steps_and_tasks_alone() {
    let line = "etc/needrestart/okham.conf etc/needrestart/conf.d";
    let install = read("debian/okham-common.install");
    assert!(install.lines().any(|l| l == line), "no {line}");
    // As `needrestart` reads it, which is Perl.
    let program = r#"
        our %nrconf = (blacklist_rc => [qr(^mine)]);
        local $/; eval <STDIN>; die $@ if $@;
        for my $rc (@ARGV) { print "$rc\n" if grep { $rc =~ /$_/ } @{$nrconf{blacklist_rc}} }"#;
    let run = Ulid::generate();
    let step = step_unit(&run, 1);
    let task = format!("okham-t{}.service", run.to_base32());
    let mut names = vec!["mine.service", &step, &task];
    let left = names.clone();
    names.extend([
        "objstored.service",
        "capsd.service",
        "planbusd.service",
        "ssh.service",
    ]);
    let mut perl = Command::new("perl");
    perl.args(["-e", program]).args(&names);
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc/needrestart/okham.conf");
    perl.stdin(std::fs::File::open(file).unwrap());
    let out = perl.output().unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    assert_eq!(said.lines().collect::<Vec<_>>(), left, "{:?}", out.stderr);
}

#[test]
fn the_packaged_configuration_changes_nothing_and_its_examples_work() {
    let text = read("etc/planbusd.conf");
    let value = |line: &str| {
        let value = line.strip_prefix("PLANBUSD_OPTIONS=")?;
        Some(value.trim_matches('"').to_string())
    };
    let real: Vec<_> = text.lines().filter_map(value).collect();
    assert_eq!(real, [""]);
    let examples = text.lines().filter_map(|line| line.strip_prefix('#'));
    let examples: Vec<_> = examples.filter_map(value).collect();
    let all = examples.join(" ");
    for option in [
        "--allow-user=",
        "--package-wait=",
        "--strict-checks=",
        "--confirm=",
    ] {
        assert!(all.contains(option), "no example of {option}");
    }
    for example in examples {
        let dir = Dir::new("st17-example");
        // A user that every system has.
        let example = example.replace("alice", "nobody");
        let mut running = Running(planbusd(&dir, &example).spawn().unwrap());
        let start = Instant::now();
        while !dir.0.join("s").exists() {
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
        ("--package-wait=5min", "--package-wait"),
        ("--confirm=maybe", "--confirm=maybe"),
        ("--verbose", "--verbose"),
    ] {
        let out = planbusd(&Dir::new("st17-wrong"), wrong).output().unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success(), "{wrong}");
        assert!(said.contains(named), "{wrong}: {said}");
    }
}

/// `okham-rollback` is a package of its own, and on ext4 its daemon does not run.
#[test]
fn planbusd_uses_rollbackd_only_if_it_is_there() {
    let unit = read("systemd/planbusd.service");
    let after = unit.lines().find(|l| l.starts_with("After=")).unwrap();
    assert!(after.contains("rollbackd.service"), "{after}");
    let start = unit.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
    let option = "--rollback=/run/okham/rollback/rollback.sock";
    assert!(start.contains(option), "{start}");

    for is_there in [false, true] {
        let dir = Dir::new("st17-rollback");
        let other = dir.0.join("rollback.sock");
        let _listens = is_there.then(|| std::os::unix::net::UnixListener::bind(&other).unwrap());
        let mut running = Running(
            planbusd(&dir, &format!("--rollback={}", other.display()))
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        while !dir.0.join("s").exists() {
            assert!(running.0.try_wait().unwrap().is_none());
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
        running.0.kill().unwrap();
        let mut said = String::new();
        let mut pipe = running.0.stderr.take().unwrap();
        std::io::Read::read_to_string(&mut pipe, &mut said).unwrap();
        assert_eq!(said.contains("there is no undo"), !is_there, "{said}");
        // Its own copies are for dry runs, and rollbackd has others.
        assert_eq!(dir.0.join("clones").exists(), !is_there);
    }
}

/// As it is installed, `capsd` is asked about every step, so it has to be there (ST-CAP.14).
#[test]
fn planbusd_asks_capsd_as_it_is_installed() {
    let unit = read("systemd/planbusd.service");
    let after = unit.lines().find(|l| l.starts_with("After=")).unwrap();
    assert!(after.contains("capsd.service"), "{after}");
    let start = unit.lines().find(|l| l.starts_with("ExecStart=")).unwrap();
    assert!(
        start.contains("--caps=/run/okham/caps/caps.sock"),
        "{start}"
    );
    let control = read("debian/control");
    let package = control
        .split("\n\n")
        .find(|p| p.starts_with("Package: okham-planbus\n"));
    let depends = package
        .unwrap()
        .lines()
        .find(|l| l.starts_with("Depends: "));
    assert!(depends.unwrap().contains("okham-caps (= "), "{depends:?}");
}

#[test]
fn an_agent_is_told_how_a_step_is_undone() {
    let out = Command::new(env!("CARGO_BIN_EXE_plan"))
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(help.contains("rollback_on_fail"), "{help}");
    assert!(!help.contains("Nothing is undone"), "{help}");
    let guide = read("share/agent-reference.md");
    assert!(guide.contains("rollback_on_fail") && !guide.contains("undoes nothing"));
}
