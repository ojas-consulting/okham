//! ST-RLB.19 — the Debian packages `okham-rollback-btrfs` and `okham-rollback-zfs`.
//!
//! Acceptance criteria (STORIES.md):
//! - Packages declare mutual exclusion cleanly with zero file conflicts against base Debian.
//! - Clean install/purge cycle leaves zero orphaned timers or units.
//! - Documentation template creates excluded `/var/log/okham/audit` and
//!   `/var/lib/okham/rollback` subvolumes/datasets.
//!
//! There is no timer: `rollbackd` cleans up by itself, and sooner than a timer could
//! (`DESIGN.md` ADR-68, ADR-69). `scripts/packages.sh check` installs, upgrades and purges the
//! packages on a real Debian. This file has what goes into them, and the template on real pools.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/daemon.rs"]
mod daemon;
#[path = "common/pools.rs"]
mod pools;

use daemon::{both, program};
use okham_core::ids::SnapshotId;
use pools::Machine;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PACKAGES: [&str; 2] = ["okham-rollback-btrfs", "okham-rollback-zfs"];
const VOLUMES: [&str; 2] = ["/var/log/okham/audit", "/var/lib/okham/rollback"];

fn repo(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn read(rel: &str) -> String {
    fs::read_to_string(repo(rel)).unwrap_or_else(|error| panic!("cannot read {rel}: {error}"))
}

/// The fields of a package in `debian/control`.
fn field(package: &str, name: &str) -> String {
    let control = read("debian/control");
    let mut stanzas = control.split("\n\n");
    let stanza = stanzas.find(|stanza| stanza.starts_with(&format!("Package: {package}\n")));
    let mut lines = stanza.unwrap_or_else(|| panic!("no {package}")).lines();
    let line = lines.find_map(|line| line.strip_prefix(&format!("{name}: ")));
    line.unwrap_or_default().to_string()
}

fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// What `rollbackd --check` says about a system.
fn check(root: &Path, options: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(program())
        .args(["--check", &format!("--root={}", root.display())])
        .args(options)
        .output()
        .unwrap();
    (output.status.code(), said(&output))
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("rlb19-{}", SnapshotId::generate()));
        for part in ["etc", "usr", "srv", "var/lib", "var/log"] {
            fs::create_dir_all(dir.join(part)).unwrap();
        }
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// 1. What is in the packages.

#[test]
fn only_one_of_the_two_can_be_installed() {
    for package in PACKAGES {
        for name in ["Provides", "Conflicts", "Replaces"] {
            assert_eq!(field(package, name), "okham-rollback-backend", "{package}");
        }
    }
    let [btrfs, zfs] = PACKAGES.map(|package| field(package, "Depends"));
    assert!(
        btrfs.contains("btrfs-progs") && !btrfs.contains("zfs"),
        "{btrfs}"
    );
    assert!(
        zfs.contains("zfsutils-linux") && !zfs.contains("btrfs"),
        "{zfs}"
    );
    // Debian has ZFS there, and nothing in `main` may need it.
    assert_eq!(field(PACKAGES[1], "Section"), "contrib/admin");
}

#[test]
fn both_have_everything_that_rollbackd_needs() {
    let [btrfs, zfs] = PACKAGES.map(|package| read(&format!("debian/{package}.install")));
    assert_eq!(btrfs, zfs);
    for line in [
        "target/release/rb usr/local/bin",
        "target/release/rollbackd usr/libexec/okham",
        "systemd/rollbackd.service usr/lib/systemd/system",
        "systemd/rollbackd-recover.service usr/lib/systemd/system",
        "etc/rollbackd.conf etc/okham",
        "share/rollback/setup-volumes usr/share/okham/rollback",
        "share/rollback/volumes.md usr/share/okham/rollback",
    ] {
        assert!(btrfs.lines().any(|one| one == line), "no {line}");
    }
    assert!(!btrfs.contains(".timer"));
}

#[test]
fn every_option_in_the_configuration_is_one() {
    let dir = Dir::new();
    let config = read("etc/rollbackd.conf");
    let lines = config.lines().filter_map(|line| {
        let options = line
            .trim_start_matches('#')
            .strip_prefix("ROLLBACKD_OPTIONS=")?;
        Some(options.trim_matches('"').to_string())
    });
    let lines: Vec<String> = lines.collect();
    assert!(lines.len() > 1, "{config}");
    for line in lines {
        let options: Vec<&str> = line.split_whitespace().collect();
        let (_, said) = check(&dir.0, &options);
        assert!(!said.contains("is not an option"), "{said}");
    }
    let (code, said) = check(&dir.0, &["--no-such-option"]);
    assert!(said.contains("is not an option"), "{said}");
    // systemd takes 1 to 254 for "not here", and this for a failure.
    assert_eq!(code, Some(255));
}

// 2. Where undo cannot start.

#[test]
fn a_system_without_undo_is_no_failure_and_says_why() {
    let dir = Dir::new();
    let (code, said) = check(&dir.0, &["--backend=btrfs"]);
    assert_eq!(code, Some(1), "{said}");
    for part in VOLUMES {
        assert!(said.contains(part), "no {part} in {said}");
    }
    assert!(
        said.contains("/usr/share/okham/rollback/setup-volumes"),
        "{said}"
    );
    let (code, said) = check(&dir.0, &["--backend=overlayfs"]);
    assert_eq!((code, said.as_str()), (Some(0), ""));
    let unit = read("systemd/rollbackd.service");
    let line = "ExecCondition=/usr/libexec/okham/rollbackd --check $ROLLBACKD_OPTIONS";
    assert!(unit.lines().any(|one| one == line), "{unit}");
}

#[test]
fn the_daemon_itself_does_not_start_without_the_volumes_either() {
    let dir = Dir::new();
    let option = |name: &str| format!("--{name}={}", dir.0.join(name).display());
    let output = Command::new(program())
        .args(["--backend=btrfs", &format!("--root={}", dir.0.display())])
        .args([option("socket"), option("state-dir"), option("pool")])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(said(&output).contains(VOLUMES[0]), "{}", said(&output));
    assert!(!dir.0.join("state-dir").exists(), "nothing was made");
}

/// Two of them would finish the same undo at once.
#[test]
fn nobody_starts_the_recovery_while_the_daemon_runs() {
    let unit = read("systemd/rollbackd-recover.service");
    assert!(unit.lines().any(|one| one == "RefuseManualStart=yes"));
    let rules = read("debian/rules");
    assert!(
        rules.contains("--no-start rollbackd-recover.service"),
        "{rules}"
    );
}

// 3. The template.

fn setup(machine: &Machine, options: &[&str]) -> String {
    let output = Command::new("sh")
        .arg(script())
        .arg(format!("--root={}", machine.dir.join("root").display()))
        .args(options)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// It can be somewhere else than where the tests were built.
fn script() -> PathBuf {
    let other = std::env::var_os("OKHAM_SETUP_VOLUMES").map(PathBuf::from);
    other.unwrap_or_else(|| repo("share/rollback/setup-volumes"))
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn the_template_makes_both_volumes_and_keeps_what_was_there() {
    both("setup", 512, |machine| {
        machine.without_volumes();
        let root = machine.dir.join("root");
        machine.write("var/log/okham/audit/seg.7", "kept");
        // The audit log has files that only grow. ZFS does not know that.
        let grows = Command::new("chattr")
            .arg("+a")
            .arg(machine.at("var/log/okham/audit/seg.7"))
            .output();
        assert!(grows.unwrap().status.success() || machine.zfs);
        machine.write("etc/fstab", "# mine\n");
        fs::remove_dir(machine.at("var/lib/okham/rollback")).unwrap();
        machine.mode("var/log/okham/audit", 0o750);
        let backend = if machine.zfs {
            "--backend=zfs"
        } else {
            "--backend=btrfs"
        };
        assert_eq!(check(&root, &[backend]).0, Some(1));

        // Without a word it only says what it would do.
        let before = machine.sum();
        let plan = setup(machine, &[]);
        assert!(VOLUMES.iter().all(|volume| plan.contains(volume)), "{plan}");
        assert_eq!(machine.sum(), before);
        assert_eq!(check(&root, &[backend]).0, Some(1));

        setup(machine, &["--apply"]);
        let (code, said) = check(&root, &[backend]);
        assert_eq!((code, said.as_str()), (Some(0), ""));
        assert_eq!(machine.read("var/log/okham/audit/seg.7"), "kept");
        let fstab = machine.read("etc/fstab");
        assert!(fstab.starts_with("# mine\n"), "{fstab}");
        let lines = fstab.lines().filter(|line| line.contains("/okham/"));
        assert_eq!(lines.count(), if machine.zfs { 0 } else { 2 }, "{fstab}");
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |path: &str| fs::metadata(machine.at(path)).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            (mode("var/log/okham/audit"), mode("var/lib/okham/rollback")),
            (0o750, 0o700)
        );

        // ZFS keeps no room behind the end of a file, so the volume has it.
        if machine.zfs {
            let kept = Command::new("zfs")
                .args(["get", "-Hpo", "value", "refreservation"])
                .arg(machine.at("var/log/okham/audit"))
                .output();
            let kept = String::from_utf8(kept.unwrap().stdout).unwrap();
            assert_eq!(kept.trim(), (64 << 20).to_string());
        }

        // Once is enough.
        assert!(setup(machine, &["--apply"]).contains("nothing to do"));
        assert_eq!(machine.read("etc/fstab"), fstab);
    });
}

#[test]
fn the_template_is_explained() {
    let text = read("share/rollback/volumes.md");
    for part in VOLUMES {
        assert!(text.contains(part));
    }
    for word in [
        "setup-volumes --apply",
        "btrfs subvolume create",
        "zfs create",
    ] {
        assert!(text.contains(word), "no {word}");
    }
}

// 4. Taking them away.

/// On btrfs the whole disk is mounted in `/run/okham/pool`, with the system that runs.
#[test]
fn no_script_deletes_what_is_mounted_in_a_directory() {
    let mut deletes = 0;
    for entry in fs::read_dir(repo("debian")).unwrap() {
        let path = entry.unwrap().path();
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines().filter(|line| !line.trim().starts_with('#')) {
            if line.contains("rm -r") {
                assert!(line.contains(" --one-file-system "), "{path:?}: {line}");
                deletes += 1;
            }
            if line.contains("find ") && line.contains(" -delete") {
                assert!(line.contains(" -xdev "), "{path:?}: {line}");
                deletes += 1;
            }
        }
    }
    assert!(deletes >= 6, "{deletes}");
}

/// Both packages have units of the same names. Without this, rollbackd does not start at the
/// next boot after the rest of the package that was replaced is purged.
#[test]
fn purging_the_replaced_package_leaves_the_units_of_the_other_alone() {
    for package in ["btrfs", "zfs"] {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("other-{package}"));
        fs::create_dir_all(&dir).unwrap();
        let query = dir.join("dpkg-query");
        fs::write(&query, "#!/bin/sh\necho installed\n").unwrap();
        fs::set_permissions(&query, fs::Permissions::from_mode(0o755)).unwrap();
        let script = read(&format!("debian/okham-rollback-{package}.postrm"));
        assert!(script.contains("\n#DEBHELPER#\n"));
        let script = script.replace("#DEBHELPER#", "echo the units of debhelper go");
        let output = Command::new("sh")
            .args(["-c", &script, "postrm", "purge"])
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", said(&output));
        assert!(output.stdout.is_empty(), "{package}: {output:?}");
    }
}
