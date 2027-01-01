//! ST-CAP.18 — the Debian package `okham-caps`.
//!
//! Acceptance criteria (STORIES.md):
//! - Package installs cleanly on stock Debian stable and passes
//!   `okhamctl doctor --only=caps`.
//! - Key directory permissions are `0700 root:root` unreachable from agent users.
//! - `apt-get purge` removes dynamic task profiles and units cleanly.
//!
//! `scripts/packages.sh check` does this on a real Debian, with a task that runs during the
//! upgrade and the purge. This file checks what goes into the package.
//!
//! The story names more than there is to install. There is no `/etc/apparmor.d/okham/`: a
//! profile lives in the directory of its task and goes with it. `nftables` is not needed, as a
//! task has no network (ADR-14), and `libseccomp2` comes with `systemd`, which uses it.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(unix)]

use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

#[test]
fn the_package_has_everything_that_capsd_needs() {
    let install = read("debian/okham-caps.install");
    for line in [
        "target/release/cap usr/local/bin",
        "target/release/cap-human usr/local/bin",
        "target/release/capsd usr/libexec/okham",
        "systemd/capsd.service usr/lib/systemd/system",
    ] {
        assert!(install.lines().any(|l| l == line), "no {line}");
    }
    let control = read("debian/control");
    let about = control.split("\n\n");
    let mut about = about.filter(|part| part.starts_with("Package: okham-caps\n"));
    let about = about.next().unwrap();
    // Without it no task starts on a kernel that has AppArmor, and Debian's has.
    let depends = about.lines().find(|l| l.starts_with("Depends: ")).unwrap();
    for name in ["apparmor", "systemd"] {
        assert!(depends.split([' ', ',']).any(|word| word == name), "{name}");
    }
}

#[test]
fn nobody_but_root_gets_to_the_key_of_a_person() {
    let postinst = read("debian/okham-caps.postinst");
    let line = "install -d -m 0700 -o root -g root /etc/okham/caps/human";
    assert!(postinst.lines().any(|l| l.trim() == line));
    let postrm = read("debian/okham-caps.postrm");
    let purge = postrm.split("= purge").nth(2).unwrap();
    assert!(purge.contains("/etc/okham/caps"));
}

/// Without the package nobody would clear up behind a task that still runs.
#[test]
fn tasks_end_before_the_program_that_clears_up_goes() {
    let prerm = read("debian/okham-caps.prerm");
    let revoke = prerm.find("cap task revoke").unwrap();
    assert!(prerm.contains("[ \"$1\" = remove ]"), "not at an upgrade");
    assert!(prerm.contains("/run/okham/tasks/t-*"));
    assert!(revoke < prerm.find("#DEBHELPER#").unwrap(), "capsd runs");
    assert!(revoke < prerm.find("stop okham.slice").unwrap());
}

/// `okham-common` has the slice that all tasks are in.
#[test]
fn an_upgrade_does_not_restart_the_slice_of_all_tasks() {
    let rules = read("debian/rules");
    let line = "dh_installsystemd -pokham-common --no-start --no-stop-on-upgrade";
    assert!(rules.lines().any(|l| l.trim() == line));
}

/// Also for whoever has no package.
#[test]
#[cfg(target_os = "linux")]
fn a_new_key_gets_a_directory_that_is_closed() {
    use std::os::unix::fs::PermissionsExt;
    let name = format!("st-cap-18-{}", okham_core::ids::TaskId::generate().body());
    let top = std::env::temp_dir().join(name);
    let dir = top.join("caps/human");
    // It stops at the question for a passphrase, because there is no terminal here.
    let ran = std::process::Command::new("setsid")
        .args(["-w", env!("CARGO_BIN_EXE_cap-human"), "key", "new"])
        .arg(format!("--dir={}", dir.display()))
        .output()
        .unwrap();
    let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
    let modes = (mode(&dir), mode(dir.parent().unwrap()));
    std::fs::remove_dir_all(&top).unwrap();
    assert!(!ran.status.success());
    assert_eq!(modes, (0o700, 0o755));
}
