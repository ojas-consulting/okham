//! ST-CMP.11 — the Debian package `okham-compat`.
//!
//! Acceptance criteria (STORIES.md):
//! - `compat check` exits `0` immediately after `.deb` installation.
//! - `dpkg --verify` reports zero modified coreutils binaries.
//! - `apt-get purge` removes shims, registry, and profile script cleanly.
//!
//! `scripts/packages.sh check` does all that on a real Debian, and runs `posix.py` with the
//! installed shims. This file checks what goes into the package.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_compat::registry::{Entry, Registry, Status, REGISTRY};
use okham_compat::{LAUNCHER, PATH_SCRIPT, SHIM_DIR};
use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

#[test]
fn everything_is_where_the_programs_look_for_it() {
    let install = read("debian/okham-compat.install");
    let files: Vec<_> = install
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(from, dir)| format!("/{dir}/{}", from.rsplit('/').next().unwrap()))
        .collect();
    for file in [
        "/usr/local/bin/compat",
        PATH_SCRIPT,
        REGISTRY,
        "/etc/profile.d/okham-compat.sh",
        // debian/rules gives it its name, LAUNCHER, and makes the links.
        "/usr/local/okham/okham-shim",
    ] {
        assert!(files.iter().any(|f| f == file), "no {file} in {files:?}");
    }
    let rules = read("debian/rules");
    let tree = "debian/okham-compat";
    let rename = format!("mv {tree}/usr/local/okham/okham-shim {tree}{LAUNCHER}");
    assert!(rules.contains(&rename), "no {rename}");
    // The package owns the shims, so dpkg checks them and takes them away.
    assert!(rules.contains(&format!("compat --root={tree} link")));
    assert!(!install.contains(&SHIM_DIR[1..]));
}

#[test]
fn it_depends_on_the_packages_of_every_command_with_a_shim() {
    let control = read("debian/control");
    let stanza = control.split("\n\n").find(|s| s.contains("okham-compat\n"));
    let stanza = stanza.expect("no package okham-compat");
    let depends = stanza.lines().find(|l| l.starts_with("Depends:")).unwrap();
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../share/compat/registry.json");
    let registry = Registry::load(&file).unwrap();
    // Nobody needs `nano` for the hint that there is something better.
    let needed = |e: &&Entry| e.shim_path.is_some() && e.status != Status::RenamedAlias;
    for entry in registry.entries().iter().filter(needed) {
        let package = match entry.legacy_path.to_str().unwrap() {
            // Essential, or apt itself: they are always there.
            "/usr/bin/ls" | "/usr/bin/stat" | "/usr/bin/df" | "/usr/bin/find" => continue,
            "/usr/bin/dpkg" | "/usr/bin/apt-get" => continue,
            "/usr/bin/ps" => "procps",
            "/usr/bin/ss" => "iproute2",
            "/usr/bin/systemctl" | "/usr/bin/journalctl" => "systemd",
            other => panic!("which package has {other}?"),
        };
        let mut names = depends.split([' ', ',']);
        assert!(names.any(|name| name == package), "{package}: {depends}");
    }
}

#[test]
fn the_check_of_the_packages_uses_the_installed_shims() {
    let script = read("scripts/packages.sh");
    assert!(script.contains("/usr/local/bin/compat check"));
    assert!(script.contains("crates/okham-compat/tests/posix.py"));
}
