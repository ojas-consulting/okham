//! ST-CORE.12 — Debian packages.
//!
//! Acceptance criteria (STORIES.md):
//! - The packaging lints cleanly. This is the structural check; `scripts/packages.sh check`
//!   runs `lintian` as well.
//! - Nothing in `/usr/bin` is modified and no unit is left behind after a purge. This file
//!   checks what the packages contain. `scripts/packages.sh check` installs, upgrades and
//!   purges them on a real Debian.
//! - Package names follow `TRD.md`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// TRD.md `NFR-MNT-001`, and `okham-common` for what all of them need.
const NAMES: [&str; 11] = [
    "okham-common",
    "okham-objstore",
    "okham-databus",
    "okham-planbus",
    "okham-rollback-btrfs",
    "okham-rollback-zfs",
    "okham-ctxmgr",
    "okham-caps",
    "okham-compat",
    "okham-audit",
    "python3-okham",
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The packages in `debian/control`, each with its stanza.
fn packages() -> Vec<(String, String)> {
    let control = read("debian/control");
    let stanzas = control.split("\n\n").filter_map(|stanza| {
        let name = stanza
            .lines()
            .find_map(|line| line.strip_prefix("Package: "))?;
        Some((name.to_string(), stanza.to_string()))
    });
    stanzas.collect()
}

/// Source and target directory of everything that `package` installs.
fn installs(package: &str) -> Vec<(String, String)> {
    let lines = read(&format!("debian/{package}.install"));
    let lines = lines
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    lines
        .map(|line| {
            let (from, to) = line
                .split_once(' ')
                .unwrap_or_else(|| panic!("{package}: {line:?} has no target"));
            (from.to_string(), to.trim().to_string())
        })
        .collect()
}

fn file_names(dir: &str) -> Vec<String> {
    let entries = std::fs::read_dir(repo().join(dir)).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn package_names_follow_the_trd() {
    let packages = packages();
    assert!(!packages.is_empty(), "debian/control names no package");
    for (name, _) in packages {
        assert!(NAMES.contains(&name.as_str()), "{name} is not in TRD.md");
    }
}

#[test]
fn every_program_is_in_one_package() {
    let mut built = BTreeSet::new();
    for member in file_names("crates") {
        if repo().join("crates").join(&member).join("src/bin").is_dir() {
            for file in file_names(&format!("crates/{member}/src/bin")) {
                built.insert(file.trim_end_matches(".rs").to_string());
            }
        }
    }
    let mut packaged = Vec::new();
    for (package, _) in packages() {
        // Only one of the two can be installed, and both have the same (`st_rlb_19.rs`).
        if package == "okham-rollback-zfs" {
            continue;
        }
        for (from, _) in installs(&package) {
            let built = from.strip_prefix("target/release/");
            packaged.extend(built.filter(|n| !n.contains(".so")).map(str::to_string));
        }
    }
    packaged.sort();
    assert_eq!(packaged, built.into_iter().collect::<Vec<_>>());
}

#[test]
fn a_unit_comes_with_its_program_and_the_other_way_round() {
    // A unit without its program would fail at every boot.
    for (package, stanza) in packages() {
        let installs = installs(&package);
        let into = |dir: &str| -> BTreeSet<String> {
            let mine = installs.iter().filter(|(_, to)| to == dir);
            mine.map(|(from, _)| from.rsplit('/').next().unwrap().to_string())
                .collect()
        };
        let units = into("usr/lib/systemd/system");
        let units = units
            .iter()
            .filter_map(|unit| unit.strip_suffix(".service"));
        // The same program at another time of the boot.
        let units = units.map(|unit| unit.trim_end_matches("-recover"));
        let units: BTreeSet<_> = units.map(str::to_string).collect();
        assert_eq!(units, into("usr/libexec/okham"), "{package}");
        // The users and the socket directory. The one for Python only talks to daemons.
        if package != "okham-common" && package != "python3-okham" {
            assert!(
                stanza.contains("okham-common (= ${binary:Version})"),
                "{package}"
            );
        }
    }
}

#[test]
fn debian_s_own_directories_are_left_alone() {
    let allowed = [
        "etc/okham",
        "etc/okham/compat",
        // For others to read, as with `profile.d`.
        "etc/audit/rules.d",
        "etc/needrestart/conf.d",
        "etc/needrestart/restart.d",
        "etc/profile.d",
        "usr/local/okham",
        "usr/local/bin",
        "usr/libexec/okham",
        "usr/include",
        "usr/lib/${DEB_HOST_MULTIARCH}",
        "usr/lib/python3/dist-packages/okham",
        "usr/lib/python3/dist-packages/okham/caps",
        "usr/lib/systemd/system",
        "usr/lib/sysusers.d",
        "usr/lib/tmpfiles.d",
        "usr/share/okham",
        "usr/share/okham/planbus",
        "usr/share/okham/rollback",
        "usr/share/okham/schemas",
    ];
    for (package, _) in packages() {
        for (from, to) in installs(&package) {
            assert!(allowed.contains(&to.as_str()), "{package}: {from} to {to}");
        }
    }
    for file in file_names("debian") {
        let path = repo().join("debian").join(&file);
        if path.is_file() {
            let text = read(&format!("debian/{file}"));
            assert!(!text.contains("dpkg-divert"), "{file} diverts files");
        }
    }
}
