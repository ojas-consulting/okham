//! ST-AUD.14 — the Debian package `okham-audit`.
//!
//! Acceptance criteria (STORIES.md):
//! - Installs cleanly on stock Debian stable and passes `okhamctl doctor --only=audit`.
//! - Active segment logrotate exclusion prevents truncation.
//! - `apt-get purge` removes units and runtime files while leaving historical audit logs intact.
//!
//! What happens on a real machine is in `scripts/packages.sh check`. Here is what the sources say.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use std::path::{Path, PathBuf};

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(repo(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

#[test]
fn the_package_has_all_parts() {
    let install = read("debian/okham-audit.install");
    for part in [
        "audit-bridge",
        "audit-ingestd",
        "audit-queryd",
        "audit",
        "audit-admin",
        "okham.rules",
        "audit-bridge.service",
        "audit-ingestd.service",
        "audit-queryd.service",
        "audit-ingestd.conf",
        "audit-queryd.conf",
    ] {
        let has = |line: &str| line.split(' ').next().unwrap().rsplit('/').next() == Some(part);
        assert!(install.lines().any(has), "no {part}");
    }
}

/// What logrotate does with it is tried in `scripts/packages.sh check`.
#[test]
fn logrotate_leaves_the_files_of_the_log_alone() {
    let text = read("debian/okham-audit.logrotate");
    let rules: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    // The first rule for a file counts, and this one never comes true.
    assert_eq!(rules[0], "/var/log/okham/audit/audit.seg.*.jsonl {");
    assert_eq!(rules[1..3], ["size 1000000G", "missingok"]);
    // `logrotate --force` asks for no size, and without `rotate` it deletes.
    let refuses = rules.iter().position(|line| *line == "prerotate").unwrap();
    assert!(rules[refuses + 1..]
        .iter()
        .any(|line| line.ends_with("exit 1")));
}

/// Somebody whose other logs are no longer rotated has to find out why.
#[test]
fn the_side_effect_for_other_rules_is_explained() {
    let text = read("debian/okham-audit.README.Debian");
    for part in ["duplicate log entry", "/var/log/okham/caps/*.jsonl"] {
        assert!(text.contains(part), "no {part}");
    }
}

#[test]
fn no_package_deletes_the_log() {
    for entry in std::fs::read_dir(repo("debian")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.ends_with("rm") || name.ends_with("inst")) {
            continue;
        }
        let script = std::fs::read_to_string(&path).unwrap();
        let deletes = |line: &&str| line.contains("rm ") && line.contains("/var/log");
        assert_eq!(script.lines().find(deletes), None, "{name}");
    }
}

#[test]
fn the_check_of_the_packages_covers_the_audit_log() {
    let check = read("scripts/packages.sh");
    for part in [
        "--only=audit --only=audit-ingest",
        "logrotate",
        "purge changed the audit log",
    ] {
        assert!(check.contains(part), "no {part}");
    }
}
