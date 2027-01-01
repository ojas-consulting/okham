//! ST-DAT.17 — the Debian package `okham-databus`, and one suite for all adapters.
//!
//! Acceptance criteria (STORIES.md):
//! - `.deb` installs `databus`, `libdatabus.so`, headers, and schemas without touching
//!   `/bin` or `/usr/bin`.
//! - Clean install/upgrade/purge cycle passes with `dpkg --verify` clean.
//! - Golden adapter suite passes 100% against installed schemas.
//!
//! `scripts/packages.sh check` installs, upgrades and purges on a real Debian, and runs
//! `golden.sh` with the installed program. This file checks what goes into the package, and
//! that `golden.sh` passes and can fail.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::Fakes;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// If the suite passes, and what it says.
fn golden(program: &str, schemas: &Path) -> (bool, String) {
    let output = Command::new("sh")
        .arg(repo().join("crates/okham-databus/tests/golden.sh"))
        .arg(program)
        .env("OKHAM_SCHEMA_DIR", schemas)
        .output()
        .unwrap();
    let said = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&said).into(),
    )
}

#[test]
fn the_package_has_the_program_the_library_the_header_and_the_schemas() {
    let install = read("debian/okham-databus.install");
    for line in [
        "target/release/databus usr/local/bin",
        "target/release/libdatabus.so.0 usr/lib/${DEB_HOST_MULTIARCH}",
        "crates/okham-libdatabus/include/databus.h usr/include",
        "schemas/*.json usr/share/okham/schemas",
    ] {
        assert!(install.lines().any(|l| l == line), "no {line}");
    }
    // For `cc -ldatabus`. Programs that are already linked ask for the name with the 0.
    let links = read("debian/okham-databus.links");
    let dir = "usr/lib/${DEB_HOST_MULTIARCH}";
    let link = format!("{dir}/libdatabus.so.0 {dir}/libdatabus.so");
    assert!(links.lines().any(|l| l == link), "no {link}");
}

#[test]
fn the_check_of_the_packages_runs_the_suite_with_the_installed_program() {
    let script = read("scripts/packages.sh");
    let call = "crates/okham-databus/tests/golden.sh\" /usr/local/bin/databus";
    assert!(script.contains(call));
}

#[test]
fn every_adapter_gives_the_golden_records() {
    let (passed, said) = golden(env!("CARGO_BIN_EXE_databus"), &repo().join("schemas"));
    assert!(passed, "{said}");
    assert!(said.contains(" passed, 0 failed"), "{said}");
}

#[test]
fn a_schema_that_does_not_fit_the_records_fails_the_suite() {
    let dir = Fakes::new("dat17-schemas");
    let schema = read("schemas/df.filesystem.v1.json");
    let wrong = schema.replacen("\"source\"", "\"sauce\"", 1);
    assert_ne!(schema, wrong);
    std::fs::write(dir.0.join("df.filesystem.v1.json"), wrong).unwrap();
    let (passed, said) = golden(env!("CARGO_BIN_EXE_databus"), &dir.0);
    assert!(!passed, "{said}");
    assert!(said.contains("golden: df:"), "{said}");
    assert!(!said.contains("golden: lsblk:"), "{said}");
}

#[test]
fn a_program_that_prints_nothing_fails_every_case() {
    let (passed, said) = golden("true", &repo().join("schemas"));
    assert!(!passed && said.contains("golden: 0 passed"), "{said}");
}
