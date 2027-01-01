//! ST-CMP.10 — twenty classic pipelines and twenty exit codes, with the shims and without.
//!
//! Acceptance criteria (STORIES.md):
//! - All 20 classic POSIX pipeline tests produce identical output under agent shell vs stock
//!   Debian `/usr/bin`.
//! - Exit-code contract suite passes 20/20 comparisons.
//! - Test runs cleanly as non-root.
//!
//! `posix.py` is the suite, so that it can also test an installed package.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_compat::{LAUNCHER, SHIM_DIR};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A system of its own with the shims in it.
struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("compat10-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["usr/local/okham", "etc/okham/compat"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        symlink(env!("CARGO_BIN_EXE_okham-shim"), root.join(&LAUNCHER[1..])).unwrap();
        let registry = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../share/compat");
        std::fs::copy(
            registry.join("registry.json"),
            root.join("etc/okham/compat/registry.json"),
        )
        .unwrap();
        let linked = Command::new(env!("CARGO_BIN_EXE_compat"))
            .args([&format!("--root={}", root.display()), "link"])
            .output()
            .unwrap();
        assert!(linked.status.success(), "{linked:?}");
        Self(root)
    }

    fn shims(&self) -> PathBuf {
        self.0.join(&SHIM_DIR[1..])
    }

    /// If the suite passes, and what it says.
    fn suite(&self) -> (bool, String) {
        let output = Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/posix.py"))
            .arg(format!("--shims={}", self.shims().display()))
            .output()
            .unwrap();
        let said = [output.stdout, output.stderr].concat();
        (
            output.status.success(),
            String::from_utf8_lossy(&said).into(),
        )
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pipelines_and_exit_codes_are_those_of_debian() {
    let (passed, said) = Root::new("same").suite();
    assert!(passed, "{said}");
    assert!(said.contains("20/20 pipelines, 20/20 exit codes"), "{said}");
}

#[test]
fn the_suite_notices_a_shim_that_changes_a_pipe_or_an_exit_code() {
    let root = Root::new("changed");
    let find = root.shims().join("find");
    std::fs::remove_file(&find).unwrap();
    std::fs::write(&find, "#!/bin/sh\n/usr/bin/find \"$@\"\necho more\n").unwrap();
    std::fs::set_permissions(&find, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (passed, said) = root.suite();
    assert!(!passed, "{said}");
    assert!(said.contains("posix: find . -type f | sort"), "{said}");
    assert!(said.contains("posix: find missing\n"), "{said}");
    assert!(!said.contains("posix: ls | wc"), "{said}");
}

#[test]
fn the_suite_does_not_pass_without_the_shims() {
    let root = Root::new("none");
    std::fs::remove_dir_all(root.shims()).unwrap();
    let (passed, said) = root.suite();
    assert!(!passed && said.contains("is not in use"), "{said}");
}
