//! ST-RLB.4 — snapshots and clones on ZFS.
//!
//! Acceptance criteria (STORIES.md):
//! - Command-builder unit tests verify exact `zfs` invocations with zero shell interpolation.
//! - Loopback `zpool` test passes snapshot, clone, promote, rollback, diff, and destroy.
//! - Reports `backend: "zfs"`, `degraded: false`.
//!
//! The second and the third are in `live_zfs.rs`, which needs root.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::{CloneId, SnapshotId};
use okham_rollback::driver::{Change, DriverError};
use okham_rollback::runner::System;
use okham_rollback::scope::Scopes;
use okham_rollback::zfs::{changes, command, Zfs};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

#[test]
fn the_commands_are_exactly_these() {
    let sets = ["rpool/ROOT/debian", "rpool/my srv"].map(String::from);
    // All in one command: only then it is one moment.
    assert_eq!(
        command::snapshot(&sets, "snap-1"),
        args(&[
            "snapshot",
            "--",
            "rpool/ROOT/debian@snap-1",
            "rpool/my srv@snap-1"
        ])
    );
    assert_eq!(
        command::set_at("rpool/my srv@snap-1", Path::new("/$(x) y")),
        args(&["set", "okham:at=/$(x) y", "rpool/my srv@snap-1"])
    );
    assert_eq!(
        command::clone(
            "rpool/my srv@snap-1",
            "rpool/okham/clone-1/0",
            Path::new("/$(x) y")
        ),
        args(&[
            "clone",
            "-o",
            "canmount=noauto",
            "-o",
            "mountpoint=legacy",
            "-o",
            "okham:at=/$(x) y",
            "--",
            "rpool/my srv@snap-1",
            "rpool/okham/clone-1/0"
        ])
    );
    assert_eq!(
        command::promote("rpool/a b"),
        args(&["promote", "rpool/a b"])
    );
    // `-u`: what is mounted stays so.
    assert_eq!(
        command::rename("rpool/a", "rpool/b"),
        args(&["rename", "-u", "--", "rpool/a", "rpool/b"])
    );
    // Without `-r`, so nothing goes that nobody named.
    assert_eq!(
        command::destroy("rpool/a@b"),
        args(&["destroy", "--", "rpool/a@b"])
    );
    assert_eq!(
        command::expire("rpool/a@b"),
        args(&["destroy", "-d", "--", "rpool/a@b"])
    );
    assert_eq!(
        command::diff("rpool/a@b", "rpool/a@c"),
        args(&["diff", "-H", "--", "rpool/a@b", "rpool/a@c"])
    );
    assert_eq!(
        command::mount("rpool/a@b", Path::new("/run/x y")),
        args(&[
            "-t",
            "zfs",
            "-o",
            "nosuid,nodev,noatime",
            "--",
            "rpool/a@b",
            "/run/x y"
        ])
    );
}

#[test]
fn what_zfs_says_about_changes_is_read() {
    let text = b"M\t/tmp/r/etc/hosts\n-\t/tmp/r/sp\\0040\\0303\\0274\nM\t/tmp/r/\n+\t/tmp/r/new\n\
        R\t/tmp/r/a\t/tmp/r/b\nM\t/tmp/r/linked\t(+1)\n";
    let path = |path: &str| PathBuf::from(path);
    assert_eq!(
        changes(text, Path::new("/tmp/r"), Path::new("/")).unwrap(),
        [
            Change::Modified(path("/etc/hosts")),
            Change::Deleted(path("/sp ü")),
            Change::Modified(path("/")),
            Change::Added(path("/new")),
            Change::Deleted(path("/a")),
            Change::Added(path("/b")),
            Change::Modified(path("/linked")),
        ]
    );
    // Whoever undoes something must not work with half of it.
    for wrong in ["X\t/tmp/r/a\n", "M\t/other/a\n", "M\n", "R\t/tmp/r/a\n"] {
        let error = changes(wrong.as_bytes(), Path::new("/tmp/r"), Path::new("/"));
        assert!(matches!(error, Err(DriverError::Failed(_))), "{wrong}");
    }
}

#[test]
fn another_file_system_is_refused_and_nothing_is_made() {
    let dir = std::env::temp_dir().join(format!("rlb4-other-{}", std::process::id()));
    let driver = Zfs::open(
        Arc::new(System),
        Path::new("/proc"),
        &dir,
        Scopes::default(),
    );
    assert!(matches!(driver, Err(DriverError::Unsupported(_))));
    assert!(!dir.exists());
}

#[test]
fn a_reference_is_only_what_the_driver_gave() {
    let (snapshot, clone) = (SnapshotId::generate(), CloneId::generate());
    assert!(command::is_reference(snapshot.as_str()) && command::is_reference(clone.as_str()));
    for bad in [
        "",
        "rpool",
        "rpool/ROOT/debian",
        "snap-",
        "snap-x",
        &format!("rpool@{snapshot}"),
        &format!("{snapshot}%{snapshot}"),
        &format!("{clone}/0"),
        &format!("{clone}/../.."),
    ] {
        assert!(!command::is_reference(bad), "{bad}");
    }
}
