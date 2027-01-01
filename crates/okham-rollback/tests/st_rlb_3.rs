//! ST-RLB.3 — snapshots and clones on btrfs.
//!
//! Acceptance criteria (STORIES.md):
//! - Command-builder unit tests verify exact `btrfs` invocations with safe arg quoting (no
//!   shell interpolation).
//! - Loopback `btrfs` image test passes create, read-only check, writable clone, delete, and
//!   usage reporting.
//! - Reports `backend: "btrfs"`, `degraded: false`.
//!
//! The second and the third are in `live_btrfs.rs`, which needs root.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::SnapshotId;
use okham_rollback::btrfs::{command, Btrfs};
use okham_rollback::driver::DriverError;
use okham_rollback::mounts::{parse, Mount};
use okham_rollback::runner::{Runner, System};
use okham_rollback::scope::Scopes;
use okham_rollback::volume::{decode, encode, holder};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Nothing in it may mean anything to anybody.
const NASTY: &str = "/pool/-r $(touch /tmp/x) 'a' \"b\"; `c`\n*";

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

#[test]
fn the_commands_are_exactly_these() {
    let (from, to) = (Path::new("/pool/@rootfs"), Path::new(NASTY));
    assert_eq!(
        command::snapshot(from, to),
        args(&[
            "-q",
            "subvolume",
            "snapshot",
            "-r",
            "--",
            "/pool/@rootfs",
            NASTY
        ])
    );
    assert_eq!(
        command::clone(to, from),
        args(&["-q", "subvolume", "snapshot", "--", NASTY, "/pool/@rootfs"])
    );
    let both = [from.to_path_buf(), to.to_path_buf()];
    assert_eq!(
        command::delete(&both),
        args(&[
            "-q",
            "subvolume",
            "delete",
            "--commit-after",
            "--recursive",
            "--",
            "/pool/@rootfs",
            NASTY
        ])
    );
    assert_eq!(command::list(to), args(&["subvolume", "list", "--", NASTY]));
    assert_eq!(
        command::sizes(&both),
        args(&[
            "filesystem",
            "du",
            "-s",
            "--raw",
            "--",
            "/pool/@rootfs",
            NASTY
        ])
    );
    assert_eq!(
        command::mount("/dev/sda1".as_ref(), to),
        args(&[
            "-t",
            "btrfs",
            "-o",
            "subvolid=5,nodev,nosuid,noatime",
            "--",
            "/dev/sda1",
            NASTY
        ])
    );
}

/// The program gets every argument as it is.
#[test]
fn no_shell_looks_at_the_arguments() {
    let output = System.run("printf", &args(&["%s", NASTY])).unwrap();
    assert!(output.ok);
    assert_eq!(output.out, NASTY.as_bytes());
    let failed = System.run("ls", &args(&["/does/not/exist"])).unwrap();
    assert!(
        !failed.ok && failed.err.contains("No such file"),
        "{failed:?}"
    );
    assert!(System.run("okham-no-such-program", &[]).is_err());
}

#[test]
fn mounts_are_read_with_the_part_of_the_file_system_that_they_show() {
    let table = b"22 1 0:21 /@rootfs / rw,relatime shared:1 - btrfs /dev/sda2 rw,space_cache,subvolid=256,subvol=/@rootfs\n\
        30 22 0:21 /@srv/a\\040b /srv/x\\040y rw master:1 propagate_from:2 - btrfs /dev/sda2 rw\n\
        nonsense\n\
        31 22 8:1 / /boot rw - ext4 /dev/sda1 rw\n";
    let mount = |device: &str, root: &str, at: &str, kind: &str, source: &str| Mount {
        device: device.to_string(),
        root: PathBuf::from(root),
        at: PathBuf::from(at),
        kind: kind.to_string(),
        source: OsString::from(source),
        subvolume: (root == "/@rootfs").then_some(256),
    };
    assert_eq!(
        parse(table),
        [
            mount("0:21", "/@rootfs", "/", "btrfs", "/dev/sda2"),
            mount("0:21", "/@srv/a b", "/srv/x y", "btrfs", "/dev/sda2"),
            mount("8:1", "/", "/boot", "ext4", "/dev/sda1"),
        ]
    );
}

#[test]
fn the_last_mount_over_a_directory_counts() {
    let table = b"1 0 0:1 / / rw - ext4 /dev/a rw\n\
        2 1 0:2 / /srv rw - ext4 /dev/b rw\n\
        3 2 0:3 / /srv rw - ext4 /dev/c rw\n";
    let mounts = parse(table);
    let device = |path: &str| {
        let mount = okham_rollback::mounts::over(&mounts, Path::new(path));
        mount.unwrap().device.clone()
    };
    assert_eq!(device("/srv/x"), "0:3");
    assert_eq!(device("/srvx"), "0:1");
}

#[test]
fn a_directory_is_the_name_of_one_file() {
    for path in ["/", "/srv", "/srv/a%2Fb", "/srv/ü %"] {
        let name = encode(Path::new(path));
        assert!(!name.to_str().unwrap().contains('/'));
        assert_eq!(decode(&name), Path::new(path));
    }
    let volumes = ["/", "/srv", "/srv/app"].map(PathBuf::from);
    let of = |path: &str| holder(&volumes, Path::new(path)).cloned();
    assert_eq!(of("/srv/app/x"), Some("/srv/app".into()));
    assert_eq!(of("/srvx"), Some("/".into()));
    assert_eq!(holder(&volumes[1..], Path::new("/etc")), None);
}

#[test]
fn another_file_system_is_refused_and_nothing_is_made() {
    let dir = std::env::temp_dir().join(format!("rlb3-other-{}", std::process::id()));
    // `/proc` is certainly no btrfs.
    let driver = Btrfs::open(
        Arc::new(System),
        Path::new("/proc"),
        &dir,
        Scopes::default(),
    );
    assert!(matches!(driver, Err(DriverError::Unsupported(_))));
    assert!(!dir.exists());
}

/// Whoever deletes must never be led to something else.
#[test]
fn a_reference_is_only_what_the_driver_gave() {
    let id = SnapshotId::generate();
    let good = format!("@okham/snaps/{id}");
    assert!(command::is_reference(&good));
    for bad in [
        "",
        "@rootfs",
        "@okham",
        "@okham/snaps",
        "@okham/snaps/",
        "@okham/snaps/..",
        "@okham/snaps/x",
        "/@okham/snaps/x",
        &format!("/{good}"),
        &format!("{good}/%2F"),
        &format!("@okham/clones/{id}"),
        &format!("@okham/snaps/../snaps/{id}"),
    ] {
        assert!(!command::is_reference(bad), "{bad}");
    }
}
