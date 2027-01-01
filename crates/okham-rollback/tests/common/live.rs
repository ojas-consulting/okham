//! Clones on the system that this runs on.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use okham_core::ipc::Json;
use okham_databus::wrap::{Spill, Stored};
use okham_planbus::runner::SystemdRunner;
use okham_rollback::btrfs::Btrfs;
use okham_rollback::clones::Clones;
use okham_rollback::driver::StorageDriver;
use okham_rollback::runner::System;
use okham_rollback::scope::Scopes;
use okham_rollback::zfs::Zfs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub const HOME: &str = "/var/lib/okham/rollback/clones";
pub const POOL: &str = "/run/okham-live/pool";

pub struct Nowhere;

impl Spill for Nowhere {
    fn add(&mut self, _: Vec<Json>) -> Result<(), String> {
        Ok(())
    }
    fn finish(self: Box<Self>) -> Result<Stored, String> {
        let handle = "objstore://q/0123456789ab".to_string();
        Ok(Stored { handle, rows: 0 })
    }
}

pub fn host(line: &str) -> String {
    let output = Command::new("sh").args(["-c", line]).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A `planbusd`, which runs in the units.
pub fn program() -> PathBuf {
    PathBuf::from(std::env::var("OKHAM_PROGRAM").expect("OKHAM_PROGRAM"))
}

/// `None` on ext4 and all others.
pub fn driver() -> Option<Arc<dyn StorageDriver>> {
    let (runner, root, scopes) = (Arc::new(System), Path::new("/"), Scopes::default());
    match host("findmnt -no FSTYPE /").trim() {
        "btrfs" => Some(Arc::new(
            Btrfs::open(runner, root, Path::new(POOL), scopes).unwrap(),
        )),
        "zfs" => Some(Arc::new(
            Zfs::open(runner, root, Path::new(POOL), scopes).unwrap(),
        )),
        _ => None,
    }
}

pub fn open(driver: Option<&Arc<dyn StorageDriver>>) -> Clones {
    let program = program();
    let runner = Arc::new(SystemdRunner::default());
    let shelf = |_: &str| Ok(Box::new(Nowhere) as Box<dyn Spill>);
    let driver = driver.map(|driver| (Arc::clone(driver), Scopes::default()));
    Clones::open(Path::new(HOME), runner, &program, driver, Arc::new(shelf)).unwrap()
}

/// Mounts, units and volumes that belong to clones, in any process.
pub fn left() -> String {
    host(
        "cat /proc/[0-9]*/mountinfo 2>/dev/null | grep clone- | sort -u
         systemctl list-units --all --plain --no-legend 'okhamplan-*'
         btrfs subvolume list / 2>/dev/null | grep -o 'path @okham.*'
         zfs list -H -t all -o name 2>/dev/null | grep -E 'clone-|snap-'
         ls -A /var/lib/okham/rollback/clones",
    )
}

/// All files of the system that a clone could reach, without what always changes.
pub fn system() -> String {
    host(
        "cd / && find etc usr opt srv var/lib var/cache/apt home root -xdev -path var/lib/okham -prune -o \
         -path var/lib/systemd -prune -o -type f -printf '%m %U:%G %s %T@ %p\\n' | sort | sha256sum
         cat /proc/sys/kernel/hostname /proc/sys/vm/swappiness; ls -A /mnt",
    )
}
