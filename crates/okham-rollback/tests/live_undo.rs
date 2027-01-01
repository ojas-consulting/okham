//! ST-RLB.8 on real file systems and with a real systemd. This needs root, `btrfs-progs`,
//! `zfsutils-linux` and a loop device:
//!
//! ```text
//! cargo test -p okham-rollback --test live_undo -- --ignored --test-threads=1
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/pools.rs"]
mod pools;

use okham_core::ids::SnapshotId;
use okham_rollback::snapshot::Kind;
use okham_rollback::undo::{Conflicts, Keeper, UndoError, Wanted};
use pools::{run, Machine};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;

fn snapshot(keeper: &mut Keeper) -> SnapshotId {
    let wanted = Wanted {
        kind: Kind::PreStep,
        task_id: None,
        plan_id: None,
        step_id: None,
    };
    keeper.snapshot("uid:0", wanted).unwrap().snapshot_id
}

fn both(name: &str, test: impl Fn(&Machine)) {
    for zfs in [false, true] {
        eprintln!("{}", if zfs { "zfs" } else { "btrfs" });
        test(&Machine::new(zfs, name, 512));
    }
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_step_is_taken_back_to_the_same_checksum_and_the_audit_log_stays() {
    both("exact", |machine| {
        let before = machine.sum();
        let mut keeper = machine.keeper();
        let id = snapshot(&mut keeper);
        machine.bad_step();
        assert_ne!(machine.sum(), before);
        machine.write("var/log/okham/audit/seg.1", "later");
        machine.write("var/lib/okham/state", "later");
        let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
        assert_eq!(machine.sum(), before, "{undone:?}");
        assert_eq!(undone.left, Vec::<String>::new());
        assert_eq!(machine.read("var/log/okham/audit/seg.1"), "later");
        assert_eq!(machine.read("var/lib/okham/state"), "later");
    });
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_file_that_the_kernel_holds_waits_for_the_next_boot() {
    both("busy", |machine| {
        let before = machine.sum();
        let mut keeper = machine.keeper();
        let id = snapshot(&mut keeper);
        machine.bad_step();
        let broken = machine.sum();
        let hosts = machine.at("etc/hosts").display().to_string();
        run("mount", &["--bind", &hosts, &hosts]);
        let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
        assert!(undone.reboot_required && !undone.complete(), "{undone:?}");
        assert!(undone.left[0].starts_with("/etc/hosts: "), "{undone:?}");
        assert_eq!(machine.sum(), broken, "half of it would be worse");
        drop(keeper);
        run("umount", &[&hosts]);
        machine.boots.0.fetch_add(1, Ordering::Relaxed);
        let mut keeper = machine.keeper();
        let done = keeper.recover().unwrap();
        assert!(done.len() == 1 && done[0].is_ok(), "{done:?}");
        assert_eq!(machine.sum(), before);
    });
}

/// An older version did not see a changed quota, and said that everything was restored.
#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_changed_quota_is_named() {
    both("quota", |machine| {
        let root = machine.at("").display().to_string();
        let set = |size: &str| {
            if machine.zfs {
                let set = format!("{}/root", machine.name);
                run("zfs", &["set", &format!("quota={size}"), &set]);
            } else {
                run("btrfs", &["qgroup", "limit", size, &root]);
            }
        };
        if !machine.zfs {
            run("btrfs", &["quota", "enable", &root]);
        }
        set("300M");
        let mut keeper = machine.keeper();
        let id = snapshot(&mut keeper);
        machine.bad_step();
        set("200M");
        let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
        assert!(!undone.complete());
        let old = if machine.zfs { "300M" } else { "314572800" };
        let named = undone.left.iter().find(|left| left.contains("quota"));
        assert!(named.is_some_and(|named| named.contains(old)), "{undone:?}");
        assert_eq!(undone.left.len(), 1, "{undone:?}");
    });
}

/// Both snapshots of the undo get the limit too. Those are not the step's doing.
#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn quotas_that_the_step_turned_on_are_named() {
    let machine = Machine::new(false, "quotas", 512);
    let root = machine.at("").display().to_string();
    let mut keeper = machine.keeper();
    let id = snapshot(&mut keeper);
    run("btrfs", &["quota", "enable", &root]);
    run("btrfs", &["qgroup", "limit", "200M", &root]);
    let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
    let at = root.trim_end_matches('/');
    let limit = format!("quota max_referenced of {at}: is new, 209715200");
    assert_eq!(undone.left.len(), 2, "{:?}", undone.left);
    assert_eq!(undone.left[0], limit);
    assert!(
        undone.left[1].starts_with("quotas on "),
        "{:?}",
        undone.left
    );
}

/// The copies need space that may not be there.
#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn on_a_full_disk_all_of_it_is_taken_back_or_nothing() {
    both("full", |machine| {
        let noise = "head -c 200000000 /dev/urandom > \"$0\"";
        let big = machine.at("srv/big").display().to_string();
        run("sh", &["-c", noise, &big]);
        let before = machine.sum();
        let mut keeper = machine.keeper();
        let id = snapshot(&mut keeper);
        machine.bad_step();
        fs::remove_file(&big).unwrap();
        let filler = machine.at("var/filler").display().to_string();
        let _ = Command::new("sh")
            .args(["-c", "cat /dev/urandom > \"$0\"; sync", &filler])
            .output();
        let broken = machine.sum();
        match keeper.undo(&id, None, Conflicts::Refuse) {
            Ok(undone) => {
                eprintln!("  there was enough: {:?}", undone.left);
                assert_eq!(machine.sum(), before);
            }
            Err(error) => {
                eprintln!("  {error}");
                assert_eq!(machine.sum(), broken);
                fs::remove_file(&filler).unwrap();
                run("sync", &[]);
                if machine.zfs {
                    run("zpool", &["sync"]);
                }
                keeper.recover().unwrap();
                keeper.undo(&id, None, Conflicts::Refuse).unwrap();
                assert_eq!(machine.sum(), before);
            }
        }
    });
}

/// Units with this name, only for this test.
struct Units(Vec<String>);

impl Units {
    fn new(names: &[&str]) -> Self {
        let mut units = Self(Vec::new());
        for name in names {
            let unit = format!("rlb8-{name}.service");
            let text = "[Service]\nExecStart=/usr/bin/sleep 1d\nExecReload=/usr/bin/true\n";
            fs::write(format!("/run/systemd/system/{unit}"), text).unwrap();
            units.0.push(unit);
        }
        run("systemctl", &["daemon-reload"]);
        units
    }
}

impl Drop for Units {
    fn drop(&mut self) {
        for unit in &self.0 {
            let _ = Command::new("systemctl").args(["stop", unit]).output();
            let _ = fs::remove_file(format!("/run/systemd/system/{unit}"));
        }
        let _ = Command::new("systemctl").arg("daemon-reload").output();
    }
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn services_run_as_before_and_have_read_the_old_files() {
    let show = |unit: &str, what: &str| run("systemctl", &["show", "-P", what, unit]);
    both("units", |machine| {
        let _units = Units::new(&["reload", "restart", "stop", "new"]);
        let old = ["rlb8-reload", "rlb8-restart", "rlb8-stop"];
        run("systemctl", &[&["start"][..], &old].concat());
        let mut keeper = machine.keeper();
        let id = snapshot(&mut keeper);
        machine.bad_step();
        run("systemctl", &["reload", "rlb8-reload"]);
        run("systemctl", &["restart", "rlb8-restart"]);
        run("systemctl", &["stop", "rlb8-stop"]);
        run("systemctl", &["start", "rlb8-new"]);
        let reloaded = show("rlb8-reload", "StateChangeTimestampMonotonic");
        let pid = show("rlb8-reload", "MainPID");
        let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
        assert_eq!(
            undone.units,
            [
                "rlb8-new.service: stopped",
                "rlb8-reload.service: reloaded",
                "rlb8-restart.service: restarted",
                "rlb8-stop.service: started",
            ]
        );
        assert_eq!(undone.left, Vec::<String>::new());
        assert_ne!(
            show("rlb8-reload", "StateChangeTimestampMonotonic"),
            reloaded
        );
        assert_eq!(show("rlb8-reload", "MainPID"), pid, "not restarted");
        for unit in old {
            assert_eq!(show(unit, "ActiveState").trim(), "active");
        }
        assert_eq!(show("rlb8-new", "ActiveState").trim(), "inactive");
    });
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn what_others_changed_since_stays() {
    both("others", |machine| {
        let mut keeper = machine.keeper();
        let id = snapshot(&mut keeper);
        machine.bad_step();
        let after = snapshot(&mut keeper);
        machine.write("etc/hosts", "by hand");
        let now = machine.sum();
        let refused = keeper.undo(&id, Some(&after), Conflicts::Refuse);
        let hosts = PathBuf::from("/etc/hosts");
        assert_eq!(refused.unwrap_err(), UndoError::Changed(vec![hosts]));
        assert_eq!(machine.sum(), now);
        let undone = keeper.undo(&id, Some(&after), Conflicts::Keep).unwrap();
        assert_eq!(machine.read("etc/hosts"), "by hand");
        assert_eq!(machine.read("srv/site"), "one");
        assert_eq!(undone.left, ["/etc/hosts: was changed by others since"]);
    });
}
