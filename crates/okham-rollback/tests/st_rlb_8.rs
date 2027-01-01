//! ST-RLB.8 — take back what a step did, and finish that after a crash.
//!
//! Acceptance criteria (STORIES.md):
//! - Failing post-step check restores modified `/etc`/`/srv` fixture files to exact pre-step
//!   checksums while preserving audit dir files created after the snapshot.
//! - Simulated `EBUSY` stages next-boot pointer and returns `reboot_required: true` without
//!   corrupting live FS.
//! - Boot reconciler resolves mid-journal entries to either clean pre-promote or clean
//!   promoted state, never half-applied.
//!
//! The machine here is a directory, and its snapshots are copies. `live_undo.rs` does it on
//! btrfs and ZFS.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod world;

use okham_core::ipc::{to_json_string, Json};
use okham_rollback::settings::lasting;
use okham_rollback::store::{State, StoreError};
use okham_rollback::undo::{Conflicts, UndoError};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use world::{Trouble, World};

/// What a bad step does: something of every kind.
fn bad_step(world: &World) {
    world.write("etc/hosts", "broken");
    world.write("etc/app/new.conf", "one");
    world.write("etc/new/deep/file", "one");
    world.remove("etc/app/old.conf");
    world.remove("srv/site");
    fs::remove_dir_all(world.at("srv/data")).unwrap();
    world.write("srv/data", "now a file");
    world.remove("etc/app/link");
    symlink("/etc/passwd", world.at("etc/app/link")).unwrap();
    // A directory that is now a link to one with the same names in it.
    fs::remove_dir_all(world.at("etc/linked")).unwrap();
    symlink(world.at("root/other"), world.at("etc/linked")).unwrap();
    world.mode("etc/app", 0o700);
    world.mode("etc/secret", 0o644);
    // Nothing is left of it but the time of the directory.
    world.write("usr/bin/temporary", "one");
    world.remove("usr/bin/temporary");
}

#[test]
fn a_step_is_taken_back_exactly_and_the_audit_log_stays() {
    let world = World::new("exact");
    let before = world.listing();
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    world.write("var/log/okham/audit/seg.1", "{\"seq\":99}\n");
    world.write("var/lib/okham/state", "later");
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert_eq!(world.listing(), before);
    assert_eq!(world.read("var/log/okham/audit/seg.1"), "{\"seq\":99}\n");
    assert_eq!(world.read("var/lib/okham/state"), "later");
    assert_eq!(undone.left, Vec::<String>::new());
    assert!(undone.complete() && !undone.reboot_required);
    assert!(keeper.store().unfinished().unwrap().is_empty());
    // It can be taken back itself.
    let safety = undone.safety_id.unwrap();
    keeper.undo(&safety, None, Conflicts::Refuse).unwrap();
    assert_eq!(world.read("etc/hosts"), "broken");
    assert_eq!(world.read("srv/data"), "now a file");
}

#[test]
fn a_file_that_cannot_be_replaced_waits_for_the_next_boot() {
    let world = World::new("busy");
    let before = world.listing();
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    let broken = world.listing();
    // Not at the first file, so that some have to be put back.
    world.trouble(4, Trouble::Busy);
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert!(undone.reboot_required && !undone.complete());
    assert!(undone.left[0].contains("next boot"), "{:?}", undone.left);
    assert_eq!(world.listing(), broken, "half of it would be worse");
    // It still needs both snapshots, and there cannot be two at a time.
    let safety = undone.safety_id.unwrap();
    for id in [&snapshot, &safety] {
        assert!(matches!(
            keeper.store().remove(id),
            Err(StoreError::Refused(_))
        ));
    }
    let second = keeper.undo(&snapshot, None, Conflicts::Refuse);
    assert!(matches!(second, Err(UndoError::Busy(_))), "{second:?}");
    // The daemon starts again, but not the machine.
    drop(keeper);
    let mut keeper = world.keeper();
    assert!(keeper.recover().unwrap().is_empty());
    assert_eq!(world.listing(), broken);
    drop(keeper);
    world.reboot();
    let mut keeper = world.keeper();
    let done = keeper.recover().unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(world.listing(), before);
    assert!(keeper.recover().unwrap().is_empty(), "only once");
}

/// The machine stops at every point where it can.
#[test]
fn after_a_crash_all_of_it_is_taken_back_or_nothing() {
    let mut crashes = 0;
    for n in 1.. {
        let world = World::new("crash");
        let before = world.listing();
        let mut keeper = world.keeper();
        let snapshot = world.snapshot(&mut keeper);
        bad_step(&world);
        world.trouble(n, Trouble::Crash);
        let undo = || keeper.undo(&snapshot, None, Conflicts::Refuse);
        let crashed = catch_unwind(AssertUnwindSafe(undo)).is_err();
        drop(keeper);
        if !crashed {
            break;
        }
        crashes += 1;
        world.reboot();
        let mut keeper = world.keeper();
        assert_eq!(keeper.store().unfinished().unwrap().len(), 1, "crash {n}");
        // And once more, while it is being finished.
        world.trouble(2, Trouble::Crash);
        let _ = catch_unwind(AssertUnwindSafe(|| keeper.recover()));
        drop(keeper);
        world.reboot();
        let mut keeper = world.keeper();
        keeper.recover().unwrap();
        assert_eq!(world.listing(), before, "crash {n}");
        assert!(keeper.store().unfinished().unwrap().is_empty(), "crash {n}");
    }
    assert!(crashes > 8, "{crashes}");
}

/// Without its entry nobody would know that half of it is there.
#[test]
fn what_cannot_be_finished_now_is_finished_at_the_next_start() {
    let world = World::new("again");
    let before = world.listing();
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    world.trouble(4, Trouble::Crash);
    let undo = || keeper.undo(&snapshot, None, Conflicts::Refuse);
    assert!(catch_unwind(AssertUnwindSafe(undo)).is_err());
    drop(keeper);
    let mut keeper = world.keeper();
    world.reboot();
    world.trouble(2, Trouble::Busy);
    let done = keeper.recover().unwrap();
    assert!(matches!(done[..], [Err(UndoError::Busy(_))]), "{done:?}");
    assert_eq!(keeper.store().unfinished().unwrap().len(), 1);
    assert!(keeper.recover().unwrap()[0].is_ok());
    assert_eq!(world.listing(), before);
}

/// The files are in their places then, but nobody knows whether they stay there.
#[test]
fn an_undo_that_cannot_be_written_to_the_disk_is_done_again() {
    let world = World::new("full");
    let before = world.listing();
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    world.cannot_write();
    let error = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap_err();
    assert!(error.to_string().contains("next start"), "{error}");
    assert_eq!(keeper.store().unfinished().unwrap().len(), 1);
    assert!(keeper.recover().unwrap()[0].is_ok());
    assert_eq!(world.listing(), before);
    assert!(!world.at_risk());
}

/// Otherwise a power loss takes a part of it back, and nobody finishes it.
#[test]
fn an_undo_is_on_the_disk_before_it_counts_as_done() {
    let world = World::new("disk");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert!(!world.at_risk());
}

/// This runs before the services start. That none of them runs yet is no difference.
#[test]
fn an_undo_that_is_finished_at_boot_does_not_miss_the_services() {
    let world = World::new("early");
    world.unit("ssh.service", "active");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    world.trouble(2, Trouble::Crash);
    let undo = || keeper.undo(&snapshot, None, Conflicts::Refuse);
    assert!(catch_unwind(AssertUnwindSafe(undo)).is_err());
    drop(keeper);
    world.reboot();
    world.unit("ssh.service", "inactive");
    let mut done = world.keeper().recover().unwrap();
    let undone = done.remove(0).unwrap();
    assert!(undone.complete(), "{:?}", undone.left);
}

/// Until the first file is replaced nothing has changed, and it stays like that.
#[test]
fn what_was_only_prepared_is_forgotten() {
    let world = World::new("prepared");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    let broken = world.listing();
    world.trouble(1, Trouble::Crash);
    let undo = || keeper.undo(&snapshot, None, Conflicts::Refuse);
    assert!(catch_unwind(AssertUnwindSafe(undo)).is_err());
    let entry = keeper.store().unfinished().unwrap().remove(0);
    assert_eq!(entry.state, State::Swapping);
    // The same, but it had not got so far.
    keeper.store().abandon(entry.seq).unwrap();
    let begun = keeper
        .store()
        .begin("snapshot.restore", &snapshot, &entry.detail);
    begun.unwrap();
    keeper.recover().unwrap();
    assert_eq!(world.listing(), broken);
    assert!(keeper.store().unfinished().unwrap().is_empty());
}

#[test]
fn what_others_changed_since_is_never_thrown_away() {
    let world = World::new("others");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    let after = world.snapshot(&mut keeper);
    // One changes a file of the step, one puts a file into its directory, and one does
    // something that has nothing to do with it.
    world.write("etc/hosts", "by hand");
    world.write("etc/new/deep/mine", "one");
    world.write("etc/app/other.conf", "one");
    let now = world.listing();
    let refused = keeper.undo(&snapshot, Some(&after), Conflicts::Refuse);
    let paths = ["/etc/hosts", "/etc/new/deep/mine"].map(PathBuf::from);
    assert_eq!(refused.unwrap_err(), UndoError::Changed(paths.to_vec()));
    assert_eq!(world.listing(), now);

    let undone = keeper
        .undo(&snapshot, Some(&after), Conflicts::Keep)
        .unwrap();
    assert_eq!(world.read("etc/hosts"), "by hand");
    assert_eq!(world.read("etc/new/deep/mine"), "one");
    assert_eq!(world.read("etc/app/other.conf"), "one");
    assert_eq!(world.read("srv/site"), "one", "the rest is taken back");
    let time = |path: &str| fs::metadata(world.at(path)).unwrap().mtime();
    assert_eq!(time("srv"), 978_310_861, "as in the snapshot");
    assert!(time("etc/app") > 978_310_861, "other.conf came later");
    assert!(!world.at("etc/new/deep/file").exists());
    assert!(!undone.complete());
    for path in ["/etc/hosts", "/etc/new/deep/mine"] {
        let named = undone.left.iter().any(|left| left.starts_with(path));
        assert!(named, "{path} in {:?}", undone.left);
    }
}

/// Between the look at a file and its replacement there is a moment.
#[test]
fn a_change_in_the_last_moment_is_not_lost() {
    for n in 1..12 {
        let world = World::new("moment");
        let mut keeper = world.keeper();
        let snapshot = world.snapshot(&mut keeper);
        bad_step(&world);
        world.trouble(n, Trouble::Changed("etc/hosts"));
        let result = keeper.undo(&snapshot, None, Conflicts::Refuse);
        let hosts = world.read("etc/hosts");
        match result {
            // It was replaced already, and then changed.
            Ok(undone) => {
                assert_eq!(hosts, "in the last moment", "{n}");
                assert_eq!(undone.left, ["/etc/hosts: is not as it was"], "{n}");
            }
            Err(UndoError::Changed(paths)) => {
                assert_eq!(paths, [PathBuf::from("/etc/hosts")], "{n}");
                assert_eq!(hosts, "in the last moment", "{n}");
                assert_eq!(world.read("srv/data"), "now a file", "{n}");
            }
            Err(error) => panic!("{n}: {error}"),
        }
    }
}

/// Whoever owns a directory must not lead an undo to somewhere else.
#[test]
fn a_link_in_the_way_is_not_followed() {
    let world = World::new("link");
    world.write("home/agent/dir/file", "one");
    world.write("root/target/file", "secret");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("home/agent/dir/file", "two");
    let after = world.snapshot(&mut keeper);
    fs::remove_dir_all(world.at("home/agent/dir")).unwrap();
    symlink(world.at("root/target"), world.at("home/agent/dir")).unwrap();
    let refused = keeper.undo(&snapshot, Some(&after), Conflicts::Refuse);
    assert!(matches!(refused, Err(UndoError::Changed(_))), "{refused:?}");
    let _ = keeper.undo(&snapshot, Some(&after), Conflicts::Keep);
    assert_eq!(world.read("root/target/file"), "secret");
}

#[test]
fn services_are_what_they_were_and_know_the_old_files() {
    let world = World::new("services");
    world.unit("stays.service", "active");
    world.unit("reloaded.service", "active");
    world.unit("restarted.service", "active");
    world.unit("stopped.service", "active");
    world.unit("broken.service", "active");
    world.unit("new.service", "inactive");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("etc/reloaded.conf", "bad");
    world.write("etc/systemd/system/new.service", "[Service]");
    for (word, unit) in [
        ("start", "new.service"),
        ("reload", "reloaded.service"),
        ("restart", "restarted.service"),
        ("stop", "stopped.service"),
        ("fail", "broken.service"),
    ] {
        world.systemctl(word, unit);
    }
    world.log();
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    // A unit has to stop while its file is still there, and files have to be back before
    // somebody reads them.
    assert_eq!(
        world.log(),
        [
            "stop new.service (/etc/reloaded.conf is bad)",
            "daemon-reload (/etc/reloaded.conf is gone)",
            "restart broken.service restarted.service stopped.service (/etc/reloaded.conf is gone)",
            "reload reloaded.service (/etc/reloaded.conf is gone)",
        ]
    );
    assert_eq!(
        undone.units,
        [
            "broken.service: started",
            "new.service: stopped",
            "reloaded.service: reloaded",
            "restarted.service: restarted",
            "stopped.service: started",
        ]
    );
    assert_eq!(undone.left, Vec::<String>::new());
}

#[test]
fn a_service_that_somebody_else_has_restarted_stays() {
    let world = World::new("restarted");
    world.unit("web.service", "active");
    world.unit("mine.service", "active");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.systemctl("restart", "web.service");
    world.systemctl("restart", "mine.service");
    let after = world.snapshot(&mut keeper);
    world.systemctl("stop", "mine.service");
    world.log();
    let undone = keeper
        .undo(&snapshot, Some(&after), Conflicts::Refuse)
        .unwrap();
    assert_eq!(
        world.log(),
        ["restart web.service (/etc/reloaded.conf is gone)"]
    );
    assert_eq!(undone.left, ["mine.service: was changed by others since"]);
}

/// systemd says the same about it before and after, only the time of the reload is another one.
#[test]
fn a_service_that_the_step_only_reloaded_knows_the_old_files_again() {
    let world = World::new("only-reloaded");
    world.unit("reloaded.service", "active");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("etc/reloaded.conf", "bad");
    world.systemctl("reload", "reloaded.service");
    let after = world.snapshot(&mut keeper);
    world.log();
    let undone = keeper
        .undo(&snapshot, Some(&after), Conflicts::Refuse)
        .unwrap();
    assert_eq!(
        world.log(),
        ["reload reloaded.service (/etc/reloaded.conf is gone)"]
    );
    assert_eq!(undone.units, ["reloaded.service: reloaded"]);
    assert!(undone.complete(), "{:?}", undone.left);
}

#[test]
fn a_service_that_somebody_started_with_the_files_of_the_step_is_named() {
    let world = World::new("read-since");
    for unit in [
        "web.service",
        "db@17.service",
        "other.service",
        "gone.service",
    ] {
        world.unit(unit, "active");
    }
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    for file in [
        "etc/web/site",
        "etc/default/db",
        "etc/gone.conf",
        "etc/others",
        "usr/share/doc/other/README",
        "srv/other/page",
    ] {
        world.write(file, "bad");
    }
    let after = world.snapshot(&mut keeper);
    for unit in ["web.service", "db@17.service", "other.service"] {
        world.systemctl("restart", unit);
    }
    world.systemctl("stop", "gone.service");
    world.log();
    let undone = keeper
        .undo(&snapshot, Some(&after), Conflicts::Refuse)
        .unwrap();
    assert_eq!(world.log(), [""; 0]);
    let left = ["db@17.service", "web.service"].map(|unit| {
        format!("{unit}: was started by others since, and may have read what is undone")
    });
    assert_eq!(undone.left, left);
}

/// Otherwise no undo of an older step would ever be complete.
#[test]
fn what_only_others_have_changed_since_is_none_of_its_business() {
    let world = World::new("since");
    for unit in ["restarted.service", "stopped.service", "web.service"] {
        world.unit(unit, "active");
    }
    world.setting("sysctl vm.swappiness", Some("60"));
    world.setting("sysctl vm.overcommit_memory", Some("0"));
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("etc/hosts", "two");
    world.setting("sysctl vm.overcommit_memory", Some("1"));
    world.setting("port tcp 0.0.0.0:80", Some(""));
    let after = world.snapshot(&mut keeper);
    world.systemctl("restart", "restarted.service");
    world.systemctl("stop", "stopped.service");
    world.setting("sysctl vm.swappiness", Some("1"));
    world.setting("mount /srv/new", Some("tmpfs tmpfs"));
    world.setting("port tcp 0.0.0.0:81", Some(""));
    world.log();
    let undone = keeper
        .undo(&snapshot, Some(&after), Conflicts::Refuse)
        .unwrap();
    assert_eq!(world.read("etc/hosts"), "one");
    assert_eq!(world.log(), [""; 0]);
    let left = [
        "+tcp 0.0.0.0:80",
        "sysctl vm.overcommit_memory: was 0, is 1",
    ];
    assert_eq!(undone.left, left);
}

/// A database can have none of its files open for a moment.
#[test]
fn the_files_of_a_running_database_stay() {
    let world = World::new("database");
    world.write("var/lib/postgresql/17/main/base/1", "one");
    world.unit("postgresql@17-main.service", "active");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("var/lib/postgresql/17/main/base/1", "two");
    world.write("etc/hosts", "two");
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert_eq!(world.read("var/lib/postgresql/17/main/base/1"), "two");
    assert_eq!(world.read("etc/hosts"), "one");
    let left = ["/var/lib/postgresql: is in use by postgresql@17-main.service"];
    assert_eq!(undone.left, left);
    // The step has installed it. Then it is stopped first, and its files go, too.
    let world = World::new("database");
    world.unit("postgresql@17-main.service", "inactive");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("var/lib/postgresql/17/main/base/1", "one");
    world.systemctl("start", "postgresql@17-main.service");
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert!(undone.complete(), "{:?}", undone.left);
    assert!(!world.at("var/lib/postgresql").exists());
}

#[test]
fn a_file_with_two_names_is_one_file_again() {
    let world = World::new("names");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    for path in ["usr/bin/tool", "usr/bin/tool2"] {
        world.remove(path);
        world.write(path, "two");
    }
    assert!(keeper
        .undo(&snapshot, None, Conflicts::Refuse)
        .unwrap()
        .complete());
    let id = |path: &str| fs::metadata(world.at(path)).unwrap().ino();
    assert_eq!(id("usr/bin/tool"), id("usr/bin/tool2"));
    assert_eq!(world.read("usr/bin/tool"), "one");
}

#[test]
fn a_service_that_does_not_come_back_is_named() {
    let world = World::new("stuck");
    world.unit("web.service", "active");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.systemctl("stop", "web.service");
    world.stuck("web.service");
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert!(!undone.complete());
    assert_eq!(undone.left, ["web.service: failed"]);
}

/// An older version said that everything was restored.
#[test]
fn what_is_not_in_files_is_named_with_its_old_value() {
    let world = World::new("kernel");
    world.setting("sysctl net.ipv4.ip_forward", Some("0"));
    world.setting("mount /srv/old", Some("tmpfs tmpfs"));
    world.setting("quota 0/256 max_referenced", Some("0"));
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.setting("sysctl net.ipv4.ip_forward", Some("1"));
    world.setting("quota 0/256 max_referenced", Some("52428800"));
    world.setting("mount /srv/old", None);
    world.setting("module dummy", Some(""));
    world.setting("quota 1/100 max_referenced", Some("4096"));
    // The group of a new snapshot.
    world.setting("quota 0/257 max_referenced", Some("4096"));
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert!(!undone.complete());
    assert_eq!(
        undone.left,
        [
            "module dummy: is new",
            "mount /srv/old: was tmpfs tmpfs, is gone",
            "quota 0/256 max_referenced: was 0, is 52428800",
            "quota 1/100 max_referenced: is new, 4096",
            "sysctl net.ipv4.ip_forward: was 0, is 1",
        ]
    );
}

/// `ss`, `nft` and the first clone load these. After a boot, the first undo was never complete.
#[test]
fn modules_that_a_look_at_the_system_loads_are_nothing_that_the_step_left() {
    let world = World::new("modules");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("etc/hosts", "two");
    for module in ["tcp_diag", "inet_diag", "nf_tables", "overlay"] {
        world.setting(&format!("module {module}"), Some(""));
    }
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert_eq!(undone.left, Vec::<String>::new());
    assert!(undone.complete());
}

#[test]
fn what_every_boot_makes_anew_is_nothing_that_the_step_left() {
    let world = World::new("boot-key");
    let mut keeper = world.keeper();
    let key = "sysctl net.ipv4.tcp_fastopen_key";
    world.setting(key, Some("50681800-a3dbfa82"));
    let id = world.snapshot(&mut keeper);
    world.write("etc/hosts", "two");
    world.reboot();
    world.setting(key, Some("90d208b2-b2775b3b"));
    let undone = keeper.undo(&id, None, Conflicts::Refuse).unwrap();
    assert_eq!(undone.left, [""; 0]);
}

/// `/dev/sda` can be `/dev/sdb` after the next boot.
#[test]
fn a_disk_goes_by_a_name_that_lasts() {
    let world = World::new("disk-name");
    let dir = world.0.join("by-uuid");
    std::fs::create_dir_all(&dir).unwrap();
    world.write("dev/sda", "");
    std::os::unix::fs::symlink(world.at("dev/sda"), dir.join("12-ab")).unwrap();
    assert_eq!(lasting(&world.at("dev/sda"), &dir), "UUID=12-ab");
    assert_eq!(lasting("tank/srv".as_ref(), &dir), "tank/srv");
    assert_eq!(
        lasting(&world.at("dev/sda"), &world.at("no")),
        world.at("dev/sda").display().to_string()
    );
}

#[test]
fn files_outside_of_the_scopes_stay_and_are_named() {
    let world = World::new("outside");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("root/.profile", "two");
    world.write("var/www/index.html", "one");
    // Everybody writes here all the time.
    world.write("var/log/syslog", "one");
    world.write("var/cache/apt/x", "one");
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert_eq!(world.read("root/.profile"), "two");
    assert!(!undone.complete());
    assert_eq!(
        undone.left,
        [
            "~/root/.profile: is in no scope",
            "+/var/www (1 inside): is in no scope"
        ]
    );
}

#[test]
fn files_that_a_running_program_writes_to_stay() {
    let world = World::new("writer");
    world.write("var/lib/db/table", "one");
    world.write("var/lib/db/index", "one");
    world.write("srv/plain", "one");
    let mut open = fs::File::options();
    let mut table = open
        .append(true)
        .open(world.at("var/lib/db/table"))
        .unwrap();
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    table.write_all(b"two").unwrap();
    world.write("var/lib/db/index", "two");
    world.write("srv/plain", "two");
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert_eq!(world.read("var/lib/db/table"), "onetwo");
    assert_eq!(
        world.read("var/lib/db/index"),
        "two",
        "it belongs to the other"
    );
    assert_eq!(world.read("srv/plain"), "one");
    assert!(!undone.complete());
    assert_eq!(undone.left.len(), 1, "{:?}", undone.left);
    assert!(
        undone.left[0].starts_with("/var/lib/db: is in use by "),
        "{:?}",
        undone.left
    );
}

#[test]
fn nothing_is_taken_back_while_packages_are_being_changed() {
    let world = World::new("dpkg");
    world.write("var/lib/dpkg/lock-frontend", "");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    let lock = fs::File::create(world.at("var/lib/dpkg/lock-frontend")).unwrap();
    let now = world.listing();
    let refused = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap_err();
    assert!(matches!(refused, UndoError::Busy(_)), "{refused}");
    assert_eq!(world.listing(), now);
    drop(lock);
    // A program that another test starts has every open file of this one for a moment.
    let start = Instant::now();
    let undone = loop {
        match keeper.undo(&snapshot, None, Conflicts::Refuse) {
            Err(UndoError::Busy(_)) if start.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            undone => break undone.unwrap(),
        }
    };
    assert!(undone.complete());
}

#[test]
fn a_snapshot_that_nobody_confirmed_is_removed() {
    let world = World::new("unconfirmed");
    let mut keeper = world.keeper();
    let kept = world.snapshot(&mut keeper);
    let lost = okham_core::ids::SnapshotId::generate();
    let detail = Json::Object(Vec::new());
    keeper
        .store()
        .begin("snapshot.create", &lost, &detail)
        .unwrap();
    fs::create_dir_all(world.0.join("snaps").join(lost.as_str())).unwrap();
    drop(keeper);
    let mut keeper = world.keeper();
    keeper.recover().unwrap();
    let snaps = fs::read_dir(world.0.join("snaps")).unwrap();
    let snaps: Vec<_> = snaps.map(|snap| snap.unwrap().file_name()).collect();
    assert_eq!(snaps, [kept.as_str()]);
    assert!(keeper.store().unfinished().unwrap().is_empty());
}

#[test]
fn the_answer_is_short_and_what_the_schema_says() {
    let world = World::new("schema");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    bad_step(&world);
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    let mut text = to_json_string(&undone.answer(50, &|_| Err("no store".to_string())));
    assert!(text.len() < 900, "{}: {text}", text.len());
    text.push('\n');
    let registry = okham_databus::registry::Registry::load(None).unwrap();
    let valid = registry.validate("rollback.undo.v1", &mut text.as_bytes());
    assert!(valid.is_ok(), "{text}");
}
