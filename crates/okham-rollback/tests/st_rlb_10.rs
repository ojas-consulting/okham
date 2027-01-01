//! ST-RLB.10 — copies of the system to try something in.
//!
//! Acceptance criteria (STORIES.md):
//! - Default clone (`net=none`) cannot reach external IPs or mutate live host mount paths.
//! - `clone.exec` returns `exit_code`, `databus_summary`, and `diff_handle`.
//! - `clone.destroy` tears down mount/PID namespaces and deletes CoW backing storage with zero
//!   leaked mounts.
//!
//! The namespaces are real, and the copies are made with `cp`. `live_copies.rs` does
//! the same with btrfs, ZFS and systemd.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/copies.rs"]
mod copies;

use copies::{request, sh, Place};
use okham_core::ids::SnapshotId;
use okham_core::ipc::Json;
use okham_core::seams::{CloneBackend, CloneRequest, NetMode, SeamError};
use okham_rollback::driver::{Change, StorageDriver};
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

// 1. It is on its own.

#[test]
fn nothing_that_happens_in_a_clone_reaches_the_system() {
    let place = Place::new("rlb10-alone");
    let before = place.state();
    let (clone, other) = (place.clone(), place.clone());
    let line = "echo changed >tree/keep; rm tree/gone; rm -r tree/sub; echo n >tree/new; \
                echo more >>tree/inner/file; echo more >>other/file; cat tree/inner/file";
    assert_eq!(place.sh(&clone, line), (0, "in\nmore\n".to_string()));
    assert_eq!(place.state(), before);
    // The next command finds what the first one left, and one in another clone does not.
    let look = "cat tree/keep tree/inner/file other/file; ls tree";
    let changed = "changed\nin\nmore\nother\nmore\ninner\nkeep\nnew\n";
    assert_eq!(place.sh(&clone, look).1, changed);
    let old = "orig\nin\nother\ngone\ninner\nkeep\nsub\n";
    assert_eq!(place.sh(&other, look).1, old);
}

#[test]
fn a_clone_has_no_network() {
    let place = Place::new("rlb10-net");
    let clone = place.clone();
    assert_eq!(place.sh(&clone, "ls /sys/class/net").1, "lo\n");
    assert_eq!(place.sh(&clone, "tail -n +2 /proc/net/route").1, "");
    let jobs = place.runner.jobs.lock().unwrap();
    let job = jobs
        .iter()
        .find(|job| job.argv.contains(&"--clone-enter".to_string()));
    let has = |property: &str| job.unwrap().properties.contains(&property);
    assert!(has("PrivateNetwork=yes") && has("PrivatePIDs=yes") && has("PrivateMounts=yes"));
    drop(jobs);
    let routed = CloneRequest {
        net: NetMode::Routed,
        ..request(None)
    };
    let refused = place.clones.create(&routed);
    assert!(
        matches!(refused, Err(SeamError::Unsupported(_))),
        "{refused:?}"
    );
}

// 2. What a command says.

#[test]
fn a_command_says_how_it_ended_and_what_it_changed() {
    let place = Place::new("rlb10-exec");
    let clone = place.clone();
    let line = "echo changed >tree/keep; rm tree/gone; mkdir tree/d; echo x >tree/d/f; exit 3";
    let done = place.clones.exec(&clone, &place.command(line)).unwrap();
    assert_eq!(done.exit_code, 3);
    let member = |key| done.summary.get(key).cloned();
    assert_eq!(member("schema"), Some("databus.summary.v1".into()));
    assert_eq!(member("exit_code"), Some(Json::from(3_u64)));
    let handle = done.diff.expect("a handle for what changed");
    assert_eq!(handle.to_string(), "objstore://q/000000000004");
    let rows = place.rows.lock().unwrap();
    let row = |row: &Json| {
        let text = |key| row.get(key).and_then(Json::as_str).unwrap().to_string();
        let path = text("path");
        let path = path.strip_prefix(place.driver.top.to_str().unwrap());
        text("change") + path.unwrap()
    };
    let rows: Vec<_> = rows.iter().map(row).collect();
    let expected = [
        "added/tree/d",
        "added/tree/d/f",
        "modified/tree/keep",
        "deleted/tree/gone",
    ];
    assert_eq!(rows, expected);
}

#[test]
fn a_command_that_changes_nothing_has_no_handle() {
    let place = Place::new("rlb10-nothing");
    let clone = place.clone();
    let done = place
        .clones
        .exec(&clone, &place.command("cat tree/keep; ls tree"));
    assert_eq!(done.unwrap().diff, None);
    assert!(place.rows.lock().unwrap().is_empty());
}

#[test]
fn the_difference_has_all_that_the_clone_wrote_and_nothing_of_others() {
    let place = Place::new("rlb10-diff");
    let clone = place.clone();
    // Somebody else changes the system in the meantime.
    sh(
        "echo theirs >tree/keep; echo theirs >tree/theirs",
        &place.dir.0,
    );
    let line = "echo x >tree/new; rm tree/gone; echo x >tree/inner/new; echo x >other/new; \
                echo x >other/file";
    assert_eq!(place.sh(&clone, line).0, 0);
    let expected = [
        names(&["other/new", "tree/inner/new", "tree/new"]),
        names(&["other/file"]),
        names(&["tree/gone"]),
    ];
    assert_eq!(place.diff(&clone), expected);
    // Another number after another change, so that two differences can be compared.
    let version = |name: &str| {
        let diff = place.clones.diff(&clone).unwrap();
        diff.versions[&place.driver.top.join(name)]
    };
    let before = version("tree/new");
    std::thread::sleep(Duration::from_millis(20));
    place.sh(&clone, "echo y >tree/new");
    assert_ne!(version("tree/new"), before);
}

/// `planbusd` asks for the difference after most commands.
#[test]
fn files_are_compared_once_for_each_command() {
    let place = Place::new("rlb10-once");
    let clone = place.clone();
    place.sh(&clone, "echo x >tree/new");
    place.diff(&clone);
    place.diff(&clone);
    assert_eq!(place.driver.looked.load(Ordering::Relaxed), 2);
    place.sh(&clone, "rm tree/new; rm tree/keep");
    let gone = [names(&[]), names(&[]), names(&["tree/keep"])];
    assert_eq!(place.diff(&clone), gone);
    assert_eq!(place.driver.looked.load(Ordering::Relaxed), 3);
}

/// ZFS does, 20 times faster than a comparison.
#[test]
fn a_file_system_that_knows_what_changed_is_asked() {
    let place = Place::new("rlb10-says");
    let clone = place.clone();
    let tree = place.driver.tree();
    let said = ["keep", "sub/a", "new"].map(|name| Change::Modified(tree.join(name)));
    *place.driver.says.lock().unwrap() = Some(said.to_vec());
    // Nobody looks at `gone`, and `sub/a` is what it was.
    place.sh(&clone, "echo x >tree/keep; echo x >tree/new; rm tree/gone");
    let expected = [names(&["tree/new"]), names(&["tree/keep"]), names(&[])];
    assert_eq!(place.diff(&clone), expected);
}

/// It is a real copy, so all of it can be seen, also what an undo leaves alone.
#[test]
fn the_difference_names_files_that_no_undo_covers() {
    let place = Place::new("rlb10-all");
    let clone = place.clone();
    // The test is in /tmp, which is in no scope.
    assert!(place.driver.tree().starts_with("/tmp"));
    place.sh(&clone, "echo x >tree/new");
    assert_eq!(place.diff(&clone)[0], names(&["tree/new"]));
}

// 3. A snapshot as the base.

#[test]
fn a_clone_of_a_snapshot_has_what_was_there_then() {
    let place = Place::new("rlb10-base");
    let base = SnapshotId::generate();
    place.driver.snapshot_create(&base, &[]).unwrap();
    sh("echo later >tree/keep; rm tree/gone", &place.dir.0);
    let made = place.clones.create(&request(Some(base.clone()))).unwrap();
    let clone = &made[0].clone_id;
    assert_eq!(place.sh(clone, "cat tree/keep tree/gone").1, "orig\nx\n");
    place.sh(clone, "echo x >tree/new");
    let new = [names(&["tree/new"]), names(&[]), names(&[])];
    assert_eq!(place.diff(clone), new);
    place.clones.destroy(clone).unwrap();
    assert!(place.driver.place(base.as_str()).is_ok(), "it is not ours");
}

/// Something was mounted later, where the snapshot does not even have a directory.
#[test]
fn a_clone_of_a_snapshot_lacks_what_is_mounted_since() {
    let place = Place::new("rlb10-since");
    let base = SnapshotId::generate();
    sh("mv tree/inner aside", &place.dir.0);
    place.driver.snapshot_create(&base, &[]).unwrap();
    sh("mv aside tree/inner", &place.dir.0);
    let made = place.clones.create(&request(Some(base))).unwrap();
    let look = "cat tree/keep; test ! -e tree/inner";
    let answer = place.sh(&made[0].clone_id, look);
    assert_eq!(answer, (0, "orig\n".to_string()));
}

#[test]
fn an_unknown_snapshot_is_refused_and_leaves_nothing() {
    let place = Place::new("rlb10-unknown");
    let asked = request(Some(SnapshotId::generate()));
    let refused = place.clones.create(&asked);
    assert!(
        matches!(refused, Err(SeamError::InvalidRequest(_))),
        "{refused:?}"
    );
    assert_eq!(place.left(), 0);
}

// 4. The end.

#[test]
fn nothing_is_left_of_a_clone() {
    let place = Place::new("rlb10-destroy");
    let before = place.state();
    let clone = place.clone();
    place.sh(&clone, "echo x >tree/new; echo x >other/new");
    assert!(place.left() > 1);
    let freed = place.clones.destroy(&clone).unwrap();
    assert!((1_000_000..1_500_000).contains(&freed), "{freed}");
    assert_eq!(place.left(), 0);
    assert_eq!(place.state(), before);
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(!mounts.contains("rlb10-destroy"));
    let unknown = |error| matches!(error, SeamError::UnknownClone(_));
    assert!(unknown(place.clones.destroy(&clone).unwrap_err()));
    assert!(unknown(place.clones.diff(&clone).unwrap_err()));
}

/// The kernel takes the mounts of a command away a moment after its end.
#[test]
fn a_clone_that_is_in_use_for_a_moment_is_removed_all_the_same() {
    let place = Place::new("rlb10-busy");
    let clone = place.clone();
    place.driver.busy.store(3, Ordering::Relaxed);
    place.clones.destroy(&clone).unwrap();
    assert_eq!(place.left(), 0);
    // But nobody waits for ever, and it can be tried again.
    let clone = place.clone();
    place.driver.busy.store(1_000_000, Ordering::Relaxed);
    let refused = place.clones.destroy(&clone).unwrap_err();
    assert!(refused.to_string().contains("in use"), "{refused}");
    place.driver.busy.store(0, Ordering::Relaxed);
    place.clones.destroy(&clone).unwrap();
    assert_eq!(place.left(), 0);
}

/// btrfs would have to look at every file to say that.
#[test]
fn the_files_that_a_clone_changed_say_how_much_is_freed() {
    let place = Place::new("rlb10-hasty");
    *place.driver.hasty.lock().unwrap() = true;
    let clone = place.clone();
    place.sh(&clone, "head -c 3000000 /dev/zero | tr '\\0' x >tree/big");
    let freed = place.clones.destroy(&clone).unwrap();
    assert!((3_000_000..3_500_000).contains(&freed), "{freed}");
}

#[test]
fn a_copy_that_was_made_halfway_is_removed() {
    let place = Place::new("rlb10-half");
    *place.driver.broken.lock().unwrap() = true;
    let refused = place.clones.create(&request(None)).unwrap_err();
    assert!(refused.to_string().contains("no room"), "{refused}");
    assert_eq!(place.left(), 0);
    // Several are made or none.
    *place.driver.broken.lock().unwrap() = false;
    let several = CloneRequest {
        count: 3,
        ..request(None)
    };
    assert_eq!(place.clones.create(&several).unwrap().len(), 3);
}

#[test]
fn the_next_daemon_removes_what_the_last_one_left() {
    let place = Place::new("rlb10-crash");
    place.sh(&place.clone(), "echo x >tree/new");
    // This one stopped before it had made everything.
    let other = place.clone();
    place.driver.clone_destroy(other.as_str()).unwrap();
    assert!(place.left() > 2);
    place.again().unwrap();
    assert_eq!(place.left(), 0);
}

#[test]
fn a_clone_ends_with_its_time() {
    let place = Place::new("rlb10-ttl");
    let short = CloneRequest {
        ttl: Duration::ZERO,
        ..request(None)
    };
    place.clones.create(&short).unwrap();
    assert_eq!(place.clones.reap(), 1);
    assert_eq!(place.left(), 0);
}

// 5. What is not possible.

#[test]
fn a_clone_of_a_snapshot_does_not_become_real_yet() {
    let place = Place::new("rlb10-promote");
    let before = place.state();
    let clone = place.clone();
    place.sh(&clone, "echo x >tree/new; echo x >other/new");
    for refused in [
        place.clones.promotable(&clone),
        place.clones.promote(&clone, Path::new("/")).map(|_| ()),
    ] {
        assert!(
            matches!(refused, Err(SeamError::Unsupported(_))),
            "{refused:?}"
        );
    }
    assert_eq!(place.clones.promoted(&clone), Ok(false));
    assert_eq!(place.state(), before);
}

/// ext4 for example. All but the snapshots is there.
#[test]
fn without_snapshots_a_clone_says_so_and_still_works() {
    let place = Place::with("rlb10-ext4", false);
    let before = place.state();
    let made = place.clones.create(&request(None)).unwrap();
    assert!(made[0].degraded);
    let clone = &made[0].clone_id;
    let done = place
        .clones
        .exec(clone, &place.command("echo x >tree/new; rm tree/gone"))
        .unwrap();
    assert!(done.diff.is_some());
    assert_eq!(place.rows.lock().unwrap().len(), 2);
    let expected = [names(&["tree/new"]), names(&[]), names(&["tree/gone"])];
    assert_eq!(place.diff(clone), expected);
    assert_eq!(place.state(), before);
    let refused = place
        .clones
        .create(&request(Some(SnapshotId::generate())))
        .unwrap_err();
    let text = refused.to_string();
    assert!(text.contains("btrfs") && text.contains("ZFS"), "{text}");
    place.clones.destroy(clone).unwrap();
    assert_eq!(place.left(), 0);
}
