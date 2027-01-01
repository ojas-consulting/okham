//! ST-RLB.13 — how long snapshots stay, and what happens when the disk gets full.
//!
//! Acceptance criteria (STORIES.md):
//! - Crossing `85%` triggers GC down to ≤ `70%` while keeping all pinned and pending-merge
//!   snapshots intact.
//! - Pool ≥ `92%` with only pinned snapshots returns `RLB_POOL_FULL` without corrupting live FS.
//! - `gc.run --dry-run` reports exact candidate deletions and estimated bytes without deleting
//!   anything.
//!
//! And from phase 3: a step that fills the disk can be undone.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/copies.rs"]
mod copies;
mod world;

use copies::{request, Place};
use okham_core::ids::{SnapshotId, TaskId};
use okham_core::schema::Timestamp;
use okham_core::seams::CloneBackend;
use okham_databus::registry::Registry;
use okham_rollback::btrfs::extents;
use okham_rollback::driver::StorageDriver;
use okham_rollback::gc::{release, Collected};
use okham_rollback::policy::GcPolicy;
use okham_rollback::snapshot::{CheckOutcome, Kind};
use okham_rollback::store::Filter;
use okham_rollback::undo::{Conflicts, Keeper, UndoError, Wanted};
use okham_rollback::zfs::reclaimed;
use std::fs;
use std::sync::atomic::Ordering;
use world::World;

const HOUR: u64 = 3_600_000_000_000;
const DAY: u64 = 24 * HOUR;
/// Every step writes this many bytes in the tests with a small disk.
const STEP: usize = 1_000;

fn at(ns_ago: u64) -> Timestamp {
    Timestamp::from_parts(Timestamp::now().wall_ns() - ns_ago, 0)
}

fn wanted(task: Option<&TaskId>) -> Wanted {
    Wanted {
        kind: Kind::PreStep,
        task_id: task.cloned(),
        plan_id: None,
        step_id: None,
    }
}

/// A snapshot that nobody made any changes after, with an outcome of some time ago.
fn made(world: &World, keeper: &mut Keeper, outcome: CheckOutcome, ago: u64) -> SnapshotId {
    let id = world.snapshot(keeper);
    if outcome != CheckOutcome::Pending {
        let policy = GcPolicy::default();
        keeper.store().mark(&id, outcome, &policy, at(ago)).unwrap();
    }
    id
}

/// A step that writes one file anew. What was in it is only in the snapshot then.
fn step(world: &World, keeper: &mut Keeper, n: usize, outcome: CheckOutcome) -> SnapshotId {
    let id = made(world, keeper, outcome, 0);
    world.write("srv/big", &format!("{n:0STEP$}"));
    id
}

fn there(keeper: &mut Keeper) -> Vec<SnapshotId> {
    let all = keeper.store().list(&Filter::default()).unwrap();
    all.into_iter().map(|one| one.snapshot_id).collect()
}

fn gc(keeper: &mut Keeper, dry_run: bool) -> Collected {
    keeper.gc(dry_run, Timestamp::now()).unwrap()
}

/// How full it is, in percent.
fn used(world: &World) -> u8 {
    world.driver().usage().unwrap().used_pct()
}

/// A disk that is as full as this now, or up to one percent more. Nothing is set aside.
fn fill(world: &World, pct: u64) {
    world.disk(1 << 40);
    world.driver().reserve(0).unwrap();
    let usage = world.driver().usage().unwrap();
    world.disk((usage.total - usage.free) * 100 / pct);
}

#[test]
fn a_snapshot_goes_when_its_time_is_over() {
    use CheckOutcome::{Discarded, Failed, Passed, Pending};
    let world = World::new("ttl");
    let mut keeper = world.keeper();
    let mut go = Vec::new();
    let mut stay = Vec::new();
    for (outcome, ttl) in [(Discarded, HOUR), (Failed, DAY), (Passed, 7 * DAY)] {
        go.push(made(&world, &mut keeper, outcome, ttl + HOUR / 60));
        stay.push(made(&world, &mut keeper, outcome, ttl - HOUR / 60));
    }
    // Nobody has decided about this one yet.
    stay.push(made(&world, &mut keeper, Pending, 0));
    assert_eq!(gc(&mut keeper, false).gone, go);
    assert_eq!(there(&mut keeper), stay);
    assert_eq!(world.copies(), stay.len());
}

#[test]
fn a_dry_run_names_what_would_go_and_removes_nothing() {
    let world = World::new("dry");
    let mut keeper = world.keeper();
    let first = made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    world.write("srv/big", &"x".repeat(STEP));
    let second = made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    // Neither of the two alone has the old content, but both together.
    let third = made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    world.write("srv/big", "small");
    let stays = made(&world, &mut keeper, CheckOutcome::Passed, 0);
    world.disk(1_000_000);
    world.driver().reserve(0).unwrap();
    let said = gc(&mut keeper, true);
    assert_eq!(said.gone, [first.clone(), second.clone(), third.clone()]);
    assert_eq!(said.bytes, STEP as u64);
    assert_eq!(world.copies(), 4);
    assert_eq!(there(&mut keeper).len(), 4);
    let done = gc(&mut keeper, false);
    assert_eq!((&done.gone, done.bytes), (&said.gone, said.bytes));
    assert_eq!(done.used_pct, said.used_pct);
    assert_eq!(there(&mut keeper), [stays]);
}

#[test]
fn a_disk_that_gets_full_is_emptied_to_the_lower_mark() {
    use CheckOutcome::{Discarded, Failed, Passed, Pending};
    let world = World::new("mark");
    let mut keeper = world.keeper();
    let passed = step(&world, &mut keeper, 1, Passed);
    let pinned = step(&world, &mut keeper, 2, Passed);
    keeper.store().pin(&pinned, true).unwrap();
    let waits = step(&world, &mut keeper, 3, Pending);
    let failed = step(&world, &mut keeper, 4, Failed);
    let ahead = step(&world, &mut keeper, 5, Discarded);
    let more: Vec<_> = (6..16)
        .map(|n| step(&world, &mut keeper, n, Passed))
        .collect();
    fill(&world, 83);
    assert_eq!(gc(&mut keeper, false).gone, []);
    fill(&world, 86);
    let said = gc(&mut keeper, true);
    let done = gc(&mut keeper, false);
    // What ran ahead goes first, then what failed, then the oldest.
    let order = [&[ahead, failed, passed][..], &more].concat();
    assert_eq!(done.gone, order[..done.gone.len()]);
    assert!((3..8).contains(&done.gone.len()), "{done:?}");
    assert_eq!(said.gone, done.gone);
    assert!((60..=70).contains(&done.used_pct), "{}", done.used_pct);
    assert_eq!(used(&world), done.used_pct);
    let left = there(&mut keeper);
    assert!(left.contains(&pinned) && left.contains(&waits));
}

#[test]
fn nothing_goes_early_if_what_is_due_makes_enough_room() {
    let world = World::new("enough");
    let mut keeper = world.keeper();
    let mut due = Vec::new();
    for n in 0..10 {
        let ago = if n < 6 { 8 * DAY } else { 0 };
        let id = made(&world, &mut keeper, CheckOutcome::Passed, ago);
        world.write("srv/big", &format!("{n:0STEP$}"));
        due.extend((n < 6).then_some(id));
    }
    fill(&world, 86);
    assert_eq!(gc(&mut keeper, true).gone, due);
    assert_eq!(gc(&mut keeper, false).gone, due);
}

#[test]
fn the_next_snapshot_makes_room_by_itself() {
    let world = World::new("auto");
    let mut keeper = world.keeper();
    for n in 0..12 {
        step(&world, &mut keeper, n, CheckOutcome::Passed);
    }
    fill(&world, 86);
    world.snapshot(&mut keeper);
    assert!(used(&world) <= 72, "{}", used(&world));
    assert!(there(&mut keeper).len() > 4);
}

#[test]
fn only_the_newest_ones_of_a_task_stay() {
    let world = World::new("newest");
    let mut keeper = world.keeper();
    let policy = GcPolicy {
        keep_last_n_per_task: 2,
        ..GcPolicy::default()
    };
    keeper.set_policy(policy);
    let (one, other) = (TaskId::generate(), TaskId::generate());
    let mut of_one = Vec::new();
    let snapshot = |keeper: &mut Keeper, task: Option<&TaskId>| {
        let id = keeper
            .snapshot("uid:1000", wanted(task))
            .unwrap()
            .snapshot_id;
        let now = Timestamp::now();
        let store = keeper.store();
        store.mark(&id, CheckOutcome::Passed, &policy, now).unwrap();
        id
    };
    for _ in 0..4 {
        of_one.push(snapshot(&mut keeper, Some(&one)));
        snapshot(&mut keeper, None);
    }
    snapshot(&mut keeper, Some(&other));
    assert_eq!(gc(&mut keeper, false).gone, of_one[..2]);
}

#[test]
fn a_full_disk_with_only_pinned_snapshots_refuses_new_steps() {
    let world = World::new("pinned");
    let mut keeper = world.keeper();
    for n in 0..6 {
        let id = step(&world, &mut keeper, n, CheckOutcome::Passed);
        keeper.store().pin(&id, true).unwrap();
    }
    let (before, all) = (world.listing(), there(&mut keeper));
    fill(&world, 91);
    assert_eq!(used(&world), 92);
    let error = keeper.snapshot("uid:1000", wanted(None)).unwrap_err();
    assert!(matches!(error, UndoError::Full(_)), "{error:?}");
    let text = error.to_string();
    assert!(text.starts_with("RLB_POOL_FULL: "), "{text}");
    assert!(text.contains("6 are pinned"), "{text}");
    assert_eq!((world.listing(), there(&mut keeper)), (before, all));
    assert_eq!(world.copies(), 6);
    assert_eq!(keeper.store().unfinished().unwrap(), []);
    // A little below it goes on.
    fill(&world, 90);
    keeper.snapshot("uid:1000", wanted(None)).unwrap();
}

/// The step has filled the disk to the last byte. An undo needs a snapshot and new files.
#[test]
fn a_step_that_fills_the_disk_can_be_undone() {
    let world = World::new("filled");
    let mut keeper = world.keeper();
    world.disk(100_000);
    let before = world.listing();
    let snapshot = world.snapshot(&mut keeper);
    let set_aside = world.reserve();
    assert!(set_aside > 0);
    world.write("etc/hosts", "two");
    let free = world.driver().usage().unwrap().free;
    world.write("srv/filler", &"x".repeat(usize::try_from(free).unwrap()));
    assert_eq!(world.driver().usage().unwrap().free, 0);
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert!(undone.complete(), "{undone:?}");
    assert_eq!(world.listing(), before);
    assert_eq!(world.reserve(), 0);
    // The state that it left still has the file. The next step makes room, and sets some of it
    // aside again.
    assert!(used(&world) > 90);
    world.snapshot(&mut keeper);
    assert!(used(&world) < 70);
    assert_eq!(world.reserve(), set_aside);
}

/// On a full btrfs the last times of a file are only in memory, and a snapshot does not have
/// them. That is not a change by somebody else.
#[test]
fn times_that_a_full_disk_did_not_take_are_no_change_by_others() {
    for (pct, theirs) in [(99, None), (99, Some("srv/filler")), (90, None)] {
        let world = World::new("times");
        let mut keeper = world.keeper();
        let before = world.listing();
        let snapshot = world.snapshot(&mut keeper);
        world.write("srv/filler", &"x".repeat(STEP));
        fill(&world, pct);
        world.unwritten("srv/filler");
        // A start has released it already, and now there is a little room.
        release(&world.driver()).unwrap();
        // The last change can be a moment ago.
        world.write("srv/filler", &"x".repeat(STEP - 40));
        if let Some(path) = theirs {
            world.after_snapshot(path);
        }
        let undone = keeper.undo(&snapshot, None, Conflicts::Refuse);
        if pct == 99 && theirs.is_none() {
            assert!(undone.as_ref().unwrap().complete(), "{undone:?}");
            assert_eq!(world.listing(), before);
        } else {
            let changed = UndoError::Changed(vec!["/srv/filler".into()]);
            assert_eq!(undone.unwrap_err(), changed);
        }
    }
}

/// With a snapshot from after the step, a change since then is one by others, however old.
#[test]
fn what_others_did_after_the_step_counts_on_a_full_disk_too() {
    let world = World::new("since");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("srv/file", "of the step");
    let after = world.snapshot(&mut keeper);
    world.write("srv/file", "of somebody");
    std::thread::sleep(std::time::Duration::from_millis(50));
    fill(&world, 99);
    let undone = keeper.undo(&snapshot, Some(&after), Conflicts::Refuse);
    let changed = UndoError::Changed(vec!["/srv/file".into()]);
    assert_eq!(undone.unwrap_err(), changed);
}

/// What is set aside is not always enough, and here nothing was.
#[test]
fn an_undo_that_has_no_room_removes_other_snapshots_first() {
    let world = World::new("crowded");
    let mut keeper = world.keeper();
    let policy = GcPolicy {
        protect_pending_merge: false,
        ..GcPolicy::default()
    };
    keeper.set_policy(policy);
    step(&world, &mut keeper, 1, CheckOutcome::Passed);
    let old = step(&world, &mut keeper, 2, CheckOutcome::Passed);
    let before = world.listing();
    // By its kind it would be the first to go.
    let snapshot = made(&world, &mut keeper, CheckOutcome::Failed, 0);
    world.write("etc/hosts", "two");
    fill(&world, 100);
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    assert!(undone.complete(), "{undone:?}");
    assert_eq!(world.listing(), before);
    let left = there(&mut keeper);
    assert!(!left.contains(&old) && left.contains(&snapshot), "{left:?}");
    // If nothing else can go, nothing happens.
    world.write("etc/hosts", "three");
    let left = there(&mut keeper);
    for id in &left {
        keeper.store().pin(id, true).unwrap();
    }
    fill(&world, 100);
    let changed = world.listing();
    let error = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap_err();
    assert!(error.to_string().contains("no room"), "{error}");
    assert_eq!((world.listing(), there(&mut keeper)), (changed, left));
    assert_eq!(keeper.store().unfinished().unwrap(), []);
}

/// Its files are in their places already. To begin again would be wrong.
#[test]
fn an_undo_that_is_only_not_written_yet_is_not_tried_again() {
    let world = World::new("half");
    world.write("srv/blob", &"x".repeat(10 * STEP));
    let mut keeper = world.keeper();
    let old = made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    let snapshot = world.snapshot(&mut keeper);
    world.write("etc/hosts", "two");
    fill(&world, 99);
    world.cannot_write();
    let error = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap_err();
    assert!(error.to_string().contains("next start"), "{error}");
    assert!(there(&mut keeper).contains(&old));
}

#[test]
fn a_full_disk_refuses_new_clones() {
    let place = Place::new("full");
    place.driver.free.store(9, Ordering::Relaxed);
    place.clone();
    let left = place.left();
    place.driver.free.store(8, Ordering::Relaxed);
    let error = place.clones.create(&request(None)).unwrap_err();
    assert!(error.to_string().contains("RLB_POOL_FULL"), "{error}");
    assert_eq!(place.left(), left);
}

/// The database cannot be opened on a full disk, so this comes before it.
#[test]
fn a_start_on_a_full_disk_releases_the_reserve_first() {
    let world = World::new("start");
    world.write("srv/blob", &"x".repeat(10 * STEP));
    let driver = world.driver();
    world.disk(100_000);
    driver.reserve(500).unwrap();
    assert!(!release(&driver).unwrap());
    assert_eq!(world.reserve(), 500);
    fill(&world, 93);
    driver.reserve(1).unwrap();
    assert!(!release(&driver).unwrap(), "there is still room");
    fill(&world, 99);
    driver.reserve(1).unwrap();
    assert!(release(&driver).unwrap());
    assert_eq!(world.reserve(), 0);
}

#[test]
fn what_an_undo_or_a_clone_needs_stays() {
    let world = World::new("needed");
    let mut keeper = world.keeper();
    let clones = world.0.join("clones");
    fs::create_dir_all(clones.join("clone-1")).unwrap();
    keeper.watch_clones(&clones);
    let base = made(&world, &mut keeper, CheckOutcome::Discarded, DAY);
    fs::write(clones.join("clone-1/base"), base.as_str()).unwrap();
    let old = made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    let store = keeper.store();
    let detail = okham_core::ipc::json_object([("after", old.as_str().into())]);
    let entry = store.begin("snapshot.restore", &base, &detail).unwrap();
    assert_eq!(gc(&mut keeper, true).gone, []);
    assert_eq!(gc(&mut keeper, false).gone, []);
    keeper.store().abandon(entry).unwrap();
    assert_eq!(gc(&mut keeper, false).gone, [old]);
    fs::remove_dir_all(clones.join("clone-1")).unwrap();
    assert_eq!(gc(&mut keeper, false).gone, [base]);
}

/// Half a snapshot must never be there to go back to.
#[test]
fn a_snapshot_that_cannot_be_removed_now_is_removed_later() {
    let world = World::new("later");
    let mut keeper = world.keeper();
    let id = made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    world.hold(&id, true);
    let done = gc(&mut keeper, false);
    assert_eq!(done.gone, []);
    assert!(done.left[0].starts_with(id.as_str()), "{done:?}");
    assert_eq!(there(&mut keeper), []);
    assert_eq!(world.copies(), 1);
    // The next run does it,
    world.hold(&id, false);
    assert_eq!(gc(&mut keeper, false).left, [""; 0]);
    assert_eq!(world.copies(), 0);
    // or the next start.
    let id = made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    world.hold(&id, true);
    assert_eq!(gc(&mut keeper, false).left.len(), 1);
    drop(keeper);
    world.hold(&id, false);
    let mut keeper = world.keeper();
    keeper.recover().unwrap();
    assert_eq!(world.copies(), 0);
    assert_eq!(keeper.store().unfinished().unwrap(), []);
}

#[test]
fn the_state_that_an_undo_left_does_not_stay_forever() {
    let world = World::new("safety");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("etc/hosts", "two");
    let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
    let safety = undone.safety_id.unwrap();
    assert_eq!(gc(&mut keeper, false).gone, []);
    let later = Timestamp::from_parts(Timestamp::now().wall_ns() + DAY + HOUR, 0);
    assert_eq!(keeper.gc(false, later).unwrap().gone, [safety]);
}

/// The power can go while an undo is still getting ready. Its snapshot has everything that
/// filled the disk.
#[test]
fn the_state_that_an_interrupted_undo_kept_does_not_stay_either() {
    for own in [true, false] {
        let world = World::new("interrupted");
        let mut keeper = world.keeper();
        let snapshot = world.snapshot(&mut keeper);
        let after = world.snapshot(&mut keeper);
        let detail = okham_core::ipc::json_object([
            ("after", after.as_str().into()),
            ("own", own.into()),
            ("keep", false.into()),
            ("boot", "0".into()),
            ("at_boot", false.into()),
            ("stopped", okham_core::ipc::Json::Array(Vec::new())),
        ]);
        let store = keeper.store();
        store.begin("snapshot.restore", &snapshot, &detail).unwrap();
        world.reboot();
        assert!(keeper.recover().unwrap().is_empty());
        let after = keeper.store().get(&after).unwrap();
        // One that somebody else made is not touched.
        assert_eq!(after.expires_at.is_some(), own);
    }
}

#[test]
fn a_snapshot_of_somebody_else_does_not_expire_because_of_an_undo() {
    let world = World::new("theirs");
    let mut keeper = world.keeper();
    let snapshot = world.snapshot(&mut keeper);
    world.write("etc/hosts", "two");
    let after = world.snapshot(&mut keeper);
    keeper
        .undo(&snapshot, Some(&after), Conflicts::Refuse)
        .unwrap();
    assert_eq!(keeper.store().get(&after).unwrap().expires_at, None);
}

#[test]
fn the_answer_is_short_and_fits_its_schema() {
    let world = World::new("answer");
    let mut keeper = world.keeper();
    for _ in 0..30 {
        made(&world, &mut keeper, CheckOutcome::Failed, 2 * DAY);
    }
    let registry = Registry::load(None).unwrap();
    let schema = registry.get("rollback.gc.v1").unwrap();
    for dry_run in [true, false] {
        let answer = gc(&mut keeper, dry_run).answer(20);
        schema.check(&answer).unwrap();
        let text = okham_core::ipc::to_json_string(&answer);
        assert!(text.contains("and 10 more"), "{text}");
        assert!(text.len() < 1_000, "{}: {text}", text.len());
        assert_eq!(text.contains("would_delete"), dry_run, "{text}");
        assert_eq!(text.contains("deleted_ids"), !dry_run, "{text}");
    }
}

#[test]
fn what_btrfs_says_about_extents_is_read() {
    let text = "inode 267 file offset 0 len 607 disk start 0 offset 0 gen 10 flags INLINE a b\n\
        inode 268 file offset 0 len 4096 disk start 8192 offset 0 gen 10 flags NONE x\n\
        inode 269 file offset 0 len 4096 disk start 8192 offset 4096 gen 10 flags NONE y\n\
        inode 270 file offset 0 len 100 disk start 90000 offset 0 gen 10 flags PREALLOC z\n\
        transid marker was 1654\n";
    // One extent can be in two files, and each of them can have a part of it.
    let found = extents(text.as_bytes()).unwrap();
    assert_eq!(found, [(8192, 4096), (8192, 8192), (90000, 100)]);
    assert!(extents(b"something else\n").is_err());
}

#[test]
fn what_zfs_says_about_room_is_read() {
    let text = "destroy\trpool/root@a\ndestroy\trpool/root@b\nreclaim\t123456\n";
    assert_eq!(reclaimed(text.as_bytes()), Some(123_456));
    assert_eq!(reclaimed(b"destroy\trpool/root@a\n"), None);
}
