//! ST-RLB.12 — several approaches in copies at the same time, and the best one becomes real.
//!
//! Acceptance criteria (STORIES.md):
//! - 3-way race runs in parallel, promotes the single passing winner, and leaves zero losing
//!   clones or units on disk.
//! - `pre_promote_safety_snap` is recorded and usable to undo promotion if later invalidated.
//! - Losing clones are reaped and space reclaimed within `60 s`.
//!
//! The first half works on a machine in a directory that can crash. The race runs in real
//! namespaces. `live_race.rs` does both on btrfs and ZFS.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/copies.rs"]
mod copies;
mod world;

use copies::{program, request, sh, step, Place};
use okham_core::ids::{CloneId, SnapshotId};
use okham_core::ipc::{to_json_string, Json};
use okham_core::seams::{CloneBackend, CloneDiff};
use okham_databus::registry::Registry;
use okham_planbus::clone::{note, Real};
use okham_planbus::plan::{Check, Step};
use okham_planbus::runner::User;
use okham_rollback::clones::Held;
use okham_rollback::driver::{Change, StorageDriver};
use okham_rollback::promote::Promoted;
use okham_rollback::race::{Approach, Ended, Race, Raced};
use okham_rollback::runner::{Output, Runner, System};
use okham_rollback::scope::Scopes;
use okham_rollback::snapshot::{CheckOutcome, Kind};
use okham_rollback::store::{Filter, Store};
use okham_rollback::undo::{Conflicts, Keeper, UndoError, Wanted};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use world::{Trouble, World};

const WANTED: Wanted = Wanted {
    kind: Kind::Manual,
    task_id: None,
    plan_id: None,
    step_id: None,
};
const OWNER: &str = "uid:1000";

/// Something of every kind, in the clone.
const GOOD: &str = "
    echo better >etc/hosts; echo new >etc/app/new.conf; rm etc/app/old.conf
    mkdir -p etc/new/deep; echo new >etc/new/deep/file; chmod 750 etc/new
    rm -r srv/data; echo 'now a file' >srv/data
    rm etc/app/link; mkdir etc/app/link; echo x >etc/app/link/x
    chmod 644 etc/secret; ln usr/bin/tool usr/bin/tool3";

/// A clone of the system as it is now, in which `line` has run.
fn clone(world: &World, keeper: &mut Keeper, line: &str) -> Held {
    let base = world.snapshot(keeper);
    let clone = CloneId::generate();
    let driver = world.driver();
    driver
        .clone_create(&clone, Some(&driver.reference(&base)))
        .unwrap();
    sh(line, &world.0.join("snaps").join(clone.as_str()));
    let dir = world.0.join("clones").join(clone.as_str());
    fs::create_dir_all(&dir).unwrap();
    Held {
        clone,
        dir,
        base,
        layers: CloneDiff::default(),
        aside: None,
    }
}

fn promote(keeper: &mut Keeper, held: &Held) -> Result<Promoted, UndoError> {
    keeper.promote(OWNER, WANTED, held)
}

/// What the machine would look like afterwards.
fn promoted_listing(line: &str) -> Vec<String> {
    let world = World::new("model");
    sh(line, &world.0.join("live"));
    timeless(&world.listing())
}

/// Two runs of the same commands differ in the times.
fn timeless(listing: &[String]) -> Vec<String> {
    let without = |line: &String| {
        let (name, rest) = line.split_once(" (").unwrap();
        format!("{name} {}", rest.split_once(") ").unwrap().1)
    };
    listing.iter().map(without).collect()
}

fn refused(result: &Result<Promoted, UndoError>, words: &str) {
    let error = result.as_ref().unwrap_err().to_string();
    assert!(error.contains(words), "{error}");
}

// 1. A clone becomes the system.

#[test]
fn what_the_clone_has_is_in_the_system_and_the_audit_log_stays() {
    let world = World::new("becomes");
    let mut keeper = world.keeper();
    let line = format!("{GOOD}; echo no >var/log/okham/audit/seg.0; echo no >var/lib/okham/state");
    let held = clone(&world, &mut keeper, &line);
    world.write("var/log/okham/audit/seg.1", "later");
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!(timeless(&world.listing()), promoted_listing(GOOD));
    assert_eq!(world.read("var/log/okham/audit/seg.0"), "one");
    assert_eq!(world.read("var/log/okham/audit/seg.1"), "later");
    assert_eq!(world.read("var/lib/okham/state"), "one");
    // Whoever looks at the clone afterwards has to know that these are not real.
    assert_eq!(done.left.len(), 2, "{:?}", done.left);
    assert!(done.others.is_empty(), "{:?}", done.others);
    // The files have the times that they had in the clone.
    let time = |path: PathBuf| fs::metadata(path).unwrap().modified().unwrap();
    let inside = world.0.join("snaps").join(held.clone.as_str());
    assert_eq!(time(world.at("etc/hosts")), time(inside.join("etc/hosts")));
    assert_eq!(time(world.at("etc/app")), time(inside.join("etc/app")));
    assert!(keeper.store().unfinished().unwrap().is_empty());
    assert!(
        !world.at_risk(),
        "it says done, and a power loss could undo a part"
    );
}

#[test]
fn the_state_before_is_kept_and_an_undo_goes_back_to_it() {
    let world = World::new("safety");
    let before = world.listing();
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, GOOD);
    let done = promote(&mut keeper, &held).unwrap();
    let safety = done.safety_id.unwrap();
    let kept = keeper.store().get(&safety).unwrap();
    assert_eq!(
        (kept.kind, kept.check_outcome),
        (Kind::PrePromote, CheckOutcome::Promoted)
    );
    let after = keeper.store().get(done.after_id.as_ref().unwrap()).unwrap();
    assert_eq!(after.check_outcome, CheckOutcome::Promoted);
    // What others do later is not a part of it.
    world.write("etc/theirs", "theirs");
    let undone = keeper
        .undo(&safety, done.after_id.as_ref(), Conflicts::Refuse)
        .unwrap();
    assert!(undone.complete(), "{:?}", undone.left);
    assert_eq!(world.read("etc/theirs"), "theirs");
    world.remove("etc/theirs");
    // Only the time of the directory with that file in it is another one.
    let others = |all: Vec<String>| all.into_iter().filter(|line| !line.starts_with("/etc "));
    assert!(others(world.listing()).eq(others(before)));
}

#[test]
fn on_a_full_disk_no_clone_becomes_the_system() {
    let world = World::new("room");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, GOOD);
    let before = world.listing();
    world.disk(1);
    let error = promote(&mut keeper, &held).unwrap_err();
    assert!(matches!(error, UndoError::Full(_)), "{error}");
    assert_eq!((world.listing(), world.copies()), (before, 2));
}

#[test]
fn a_clone_without_changes_leaves_no_snapshot() {
    let world = World::new("same");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, "touch tmp-file; rm tmp-file");
    let copies = world.copies();
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!((done.safety_id, done.after_id), (None, None));
    assert_eq!(world.copies(), copies);
}

// 2. What others did in the meantime.

#[test]
fn what_others_changed_stays_and_is_named() {
    let world = World::new("others");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, GOOD);
    world.write("etc/theirs", "theirs");
    world.write("var/log/quiet", "theirs");
    world.write("var/lib/systemd/timers/stamp", "theirs");
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!(world.read("etc/theirs"), "theirs");
    assert_eq!(world.read("etc/hosts"), "better\n");
    assert_eq!(done.others, ["+/etc/theirs"]);
}

#[test]
fn nothing_changes_if_others_changed_the_same_file() {
    let world = World::new("conflict");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, GOOD);
    world.write("etc/hosts", "theirs");
    let (before, copies) = (world.listing(), world.copies());
    let error = promote(&mut keeper, &held).unwrap_err();
    assert_eq!(error, UndoError::Changed(vec!["/etc/hosts".into()]));
    assert_eq!((world.listing(), world.copies()), (before, copies));
    assert!(keeper.store().unfinished().unwrap().is_empty());
    assert_eq!(
        fs::read_dir(&held.dir).unwrap().count(),
        0,
        "a mark is left"
    );
}

/// Two clones of one base are not one after the other.
#[test]
fn the_second_of_two_clones_with_the_same_file_is_refused() {
    let world = World::new("second");
    let mut keeper = world.keeper();
    let first = clone(&world, &mut keeper, "echo 1 >etc/hosts");
    let second = clone(&world, &mut keeper, "echo 2 >etc/hosts");
    promote(&mut keeper, &first).unwrap();
    refused(&promote(&mut keeper, &second), "others have changed");
    assert_eq!(world.read("etc/hosts"), "1\n");
}

#[test]
fn a_change_in_the_last_moment_is_not_lost() {
    let world = World::new("last");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, "echo 1 >etc/hosts; echo 1 >srv/site");
    world.trouble(2, Trouble::Changed("srv/site"));
    let error = promote(&mut keeper, &held).unwrap_err();
    assert_eq!(error, UndoError::Changed(vec!["/srv/site".into()]));
    assert_eq!(world.read("srv/site"), "in the last moment");
    assert_eq!(world.read("etc/hosts"), "one", "half of it would be worse");
}

/// Every command writes there, and so does everybody else.
#[test]
fn logs_that_others_wrote_too_do_not_stop_it() {
    let world = World::new("logs");
    world.write("var/log/dpkg.log", "old\n");
    let mut keeper = world.keeper();
    let line = "echo clone >>var/log/dpkg.log; echo clone >var/cache/x; echo 1 >etc/hosts";
    let held = clone(&world, &mut keeper, line);
    world.write("var/log/dpkg.log", "old\ntheirs\n");
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!(world.read("var/log/dpkg.log"), "old\ntheirs\n");
    // They are no news, and an undo leaves them.
    assert_eq!(done.became.files, [Change::Modified("/etc/hosts".into())]);
    assert!(done.outside.is_empty(), "{:?}", done.outside);
    assert_eq!(world.read("var/cache/x"), "clone\n");
    assert_eq!(world.read("etc/hosts"), "1\n");
    assert_eq!(done.left.len(), 1, "{:?}", done.left);
    assert!(done.left[0].starts_with("/var/log/dpkg.log: "));
}

// 3. What a clone cannot know.

#[test]
fn files_that_a_running_program_writes_are_not_replaced() {
    let world = World::new("open");
    world.write("var/log/open.log", "old\n");
    let mut keeper = world.keeper();
    let held = clone(
        &world,
        &mut keeper,
        "echo 1 >srv/site; echo 1 >var/log/open.log",
    );
    let site = fs::File::options()
        .append(true)
        .open(world.at("srv/site"))
        .unwrap();
    refused(&promote(&mut keeper, &held), " is writing to /srv/site");
    assert_eq!(world.read("srv/site"), "one");
    drop(site);
    // A log goes on, and nobody waits for it.
    let log = fs::File::options()
        .append(true)
        .open(world.at("var/log/open.log"))
        .unwrap();
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!(
        (world.read("srv/site"), world.read("var/log/open.log")),
        ("1\n".into(), "old\n".into())
    );
    assert!(
        done.left[0].starts_with("/var/log/open.log: "),
        "{:?}",
        done.left
    );
    drop(log);
}

/// `update-grub` in a clone writes down the disk of the clone.
#[test]
fn a_boot_loader_from_a_clone_is_refused() {
    let world = World::new("boot");
    let mut keeper = world.keeper();
    let held = clone(
        &world,
        &mut keeper,
        "mkdir boot; echo x >boot/grub.cfg; echo 1 >etc/hosts",
    );
    refused(&promote(&mut keeper, &held), "/boot");
    assert_eq!(world.read("etc/hosts"), "one");
}

#[test]
fn a_change_in_another_file_system_is_refused_but_not_one_in_tmp() {
    let world = World::new("layers");
    let mut keeper = world.keeper();
    let mut held = clone(
        &world,
        &mut keeper,
        "echo 1 >etc/hosts; mkdir tmp; echo x >tmp/x",
    );
    held.layers.modified = vec!["/home/me/file".into()];
    refused(&promote(&mut keeper, &held), "/home/me/file");
    assert_eq!(world.read("etc/hosts"), "one");
    held.layers.modified = vec!["/var/tmp/file".into()];
    held.aside = Some("/run/thing".to_string());
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!(world.read("etc/hosts"), "1\n");
    assert!(!world.at("tmp").exists());
    let left = done.left.join("\n");
    for path in ["/tmp", "/var/tmp/file", "/run/thing"] {
        assert!(left.contains(path), "{path}: {left}");
    }
}

#[test]
fn files_that_no_undo_covers_are_named() {
    let world = World::new("outside");
    let mut keeper = world.keeper();
    let held = clone(
        &world,
        &mut keeper,
        "echo 1 >etc/hosts; echo 1 >root/.profile",
    );
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!(world.read("root/.profile"), "1\n");
    assert_eq!(done.outside, ["~/root/.profile"]);
}

/// In a clone nothing runs, so nothing was started.
#[test]
fn systemd_hears_of_new_units_and_the_answer_names_those_to_start() {
    let world = World::new("units");
    let mut keeper = world.keeper();
    let line = "mkdir -p etc/systemd/system/multi-user.target.wants usr/lib/systemd/system
                echo x >usr/lib/systemd/system/web.service
                cd etc/systemd/system/multi-user.target.wants
                ln -s /usr/lib/systemd/system/web.service /usr/lib/systemd/system/runs.service .";
    world.unit("runs.service", "active");
    let held = clone(&world, &mut keeper, line);
    world.log();
    let done = promote(&mut keeper, &held).unwrap();
    assert_eq!(done.start, ["web.service"]);
    let log = world.log();
    assert!(
        log.iter().any(|line| line.starts_with("daemon-reload")),
        "{log:?}"
    );
    let held = clone(&world, &mut keeper, "echo 1 >etc/hosts");
    promote(&mut keeper, &held).unwrap();
    assert!(world.log().is_empty(), "systemd has nothing to read");
}

// 4. The machine stops, or something else goes wrong.

/// At every point where it can.
#[test]
fn after_a_crash_all_of_the_clone_is_real_or_nothing() {
    let after = promoted_listing(GOOD);
    let (mut crashes, mut finished) = (0, 0);
    for n in 1.. {
        let world = World::new("crash");
        let before = world.listing();
        let mut keeper = world.keeper();
        let held = clone(&world, &mut keeper, GOOD);
        world.trouble(n, Trouble::Crash);
        let crashed = catch_unwind(AssertUnwindSafe(|| promote(&mut keeper, &held))).is_err();
        drop(keeper);
        if !crashed {
            break;
        }
        crashes += 1;
        world.reboot();
        let mut keeper = world.keeper();
        let open = keeper.store().unfinished().unwrap();
        assert_eq!(open.len(), 1, "crash {n}");
        assert_eq!(
            (open[0].operation.as_str(), open[0].state.name()),
            ("clone.promote", "PROMOTING")
        );
        // The clone and both snapshots are needed.
        assert!(held.dir.join("applying").exists());
        for id in [&held.base, &open[0].snapshot_id] {
            assert!(keeper.store().remove(id).is_err());
        }
        // And once more, while it is being finished.
        world.trouble(2, Trouble::Crash);
        let _ = catch_unwind(AssertUnwindSafe(|| keeper.recover()));
        drop(keeper);
        world.reboot();
        let mut keeper = world.keeper();
        assert!(keeper.recover().unwrap().is_empty());
        let now = world.listing();
        assert!(
            now == before || timeless(&now) == after,
            "crash {n}: {now:#?}"
        );
        finished += usize::from(now != before);
        assert!(keeper.store().unfinished().unwrap().is_empty(), "crash {n}");
        assert!(held.dir.join("applied").exists());
        // It can still be undone.
        let safety = open[0].snapshot_id.clone();
        keeper.undo(&safety, None, Conflicts::Refuse).unwrap();
        assert_eq!(world.listing(), before, "crash {n}");
    }
    assert!(crashes > 8 && finished == crashes, "{crashes} {finished}");
}

#[test]
fn what_was_only_prepared_is_forgotten() {
    let world = World::new("prepared");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, GOOD);
    let before = world.listing();
    // As a power loss before the first rename leaves it.
    let safety = world.snapshot(&mut keeper);
    let detail = held.to_json();
    keeper
        .store()
        .begin("clone.promote", &safety, &detail)
        .unwrap();
    note(&held.dir, Real::Partly).unwrap();
    fs::create_dir(world.at(&format!(".okham-undo-{safety}"))).unwrap();
    refused(&promote(&mut keeper, &held), "not finished");
    let undo = keeper.undo(&held.base, None, Conflicts::Refuse);
    assert!(matches!(undo, Err(UndoError::Busy(_))), "{undo:?}");
    drop(keeper);
    let mut keeper = world.keeper();
    assert!(keeper.recover().unwrap().is_empty());
    assert_eq!(world.listing(), before);
    assert!(!held.dir.join("applying").exists());
    assert_eq!(world.copies(), 2, "only the base and the clone");
    // So it can still be done.
    promote(&mut keeper, &held).unwrap();
}

#[test]
fn a_file_that_the_kernel_holds_stops_all_of_it() {
    let world = World::new("busy");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, GOOD);
    let before = world.listing();
    world.trouble(4, Trouble::Busy);
    refused(&promote(&mut keeper, &held), "the kernel holds it");
    assert_eq!(world.listing(), before);
    assert!(keeper.store().unfinished().unwrap().is_empty());
    assert!(!held.dir.join("applying").exists());
    // Without a mark in the clone it could be gone when it is needed after a crash.
    fs::remove_dir(&held.dir).unwrap();
    refused(&promote(&mut keeper, &held), "the clone");
    assert_eq!(world.listing(), before);
    fs::create_dir(&held.dir).unwrap();
    promote(&mut keeper, &held).unwrap();
}

/// Without its entry nobody would know that half of it is there.
#[test]
fn what_cannot_be_finished_now_is_finished_at_the_next_start() {
    let after = promoted_listing(GOOD);
    let world = World::new("again");
    let mut keeper = world.keeper();
    let held = clone(&world, &mut keeper, GOOD);
    world.trouble(4, Trouble::Crash);
    assert!(catch_unwind(AssertUnwindSafe(|| promote(&mut keeper, &held))).is_err());
    drop(keeper);
    let mut keeper = world.keeper();
    world.reboot();
    world.trouble(2, Trouble::Busy);
    let done = keeper.recover().unwrap();
    assert!(matches!(done[..], [Err(UndoError::Busy(_))]), "{done:?}");
    assert_eq!(keeper.store().unfinished().unwrap().len(), 1);
    assert!(keeper.recover().unwrap().is_empty());
    assert_eq!(timeless(&world.listing()), after);
}

// 5. The race.

/// The same as a [`Place`], but not in `/tmp`, which nothing is ever promoted to.
struct Track {
    place: Place,
    keeper: Keeper,
    /// The next time that everything is written to the disk fails.
    full: Arc<AtomicBool>,
}

struct Faulty(Arc<AtomicBool>);

impl Runner for Faulty {
    fn run(&self, program: &str, args: &[OsString]) -> io::Result<Output> {
        System.run(program, args)
    }

    fn sync(&self, dir: BorrowedFd<'_>) -> io::Result<()> {
        match self.0.swap(false, Ordering::Relaxed) {
            true => Err(io::Error::from_raw_os_error(28)),
            false => System.sync(dir),
        }
    }
}

impl Track {
    fn new(name: &str) -> Self {
        let place = Place::below(Path::new(env!("CARGO_TARGET_TMPDIR")), name);
        let scopes = Scopes::new(vec![place.driver.tree()]).unwrap();
        let store = Store::open(&place.dir.0.join("meta.db")).unwrap();
        let driver = Arc::clone(&place.driver) as Arc<dyn StorageDriver>;
        let full = Arc::new(AtomicBool::new(false));
        let runner = Arc::new(Faulty(Arc::clone(&full)));
        let keeper = Keeper::new(driver, runner, scopes, store);
        Self {
            place,
            keeper,
            full,
        }
    }

    fn step(&self, line: &str, check: Option<&str>) -> Step {
        let mut step = step(&self.place, line, "[]");
        step.budget.time_s = 100;
        step.checks
            .extend(check.map(|line| Check::Shell(line.to_string())));
        step
    }

    fn approach(&self, name: &str, line: &str, check: Option<&str>) -> Approach {
        Approach {
            name: name.to_string(),
            steps: vec![self.step(line, check)],
        }
    }

    fn race(&mut self, approaches: &[Approach], cancelled: &(dyn Fn() -> bool + Sync)) -> Raced {
        let race = Race {
            clones: &self.place.clones,
            program: &program(),
            user: User { uid: 0, gid: 0 },
            cancelled,
        };
        race.run(&mut self.keeper, OWNER, WANTED, approaches)
            .unwrap()
    }

    fn snapshots(&mut self) -> Vec<SnapshotId> {
        let all = self.keeper.store().list(&Filter::default()).unwrap();
        all.into_iter()
            .map(|snapshot| snapshot.snapshot_id)
            .collect()
    }
}

fn ends(raced: &Raced) -> Vec<&Ended> {
    raced.tried.iter().map(|tried| &tried.ended).collect()
}

#[test]
fn of_three_approaches_the_one_that_passes_becomes_real_and_nothing_is_left_of_the_others() {
    let mut track = Track::new("rlb12-race");
    // Nobody goes on before all three have begun.
    let wait = "until [ -e other/go ]; do sleep 0.05; done;";
    let approaches = [
        track.approach("bad", &format!("{wait} echo bad >tree/keep; exit 1"), None),
        track.approach(
            "good",
            &format!("{wait} sleep 1; echo good >tree/keep"),
            Some("grep good tree/keep"),
        ),
        track.approach(
            "slow",
            &format!("{wait} echo slow >tree/keep; sleep 60"),
            None,
        ),
    ];
    let (slices, dir) = (Arc::clone(&track.place.runner.slices), track.place.top());
    let go = std::thread::spawn(move || {
        let since = Instant::now();
        while slices.lock().unwrap().len() < 3 {
            assert!(
                since.elapsed() < Duration::from_secs(20),
                "they do not run together"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::write(dir.join("other/go"), "").unwrap();
    });
    let since = Instant::now();
    let raced = track.race(&approaches, &|| false);
    assert!(
        since.elapsed() < Duration::from_secs(30),
        "it waited for the slow one"
    );
    go.join().unwrap();
    assert_eq!(raced.winner, Some(1));
    assert_eq!(
        ends(&raced),
        [&Ended::Failed, &Ended::Passed, &Ended::Stopped]
    );
    let promoted = raced.promoted.as_ref().unwrap().as_ref().unwrap();
    assert_eq!(sh("cat tree/keep", &track.place.top()), "good\n");
    // The two snapshots of the promotion are all that is left.
    assert_eq!(raced.left, Vec::<String>::new());
    let ids = [&promoted.safety_id, &promoted.after_id].map(|id| id.clone().unwrap());
    let mut there = track.snapshots();
    there.sort();
    let mut expected = ids.to_vec();
    expected.sort();
    assert_eq!(there, expected);
    assert_eq!(track.place.left(), 2);
    assert!(track.place.runner.slices.lock().unwrap().is_empty());
    assert!(raced.freed > 0);
    track
        .keeper
        .undo(&ids[0], Some(&ids[1]), Conflicts::Refuse)
        .unwrap();
    assert_eq!(sh("cat tree/keep", &track.place.top()), "orig\n");
}

#[test]
fn if_none_passes_nothing_changes_and_every_reason_is_named() {
    let mut track = Track::new("rlb12-none");
    let before = track.place.state();
    let approaches = [
        track.approach("exit", "echo no >tree/keep; exit 7", None),
        track.approach("check", "echo no >tree/keep", Some("grep good tree/keep")),
    ];
    let raced = track.race(&approaches, &|| false);
    assert_eq!((raced.winner, raced.promoted.is_none()), (None, true));
    assert_eq!(ends(&raced), [&Ended::Failed, &Ended::Failed]);
    let answer = to_json_string(&raced.answer(50, &|_| Err("no place".to_string())));
    assert!(answer.contains("Exit code 7."), "{answer}");
    assert!(answer.contains("grep good tree/keep"), "{answer}");
    assert_eq!(track.place.state(), before);
    assert_eq!((track.place.left(), track.snapshots().len()), (0, 0));
}

/// A trial that was cancelled has no step that failed.
#[test]
fn a_race_that_is_cancelled_has_no_winner() {
    let mut track = Track::new("rlb12-cancel");
    let before = track.place.state();
    let approaches = [track.approach("a", "echo a >tree/keep", None)];
    let raced = track.race(&approaches, &|| true);
    assert_eq!((raced.winner, ends(&raced)), (None, vec![&Ended::Stopped]));
    // Also after the last step.
    let asked = AtomicUsize::new(0);
    let raced = track.race(&approaches, &|| asked.fetch_add(1, Ordering::Relaxed) > 0);
    assert_eq!(ends(&raced), vec![&Ended::Passed]);
    assert!(raced.promoted.is_none());
    assert_eq!(track.place.state(), before);
    assert_eq!(track.place.left(), 0);
}

#[test]
fn a_winner_that_does_not_fit_any_more_is_not_forced_in() {
    let mut track = Track::new("rlb12-stale");
    let keep = track.place.driver.tree().join("keep");
    let approaches = [track.approach("a", "echo a >tree/keep", None)];
    // Asked for the first time after the clone was made.
    let theirs = || {
        fs::write(&keep, "theirs").unwrap();
        false
    };
    let raced = track.race(&approaches, &theirs);
    let error = raced.promoted.as_ref().unwrap().as_ref().unwrap_err();
    assert!(matches!(error, UndoError::Changed(_)), "{error:?}");
    assert_eq!(sh("cat tree/keep", &track.place.top()), "theirs");
    assert_eq!((track.place.left(), track.snapshots().len()), (0, 0));
}

/// Only the clone has the files that are needed to finish it.
#[test]
fn a_winner_that_is_only_half_real_is_kept_for_the_next_start() {
    let mut track = Track::new("rlb12-half");
    let approaches = [track.approach("a", "echo a >tree/keep", None)];
    track.full.store(true, Ordering::Relaxed);
    let raced = track.race(&approaches, &|| false);
    let error = raced.promoted.as_ref().unwrap().as_ref().unwrap_err();
    assert!(error.to_string().contains("next start"), "{error}");
    assert_eq!(raced.left.len(), 2, "{:?}", raced.left);
    assert!(raced.left[0].starts_with("clone-"));
    assert!(track.keeper.recover().unwrap().is_empty());
    assert!(track.keeper.store().unfinished().unwrap().is_empty());
    // Nobody removes the snapshot of a race any more after a crash. So it has to expire.
    let all = track.keeper.store().list(&Filter::default()).unwrap();
    assert!(all.iter().all(|one| one.expires_at.is_some()), "{all:?}");
    assert_eq!(sh("cat tree/keep", &track.place.top()), "a\n");
}

#[test]
fn the_steps_of_an_approach_run_in_their_order_and_say_what_was_not_tried() {
    let mut track = Track::new("rlb12-steps");
    let mut approach = track.approach("a", "echo 1 >tree/n", None);
    approach
        .steps
        .push(track.step("echo 2 >>tree/n; systemctl restart web", None));
    approach.steps[1]
        .checks
        .push(Check::Shell("curl localhost".to_string()));
    let raced = track.race(&[approach], &|| false);
    assert_eq!(sh("cat tree/n", &track.place.top()), "1\n2\n");
    let answer = raced.answer(50, &|_| Err("no place".to_string()));
    Registry::load(None)
        .unwrap()
        .get("rollback.race.v1")
        .unwrap()
        .check(&answer)
        .unwrap();
    let tried = answer.get("tried");
    let text = tried.map(to_json_string).unwrap();
    // A check that did not run did not pass.
    assert!(
        text.contains("checks_not_tried") && text.contains("curl localhost"),
        "{text}"
    );
    assert!(text.contains("restart web"), "{text}");
    let winner = answer.get("winner").and_then(Json::as_str);
    assert_eq!(winner, Some("a"));
}

#[test]
fn too_many_approaches_or_none_are_refused_before_anything_happens() {
    let mut track = Track::new("rlb12-count");
    let one = |n: usize| track.approach(&n.to_string(), "true", None);
    let many: Vec<_> = (0..17).map(one).collect();
    let empty = Approach {
        name: "empty".to_string(),
        steps: Vec::new(),
    };
    // One that cannot have a clone is refused as well.
    let full = [track.approach("full", "true", None)];
    *track.place.driver.broken.lock().unwrap() = true;
    for approaches in [&many[..], &[], &[empty], &full] {
        let race = Race {
            clones: &track.place.clones,
            program: &program(),
            user: User { uid: 0, gid: 0 },
            cancelled: &|| false,
        };
        assert!(race
            .run(&mut track.keeper, OWNER, WANTED, approaches)
            .is_err());
    }
    assert_eq!((track.place.left(), track.snapshots().len()), (0, 0));
}

/// Whoever asked for it before the crash can ask what became of it.
#[test]
fn a_clone_that_became_real_is_known_after_a_restart() {
    let mut track = Track::new("rlb12-restart");
    let made = track.place.clones.create(&request(None)).unwrap();
    let clone = made[0].clone_id.clone();
    track.place.sh(&clone, "echo 1 >tree/keep");
    let keeper = &mut track.keeper;
    let done = track
        .place
        .clones
        .hold(&clone, |held| keeper.promote(OWNER, WANTED, held));
    done.unwrap().unwrap();
    let again = track.place.again().unwrap();
    assert!(again.promoted(&clone).unwrap());
    again.destroy(&clone).unwrap();
    // One that got stuck in the middle is no success, and stays for the one who finishes it.
    let made = track.place.clones.create(&request(None)).unwrap();
    let clone = made[0].clone_id.clone();
    note(
        &track.place.top().join("clones").join(clone.as_str()),
        Real::Partly,
    )
    .unwrap();
    let again = track.place.again().unwrap();
    assert!(again.promoted(&clone).is_err());
    again.destroy(&clone).unwrap();
}
