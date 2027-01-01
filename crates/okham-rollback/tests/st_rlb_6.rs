//! ST-RLB.6 — the list of snapshots, and the journal of what is being done with them.
//!
//! Acceptance criteria (STORIES.md):
//! - Nested pre-step snapshots preserve accurate `parent_id` links and check-outcome TTL
//!   updates.
//! - Re-opening `meta.db` after simulated crash exposes incomplete
//!   `PREPARING`/`PROMOTING`/`SWAPPING` entries.
//! - Supports pinning/unpinning and querying by `task_id` or `plan_id`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::{PlanId, SnapshotId, StepId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_core::schema::Timestamp;
use okham_rollback::driver::Backend;
use okham_rollback::policy::GcPolicy;
use okham_rollback::snapshot::{CheckOutcome, Kind, Snapshot};
use okham_rollback::store::{Filter, State, Store, StoreError, COMMITTED_KEPT};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const OWNER: &str = "uid:1000";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rlb6-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn open(&self) -> Store {
        Store::open(&self.0.join("meta.db")).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn plan(name: &str) -> PlanId {
    PlanId::parse(name).unwrap()
}

fn snapshot(plan_id: Option<&str>, step: &str) -> Snapshot {
    let snapshot_id = SnapshotId::generate();
    Snapshot {
        backend_ref: format!("@okham/snaps/{snapshot_id}"),
        snapshot_id,
        parent_id: None,
        backend: Backend::Btrfs,
        degraded: false,
        task_id: None,
        plan_id: plan_id.map(plan),
        step_id: Some(StepId::parse(step).unwrap()),
        kind: Kind::PreStep,
        scopes: vec![PathBuf::from("/etc")],
        nix_generation: None,
        dpkg_digest_sha256: None,
        check_outcome: CheckOutcome::Pending,
        pinned: false,
        exclusive_bytes: None,
        shared_bytes: None,
        created_at: Timestamp::now().to_rfc3339(),
        expires_at: None,
        label: None,
    }
}

fn add(store: &mut Store, plan_id: &str, step: &str) -> Snapshot {
    store.add(OWNER, snapshot(Some(plan_id), step)).unwrap()
}

fn ids(list: &[Snapshot]) -> Vec<&SnapshotId> {
    list.iter().map(|snapshot| &snapshot.snapshot_id).collect()
}

#[test]
fn each_snapshot_of_a_plan_names_the_one_before_it() {
    let dir = Dir::new("parents");
    let mut store = dir.open();
    let first = add(&mut store, "p-1", "s-01");
    let other = add(&mut store, "p-2", "s-01");
    let second = add(&mut store, "p-1", "s-02");
    // Another user can have a plan of the same name.
    let theirs = store.add("uid:1001", snapshot(Some("p-1"), "s-01"));
    let third = add(&mut store, "p-1", "s-03");
    assert_eq!((first.parent_id, other.parent_id), (None, None));
    assert_eq!(theirs.unwrap().parent_id, None);
    assert_eq!(second.parent_id, Some(first.snapshot_id));
    assert_eq!(third.parent_id, Some(second.snapshot_id.clone()));
    // One that no plan made stands alone.
    let mut manual = snapshot(None, "s-01");
    manual.kind = Kind::Manual;
    assert_eq!(store.add(OWNER, manual).unwrap().parent_id, None);
    drop(store);
    let again = dir.open().get(&third.snapshot_id).unwrap();
    assert_eq!(again, third);
}

#[test]
fn a_parent_that_does_not_exist_is_refused_and_so_is_a_second_snapshot_of_the_same_name() {
    let dir = Dir::new("wrong");
    let mut store = dir.open();
    let mut orphan = snapshot(Some("p-1"), "s-01");
    orphan.parent_id = Some(SnapshotId::generate());
    assert_eq!(store.add(OWNER, orphan.clone()), Err(StoreError::NotFound));
    orphan.parent_id = None;
    store.add(OWNER, orphan.clone()).unwrap();
    assert_eq!(store.add(OWNER, orphan), Err(StoreError::Exists));
    let mut nested = snapshot(Some("p-1"), "s-02");
    let first = store.list(&Filter::default()).unwrap().remove(0);
    nested.parent_id = Some(first.snapshot_id.clone());
    assert_eq!(
        store.add(OWNER, nested).unwrap().parent_id,
        Some(first.snapshot_id)
    );
}

#[test]
fn when_a_snapshot_goes_the_next_one_names_the_one_before_it() {
    let dir = Dir::new("gone");
    let mut store = dir.open();
    let all = ["s-01", "s-02", "s-03"].map(|step| add(&mut store, "p-1", step));
    store.remove(&all[1].snapshot_id).unwrap();
    let last = store.get(&all[2].snapshot_id).unwrap();
    assert_eq!(last.parent_id, Some(all[0].snapshot_id.clone()));
    store.remove(&all[0].snapshot_id).unwrap();
    let last = store.get(&all[2].snapshot_id).unwrap();
    assert_eq!(last.parent_id, None);
    let gone = &all[0].snapshot_id;
    assert_eq!(store.get(gone), Err(StoreError::NotFound));
    assert_eq!(store.remove(gone), Err(StoreError::NotFound));
}

#[test]
fn how_long_a_snapshot_stays_depends_on_what_became_of_the_step() {
    let dir = Dir::new("ttl");
    let mut store = dir.open();
    let policy = GcPolicy::default();
    // 2026-12-26T00:00:00Z
    let now = Timestamp::from_parts(1_798_243_200_000_000_000, 0);
    for (outcome, expires) in [
        (CheckOutcome::Passed, "2027-01-02T00:00:00.000000000Z"),
        (CheckOutcome::Promoted, "2027-01-02T00:00:00.000000000Z"),
        (CheckOutcome::Failed, "2026-12-27T00:00:00.000000000Z"),
        (CheckOutcome::Discarded, "2026-12-26T01:00:00.000000000Z"),
    ] {
        let id = add(&mut store, "p-1", "s-01").snapshot_id;
        let marked = store.mark(&id, outcome, &policy, now).unwrap();
        assert_eq!(marked.expires_at.as_deref(), Some(expires), "{outcome:?}");
        assert_eq!(marked.check_outcome, outcome);
        assert_eq!(store.get(&id).unwrap(), marked);
        let pending = store.mark(&id, CheckOutcome::Pending, &policy, now);
        assert!(matches!(pending, Err(StoreError::Refused(_))));
    }
    // A later check can still find that it failed.
    let id = add(&mut store, "p-1", "s-01").snapshot_id;
    assert_eq!(store.get(&id).unwrap().expires_at, None);
    store.mark(&id, CheckOutcome::Passed, &policy, now).unwrap();
    let failed = store.mark(&id, CheckOutcome::Failed, &policy, now).unwrap();
    assert!(failed.expires_at.unwrap().starts_with("2026-12-27"));
}

#[test]
fn a_time_to_live_that_never_ends_is_no_time_in_the_past() {
    let dir = Dir::new("forever");
    let mut store = dir.open();
    let id = add(&mut store, "p-1", "s-01").snapshot_id;
    let policy = GcPolicy {
        // In nanoseconds this is just too much for 64 bits.
        passed_ttl_s: 18_446_744_074,
        ..GcPolicy::default()
    };
    let now = Timestamp::now();
    let marked = store.mark(&id, CheckOutcome::Passed, &policy, now).unwrap();
    assert!(marked.expires_at.unwrap().as_str() > "2500");
}

#[test]
fn a_pinned_snapshot_cannot_be_removed() {
    let dir = Dir::new("pin");
    let mut store = dir.open();
    let id = add(&mut store, "p-1", "s-01").snapshot_id;
    assert!(store.pin(&id, true).unwrap().pinned);
    drop(store);
    let mut store = dir.open();
    assert!(matches!(store.remove(&id), Err(StoreError::Refused(_))));
    assert!(!store.pin(&id, false).unwrap().pinned);
    store.remove(&id).unwrap();
    assert_eq!(store.pin(&id, true), Err(StoreError::NotFound));
}

#[test]
fn snapshots_are_found_by_owner_task_and_plan() {
    let dir = Dir::new("find");
    let mut store = dir.open();
    let task = TaskId::generate();
    let one = add(&mut store, "p-1", "s-01");
    let mut two = snapshot(Some("p-2"), "s-01");
    two.task_id = Some(task.clone());
    let two = store.add(OWNER, two).unwrap();
    let theirs = store.add("uid:1001", snapshot(Some("p-1"), "s-01"));
    let theirs = theirs.unwrap();
    let find = |filter: &Filter| store.list(filter).unwrap();
    let all = find(&Filter::default());
    assert_eq!(
        ids(&all),
        [&one, &two, &theirs].map(|snapshot| &snapshot.snapshot_id),
        "the oldest first"
    );
    let owner = Filter {
        owner: Some(OWNER.to_string()),
        ..Filter::default()
    };
    assert_eq!(find(&owner), [one.clone(), two.clone()]);
    let of_plan = Filter {
        plan_id: Some(plan("p-1")),
        ..Filter::default()
    };
    assert_eq!(find(&of_plan), [one.clone(), theirs]);
    let both = Filter {
        plan_id: Some(plan("p-1")),
        ..owner
    };
    assert_eq!(find(&both), [one]);
    let of_task = Filter {
        task_id: Some(task),
        ..Filter::default()
    };
    assert_eq!(find(&of_task), [two]);
}

#[test]
fn the_size_can_be_written_down_later() {
    let dir = Dir::new("size");
    let mut store = dir.open();
    let id = add(&mut store, "p-1", "s-01").snapshot_id;
    store.set_bytes(&id, Some(18_432_000), None).unwrap();
    let snapshot = store.get(&id).unwrap();
    assert_eq!(snapshot.exclusive_bytes, Some(18_432_000));
    assert_eq!(snapshot.shared_bytes, None);
}

#[test]
fn what_was_not_finished_is_still_there_after_a_crash() {
    let dir = Dir::new("journal");
    let mut store = dir.open();
    let detail = json_object([("clone", "clone-1".into())]);
    let id = add(&mut store, "p-1", "s-01").snapshot_id;
    let mut begin = |state: Option<State>| {
        let entry = store.begin("clone.promote", &id, &detail).unwrap();
        if let Some(state) = state {
            store.advance(entry, state).unwrap();
        }
        entry
    };
    let preparing = begin(None);
    let promoting = begin(Some(State::Promoting));
    let swapping = begin(Some(State::Swapping));
    let committed = begin(Some(State::Committed));
    let given_up = begin(None);
    store.abandon(given_up).unwrap();
    drop(store); // nothing was closed in an orderly way
    let mut store = dir.open();
    let open = store.unfinished().unwrap();
    let states: Vec<_> = open.iter().map(|entry| (entry.seq, entry.state)).collect();
    assert_eq!(
        states,
        [
            (preparing, State::Preparing),
            (promoting, State::Promoting),
            (swapping, State::Swapping)
        ]
    );
    assert_eq!(open[0].operation, "clone.promote");
    assert_eq!(open[0].snapshot_id, id);
    assert_eq!(open[0].detail, detail);
    // What is finished stays finished, and nothing goes back.
    for (entry, state) in [
        (committed, State::Swapping),
        (committed, State::Committed),
        (swapping, State::Promoting),
        (swapping, State::Preparing),
    ] {
        let error = store.advance(entry, state).unwrap_err();
        assert!(matches!(error, StoreError::Refused(_)), "{error}");
    }
    assert!(matches!(
        store.abandon(committed),
        Err(StoreError::Refused(_))
    ));
    assert_eq!(
        store.advance(999, State::Committed),
        Err(StoreError::NotFound)
    );
}

/// Whoever clears up after a crash still needs it.
#[test]
fn a_snapshot_in_an_unfinished_entry_cannot_be_removed() {
    let dir = Dir::new("needed");
    let mut store = dir.open();
    let id = add(&mut store, "p-1", "s-01").snapshot_id;
    let entry = store.begin("snapshot.restore", &id, &Json::Null).unwrap();
    assert!(matches!(store.remove(&id), Err(StoreError::Refused(_))));
    store.advance(entry, State::Committed).unwrap();
    store.remove(&id).unwrap();
}

#[test]
fn the_journal_does_not_grow_forever() {
    let dir = Dir::new("short");
    let mut store = dir.open();
    let id = SnapshotId::generate();
    let open = store.begin("snapshot.create", &id, &Json::Null).unwrap();
    for _ in 0..COMMITTED_KEPT + 20 {
        let entry = store.begin("snapshot.create", &id, &Json::Null).unwrap();
        store.advance(entry, State::Committed).unwrap();
    }
    let entries = store.journal().unwrap();
    assert_eq!(entries.len(), COMMITTED_KEPT + 1);
    assert_eq!(entries[0].seq, open, "what is open stays");
}

#[test]
fn a_file_that_is_no_database_is_not_overwritten() {
    let dir = Dir::new("broken");
    let path = dir.0.join("meta.db");
    let text = "this is somebody else's file, and longer than a page header\n".repeat(20);
    std::fs::write(&path, &text).unwrap();
    assert!(matches!(Store::open(&path), Err(StoreError::Broken(_))));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
}

/// Paths of a user are nobody else's business.
#[test]
fn only_the_owner_can_read_the_database() {
    let dir = Dir::new("mode");
    let mut store = dir.open();
    add(&mut store, "p-1", "s-01");
    for name in ["meta.db", "meta.db-wal", "meta.db-shm"] {
        let mode = std::fs::metadata(dir.0.join(name)).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, 0o600, "{name}");
    }
}

/// Run by the next test, in a process that is killed. Without `RLB6_DB` it does nothing.
#[test]
#[ignore = "only a helper"]
fn writes_until_it_is_killed() {
    let Ok(path) = std::env::var("RLB6_DB") else {
        return;
    };
    let mut store = Store::open(&PathBuf::from(path)).unwrap();
    loop {
        let next = snapshot(Some("p-1"), "s-01");
        let entry = store
            .begin("snapshot.create", &next.snapshot_id, &Json::Null)
            .unwrap();
        println!("\nbegin {}", next.snapshot_id);
        let id = store.add(OWNER, next).unwrap().snapshot_id;
        println!("\nadded {id}");
        store.advance(entry, State::Committed).unwrap();
        println!("\ncommitted {id}");
    }
}

#[test]
fn what_was_written_before_a_kill_is_there_and_makes_sense() {
    for round in 0..5 {
        let dir = Dir::new(&format!("kill{round}"));
        let mut writer = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "--nocapture",
                "writes_until_it_is_killed",
            ])
            .env("RLB6_DB", dir.0.join("meta.db"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(writer.stdout.take().unwrap()).lines();
        let mut seen: Vec<String> = Vec::new();
        while seen.len() < 40 + round {
            let line = lines.next().unwrap().unwrap();
            if ["begin ", "added ", "committed "]
                .iter()
                .any(|word| line.starts_with(word))
            {
                seen.push(line);
            }
        }
        writer.kill().unwrap();
        writer.wait().unwrap();
        seen.extend(lines.map_while(Result::ok));
        let store = dir.open();
        let all = store.list(&Filter::default()).unwrap();
        let open = store.unfinished().unwrap();
        for line in &seen {
            let Some((word, id)) = line.split_once(' ') else {
                continue;
            };
            let known = all.iter().any(|one| one.snapshot_id.as_str() == id);
            let unfinished = open.iter().any(|one| one.snapshot_id.as_str() == id);
            match word {
                "begin" => assert!(known || unfinished, "{line}"),
                "added" => assert!(known, "{line}"),
                "committed" => assert!(known && !unfinished, "{line}"),
                _ => {}
            }
        }
        assert!(open.len() <= 1, "{open:?}");
        for pair in all.windows(2) {
            assert_eq!(pair[1].parent_id.as_ref(), Some(&pair[0].snapshot_id));
        }
    }
}
