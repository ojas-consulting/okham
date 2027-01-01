//! ST-PLN.4 — plans and steps in SQLite.
//!
//! Acceptance criteria (STORIES.md):
//! - A transition that is not allowed (`SUCCEEDED → RUNNING`) is a typed error.
//! - A store that is opened again has every plan in flight, with its steps.
//! - Steps that are `RUNNING`, `CHECKING` or `WAITING_GRANT` can be asked for.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{json, Dir};
use okham_core::ids::{PlanId, StepId, Ulid};
use okham_core::ipc::Json;
use okham_planbus::store::{Key, PlanState, StepState, Store, StoreError, KEPT};

fn key(owner: &str, id: &str) -> Key {
    Key {
        owner: owner.to_string(),
        plan_id: PlanId::parse(id).unwrap(),
    }
}

fn step(n: usize) -> StepId {
    StepId::from_slug(&format!("{n:02}")).unwrap()
}

fn create(store: &mut Store, key: &Key) -> Result<Ulid, StoreError> {
    let run = Ulid::generate();
    let warnings = ["careful".to_string()];
    store.create(
        key,
        &run,
        &json(r#"{"steps": []}"#),
        &[&step(1), &step(2)],
        &warnings,
    )?;
    Ok(run)
}

fn walk(store: &mut Store, key: &Key, states: &[PlanState]) {
    for state in states {
        store
            .set_plan(key, *state)
            .unwrap_or_else(|error| panic!("{state}: {error}"));
    }
}

#[test]
fn only_the_transitions_of_the_design_are_allowed() {
    use PlanState::*;
    let dir = Dir::new("st4-transitions");
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    let key = key("uid:0", "p-123");
    create(&mut store, &key).unwrap();
    walk(
        &mut store,
        &key,
        &[
            Validating, Running, Checking, StepDone, Running, Checking, StepDone,
        ],
    );
    walk(&mut store, &key, &[Succeeded]);
    let error = store.set_plan(&key, Running).unwrap_err();
    let expected = StoreError::InvalidTransition {
        from: "succeeded",
        to: "running",
    };
    assert_eq!(error, expected);
    assert_eq!(
        store.get(&key).unwrap().state,
        Succeeded,
        "nothing has changed"
    );
    for state in PlanState::ALL.iter().filter(|state| state.is_final()) {
        assert!(state.next().is_empty());
    }

    // A step that has ended never runs again.
    store
        .set_step(&key, &step(1), StepState::Running, None)
        .unwrap();
    store
        .set_step(&key, &step(1), StepState::Failed, None)
        .unwrap();
    let again = store.set_step(&key, &step(1), StepState::Running, None);
    assert!(matches!(again, Err(StoreError::InvalidTransition { .. })));
}

#[test]
fn a_restart_forgets_nothing() {
    use PlanState::*;
    let dir = Dir::new("st4-restart");
    let file = dir.0.join("state.db");
    let (one, two, done) = (
        key("uid:0", "p-1"),
        key("uid:0", "p-2"),
        key("uid:0", "p-done"),
    );
    let result = json(r#"{"output": "é\n", "exit_code": 0}"#);
    let run = {
        let mut store = Store::open(&file).unwrap();
        create(&mut store, &done).unwrap();
        walk(&mut store, &done, &[Cancelled]);
        let run = create(&mut store, &one).unwrap();
        walk(&mut store, &one, &[Validating, Running]);
        store
            .set_step(&one, &step(1), StepState::Running, None)
            .unwrap();
        store
            .set_step(&one, &step(1), StepState::Checking, None)
            .unwrap();
        store
            .set_step(&one, &step(1), StepState::Done, Some(&result))
            .unwrap();
        store
            .set_step(&one, &step(2), StepState::Running, None)
            .unwrap();
        create(&mut store, &two).unwrap();
        walk(&mut store, &two, &[Validating, Running, WaitingGrant]);
        store
            .set_step(&two, &step(1), StepState::Running, None)
            .unwrap();
        store
            .set_step(&two, &step(1), StepState::WaitingGrant, None)
            .unwrap();
        run
    };
    let store = Store::open(&file).unwrap();
    assert_eq!(store.in_flight().unwrap(), [one.clone(), two.clone()]);
    let row = store.get(&one).unwrap();
    assert_eq!((row.run, row.state), (run, Running));
    assert_eq!(row.warnings, ["careful"]);
    assert_eq!(
        (row.steps[0].state, &row.steps[0].result),
        (StepState::Done, &result)
    );
    assert_eq!(
        (row.steps[1].state, &row.steps[1].result),
        (StepState::Running, &Json::Null)
    );
    assert_eq!(row.steps[1].snapshot, None);

    let open = [
        StepState::Running,
        StepState::Checking,
        StepState::WaitingGrant,
    ];
    let found = store.steps_in(&open).unwrap();
    let expected = [
        (one.clone(), step(2), StepState::Running),
        (two, step(1), StepState::WaitingGrant),
    ];
    assert_eq!(found, expected);

    let history = store.history(&one).unwrap();
    let states: Vec<_> = history.iter().map(|(_, state, _)| state.as_str()).collect();
    assert_eq!(states[..3], ["submitted", "validating", "running"]);
    let times: Vec<_> = history.iter().map(|(_, _, ts)| ts).collect();
    assert!(times.windows(2).all(|pair| pair[0] <= pair[1]), "{times:?}");
}

#[test]
fn owners_do_not_see_each_other() {
    let dir = Dir::new("st4-owners");
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    let (mine, theirs) = (key("uid:1", "p-1"), key("uid:2", "p-1"));
    create(&mut store, &mine).unwrap();
    assert_eq!(create(&mut store, &mine), Err(StoreError::Exists));
    assert_eq!(store.get(&theirs), Err(StoreError::NotFound));
    assert_eq!(store.latest("uid:2").unwrap(), None);
    create(&mut store, &theirs).unwrap();
    store.set_plan(&theirs, PlanState::Cancelled).unwrap();
    assert_eq!(store.get(&mine).unwrap().state, PlanState::Submitted);
}

#[test]
fn old_plans_go_but_never_one_that_runs() {
    let dir = Dir::new("st4-old");
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    let (runs, other) = (key("uid:1", "p-runs"), key("uid:2", "p-other"));
    create(&mut store, &runs).unwrap();
    create(&mut store, &other).unwrap();
    store.set_plan(&other, PlanState::Cancelled).unwrap();
    for n in 0..KEPT + 5 {
        let key = key("uid:1", &format!("p-{n}"));
        create(&mut store, &key).unwrap();
        store.set_plan(&key, PlanState::Cancelled).unwrap();
    }
    assert!(store.get(&runs).is_ok() && store.get(&other).is_ok());
    assert_eq!(store.get(&key("uid:1", "p-0")), Err(StoreError::NotFound));
    let newest = format!("p-{}", KEPT + 4);
    assert_eq!(store.latest("uid:1").unwrap().unwrap().as_str(), newest);
}

/// Without it a plan that cleans up a full disk could not even be stored (ST-AUD.8).
#[test]
fn room_on_the_disk_is_kept_for_the_database() {
    use std::os::unix::fs::MetadataExt;
    let dir = Dir::new("st4-reserve");
    let path = dir.0.join("state.db");
    let mut store = Store::open(&path).unwrap();
    let behind = |name: &str| {
        let file = std::fs::metadata(dir.0.join(name)).unwrap();
        (file.blocks() * 512).saturating_sub(file.len())
    };
    if behind("state.db-wal") == 0 {
        eprintln!("not tested: this file system reserves nothing");
        return;
    }
    // SQLite writes this one from the beginning again after 4 MiB.
    assert!(behind("state.db-wal") >= 4 << 20);
    assert!(behind("state.db") >= 1 << 20);
    // It is no part of the files, so SQLite does not see it.
    create(&mut store, &key("uid:0", "p-1")).unwrap();
    drop(store);
    let store = Store::open(&path).unwrap();
    store.get(&key("uid:0", "p-1")).unwrap();
}

/// On a full btrfs the kernel kills a program that writes to a mapped file (ST-AUD.12).
#[test]
fn the_database_of_a_daemon_is_not_mapped_into_memory() {
    let dir = Dir::new("st4-alone");
    let mapped = || {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines()
            .any(|line| line.contains("st4-alone") && line.ends_with("-shm"))
    };
    let store = Store::open(&dir.0.join("state.db")).unwrap();
    assert!(mapped(), "this test would not see it");
    drop(store);
    let store = Store::open_alone(&dir.0.join("state.db")).unwrap();
    assert!(!mapped());
    drop(store);
    // What was written that way is there for others afterwards.
    Store::open(&dir.0.join("state.db")).unwrap();
}
