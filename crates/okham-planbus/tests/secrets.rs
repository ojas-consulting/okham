//! A password in a plan is used, and then it is gone.
//!
//! - The commands and checks run with the real value, also after a restart and after `confirm`.
//! - No answer shows it, whether the plan still runs or not.
//! - When a plan has ended it is in none of the files of `planbusd`. What a command printed is
//!   never written with it.
//! - A database from before is cleaned when it is opened.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{json, text, until, Crash, Daemon, Dir, Plain};
use okham_core::ids::{PlanId, StepId, Ulid};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_planbus::plan::Plan;
use okham_planbus::store::{Key, PlanState, StepState, Store};
use okham_planbus::{hide, outside};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const SECRET: &str = "EXAMPLE-not-real";

fn named(id: &str) -> Json {
    json_object([("plan_id", id.into()), ("wait_s", 20.into())])
}

/// Which files of the database still have it.
fn left(dir: &Dir) -> Vec<String> {
    let has = |name: &str| {
        let bytes = std::fs::read(dir.0.join(name)).unwrap_or_default();
        let mut windows = bytes.windows(SECRET.len());
        windows.any(|window| window == SECRET.as_bytes())
    };
    let files = ["state.db", "state.db-wal", "state.db-shm"];
    let files = files.into_iter().filter(|name| has(name));
    files.map(str::to_string).collect()
}

fn hidden(answer: &Json) {
    let answer = to_json_string(answer);
    assert!(!answer.contains(SECRET), "{answer}");
}

fn read(dir: &Dir, name: &str) -> String {
    std::fs::read_to_string(dir.0.join(name)).unwrap_or_default()
}

fn key(id: &str) -> Key {
    Key {
        owner: "uid:0".to_string(),
        plan_id: PlanId::parse(id).unwrap(),
    }
}

#[test]
fn a_plan_runs_with_the_real_one_and_no_answer_and_no_file_has_it() {
    let daemon = Daemon::new("secrets-run");
    let at = daemon.dir.0.display().to_string();
    let plan = r#"{"plan_id": "p-1", "steps": [
        {"cmd": "echo --password=EXAMPLE-not-real | tee @/one", "checks": ["grep -e --password=EXAMPLE-not-real @/one"]},
        {"argv": ["sh", "-c", "echo $2 >@/two", "x", "--token", "two EXAMPLE-not-real"]},
        {"cmd": "echo password=EXAMPLE-not-real >&2; false"}]}"#;
    let report = daemon.submit(&plan.replace('@', &at));
    hidden(&report);
    assert_eq!(text(&report, "state"), "failed", "{report:?}");
    assert_eq!(read(&daemon.dir, "one"), "--password=EXAMPLE-not-real\n");
    assert_eq!(read(&daemon.dir, "two"), "two EXAMPLE-not-real\n");
    for step in ["s-01", "s-02", "s-03"] {
        let mut wanted = named("p-1");
        if let Json::Object(fields) = &mut wanted {
            fields.push(("step_id".to_string(), step.into()));
        }
        let shown = daemon.call("plan.get", wanted);
        hidden(&shown);
        assert!(to_json_string(&shown).contains("***"), "{shown:?}");
    }
    hidden(&daemon.call("plan.get", named("p-1")));
    assert_eq!(left(&daemon.dir), [] as [String; 0]);
}

#[test]
fn it_is_hidden_while_the_plan_still_runs() {
    let daemon = Daemon::new("secrets-running");
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "true --token=EXAMPLE-not-real; until test -e @/go; do sleep 0.05; done"}]}"#;
    let plan = json(&plan.replace('@', &daemon.dir.0.display().to_string()));
    daemon.call("plan.submit", json_object([("plan", plan)]));
    let step = json_object([("plan_id", "p-1".into()), ("step_id", "s-01".into())]);
    until(|| {
        daemon
            .call("plan.get", step.clone())
            .get("command")
            .is_some()
    });
    let shown = daemon.call("plan.get", step);
    hidden(&shown);
    assert!(text(&shown, "command").contains("--token=***"), "{shown:?}");
    std::fs::write(daemon.dir.0.join("go"), "").unwrap();
    let report = daemon.call("plan.get", named("p-1"));
    assert_eq!(text(&report, "state"), "succeeded");
    assert_eq!(left(&daemon.dir), [] as [String; 0]);
}

#[test]
fn after_a_restart_the_checks_still_have_it() {
    let dir = Dir::new("secrets-restart");
    let at = dir.0.display().to_string();
    let plain = Plain::new(&dir.0);
    let over = Arc::new(AtomicBool::new(false));
    let runner = Crash {
        inner: Box::new(plain.clone()),
        what: "-c01",
        after: false,
        over: Arc::clone(&over),
    };
    let first = Daemon::with(dir, plain, Box::new(runner));
    let plan = r#"{"plan_id": "p-1", "steps": [
        {"cmd": "echo --password=EXAMPLE-not-real >@/one", "checks": ["grep -e --password=EXAMPLE-not-real @/one"]}]}"#;
    let plan = json(&plan.replace('@', &at));
    first.call("plan.submit", json_object([("plan", plan)]));
    until(|| over.load(Ordering::SeqCst));
    let Daemon { dir, .. } = first;
    let plain = Plain::new(&dir.0);
    let second = Daemon::with(dir, plain.clone(), Box::new(plain));
    assert_eq!(second.engine.reconcile().unwrap(), 1);
    let report = second.call("plan.get", named("p-1"));
    assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
    hidden(&report);
    assert_eq!(left(&second.dir), [] as [String; 0]);
}

#[test]
fn the_logs_see_a_list_of_words_as_words() {
    let plan =
        common::plan(r#"{"steps": [{"argv": ["app", "--token", "two EXAMPLE-not-real", "x"]}]}"#);
    assert_eq!(plan.steps[0].run.shown(), "app --token *** x");
}

/// A plan with a secret, as far as `states` says.
fn stored(store: &mut Store, id: &str, states: &[PlanState]) -> Key {
    let key = key(id);
    let step = StepId::from_slug("01").unwrap();
    let plan = json(r#"{"steps": [{"cmd": "app --token=EXAMPLE-not-real"}]}"#);
    let run = Ulid::generate();
    store.create(&key, &run, &plan, &[&step], &[]).unwrap();
    for state in states {
        store.set_plan(&key, *state).unwrap();
    }
    key
}

#[test]
fn a_plan_that_waits_keeps_it_until_somebody_has_decided() {
    use PlanState::{AwaitingConfirm, Cancelled, DryRunning, Validating};
    let dir = Dir::new("secrets-waits");
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    let key = stored(
        &mut store,
        "p-1",
        &[Validating, DryRunning, AwaitingConfirm],
    );
    let plan = to_json_string(&store.get(&key).unwrap().plan);
    assert!(plan.contains(SECRET), "`plan confirm` could not run it");
    store.set_plan(&key, Cancelled).unwrap();
    let plan = to_json_string(&store.get(&key).unwrap().plan);
    assert!(plan.contains("app --token=***"), "{plan}");
    assert_eq!(left(&dir), [] as [String; 0]);
}

#[test]
fn a_database_from_before_is_cleaned_once() {
    use PlanState::{Failed, Running, Validating};
    let dir = Dir::new("secrets-before");
    let file = dir.0.join("state.db");
    let (over, runs) = {
        let mut store = Store::open(&file).unwrap();
        let over = stored(&mut store, "p-1", &[Validating, Running]);
        let step = StepId::from_slug("01").unwrap();
        store
            .set_step(&over, &step, StepState::Running, None)
            .unwrap();
        store.set_plan(&over, Failed).unwrap();
        (over, stored(&mut store, "p-2", &[Validating, Running]))
    };
    // As the version before wrote it.
    let before = rusqlite::Connection::open(&file).unwrap();
    before
        .execute_batch(
            r#"UPDATE plans SET plan = '{"steps":[{"cmd":"app --token=EXAMPLE-not-real"}]}' WHERE plan_id = 'p-1';
               UPDATE steps SET result = '{"output":"password=EXAMPLE-not-real\n"}' WHERE plan = 1;
               UPDATE events SET type = 'step.started', summary = '["app","--token","EXAMPLE-not-real"]' WHERE seq = 1;
               UPDATE events SET type = 'step.started', summary = '["app","--token","EXAMPLE-not-real","and mo' WHERE seq = 2;
               PRAGMA user_version = 0;"#,
        )
        .unwrap();
    drop(before);
    assert!(!left(&dir).is_empty());

    let store = Store::open(&file).unwrap();
    let row = store.get(&over).unwrap();
    hidden(&row.plan);
    assert_eq!(text(&row.steps[0].result, "output"), "password=***\n");
    let plan = to_json_string(&store.get(&runs).unwrap().plan);
    assert!(plan.contains(SECRET), "it still runs");
    drop(store);
    let mut store = Store::open(&file).unwrap();
    store.set_plan(&runs, PlanState::Cancelled).unwrap();
    assert_eq!(left(&dir), [] as [String; 0]);
}

#[test]
fn a_plan_that_was_hidden_can_still_be_undone() {
    // `plan cancel --rollback` reads the plan again: which steps, in which order, and what
    // of them left the machine.
    let plan = r#"{"plan_id": "p-1", "steps": [
        {"step_id": "s-02", "cmd": "curl --password EXAMPLE-not-real https://a:EXAMPLE-not-real@example.org/up", "depends_on": ["s-01"]},
        {"step_id": "s-01", "argv": ["mysql", "--password", "EXAMPLE-not-real"],
         "checks": ["test -n \"$(grep password=EXAMPLE-not-real /etc/x)\""]}]}"#;
    let before = Plan::read(&json(plan)).unwrap();
    let after = hide::json(&json(plan));
    hidden(&after);
    let after = Plan::read(&after).unwrap();
    let order = |plan: &Plan| okham_planbus::order::layers(&plan.steps).unwrap();
    assert_eq!(order(&before), order(&after));
    for (before, after) in before.steps.iter().zip(&after.steps) {
        assert_eq!(before.step_id, after.step_id);
        assert_eq!(outside::reason(before), outside::reason(after));
    }
}
