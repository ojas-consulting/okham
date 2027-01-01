//! ST-PLN.11 — events that are pushed, and that can be read again.
//!
//! Acceptance criteria (STORIES.md):
//! - A subscriber receives only the types that match its `notify` filter, without `plan.get`.
//! - One that comes back with `since_seq` receives every event that it missed in order, or
//!   is told with `EVENTS_GAP` that some are gone.
//! - What no longer fits into memory comes from SQLite, and nobody notices.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{error_code, json, list, text, types, Dir, Served};
use okham_core::ids::{PlanId, StepId, Ulid};
use okham_core::ipc::{json_object, to_json_string, IpcClient, Json};
use okham_databus::registry::Registry;
use okham_planbus::engine::LISTENERS;
use okham_planbus::events::Kind;
use okham_planbus::store::{Key, PlanState, StepState, Store};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn numbers(events: &[Json]) -> Vec<i64> {
    let seq = |event: &Json| event.get("seq").and_then(Json::as_i64).unwrap();
    events.iter().map(seq).collect()
}

fn me() -> String {
    use std::os::unix::fs::MetadataExt;
    format!("uid:{}", std::fs::metadata("/proc/self").unwrap().uid())
}

const FAILS: &str = r#"{"plan_id": "p-bad", "notify": ["step.failed", "plan.done"], "steps": [
    {"cmd": "true", "checks": ["test -d /"]},
    {"cmd": "echo out", "checks": ["test -d /", "echo missing; false"]},
    {"cmd": "true"}]}"#;

#[test]
fn a_plan_tells_everything_that_happens_to_it_in_order() {
    let served = Served::new("st11-all");
    served.submit(FAILS);
    let all = Json::Array(Kind::ALL.iter().map(|kind| kind.name().into()).collect());
    let params = json_object([("plan_id", "p-bad".into()), ("events", all)]);
    let (events, answer) = served.events(&to_json_string(&params));
    assert_eq!(
        types(&events),
        [
            "plan.accepted",
            "step.started",
            "step.check.passed",
            "step.succeeded",
            "step.started",
            "step.check.passed",
            "step.check.failed",
            "step.failed",
            "plan.done",
        ]
    );
    assert_eq!(numbers(&events), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(text(&answer, "state"), "failed");
    let registry = Registry::load(None).unwrap();
    for event in &events {
        let schema = registry.get("planbus.event.v1").unwrap();
        schema.check(event).unwrap();
        assert_eq!(text(event, "plan_id"), "p-bad");
        assert!(text(event, "event_id").starts_with("ev-"));
        assert!(text(event, "ts").ends_with('Z'));
    }
    let check = &events[6];
    assert_eq!(text(check, "step_id"), "s-02");
    assert!(text(check, "summary").contains("echo missing; false"));
    // The end says what to know without a look at the report.
    assert!(text(&events[8], "summary").contains("s-02 failed"));
}

#[test]
fn a_subscriber_gets_only_what_it_asked_for_and_gets_it_at_once() {
    let served = Served::new("st11-filter");
    let (tx, rx) = mpsc::channel();
    let socket = served.socket.clone();
    std::thread::spawn(move || {
        let mut client = IpcClient::connect(&socket).unwrap();
        let params = json(r#"{"events": ["step.failed", "plan.done"]}"#);
        let _ = client.stream("plan.events.subscribe", Some(params), &mut |event| {
            tx.send((Instant::now(), event)).is_ok()
        });
    });
    std::thread::sleep(Duration::from_millis(200));
    served.submit(r#"{"steps": [{"cmd": "true"}]}"#);
    let ended = Instant::now();
    served.submit(FAILS);
    let wait = Duration::from_secs(5);
    let (at, first) = rx.recv_timeout(wait).unwrap();
    assert_eq!(text(&first, "type"), "plan.done");
    assert!(at < ended + Duration::from_millis(50), "it came late");
    let rest = [
        rx.recv_timeout(wait).unwrap().1,
        rx.recv_timeout(wait).unwrap().1,
    ];
    assert_eq!(types(&rest), ["step.failed", "plan.done"]);
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
}

#[test]
fn without_a_filter_the_plan_says_what_it_wants_to_tell() {
    let served = Served::new("st11-notify");
    served.submit(FAILS);
    let (events, _) = served.events(r#"{"plan_id": "p-bad"}"#);
    assert_eq!(types(&events), ["step.failed", "plan.done"]);
    served.submit(r#"{"plan_id": "p-good", "steps": [{"cmd": "true"}]}"#);
    served.submit(r#"{"plan_id": "p-other", "steps": [{"cmd": "true"}]}"#);
    let (events, _) = served.events(r#"{"plan_id": "p-good"}"#);
    let all = [
        "plan.accepted",
        "step.started",
        "step.succeeded",
        "plan.done",
    ];
    assert_eq!(types(&events), all);
}

#[test]
fn a_name_that_is_no_event_is_an_error_and_not_silence() {
    let served = Served::new("st11-unknown");
    let (events, answer) = served.events(r#"{"events": ["step.fail"]}"#);
    assert!(events.is_empty());
    assert_eq!(error_code(&answer), "PLAN_USAGE");
    assert!(to_json_string(&answer).contains("step.failed"));
    let report = served.submit(r#"{"notify": ["plan.finished"], "steps": [{"cmd": "true"}]}"#);
    assert_eq!(error_code(&report), "PLAN_INVALID");
    assert!(to_json_string(&report).contains("plan.done"));
    let (_, answer) = served.events(r#"{"plan_id": "p-none"}"#);
    assert_eq!(error_code(&answer), "PLAN_NOT_FOUND");
}

#[test]
fn every_event_that_was_missed_comes_again_in_order() {
    let served = Served::new("st11-since");
    served.submit(FAILS);
    let (events, _) = served.events(r#"{"since_seq": 3, "wait_s": 0}"#);
    assert_eq!(numbers(&events), [4, 5, 6, 7, 8, 9]);
    let (events, _) = served.events(r#"{"since_seq": 9, "wait_s": 0}"#);
    assert!(events.is_empty());
    // Without a number it starts now.
    let (events, _) = served.events(r#"{"wait_s": 0}"#);
    assert!(events.is_empty());
    // The same after a restart, when there is nothing in memory.
    let Served { dir, .. } = served;
    std::fs::remove_file(dir.0.join("planbus.sock")).unwrap();
    let store = Store::open(&dir.0.join("state.db")).unwrap();
    let served = Served::with(dir, store);
    let (events, _) = served.events(r#"{"since_seq": 3, "wait_s": 0}"#);
    assert_eq!(numbers(&events), [4, 5, 6, 7, 8, 9]);
    served.submit(r#"{"steps": [{"cmd": "true"}]}"#);
    let (events, _) = served.events(r#"{"since_seq": 8, "wait_s": 0}"#);
    assert_eq!(numbers(&events), [9, 10, 11, 12, 13]);
}

/// One plan with `steps` steps that all succeed: 2 + 2 * steps events.
fn done(store: &mut Store, name: &str, steps: usize) {
    let key = Key {
        owner: me(),
        plan_id: PlanId::parse(name).unwrap(),
    };
    let id = |n| StepId::from_slug(&format!("{n:02}")).unwrap();
    let ids: Vec<_> = (1..=steps).map(id).collect();
    let ids: Vec<&StepId> = ids.iter().collect();
    let plan = json(r#"{"steps": []}"#);
    store
        .create(&key, &Ulid::generate(), &plan, &ids, &[])
        .unwrap();
    store.set_plan(&key, PlanState::Validating).unwrap();
    for id in ids {
        store.set_plan(&key, PlanState::Running).unwrap();
        for state in [StepState::Running, StepState::Checking, StepState::Done] {
            store.set_step(&key, id, state, None).unwrap();
        }
        store.set_plan(&key, PlanState::Checking).unwrap();
        store.set_plan(&key, PlanState::StepDone).unwrap();
    }
    store.set_plan(&key, PlanState::Succeeded).unwrap();
}

#[test]
fn what_no_longer_fits_into_memory_comes_from_the_database() {
    let dir = Dir::new("st11-ring");
    let mut store = Store::open(&dir.0.join("state.db"))
        .unwrap()
        .keep_events(4, 1000);
    done(&mut store, "p-long", 20);
    let served = Served::with(dir, store);
    let (events, _) = served.events(r#"{"plan_id": "p-long"}"#);
    assert_eq!(numbers(&events), (1..=42).collect::<Vec<_>>());
    let (events, _) = served.events(r#"{"since_seq": 30, "wait_s": 0}"#);
    assert_eq!(numbers(&events), (31..=42).collect::<Vec<_>>());
}

#[test]
fn a_gap_is_said_and_not_hidden() {
    let dir = Dir::new("st11-gap");
    let mut store = Store::open(&dir.0.join("state.db"))
        .unwrap()
        .keep_events(4, 10);
    done(&mut store, "p-old", 10);
    done(&mut store, "p-new", 1);
    // The new plan has made room when it came: 1 to 13 are gone, and 23 to 26 are its own.
    let served = Served::with(dir, store);
    let (events, _) = served.events(r#"{"since_seq": 5, "wait_s": 0}"#);
    assert_eq!(text(&events[0], "type"), "EVENTS_GAP");
    let registry = Registry::load(None).unwrap();
    registry
        .get("planbus.event.v1")
        .unwrap()
        .check(&events[0])
        .unwrap();
    let expected: Vec<_> = (13..=26).collect();
    assert_eq!(numbers(&events), expected);
    // Its number is a place to go on from.
    let (events, _) = served.events(r#"{"since_seq": 13, "wait_s": 0}"#);
    assert_eq!(numbers(&events)[0], 14);
    assert_ne!(text(&events[0], "type"), "EVENTS_GAP");
    // A filter does not hide it.
    let (events, _) = served.events(r#"{"since_seq": 5, "events": ["plan.done"], "wait_s": 0}"#);
    assert_eq!(types(&events), ["EVENTS_GAP", "plan.done", "plan.done"]);
    // A number that was never given: the database is not the one it came from.
    let (events, _) = served.events(r#"{"since_seq": 5000, "wait_s": 0}"#);
    assert_eq!(text(&events[0], "type"), "EVENTS_GAP");
    assert_eq!(numbers(&events), expected);
}

#[test]
fn a_plan_from_before_there_were_events_does_not_just_say_nothing() {
    let dir = Dir::new("st11-ancient");
    let file = dir.0.join("state.db");
    let mut store = Store::open(&file).unwrap();
    done(&mut store, "p-ancient", 1);
    drop(store);
    let database = rusqlite::Connection::open(&file).unwrap();
    database.execute_batch("DELETE FROM events").unwrap();
    let mut store = Store::open(&file).unwrap();
    for others in [0, 4] {
        if others > 0 {
            done(&mut store, "p-other", 1);
        }
        let copy = Dir::new("st11-ancient-copy");
        let served = Served::with(copy, Store::open(&file).unwrap());
        let (events, answer) = served.events(r#"{"plan_id": "p-ancient"}"#);
        assert_eq!(
            types(&events),
            ["EVENTS_GAP"],
            "with {others} events of others"
        );
        assert_eq!(text(&answer, "state"), "succeeded");
    }
}

#[test]
fn nobody_hears_of_the_plans_of_others() {
    let dir = Dir::new("st11-owners");
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    let other = Key {
        owner: "uid:4242".to_string(),
        plan_id: PlanId::parse("p-secret").unwrap(),
    };
    let plan = json(r#"{"steps": []}"#);
    store
        .create(&other, &Ulid::generate(), &plan, &[], &[])
        .unwrap();
    done(&mut store, "p-mine", 1);
    let served = Served::with(dir, store);
    let (events, _) = served.events(r#"{"since_seq": 0, "wait_s": 0}"#);
    // Not even that there is something: the numbers have no holes.
    assert_eq!(numbers(&events), [1, 2, 3, 4]);
    let (_, answer) = served.events(r#"{"plan_id": "p-secret"}"#);
    assert_eq!(error_code(&answer), "PLAN_NOT_FOUND");
}

#[test]
fn all_types_of_the_design_can_be_told() {
    let dir = Dir::new("st11-kinds");
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    done(&mut store, "p-one", 1);
    let key = Key {
        owner: me(),
        plan_id: PlanId::parse("p-one").unwrap(),
    };
    assert_eq!(Kind::ALL.len(), 18);
    for kind in Kind::ALL {
        store.tell(&key, *kind, None, "Something.").unwrap();
    }
    let served = Served::with(dir, store);
    let (events, _) = served.events(r#"{"since_seq": 4, "wait_s": 0}"#);
    let names: Vec<_> = Kind::ALL.iter().map(|kind| kind.name()).collect();
    assert_eq!(types(&events), names);
    let registry = Registry::load(None).unwrap();
    for event in &events {
        let schema = registry.get("planbus.event.v1").unwrap();
        schema.check(event).unwrap();
    }
}

#[test]
fn a_step_that_ran_into_its_limit_and_a_plan_that_was_cancelled_say_so() {
    let served = Served::new("st11-ends");
    served.submit(
        r#"{"plan_id": "p-slow", "steps": [{"cmd": "sleep 30", "budget": {"time_s": 1}}]}"#,
    );
    let (events, _) = served.events(r#"{"plan_id": "p-slow"}"#);
    assert_eq!(
        types(&events)[2..],
        ["budget.exhausted", "step.failed", "plan.done"]
    );
    let plan = json(r#"{"plan_id": "p-stop", "steps": [{"cmd": "sleep 30"}]}"#);
    served.call("plan.submit", json_object([("plan", plan)]));
    served.call("plan.cancel", json(r#"{"plan_id": "p-stop"}"#));
    let (events, answer) = served.events(r#"{"plan_id": "p-stop"}"#);
    assert_eq!(*types(&events).last().unwrap(), "plan.aborted");
    assert_eq!(text(&answer, "state"), "cancelled");
}

#[test]
fn a_subscriber_that_does_not_read_holds_nobody_up() {
    use std::io::Write;
    let served = Served::new("st11-slow");
    let mut stream = std::os::unix::net::UnixStream::connect(&served.socket).unwrap();
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"plan.events.subscribe","params":{}}"#;
    writeln!(stream, "{request}").unwrap();
    // More than a socket takes.
    let long = "x".repeat(200);
    let checks = vec![format!("\"true {long}\""); 30].join(", ");
    let step = format!(r#"{{"cmd": "true", "checks": [{checks}]}}"#);
    let plan = format!(r#"{{"steps": [{}]}}"#, vec![step; 20].join(", "));
    let report = served.submit(&plan);
    assert_eq!(text(&report, "state"), "succeeded");
    drop(stream);
    let _ = &served.engine;
}

#[test]
fn the_program_prints_events_until_the_plan_has_ended() {
    let served = Served::new("st11-cli");
    served.submit(FAILS);
    let (events, code) = served.plan(&["events", "p-bad"]);
    assert_eq!(types(&events), ["step.failed", "plan.done"]);
    assert_eq!(code, 1, "the plan has failed");
    // Short: only what an agent needs to decide or to go on.
    let keys = |event: &Json| match event {
        Json::Object(fields) => fields
            .iter()
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>(),
        _ => panic!("an object"),
    };
    assert_eq!(
        keys(&events[0]),
        ["seq", "type", "plan_id", "step_id", "summary"]
    );
    let registry = Registry::load(None).unwrap();
    for event in &events {
        let schema = registry.get("planbus.event.v1").unwrap();
        schema.check(event).unwrap();
    }
    let args = [
        "events",
        "--plan=p-bad",
        "--filter=step.started",
        "--since-seq=2",
    ];
    let (events, _) = served.plan(&args);
    assert_eq!(types(&events), ["step.started"]);
    let (events, code) = served.plan(&["events", "--since-seq=8", "--wait=0"]);
    assert_eq!((types(&events), code), (vec!["plan.done"], 0));
    let (answer, code) = served.plan(&["events", "--filter=done"]);
    assert_eq!((error_code(&answer[0]), code), ("PLAN_USAGE", 2));
    // One that still runs when the time is over.
    let plan = json(r#"{"plan_id": "p-long", "steps": [{"cmd": "sleep 5"}]}"#);
    served.call("plan.submit", json_object([("plan", plan)]));
    let (events, code) = served.plan(&["events", "p-long", "--wait=1"]);
    assert_eq!(types(&events), ["plan.accepted", "step.started"]);
    assert_eq!(code, 75);
    let _ = list(
        &served.call("plan.cancel", json(r#"{"plan_id": "p-long"}"#)),
        "steps",
    );
}

#[test]
fn the_program_goes_on_when_planbusd_was_restarted() {
    let dir = Dir::new("st11-restart");
    let socket = dir.0.join("planbus.sock");
    let start = || {
        let daemon = Command::new(env!("CARGO_BIN_EXE_planbusd"))
            .arg(format!("--socket={}", socket.display()))
            .arg(format!("--state-dir={}", dir.0.display()))
            .spawn()
            .unwrap();
        while IpcClient::connect(&socket).is_err() {
            std::thread::sleep(Duration::from_millis(10));
        }
        daemon
    };
    // The daemon wants the database for itself.
    let happens = |plan: &str| {
        let mut store = Store::open(&dir.0.join("state.db")).unwrap();
        done(&mut store, plan, 1);
    };
    happens("p-before");
    let mut daemon = start();
    let reader = Command::new(env!("CARGO_BIN_EXE_plan"))
        .args(["events", "--since-seq=2", "--wait=3"])
        .env("OKHAM_PLANBUS_SOCKET", &socket)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    // This happens while nobody is connected.
    happens("p-meanwhile");
    let mut daemon = start();
    let out = reader.wait_with_output().unwrap();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let lines = String::from_utf8(out.stdout).unwrap();
    let events: Vec<_> = lines.lines().map(json).collect();
    assert_eq!(numbers(&events), [3, 4, 5, 6, 7, 8], "{lines}");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn listeners_leave_room_to_submit_and_to_cancel() {
    let served = Served::new("st11-room");
    let subscribe = |params: &str| {
        let mut client = IpcClient::connect(&served.socket).unwrap();
        let request = json_object([
            ("jsonrpc", "2.0".into()),
            ("id", 1.into()),
            ("method", "plan.events.subscribe".into()),
            ("params", json(params)),
        ]);
        client.send_line(&to_json_string(&request)).unwrap();
        client
    };
    let mut open: Vec<_> = (0..LISTENERS).map(|_| subscribe("{}")).collect();
    // All of them are heard before the next one comes.
    std::thread::sleep(Duration::from_millis(300));
    let (_, answer) = served.events("{}");
    assert_eq!(error_code(&answer), "PLAN_BUSY");
    let plan = json(r#"{"plan_id": "p-room", "steps": [{"cmd": "sleep 30"}]}"#);
    served.call("plan.submit", json_object([("plan", plan)]));
    let report = served.call("plan.cancel", json(r#"{"plan_id": "p-room"}"#));
    assert_eq!(text(&report, "state"), "cancelled");
    // One that goes makes room.
    open.pop();
    std::thread::sleep(Duration::from_millis(1500));
    let (_, answer) = served.events(r#"{"wait_s": 0}"#);
    assert_eq!(answer.get("ok"), Some(&true.into()));
}
