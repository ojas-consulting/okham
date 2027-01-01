//! `planbusd` as its callers see it: one answer for a whole plan, one owner for each plan,
//! and nothing that runs twice.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, error_code, host, json, list, text, Daemon, Dir, Plain};
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::{PlanId, StepId, TaskId, Ulid};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_databus::registry::Registry;
use okham_planbus::runner::User;
use okham_planbus::store::{Key, PlanState, StepState, Store};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn named(id: &str) -> Json {
    json_object([("plan_id", id.into())])
}

/// NFR-CTX-002: a change in five steps takes at most two round trips.
#[test]
fn five_steps_are_one_call_with_one_short_answer() {
    let daemon = Daemon::new("five");
    let dir = daemon.dir.0.join("app");
    let dir = dir.display();
    let report = daemon.submit(&format!(
        r#"{{"steps": [
            {{"cmd": "mkdir {dir}", "checks": ["test -d {dir}"]}},
            {{"cmd": "echo '{{\"port\": 80}}' >{dir}/conf", "checks":
                [{{"type": "json_assert", "cmd": "cat {dir}/conf", "path": "port", "expect": 80}}]}},
            {{"cmd": "chmod 600 {dir}/conf", "checks": ["test $(stat -c %a {dir}/conf) = 600"]}},
            {{"cmd": "seq 3 >{dir}/data", "checks": ["test $(wc -l <{dir}/data) = 3"]}},
            {{"cmd": "sha256sum {dir}/data", "checks":
                [{{"type": "file_exists_hash", "path": "{dir}/data"}}]}}]}}"#
    ));
    assert_eq!(
        text(&report, "summary"),
        "5 steps succeeded and 5 checks passed."
    );
    assert!(report.get("next").is_none(), "there is nothing left to do");
    assert!(
        to_json_string(&report).len() < 900,
        "{}",
        to_json_string(&report)
    );
    let registry = Registry::load(None).unwrap();
    registry
        .get("planbus.report.v1")
        .unwrap()
        .check(&report)
        .unwrap();
}

#[test]
fn a_failure_says_what_happened_and_what_is_left() {
    let daemon = Daemon::new("failure");
    let report = daemon.submit(
        r#"{"steps": [{"cmd": "echo a"}, {"cmd": "echo no such thing >&2; exit 3"}, {"cmd": "echo c"}]}"#,
    );
    let summary = text(&report, "summary");
    assert_eq!(
        summary,
        "s-02 failed: Exit code 3. Done and not undone: s-01. Not run: s-03."
    );
    assert!(text(&report, "next").ends_with("s-02, s-03"));
    let step = &list(&report, "steps")[1];
    assert_eq!(text(step, "output"), "no such thing\n");
    let registry = Registry::load(None).unwrap();
    registry
        .get("planbus.report.v1")
        .unwrap()
        .check(&report)
        .unwrap();
}

#[test]
fn long_output_is_cut_and_the_answer_says_where_the_rest_is() {
    let daemon = Daemon::new("long");
    let report = daemon.submit(
        r#"{"plan_id": "p-long", "steps": [
            {"cmd": "seq 5000"}, {"cmd": "echo short"}, {"cmd": "seq 9000 | head -c 60000"}]}"#,
    );
    let size = to_json_string(&report).len();
    assert!(size < 16 * 1024, "NFR-CTX-001: {size}");
    let steps = list(&report, "steps");
    assert_eq!(
        text(&steps[1], "output"),
        "short\n",
        "short output is not cut for long ones"
    );
    let first = text(&steps[0], "output");
    assert!(
        first.starts_with("1\n2\n") && first.ends_with("4999\n5000\n"),
        "{first}"
    );
    assert!(first.contains(" lines left out ...]"));
    assert_eq!(text(&steps[0], "more_output"), "plan show p-long s-01");
    let ask = json_object([("plan_id", "p-long".into()), ("step_id", "s-01".into())]);
    let all = daemon.call("plan.get", ask);
    assert_eq!(text(&all, "output").lines().count(), 5000);
    assert_eq!(text(&all, "command"), "seq 5000");
}

/// Nobody keeps this much, and nobody may believe that they saw all of it.
#[test]
fn output_that_is_lost_is_counted() {
    let daemon = Daemon::new("lost");
    let report = daemon.submit(r#"{"steps": [{"cmd": "seq 100000"}]}"#);
    let step = &list(&report, "steps")[0];
    let shown = text(step, "output").lines().count() as i64 - 1;
    assert_eq!(
        step.get("omitted_lines").and_then(Json::as_i64),
        Some(100_000 - shown)
    );
    assert!(text(step, "more_output").contains("not kept"));
}

#[test]
fn who_does_not_wait_can_ask_later() {
    let daemon = Daemon::new("later");
    let plan = json(r#"{"plan_id": "p-slow", "steps": [{"cmd": "sleep 1; echo done"}]}"#);
    let report = daemon.call("plan.submit", json_object([("plan", plan.clone())]));
    assert_eq!(report.get("ok"), Some(&true.into()));
    assert_eq!(text(&report, "next"), "plan status p-slow --wait=100");
    // The same name again is the same plan and not a second run.
    let again = daemon.call("plan.submit", json_object([("plan", plan)]));
    assert_eq!(error_code(&again), "PLAN_EXISTS");
    // Without a name, because the first answer may be what got lost.
    let report = daemon.call("plan.get", json_object([("wait_s", 30.into())]));
    assert_eq!(text(&report, "state"), "succeeded");
    assert_eq!(daemon.plain.units().len(), 1);
}

#[test]
fn a_cancelled_plan_stops_at_once() {
    let daemon = Daemon::new("cancel");
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "sleep 60"}, {"cmd": "echo never"}]}"#;
    daemon.call("plan.submit", json_object([("plan", json(plan))]));
    while daemon.plain.units().is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let start = Instant::now();
    let report = daemon.call("plan.cancel", named("p-1"));
    assert!(start.elapsed() < Duration::from_secs(8));
    assert_eq!(text(&report, "state"), "cancelled", "{report:?}");
    assert!(
        text(&report, "summary").contains("Not run: s-02"),
        "{report:?}"
    );
    assert_eq!(daemon.engine.load(), 0);
    assert!(report.get("next").is_none(), "whoever cancels knows why");
    let again = daemon.call("plan.cancel", named("p-1"));
    assert_eq!(
        text(&again, "state"),
        "cancelled",
        "it is fine to ask twice"
    );
}

#[test]
fn plans_belong_to_the_user_who_submitted_them() {
    let daemon = Daemon::new("owner");
    daemon.submit(r#"{"plan_id": "p-1", "steps": [{"cmd": "echo secret"}]}"#);
    for method in ["plan.get", "plan.cancel"] {
        let answer = daemon.call_as(&host(1001), method, named("p-1"));
        assert_eq!(error_code(&answer), "PLAN_NOT_FOUND");
        assert!(!to_json_string(&answer).contains("secret"));
    }
    let jobs = daemon.plain.jobs.lock().unwrap();
    assert_eq!(
        jobs[0].user,
        User {
            uid: 1000,
            gid: 1000
        },
        "it runs as its owner"
    );
}

/// Outside of its sandbox a step could do what the task may not.
#[test]
fn agent_tasks_are_refused() {
    let daemon = Daemon::new("task");
    let credentials = PeerCredentials {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    let task = Caller::Task {
        task_id: TaskId::generate(),
        credentials,
    };
    let plan = json(r#"{"steps": [{"cmd": "echo out"}]}"#);
    for method in ["plan.submit", "plan.dry_run", "plan.check", "plan.get"] {
        // Without the name of a plan. With one it is that of someone else, see `st_cap_14.rs`.
        let answer = daemon.call_as(&task, method, json_object([("plan", plan.clone())]));
        assert_eq!(error_code(&answer), "PLAN_TASK_UNSUPPORTED");
    }
    assert!(daemon.plain.units().is_empty());
}

/// Running for real what was meant as a rehearsal is the worst that could happen.
#[test]
fn what_does_not_exist_yet_is_refused_and_not_ignored() {
    let daemon = Daemon::new("missing");
    for extra in [
        r#""mode": "dry_run", "steps": [{"cmd": "x"}]"#,
        r#""dry_run_first": true, "steps": [{"cmd": "x"}]"#,
        r#""steps": [{"cmd": "x", "taint_inputs": ["tg-01"]}]"#,
    ] {
        assert_eq!(
            error_code(&daemon.submit(&format!("{{{extra}}}"))),
            "PLAN_UNSUPPORTED"
        );
    }
    assert!(daemon.plain.units().is_empty());
    let report = daemon
        .submit(r#"{"speculative": true, "steps": [{"cmd": "true", "budget": {"tokens": 9}}]}"#);
    assert_eq!(list(&report, "warnings").len(), 2, "{report:?}");
}

#[test]
fn a_check_of_a_plan_runs_nothing() {
    let daemon = Daemon::new("check");
    let ask = |plan: &str| daemon.call("plan.check", json_object([("plan", json(plan))]));
    assert_eq!(
        ask(r#"{"steps": [{"cmd": "echo x"}]}"#).get("ok"),
        Some(&true.into())
    );
    assert_eq!(
        error_code(&ask(r#"{"steps": [{"cmd": 1}]}"#)),
        "PLAN_INVALID"
    );
    assert!(daemon.plain.units().is_empty());
}

/// NFR-REL-001: a step that may have run is never run again.
#[test]
fn a_restart_ends_what_was_running_and_repeats_nothing() {
    let dir = Dir::new("restart");
    let key = Key {
        owner: "uid:1000".to_string(),
        plan_id: PlanId::parse("p-1").unwrap(),
    };
    let ids: Vec<_> = (1..=3)
        .map(|n| StepId::from_slug(&format!("{n:02}")).unwrap())
        .collect();
    let run = Ulid::generate();
    {
        let mut store = Store::open(&dir.0.join("state.db")).unwrap();
        let plan = json(r#"{"steps": [{"cmd": "a"}, {"cmd": "b"}, {"cmd": "c"}]}"#);
        store
            .create(&key, &run, &plan, &ids.iter().collect::<Vec<_>>(), &[])
            .unwrap();
        for state in [PlanState::Validating, PlanState::Running] {
            store.set_plan(&key, state).unwrap();
        }
        for state in [StepState::Running, StepState::Checking, StepState::Done] {
            store.set_step(&key, &ids[0], state, None).unwrap();
        }
        store
            .set_step(&key, &ids[1], StepState::Running, None)
            .unwrap();
    }
    let plain = Plain::new(&dir.0);
    let engine = Arc::new(engine_with(&dir, Box::new(plain.clone())));
    assert_eq!(engine.reconcile().unwrap(), 1);
    let row = engine.get(&key, Duration::ZERO).unwrap();
    let states: Vec<_> = row.steps.iter().map(|step| step.state).collect();
    assert_eq!(
        states,
        [StepState::Done, StepState::Failed, StepState::Skipped]
    );
    assert_eq!(row.state, PlanState::Failed);
    let summary = okham_planbus::report::plan(&row);
    assert!(
        text(&summary, "summary").contains("how far it came is not known"),
        "{summary:?}"
    );
    assert!(plain.units().is_empty(), "nothing was run");
    assert_eq!(engine.reconcile().unwrap(), 0);
}

#[test]
fn one_user_cannot_take_all_places() {
    let daemon = Daemon::new("busy");
    let slow = json(r#"{"steps": [{"cmd": "sleep 60"}]}"#);
    let submit = |uid| {
        daemon.call_as(
            &host(uid),
            "plan.submit",
            json_object([("plan", slow.clone())]),
        )
    };
    let mut mine = Vec::new();
    let refused = loop {
        let report = submit(1000);
        if report.get("error").is_some() {
            break report;
        }
        mine.push(text(&report, "plan_id").to_string());
        assert!(mine.len() < 100);
    };
    assert_eq!(error_code(&refused), "PLAN_BUSY");
    let other = submit(1001);
    let theirs = text(&other, "plan_id");
    daemon.call_as(&host(1001), "plan.cancel", named(theirs));
    for id in &mine {
        daemon.call("plan.cancel", named(id));
    }
}

struct Shared(Arc<InMemoryAuditSink>);

impl AuditSink for Shared {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

struct Full;

impl AuditSink for Full {
    fn append(&self, _: &AuditEvent) -> Result<(), SeamError> {
        Err(SeamError::Unavailable("the disk is full".to_string()))
    }
}

#[test]
fn what_runs_is_written_down_first() {
    let user = User {
        uid: 1000,
        gid: 1000,
    };
    let plan = json(r#"{"steps": [{"cmd": "true --password=hunter2"}]}"#);
    let run = |audit: AuditTrail| {
        let dir = Dir::new("audit");
        let plain = Plain::new(&dir.0);
        let engine = Arc::new(engine_with(&dir, Box::new(plain.clone())).with_audit(audit));
        let key = engine.submit("uid:1000", user, &plan).unwrap();
        let row = engine.get(&key, Duration::from_secs(30)).unwrap();
        (row.state, plain.units().len())
    };
    let sink = Arc::new(InMemoryAuditSink::default());
    let ran = run(AuditTrail::new(Box::new(Shared(Arc::clone(&sink)))));
    assert_eq!(ran, (PlanState::Succeeded, 1));
    let events = sink.events();
    let types: Vec<_> = events
        .iter()
        .map(|event| event.event_type.as_str())
        .collect();
    assert_eq!(types, ["step.started", "step.succeeded", "plan.done"]);
    // All of one run belong together, and each says whose it was (ST-AUD.7).
    let trace = events[0].trace_id.clone().unwrap();
    assert!(trace.starts_with("tr-") && trace.len() == 29, "{trace}");
    for event in &events {
        assert_eq!(event.trace_id.as_ref(), Some(&trace));
        assert!(event.detail.get("owner").is_some(), "{event:?}");
    }
    assert!(events
        .iter()
        .all(|event| !to_json_string(&event.detail).contains("hunter2")));

    let refused = run(AuditTrail::new(Box::new(Full)));
    assert_eq!(
        refused,
        (PlanState::Failed, 0),
        "what cannot be written down is not run"
    );
}
