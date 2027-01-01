//! ST-AUD.7 — Implement event normalizer, correlator, and gap detector
//!
//! TRD: `FR-AUD-001`, `FR-AUD-006`
//!
//! - Simulated `execve` + `planbus` step + check + snapshot events correlate under shared
//!   `trace_id`/`step_id`.
//! - Skipped sequence number or `auditd` overflow flag immediately emits `audit.gap_detected`.
//! - Stale unmatched kernel events flush cleanly after window expiry without leaking memory.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::event;
use okham_audit::correlate::{Correlator, Place, HELD, WINDOW};
use okham_audit::event::Event;
use okham_core::ids::{PlanId, StepId, TaskId};
use okham_core::ipc::{parse_json, to_json_string};
use std::time::{Duration, Instant};

const TASK: &str = "t-01MAXC2Y9784HQSJDY9VRE8KY2";
const SNAPSHOT: &str = "snap-01MAVXV9ASDNDVC5VD0W4EVQH4";
const GRANT: &str = "gr-01MAX7CAB2219A1ZBJB058XTND";

fn made(kind: &str, detail: &str) -> Event {
    event(kind, parse_json(detail).unwrap())
}

fn of_task(kind: &str, detail: &str) -> Event {
    Event {
        task_id: Some(TaskId::parse(TASK).unwrap()),
        ..made(kind, detail)
    }
}

fn of_plan(kind: &str, step: &str, trace: Option<&str>, detail: &str) -> Event {
    Event {
        plan_id: Some(PlanId::parse("p-1").unwrap()),
        step_id: Some(StepId::parse(step).unwrap()),
        trace_id: trace.map(str::to_string),
        ..made(kind, detail)
    }
}

/// What it gives for one event, without a number.
fn take(correlator: &mut Correlator, source: &str, event: Event) -> Vec<Event> {
    let all = correlator.take(source, None, event, Instant::now());
    all.into_iter().map(|(_, event)| event).collect()
}

fn ids(event: &Event) -> [Option<&str>; 3] {
    [
        event.trace_id.as_deref(),
        event.plan_id.as_ref().map(PlanId::as_str),
        event.step_id.as_ref().map(StepId::as_str),
    ]
}

#[test]
fn a_step_and_all_that_belongs_to_it_have_one_trace() {
    let mut all = Correlator::new();
    let owner = r#"{"owner":"uid:1000"}"#;
    let mine = |snapshot: &str| format!(r#"{{"owner":"uid:1000","snapshot_id":"{snapshot}"}}"#);
    let whole = [Some("tr-1"), Some("p-1"), Some("s-01")];
    let started = of_plan(
        "step.started",
        "s-01",
        Some("tr-1"),
        &format!(r#"{{"owner":"uid:1000","task_id":"{TASK}"}}"#),
    );
    assert_eq!(ids(&take(&mut all, "planbusd", started)[0]), whole);
    let steps = [
        // The plan is known, so its trace is.
        (
            "capsd",
            made(
                "grant.requested",
                &format!(
                    r#"{{"grant_id":"{GRANT}","action":{{"owner":"uid:1000","what":{{"plan_id":"p-1","step_id":"s-01"}}}}}}"#
                ),
            ),
        ),
        (
            "capsd",
            made("grant.approved", &format!(r#"{{"grant_id":"{GRANT}"}}"#)),
        ),
        ("planbusd", of_plan("step.check", "s-01", None, owner)),
        (
            "rollbackd",
            of_plan("snapshot.taken", "s-01", None, &mine(SNAPSHOT)),
        ),
        (
            "rollbackd",
            made(
                "rollback.restored",
                &format!(r#"{{"asked":{{"snapshot_id":"{SNAPSHOT}"}}}}"#),
            ),
        ),
        // The task that the step runs.
        ("audit-bridge", of_task("kernel.exec", "{}")),
    ];
    for (source, event) in steps {
        let kind = event.event_type.clone();
        let out = take(&mut all, source, event);
        assert_eq!(out.len(), 1, "{kind}");
        assert_eq!(ids(&out[0]), whole, "{kind}");
    }
}

#[test]
fn plans_with_the_same_name_are_not_mixed_up() {
    let mut all = Correlator::new();
    let of = |owner: &str, trace| {
        of_plan(
            "step.started",
            "s-01",
            trace,
            &format!(r#"{{"owner":"{owner}"}}"#),
        )
    };
    take(&mut all, "planbusd", of("uid:1000", Some("tr-1")));
    take(&mut all, "planbusd", of("uid:1001", Some("tr-2")));
    let trace =
        |all: &mut Correlator, owner| take(all, "planbusd", of(owner, None))[0].trace_id.clone();
    assert_eq!(trace(&mut all, "uid:1000").as_deref(), Some("tr-1"));
    assert_eq!(trace(&mut all, "uid:1001").as_deref(), Some("tr-2"));
    assert_eq!(trace(&mut all, "uid:1002"), None);
    // Submitted again under the same name.
    take(&mut all, "planbusd", of("uid:1000", Some("tr-3")));
    assert_eq!(trace(&mut all, "uid:1000").as_deref(), Some("tr-3"));
}

#[test]
fn what_an_event_says_itself_is_not_changed() {
    let mut all = Correlator::new();
    take(
        &mut all,
        "planbusd",
        of_plan(
            "step.started",
            "s-01",
            Some("tr-1"),
            &format!(r#"{{"owner":"uid:1","snapshot_id":"{SNAPSHOT}"}}"#),
        ),
    );
    let other = of_plan(
        "step.rolled_back",
        "s-02",
        Some("tr-9"),
        &format!(r#"{{"owner":"uid:1","snapshot_id":"{SNAPSHOT}"}}"#),
    );
    let out = take(&mut all, "planbusd", other.clone());
    assert_eq!(out, [other]);
}

#[test]
fn a_task_alone_has_a_trace_of_its_own() {
    let mut all = Correlator::new();
    let trace = Some(TASK.replace("t-", "tr-"));
    for kind in [
        "task.started",
        "egress.refused",
        "kernel.exec",
        "kernel.refused",
    ] {
        assert_eq!(
            take(&mut all, "capsd", of_task(kind, "{}"))[0].trace_id,
            trace,
            "{kind}"
        );
    }
}

#[test]
fn a_kernel_event_waits_a_moment_for_its_task_and_no_longer() {
    let mut all = Correlator::new();
    let start = Instant::now();
    let later = start + WINDOW + Duration::from_millis(1);
    let kernel = || of_task("kernel.exec", "{}");
    assert_eq!(all.take("audit-bridge", None, kernel(), start), []);
    assert_eq!(all.held(), 1);
    // Now it is known what the task is for.
    let out = all.take("capsd", None, of_task("task.started", "{}"), start);
    let kinds: Vec<_> = out
        .iter()
        .map(|(source, event)| (source.as_str(), event.event_type.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [("capsd", "task.started"), ("audit-bridge", "kernel.exec")]
    );
    assert_eq!(all.held(), 0);

    // Nobody ever says something about this one.
    let mut all = Correlator::new();
    assert_eq!(all.take("audit-bridge", None, kernel(), start), []);
    assert_eq!(all.expire(start), []);
    let out = all.expire(later);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].1.trace_id, Some(TASK.replace("t-", "tr-")));
    assert_eq!((all.held(), all.expire(later).len()), (0, 0));
}

#[test]
fn a_flood_does_not_fill_the_memory() {
    let mut all = Correlator::new();
    let mut out = 0;
    for _ in 0..HELD * 3 {
        let task = Event {
            task_id: Some(TaskId::generate()),
            ..made("kernel.exec", "{}")
        };
        out += take(&mut all, "audit-bridge", task).len();
    }
    assert!(all.held() <= HELD, "{}", all.held());
    out += all.expire(Instant::now() + WINDOW * 2).len();
    assert_eq!(out, HELD * 3, "nothing is lost");
    for _ in 0..30_000 {
        let task = Event {
            task_id: Some(TaskId::generate()),
            ..made("task.started", "{}")
        };
        take(&mut all, "capsd", task);
    }
    assert!(all.known() <= 10_000, "{}", all.known());
}

#[test]
fn a_number_that_was_skipped_is_a_gap_at_once() {
    let mut all = Correlator::new();
    let mut at = |source: &str, run: &str, number: u64| {
        let place = Place {
            run: run.to_string(),
            number,
            after: 0,
        };
        let out = all.take(
            source,
            Some(place),
            made("query.asked", "{}"),
            Instant::now(),
        );
        let gaps: Vec<_> = out
            .iter()
            .filter(|(_, event)| event.event_type == "audit.gap_detected")
            .collect();
        assert!(out.last().unwrap().1.event_type == "query.asked");
        gaps.iter()
            .map(|(source, event)| (source.clone(), to_json_string(&event.detail)))
            .collect::<Vec<_>>()
    };
    let gap = |source: &str, missing: u64| {
        vec![(
            "audit-ingestd".to_string(),
            format!(r#"{{"from":"{source}","missing":{missing}}}"#),
        )]
    };
    assert_eq!(at("objstored", "a", 1), []);
    assert_eq!(at("objstored", "a", 2), []);
    assert_eq!(at("capsd", "x", 1), []);
    assert_eq!(at("objstored", "a", 6), gap("objstored", 3));
    assert_eq!(at("objstored", "a", 7), []);
    // It connects again and says how many it could not report meanwhile.
    assert_eq!(at("objstored", "b", 1), []);
    assert_eq!(at("objstored", "c", 5), gap("objstored", 4));
    // Two connections at the same time.
    assert_eq!(at("objstored", "b", 2), []);
    // Never backwards.
    assert_eq!(at("objstored", "c", 3), []);
    assert_eq!(at("objstored", "c", 6), []);
}
