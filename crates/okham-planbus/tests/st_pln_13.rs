//! ST-PLN.13 — cancelling, waiting for a permission, and what is true after a crash.
//!
//! Acceptance criteria (STORIES.md):
//! - `plan.cancel` terminates active step unit tree and reaps all speculative clones cleanly.
//! - Step paused in `WAITING_GRANT` resumes only on matching `grant_id` and cancels on
//!   denial/expiry.
//! - Simulated crash mid-step reconciles against mock/live systemd unit state on restart with
//!   zero double execution.
//!
//! The copies are in `st_pln_12.rs`, with a crash while one becomes real. Real units are in
//! `live_systemd.rs`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, error_code, json, list, text, until, Crash, Daemon, Dir, Heard, Plain};
use okham_core::ids::{GrantId, PlanId, StepId, Ulid};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_planbus::grant::{Decision, Gate, Verdict, Whose};
use okham_planbus::lineage::Lineage;
use okham_planbus::plan::Step;
use okham_planbus::runner::{empty_slices, End, Job, Outcome, Runner};
use okham_planbus::store::{Key, PlanState, StepState, Store};
use std::os::fd::OwnedFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn named(id: &str) -> Json {
    json_object([("plan_id", id.into()), ("wait_s", 20.into())])
}

/// The steps that ran, by what they wrote into a file.
fn log(dir: &Dir) -> String {
    std::fs::read_to_string(dir.0.join("log")).unwrap_or_default()
}

// 1. A crash.

/// Submit a plan, have `planbusd` die at `what`, and start it again.
fn crash(name: &str, plan: &str, what: &'static str) -> Daemon {
    let dir = Dir::new(name);
    let plain = Plain::new(&dir.0);
    let over = Arc::new(AtomicBool::new(false));
    let runner = Crash {
        inner: Box::new(plain.clone()),
        what,
        after: false,
        over: Arc::clone(&over),
    };
    let first = Daemon::with(dir, plain, Box::new(runner));
    let plan = plan.replace('@', &first.dir.0.display().to_string());
    first.call("plan.submit", json_object([("plan", json(&plan))]));
    until(|| over.load(Ordering::SeqCst));
    let Daemon { dir, .. } = first;
    let plain = Plain::new(&dir.0);
    let second = Daemon::with(dir, plain.clone(), Box::new(plain));
    assert_eq!(second.engine.reconcile().unwrap(), 1);
    second
}

#[test]
fn a_step_that_was_over_gets_its_checks_and_counts() {
    let plan = r#"{"plan_id": "p-1", "steps": [
        {"cmd": "echo hello; echo one >>@/log", "checks": ["grep one @/log", "true"]}]}"#;
    let daemon = crash("st13-checks", plan, "-c02");
    let report = daemon.call("plan.get", named("p-1"));
    let summary =
        "1 step succeeded and 2 checks passed. s-01 was checked again after a restart of \
                   planbusd.";
    assert_eq!(text(&report, "summary"), summary, "{report:?}");
    assert_eq!(text(&list(&report, "steps")[0], "output"), "hello\n");
    assert_eq!(log(&daemon.dir), "one\n");
    assert_eq!(daemon.engine.load(), 0);
    assert!(daemon.plain.slices.lock().unwrap().is_empty());
}

#[test]
fn a_check_that_does_not_pass_then_fails_the_step() {
    let plan = r#"{"plan_id": "p-1", "steps": [
        {"cmd": "echo one >>@/log", "checks": ["! test -e @/state.db"]}, {"cmd": "echo 2 >>@/log"}]}"#;
    let daemon = crash("st13-bad", plan, "-c01");
    let report = daemon.call("plan.get", named("p-1"));
    assert_eq!(text(&report, "state"), "failed");
    let summary = text(&report, "summary");
    assert!(summary.contains("1 of 1 checks did not pass"), "{summary}");
    assert!(summary.contains("Not run: s-02"), "{summary}");
    assert!(daemon.plain.slices.lock().unwrap().is_empty());
    assert_eq!(log(&daemon.dir), "one\n");
}

/// What comes next is for the agent to decide. It may have done it itself by now.
#[test]
fn nothing_new_starts_after_a_restart() {
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >>@/log", "checks": ["true"]},
        {"cmd": "echo 2 >>@/log"}, {"cmd": "echo 3 >>@/log"}]}"#;
    let daemon = crash("st13-next", plan, "-c01");
    let report = daemon.call("plan.get", named("p-1"));
    let summary = text(&report, "summary");
    assert_eq!(text(&report, "state"), "failed");
    for part in [
        "s-02 failed: It was not run",
        "undone: s-01",
        "Not run: s-03",
    ] {
        assert!(summary.contains(part), "{summary}");
    }
    assert!(text(&report, "next").ends_with(": s-02, s-03"));
    assert_eq!(log(&daemon.dir), "1\n");
}

/// A plan as the database has it after a crash.
fn stored(dir: &Dir, plan: &str, states: &[&[StepState]], last: PlanState) -> Key {
    let key = Key {
        owner: "uid:1000".to_string(),
        plan_id: PlanId::parse("p-1").unwrap(),
    };
    let ids: Vec<_> = (1..=states.len())
        .map(|n| StepId::from_slug(&format!("{n:02}")).unwrap())
        .collect();
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    let ids: Vec<_> = ids.iter().collect();
    let run = Ulid::generate();
    store.create(&key, &run, &json(plan), &ids, &[]).unwrap();
    for state in [
        PlanState::Validating,
        PlanState::Running,
        PlanState::Checking,
        PlanState::StepDone,
    ] {
        store.set_plan(&key, state).unwrap();
        if state == last {
            break;
        }
    }
    for (id, states) in ids.iter().zip(states) {
        for state in *states {
            store.set_step(&key, id, *state, None).unwrap();
        }
    }
    key
}

const DONE: &[StepState] = &[StepState::Running, StepState::Checking, StepState::Done];

#[test]
fn a_plan_of_which_every_step_was_done_has_succeeded() {
    // The last step is written down before the plan.
    for last in [PlanState::Running, PlanState::Checking, PlanState::StepDone] {
        every_step_was_done(last);
    }
}

fn every_step_was_done(last: PlanState) {
    let dir = Dir::new("st13-done");
    let plan = r#"{"steps": [{"cmd": "a"}, {"cmd": "b"}]}"#;
    let key = stored(&dir, plan, &[DONE, DONE], last);
    let plain = Plain::new(&dir.0);
    let engine = Arc::new(engine_with(&dir, Box::new(plain.clone())));
    assert_eq!(engine.reconcile().unwrap(), 1);
    let row = engine.get(&key, Duration::from_secs(5)).unwrap();
    assert_eq!(row.state, PlanState::Succeeded);
    assert!(plain.units().is_empty());
}

/// How far it came nobody knows, but it has run (ST-PLN.14).
#[test]
fn a_step_that_was_interrupted_is_recorded_and_the_others_are_not_again() {
    let dir = Dir::new("st13-recorded");
    let running: &[StepState] = &[StepState::Running];
    let plan = r#"{"steps": [{"cmd": "true"}, {"cmd": "echo 2"}, {"cmd": "true"}]}"#;
    let key = stored(&dir, plan, &[DONE, running, &[]], PlanState::Running);
    let user = json(r#"{"uid": 1000, "gid": 1000}"#);
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    store.set_recovery(&key, &user).unwrap();
    let heard = Arc::new(Heard::default());
    let plain = Plain::new(&dir.0);
    let engine = engine_with(&dir, Box::new(plain.clone()));
    let engine = engine.with_lineage(Arc::clone(&heard) as Arc<dyn Lineage>);
    let daemon = Daemon::of(dir, plain, engine);
    daemon.engine.reconcile().unwrap();
    let edges = heard.0.lock().unwrap();
    let steps: Vec<_> = edges.iter().map(|edge| text(edge, "cmd")).collect();
    assert_eq!(steps, ["echo 2"]);
}

/// systemd knows how a unit has failed until somebody has asked.
#[derive(Clone)]
struct Knows(End, Arc<Mutex<Vec<String>>>);

impl Runner for Knows {
    fn run(&self, job: &Job) -> Outcome {
        panic!("{} must not run", job.unit);
    }

    fn stop(&self, unit: &str) {
        self.1.lock().unwrap().push(unit.to_string());
    }

    fn failed(&self, _: &str) -> Option<End> {
        Some(self.0.clone())
    }
}

#[test]
fn a_step_that_failed_meanwhile_says_how() {
    let dir = Dir::new("st13-failed");
    let plan = r#"{"steps": [{"cmd": "a"}, {"cmd": "b"}]}"#;
    let key = stored(
        &dir,
        plan,
        &[&[StepState::Running], &[]],
        PlanState::Running,
    );
    let knows = Knows(End::Exited(3), Arc::default());
    let engine = Arc::new(engine_with(&dir, Box::new(knows.clone())));
    engine.reconcile().unwrap();
    let row = engine.get(&key, Duration::ZERO).unwrap();
    let report = okham_planbus::report::plan(&row);
    let summary = text(&report, "summary");
    assert!(
        summary.contains("s-01 failed: Exit code 3. planbusd was"),
        "{summary}"
    );
    // Whatever it had started ends, too.
    assert_eq!(knows.1.lock().unwrap().len(), 1);
}

/// `planbusd` can be killed between the last command of a plan and its slice.
#[test]
fn slices_without_anything_in_them_are_found() {
    let dir = Dir::new("st13-slices");
    for (name, populated) in [
        ("okhamplan-A.slice", 0),
        ("okhamplan-B.slice", 1),
        ("other.slice", 0),
    ] {
        let slice = dir.0.join("okhamplan.slice").join(name);
        std::fs::create_dir_all(&slice).unwrap();
        let events = format!("populated {populated}\nfrozen 0\n");
        std::fs::write(slice.join("cgroup.events"), events).unwrap();
    }
    assert_eq!(empty_slices(&dir.0), ["okhamplan-A.slice"]);
}

/// What it had begun goes on, and a unit that fails would stay.
#[test]
fn removing_a_copy_does_not_fail_because_nobody_listens() {
    let dir = Dir::new("st13-pipe");
    std::fs::create_dir(dir.0.join("copy")).unwrap();
    let (read, write) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(read);
    let status = Command::new(env!("CARGO_BIN_EXE_planbusd"))
        .arg("--clone-remove")
        .arg(dir.0.join("copy"))
        .stdout(OwnedFd::from(write))
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert!(!dir.0.join("copy").exists());
}

// 2. Waiting for a permission.

/// Wants a permission for everything that says `ask`.
struct Human {
    grant: GrantId,
    decision: Mutex<Decision>,
    within: Duration,
}

impl Gate for Human {
    fn there(&self) -> Result<(), okham_databus::error::ErrorEnvelope> {
        Ok(())
    }

    fn free(&self, _: Whose<'_>, _: &Step) -> Result<(), String> {
        unreachable!("nothing runs in a copy here")
    }

    fn ask(&self, whose: Whose<'_>, step: &Step) -> Verdict {
        assert_eq!(whose.owner, "uid:1000");
        match step.run.shown() {
            line if line.contains("ask") => Verdict::Needs {
                grant: self.grant.clone(),
                why: "it was made from a web page".to_string(),
                within: self.within,
            },
            line if line.contains("never") => Verdict::Denied("nobody may do that".to_string()),
            _ => Verdict::Allowed,
        }
    }

    fn decision(&self, grant: &GrantId) -> Decision {
        assert_eq!(*grant, self.grant);
        self.decision.lock().unwrap().clone()
    }

    fn spend(&self, _: Whose<'_>, step: &Step, grant: &GrantId) -> Result<(), String> {
        assert_eq!(*grant, self.grant);
        match step.run.shown().contains("changed") {
            true => Err("it is for something else".to_string()),
            false => Ok(()),
        }
    }
}

struct Asks {
    human: Arc<Human>,
    daemon: Daemon,
}

const ASK: &str = r#"{"plan_id": "p-ask", "steps": [{"cmd": "echo 1 >>@/log"},
    {"cmd": "echo ask >>@/log", "taint_inputs": ["tg-01"]}, {"cmd": "echo 3 >>@/log"}]}"#;

impl Asks {
    fn new(name: &str, within: Duration) -> Self {
        let dir = Dir::new(name);
        let plain = Plain::new(&dir.0);
        let human = Arc::new(Human {
            grant: GrantId::generate(),
            decision: Mutex::new(Decision::Pending),
            within,
        });
        let engine = engine_with(&dir, Box::new(plain.clone()));
        let engine = engine.with_gate(Arc::clone(&human) as Arc<dyn Gate>);
        let daemon = Daemon::of(dir, plain, engine);
        Self { human, daemon }
    }

    /// Submit a plan. This comes back when it waits.
    fn submit(&self) -> Json {
        let plan = ASK.replace('@', &self.daemon.dir.0.display().to_string());
        self.daemon.submit(&plan)
    }

    fn decide(&self, decision: Decision) {
        *self.human.decision.lock().unwrap() = decision;
    }

    fn resume(&self, step: &str, grant: &str) -> Json {
        let params = [("plan_id", "p-ask"), ("step_id", step), ("grant_id", grant)];
        let params = json_object(params.map(|(key, value)| (key, value.into())));
        self.daemon.call("plan.resume_after_grant", params)
    }

    fn state(&self) -> String {
        let report = self
            .daemon
            .call("plan.get", json_object([("plan_id", "p-ask".into())]));
        text(&report, "state").to_string()
    }
}

const LONG: Duration = Duration::from_secs(60);

#[test]
fn a_step_that_needs_a_permission_waits_for_exactly_that_one() {
    let asks = Asks::new("st13-grant", LONG);
    let grant = asks.human.grant.to_string();
    let report = asks.submit();
    assert_eq!(text(&report, "state"), "waiting_grant");
    let summary = text(&report, "summary");
    assert!(
        summary.contains(&grant) && summary.contains("s-02"),
        "{summary}"
    );
    assert!(summary.contains("made from a web page"), "{summary}");
    assert_eq!(log(&asks.daemon.dir), "1\n");
    // The right name without a decision, a wrong name, and a wrong step.
    assert_eq!(
        error_code(&asks.resume("s-02", &grant)),
        "PLAN_GRANT_PENDING"
    );
    asks.decide(Decision::Granted);
    let other = GrantId::generate().to_string();
    assert_eq!(
        error_code(&asks.resume("s-02", &other)),
        "PLAN_GRANT_MISMATCH"
    );
    assert_eq!(
        error_code(&asks.resume("s-03", &grant)),
        "PLAN_GRANT_MISMATCH"
    );
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(asks.state(), "waiting_grant");
    let answer = asks.resume("s-02", &grant);
    assert_eq!(text(&answer, "state"), "running", "{answer:?}");
    let report = asks.daemon.call("plan.get", named("p-ask"));
    assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
    assert_eq!(log(&asks.daemon.dir), "1\nask\n3\n");
    // It counts once.
    assert_eq!(
        error_code(&asks.resume("s-02", &grant)),
        "PLAN_GRANT_MISMATCH"
    );
    let store = Store::open(&asks.daemon.dir.0.join("state.db")).unwrap();
    let events = store.events_after("uid:1000", 0).unwrap();
    let events: Vec<_> = events.iter().map(|event| event.kind.name()).collect();
    let of = |name: &str| events.iter().filter(|kind| **kind == name).count();
    assert_eq!((of("grant.required"), of("grant.resolved")), (1, 1));
}

#[test]
fn without_a_permission_the_plan_is_cancelled() {
    let denied = Asks::new("st13-denied", LONG);
    denied.submit();
    denied.decide(Decision::Denied("too dangerous".to_string()));
    let late = Asks::new("st13-late", Duration::from_millis(300));
    late.submit();
    let stopped = Asks::new("st13-stopped", LONG);
    stopped.submit();
    let start = Instant::now();
    stopped.daemon.call("plan.cancel", named("p-ask"));
    assert!(start.elapsed() < Duration::from_millis(500));
    for (asks, why) in [
        (&denied, "too dangerous"),
        (&late, "in time"),
        (&stopped, "cancelled"),
    ] {
        let report = asks.daemon.call("plan.get", named("p-ask"));
        until(|| asks.state() == "cancelled");
        let report = match text(&report, "state") {
            "cancelled" => report,
            _ => asks.daemon.call("plan.get", named("p-ask")),
        };
        assert!(text(&report, "summary").contains(why), "{report:?}");
        assert_eq!(log(&asks.daemon.dir), "1\n");
        assert_eq!(asks.daemon.engine.load(), 0);
        asks.decide(Decision::Granted);
        let grant = asks.human.grant.to_string();
        assert_eq!(
            error_code(&asks.resume("s-02", &grant)),
            "PLAN_GRANT_MISMATCH"
        );
    }
}

#[test]
fn what_nobody_may_do_does_not_run() {
    let asks = Asks::new("st13-never", LONG);
    let report = asks
        .daemon
        .submit(r#"{"steps": [{"cmd": "echo never", "taint_inputs": ["tg-01"]}]}"#);
    assert_eq!(text(&report, "state"), "failed");
    let step = &list(&report, "steps")[0];
    assert_eq!(text(step, "code"), "PLAN_DENIED");
    assert!(text(step, "why").contains("nobody may do that"));
    assert!(asks.daemon.plain.units().is_empty());
}

#[test]
fn a_restart_while_a_step_waits_says_that_it_was_not_run() {
    let asks = Asks::new("st13-again", LONG);
    asks.submit();
    let database = asks.daemon.dir.0.join("state.db");
    let dir = Dir::new("st13-again2");
    std::fs::copy(&database, dir.0.join("state.db")).unwrap();
    let wal = |dir: &Dir| dir.0.join("state.db-wal");
    std::fs::copy(wal(&asks.daemon.dir), wal(&dir)).unwrap();
    let daemon = Daemon::with(
        dir,
        asks.daemon.plain.clone(),
        Box::new(asks.daemon.plain.clone()),
    );
    assert_eq!(daemon.engine.reconcile().unwrap(), 1);
    let report = daemon.call("plan.get", named("p-ask"));
    assert_eq!(text(&report, "state"), "cancelled");
    assert!(text(&report, "summary").contains("s-02 cancelled: It was not run"));
    asks.daemon.call("plan.cancel", named("p-ask"));
}

// 3. Cancelling.

#[test]
fn cancelling_with_rollback_says_that_nothing_was_undone() {
    let daemon = Daemon::new("st13-rollback");
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >>@/log"}, {"cmd": "sleep 60"}]}"#;
    let plan = plan.replace('@', &daemon.dir.0.display().to_string());
    daemon.call("plan.submit", json_object([("plan", json(&plan))]));
    until(|| daemon.plain.units().len() == 2);
    let params = json_object([("plan_id", "p-1".into()), ("rollback", true.into())]);
    let report = daemon.call("plan.cancel", params);
    assert_eq!(text(&report, "state"), "cancelled");
    assert!(list(&report, "rolled_back_steps").is_empty());
    let warnings = to_json_string(&Json::Array(list(&report, "warnings").to_vec()));
    assert!(warnings.contains("Nothing was rolled back"), "{warnings}");
    assert_eq!(log(&daemon.dir), "1\n");
}
