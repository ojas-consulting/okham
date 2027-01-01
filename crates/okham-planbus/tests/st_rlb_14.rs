//! ST-RLB.14 — steps that nothing can undo.
//!
//! Acceptance criteria (STORIES.md):
//! - Failing step marked `non_snapshot_atomic: true` emits `rolled_back: false` and explicit
//!   irreversible warning.
//! - `planbusd` never reports rollback succeeded for a `non_snapshot_atomic` step.
//! - Audit record carries the non-reversible flag and warning prose.
//!
//! Such a step is named before it runs, and the plan waits for `plan confirm` (ADR-64).

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{
    clones, engine_with, json, list, plan, text, until, Crash, Daemon, Dir, Plain, Served,
};
use okham_core::audit_trail::AuditTrail;
use okham_core::ids::{PlanId, StepId, Ulid};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_databus::registry::Registry;
use okham_planbus::events::Kind;
use okham_planbus::outside;
use okham_planbus::store::{Key, PlanState, StepState, Store};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct Shared(Arc<InMemoryAuditSink>);

impl AuditSink for Shared {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

fn good(schema: &str, json: &Json) {
    let registry = Registry::load(None).unwrap();
    let checked = registry.get(schema).unwrap().check(json);
    assert!(checked.is_ok(), "{checked:?} {}", to_json_string(json));
}

fn confirm(daemon: &Daemon, report: &Json) -> Json {
    let id = text(report, "plan_id").into();
    let params = json_object([("plan_id", id), ("wait_s", 60.into())]);
    let report = daemon.call("plan.confirm", params);
    good("planbus.report.v1", &report);
    report
}

/// Why a step with this command cannot be undone.
fn reason(cmd: &str) -> Option<String> {
    let step = json_object([("cmd", cmd.into())]);
    let steps = json_object([("steps", Json::Array(vec![step]))]);
    outside::reason(&plan(&to_json_string(&steps)).steps[0])
}

#[test]
fn it_is_named_and_nothing_runs_before_somebody_says_yes() {
    let daemon = Daemon::new("st14r-gate");
    let sent = daemon.dir.0.join("sent");
    let report = daemon.submit(&format!(
        r#"{{"steps": [{{"cmd": "true"}},
            {{"cmd": "echo x >>{}", "non_snapshot_atomic": true}}]}}"#,
        sent.display()
    ));
    good("planbus.report.v1", &report);
    assert_eq!(text(&report, "state"), "awaiting_confirm");
    // The caller wanted it to run, and it did not.
    assert_eq!(report.get("ok"), Some(&false.into()));
    let summary = text(&report, "summary");
    assert!(summary.contains("Nothing was run"), "{summary}");
    assert!(summary.contains("s-02 cannot be undone"), "{summary}");
    let next = format!("plan confirm {}", text(&report, "plan_id"));
    assert_eq!(text(&report, "next"), next);
    assert!(daemon.plain.units().is_empty());

    let report = confirm(&daemon, &report);
    assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
    assert_eq!(std::fs::read_to_string(sent).unwrap(), "x\n");
}

#[test]
fn a_plan_without_such_a_step_runs_at_once() {
    let daemon = Daemon::new("st14r-plain");
    for more in ["", r#", "non_snapshot_atomic": false"#] {
        let plan = format!(r#"{{"steps": [{{"cmd": "true"{more}}}]}}"#);
        assert_eq!(text(&daemon.submit(&plan), "state"), "succeeded");
    }
}

#[test]
fn a_failure_says_that_it_was_not_undone_in_the_report_the_event_and_the_audit_log() {
    let sink = Arc::new(InMemoryAuditSink::default());
    let dir = Dir::new("st14r-fail");
    let engine = engine_with(&dir, Box::new(Plain::new(&dir.0)));
    let trail = AuditTrail::new(Box::new(Shared(Arc::clone(&sink))));
    let served = Served::of(dir, engine.with_audit(trail));
    let noise = "word ".repeat(200);
    let waits = served.submit(&format!(
        r#"{{"plan_id": "p-mail", "steps": [{{"cmd": "echo {noise}; exit 3",
            "non_snapshot_atomic": true}}]}}"#
    ));
    assert_eq!(text(&waits, "state"), "awaiting_confirm");
    let params = r#"{"plan_id": "p-mail", "wait_s": 60}"#;
    let report = served.call("plan.confirm", json(params));
    good("planbus.report.v1", &report);
    let step = &list(&report, "steps")[0];
    assert_eq!(step.get("rolled_back"), Some(&false.into()));
    assert!(text(step, "warning").contains("cannot be undone"));

    let (events, _) = served.events(r#"{"plan_id": "p-mail", "wait_s": 5}"#);
    let failed = events
        .iter()
        .find(|event| text(event, "type") == "step.failed")
        .expect("the event");
    good("planbus.event.v1", failed);
    assert_eq!(failed.get("rolled_back"), Some(&false.into()));
    // Also when the command has printed a lot.
    let summary = text(failed, "summary");
    assert!(summary.contains("cannot be undone"), "{summary}");
    assert!(summary.contains("Exit code 3"), "{summary}");
    let others = events.iter().filter(|event| *event != failed);
    assert!(others
        .map(|event| event.get("rolled_back"))
        .all(|flag| flag.is_none()));

    let written = sink.events();
    let of = |kind: &str| {
        let event = written.iter().find(|event| event.event_type == kind);
        &event.unwrap_or_else(|| panic!("no {kind}")).detail
    };
    for kind in ["step.started", "step.failed"] {
        assert_eq!(of(kind).get("non_reversible"), Some(&true.into()));
        assert!(text(of(kind), "warning").contains("cannot be undone"));
    }
    assert_eq!(of("step.failed").get("rolled_back"), Some(&false.into()));
}

#[test]
fn an_event_from_the_database_says_the_same_as_one_from_memory() {
    let dir = Dir::new("st14r-old");
    let store = Store::open(&dir.0.join("state.db")).unwrap();
    // Nothing stays in memory.
    let mut store = store.keep_events(1, 1000);
    let key = started(&mut store, true);
    let failed = json(r#"{"why": "No."}"#);
    let step = StepId::parse("s-01").unwrap();
    store
        .set_step(&key, &step, StepState::Failed, Some(&failed))
        .unwrap();
    let events = store.events_after(&key.owner, 0).unwrap();
    assert_eq!(events.last().unwrap().rolled_back, Some(false));
    assert_eq!(events[0].rolled_back, None);
}

/// A plan with one step that runs.
fn started(store: &mut Store, is_outside: bool) -> Key {
    let key = Key {
        owner: "uid:1000".to_string(),
        plan_id: PlanId::generate(),
    };
    let plan = format!(r#"{{"steps": [{{"cmd": "true", "non_snapshot_atomic": {is_outside}}}]}}"#);
    let step = StepId::parse("s-01").unwrap();
    store
        .create(&key, &Ulid::generate(), &json(&plan), &[&step], &[])
        .unwrap();
    store.set_plan(&key, PlanState::Validating).unwrap();
    store.set_plan(&key, PlanState::Running).unwrap();
    store
        .set_step(&key, &step, StepState::Running, None)
        .unwrap();
    key
}

/// The store adds it, so whoever ends a step cannot forget it. That is also how a step ends
/// that ran when `planbusd` was stopped.
#[test]
fn however_such_a_step_ends_early_it_is_not_reported_as_undone() {
    let dir = Dir::new("st14r-store");
    let mut store = Store::open(&dir.0.join("state.db")).unwrap();
    let step = StepId::parse("s-01").unwrap();
    for (is_outside, state) in [
        (true, StepState::Failed),
        (true, StepState::Cancelled),
        (false, StepState::Failed),
    ] {
        let key = started(&mut store, is_outside);
        let told = store.tell(&key, Kind::StepRolledBack, Some(&step), "It is undone.");
        assert_eq!(told.is_err(), is_outside, "{told:?}");
        // Even if somebody claims it.
        let claim = json(r#"{"why": "No.", "rolled_back": true}"#);
        store.set_step(&key, &step, state, Some(&claim)).unwrap();
        let result = store.get(&key).unwrap().steps[0].result.clone();
        assert_eq!(result.get("rolled_back"), Some(&(!is_outside).into()));
        assert_eq!(result.get("warning").is_some(), is_outside);
        assert_eq!(text(&result, "why"), "No.");
    }
    // It was refused before it ran.
    let steps = r#"{"steps": [{"cmd": "true", "non_snapshot_atomic": true}]}"#;
    let key = Key {
        owner: "uid:1000".to_string(),
        plan_id: PlanId::generate(),
    };
    let run = Ulid::generate();
    store
        .create(&key, &run, &json(steps), &[&step], &[])
        .unwrap();
    let why = json(r#"{"why": "No."}"#);
    store
        .set_step(&key, &step, StepState::Failed, Some(&why))
        .unwrap();
    assert_eq!(store.get(&key).unwrap().steps[0].result, why);
}

#[test]
fn a_step_that_never_ran_has_nothing_to_warn_of() {
    let daemon = Daemon::new("st14r-never");
    let report = daemon
        .submit(r#"{"steps": [{"cmd": "false"}, {"cmd": "true", "non_snapshot_atomic": true}]}"#);
    let report = confirm(&daemon, &report);
    assert_eq!(text(&report, "state"), "failed");
    let all = to_json_string(&report);
    assert!(
        !all.contains("undone") && !all.contains("rolled_back"),
        "{all}"
    );
}

#[test]
fn a_plan_that_fails_later_names_what_stays() {
    let daemon = Daemon::new("st14r-later");
    let report = daemon.submit(
        r#"{"steps": [{"cmd": "true", "non_snapshot_atomic": true}, {"cmd": "true"},
            {"cmd": "false"}]}"#,
    );
    let summary = confirm(&daemon, &report);
    let summary = text(&summary, "summary");
    assert!(summary.contains("s-01 cannot be undone"), "{summary}");
}

#[test]
fn a_check_of_the_plan_names_it_too() {
    let daemon = Daemon::new("st14r-check");
    let plan =
        json(r#"{"steps": [{"cmd": "mail -s hi root </dev/null", "checks": ["test -e /"]}]}"#);
    let answer = daemon.call("plan.check", json_object([("plan", plan)]));
    let warnings = to_json_string(answer.get("warnings").unwrap());
    assert!(warnings.contains("s-01 cannot be undone"), "{warnings}");
    assert!(warnings.contains("plan confirm"), "{warnings}");
}

#[test]
fn a_trial_does_not_do_it_and_says_so() {
    let dir = Dir::new("st14r-trial");
    let plain = Plain::new(&dir.0);
    let copies = clones(&dir);
    let engine = engine_with(&dir, Box::new(plain.clone())).with_clones(Arc::new(copies));
    let daemon = Daemon::of(dir, plain, engine).of_root();
    let steps = r#""steps": [{"cmd": "true"}, {"cmd": "false", "non_snapshot_atomic": true}]"#;
    let plan = json(&format!("{{{steps}}}"));
    let params = json_object([("plan", plan), ("wait_s", 60.into())]);
    let report = daemon.call("plan.dry_run", params);
    good("planbus.report.v1", &report);
    assert_eq!(text(&report, "state"), "awaiting_confirm", "{report:?}");
    // That was asked for.
    assert_eq!(report.get("ok"), Some(&true.into()));
    let diffs = list(&report, "step_diffs");
    assert_eq!(diffs.len(), 1);
    assert_eq!(text(&diffs[0], "step_id"), "s-02");
    assert!(text(&diffs[0], "warning").contains("cannot be undone"));
    let summary = text(&report, "summary");
    assert!(summary.contains("1 step went well"), "{summary}");
    assert!(summary.contains("s-02 was not tried"), "{summary}");

    // A trial that went well is no yes to that.
    let report = daemon.submit(&format!(r#"{{"dry_run_first": true, {steps}}}"#));
    assert_eq!(text(&report, "state"), "awaiting_confirm", "{report:?}");
    assert_eq!(report.get("ok"), Some(&false.into()));
    assert!(daemon.plain.units().is_empty());
}

#[test]
fn it_never_runs_ahead_of_time() {
    let dir = Dir::new("st14r-ahead");
    let plain = Plain::new(&dir.0);
    let copies = clones(&dir);
    let engine = engine_with(&dir, Box::new(plain.clone())).with_clones(Arc::new(copies));
    let daemon = Daemon::of(dir, plain, engine).of_root();
    let done = daemon.submit(r#"{"steps": [{"cmd": "true"}]}"#);
    let candidates =
        json(r#"[{"confidence": 1, "steps": [{"cmd": "true", "non_snapshot_atomic": true}]}]"#);
    let params = json_object([
        ("plan_id", text(&done, "plan_id").into()),
        ("candidates", candidates),
    ]);
    let answer = to_json_string(&daemon.call("plan.speculate", params));
    assert!(answer.contains("skipped"), "{answer}");
    assert!(answer.contains("cannot be undone"), "{answer}");
}

#[test]
fn the_program_says_with_its_exit_code_that_the_plan_waits() {
    let served = Served::new("st14r-code");
    let args = ["submit", "--step=curl -d x http://127.0.0.1:9/"];
    let (reports, code) = served.plan(&args);
    assert_eq!(code, 3, "{reports:?}");
    let id = text(&reports[0], "plan_id");
    let (_, code) = served.plan(&["cancel", id]);
    assert_eq!(code, 0);
    let (reports, code) = served.plan(&["submit", "--watch", args[1]]);
    assert_eq!(code, 3, "{reports:?}");
    until(|| served.plan(&["status"]).1 == 3);
}

#[test]
fn what_usually_leaves_the_system_is_noticed() {
    for (cmd, part) in [
        ("curl -X POST https://example.org/hook", "curl"),
        ("curl -XDELETE https://example.org/1", "curl"),
        ("curl --request=PUT https://example.org/1", "curl"),
        ("curl -sSd a=1 https://example.org/", "curl"),
        ("curl --data-binary @f https://example.org/", "curl"),
        ("curl --json '{}' https://example.org/", "curl"),
        ("curl -fsS -F a=@b https://example.org/", "curl"),
        ("curl -T f ftp://example.org/", "curl"),
        ("cd /tmp && sudo curl -d @f https://example.org/", "curl"),
        ("wget --post-data=a https://example.org/", "wget"),
        ("wget --method=DELETE https://example.org/", "wget"),
        ("echo hi | mail -s hi root", "mail"),
        ("/usr/sbin/sendmail root <f", "sendmail"),
        ("ssh host uptime", "ssh"),
        ("scp a host:b", "scp"),
        ("rsync -a a/ host:b/", "rsync"),
        ("git push origin main", "git push"),
        ("git -C /srv/app push", "git push"),
        ("psql -c 'DELETE FROM t'", "psql"),
        ("mysql shop <dump.sql", "mysql"),
        ("redis-cli set a 1", "redis-cli"),
        ("sudo -u postgres psql -f a.sql", "psql"),
        ("runuser -u postgres -- createdb shop", "createdb"),
    ] {
        let why = reason(cmd).unwrap_or_else(|| panic!("not noticed: {cmd}"));
        assert!(why.contains(part), "{cmd}: {why}");
    }
}

/// The parts of a line are what `bash` makes of it.
#[test]
fn quotes_and_nested_commands_do_not_hide_it() {
    for cmd in [
        "curl 'https://example.org/?a=1&b=2' -d x",
        "curl https://example.org/ 2>&1 -d x",
        "X=\"$(curl -d x https://example.org/)\"",
        "for i in 1 2; do ssh h$i reboot; done",
        "bash -c 'cd /; mail root <f'",
        "timeout 5 sudo -u bob ssh host true",
        "psql -c 'select 1; delete from t'",
        "cat <<EOF >f\nhello\nEOF\nssh host true",
        "# a comment\nssh host true",
    ] {
        assert!(reason(cmd).is_some(), "{cmd}");
    }
    for cmd in [
        "git commit -m 'fix; ssh host'",
        "echo \"a | mail b\"",
        "cat <<'EOF' >f\nssh host true\nEOF\ntrue",
        "true # ssh host true",
        "echo ssh host",
    ] {
        assert_eq!(reason(cmd), None, "{cmd}");
    }
}

/// A question that is not needed costs a round trip.
#[test]
fn what_only_reads_or_stays_here_needs_no_yes() {
    for cmd in [
        "curl -fsS https://example.org/f -o f",
        "curl -I https://example.org/",
        "curl -X GET https://example.org/",
        "curl --compressed --fail https://example.org/",
        "wget -q https://example.org/f",
        "wget --method=GET https://example.org/f",
        "apt-get install -y curl openssh-client postgresql mailutils",
        "ls /etc/ssh; which mail",
        "systemctl restart ssh",
        "rsync -a a/ b/",
        "git pull",
        "git log --grep push",
        "psql -c 'SELECT count(*) FROM t'",
        "psql -Atc 'select 1'",
        "psql --version",
        "mysql -e 'SHOW TABLES'",
        "redis-cli ping",
        "redis-cli get a",
    ] {
        assert_eq!(reason(cmd), None, "{cmd}");
    }
}

#[test]
fn the_plan_knows_better_than_a_guess() {
    let of = |more: &str| {
        let text = format!(r#"{{"steps": [{{"cmd": "ssh host uptime", {more}}}]}}"#);
        outside::reason(&plan(&text).steps[0])
    };
    assert_eq!(of(r#""non_snapshot_atomic": false"#), None);
    assert_eq!(of(r#""impact_class": "read_only""#), None);
    assert!(of(r#""impact_class": "read_only", "non_snapshot_atomic": true"#).is_some());
    assert!(of(r#""impact_class": "user_data""#).is_some());
}

/// A database from before this has no column for it.
#[test]
fn an_older_database_is_taken_over() {
    let dir = Dir::new("st14r-upgrade");
    let path = dir.0.join("state.db");
    drop(Store::open(&path).unwrap());
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch("ALTER TABLE events DROP COLUMN rolled_back")
        .unwrap();
    drop(connection);
    let mut store = Store::open(&path).unwrap();
    let key = started(&mut store, true);
    assert!(!store.events_after(&key.owner, 0).unwrap().is_empty());
}

/// `curl` fails when the server says so, although the server has kept what it got.
#[test]
fn nobody_is_told_to_simply_do_it_again() {
    let daemon = Daemon::new("st14r-again");
    let next = |plan: &str| {
        let report = daemon.submit(plan);
        let report = match text(&report, "state") {
            "awaiting_confirm" => confirm(&daemon, &report),
            _ => report,
        };
        text(&report, "next").to_string()
    };
    let told = next(r#"{"steps": [{"cmd": "false", "non_snapshot_atomic": true}]}"#);
    assert!(told.contains("s-01 may have done it already"), "{told}");
    let told = next(r#"{"steps": [{"cmd": "false"}]}"#);
    assert!(!told.contains("already"), "{told}");
}

#[test]
fn a_step_that_a_crash_ended_is_in_the_audit_log_too() {
    let dir = Dir::new("st14r-crash");
    let plain = Plain::new(&dir.0);
    let over = Arc::new(AtomicBool::new(false));
    let runner = Crash {
        inner: Box::new(plain.clone()),
        what: "-s01",
        after: false,
        over: Arc::clone(&over),
    };
    let first = Daemon::with(dir, plain, Box::new(runner));
    let waits = first
        .submit(r#"{"plan_id": "p-1", "steps": [{"cmd": "true", "non_snapshot_atomic": true}]}"#);
    assert_eq!(text(&waits, "state"), "awaiting_confirm");
    first.call("plan.confirm", json(r#"{"plan_id": "p-1"}"#));
    until(|| over.load(Ordering::SeqCst));
    let Daemon { dir, .. } = first;
    let sink = Arc::new(InMemoryAuditSink::default());
    let trail = AuditTrail::new(Box::new(Shared(Arc::clone(&sink))));
    let engine = engine_with(&dir, Box::new(Plain::new(&dir.0))).with_audit(trail);
    let second = Daemon::of(Dir::new("st14r-crash2"), Plain::new(&dir.0), engine);
    assert_eq!(second.engine.reconcile().unwrap(), 1);
    let report = second.call("plan.get", json(r#"{"plan_id": "p-1", "wait_s": 20}"#));
    let step = &list(&report, "steps")[0];
    assert_eq!(step.get("rolled_back"), Some(&false.into()), "{report:?}");
    let events = sink.events();
    let failed = events
        .iter()
        .find(|event| event.event_type == "step.failed")
        .expect("the record");
    assert_eq!(failed.detail.get("rolled_back"), Some(&false.into()));
    assert_eq!(failed.detail.get("non_reversible"), Some(&true.into()));
}
