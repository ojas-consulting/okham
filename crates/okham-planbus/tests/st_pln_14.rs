//! ST-PLN.14 — all of `planbusd` together, and what made what.
//!
//! Acceptance criteria (STORIES.md):
//! - Exact `SPEC.md` §8 `p-123` plan submits and runs end-to-end with zero extra fields.
//! - Provenance edge recorded for completed step linking `plan_id`, `step_id`, and `cmd`.
//! - Swapping mock/production `CloneBackend`/`BudgetEnforcer`/`AuditSink` requires zero RPC
//!   changes.
//!
//! There is no `BudgetEnforcer` here: budgets of tokens and money were given up, and the
//! limits of a step are properties of its unit (ST-PLN.6). `plan.clone.*` is in
//! `st_pln_12.rs`, where the copies are.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, json, outcome, text, until, Always, Daemon, Dir, Heard, Plain};
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ipc::{
    json_object, success_response, to_json_string, IpcServer, Json, Router, RpcError,
};
use okham_core::seams::mock::{InMemoryAuditSink, InMemoryCloneBackend};
use okham_objstore::provenance::{Direction, Provenance, Search};
use okham_planbus::lineage::{changed, installed, Lineage, Objstored};
use okham_planbus::runner::End;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The plan in SPEC.md, letter by letter apart from the comments.
fn from_the_spec() -> String {
    let spec = concat!(env!("CARGO_MANIFEST_DIR"), "/../../SPEC.md");
    let spec = std::fs::read_to_string(spec).unwrap();
    let start = spec.find("{ \"plan_id\": \"p-123\"").expect("the plan");
    let end = spec[start..].find("\n\n").unwrap();
    spec[start..start + end].to_string()
}

#[test]
fn the_plan_in_the_spec_runs_as_it_is() {
    let dir = Dir::new("st14-spec");
    let plain = Plain::new(&dir.0);
    let runner = Always(outcome(End::Exited(0), "ok\n"));
    let daemon = Daemon::with(dir, plain, Box::new(runner));
    let report = daemon.submit(&from_the_spec());
    assert_eq!(text(&report, "plan_id"), "p-123");
    assert_eq!(
        text(&report, "summary"),
        "1 step succeeded and 1 check passed."
    );
    assert!(report.get("warnings").is_none(), "{report:?}");
}

/// Nobody is there to say yes, and `apt-get install nginx` would ask.
#[test]
fn steps_and_not_checks_get_the_answers_for_apt() {
    let dir = Dir::new("st14-apt");
    let plain = Plain::new(&dir.0);
    let engine = engine_with(&dir, Box::new(plain.clone())).with_apt("/some/apt.conf".into());
    let daemon = Daemon::of(dir, plain, engine);
    let report = daemon.submit(
        r#"{"steps": [{"cmd": "echo =$APT_CONFIG", "checks": ["test -z \"$APT_CONFIG\""]}]}"#,
    );
    assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
    assert!(to_json_string(&report).contains("=/some/apt.conf"));
}

#[test]
fn every_step_that_ran_is_recorded_with_its_command() {
    let dir = Dir::new("st14-edges");
    let plain = Plain::new(&dir.0);
    let heard = Arc::new(Heard::default());
    let engine = engine_with(&dir, Box::new(plain.clone()));
    let engine = engine.with_lineage(Arc::clone(&heard) as Arc<dyn Lineage>);
    let daemon = Daemon::of(dir, plain, engine);
    daemon.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo a"}, {"cmd": "PASSWORD=hunter2 false"},
        {"cmd": "echo never"}]}"#,
    );
    let edges = heard.0.lock().unwrap();
    assert_eq!(edges.len(), 2, "{edges:?}");
    let edge = &edges[0];
    assert_eq!(text(edge, "subject_uri"), "plan:p-1/step:s-01");
    assert_eq!(text(edge, "object_uri"), "plan:p-1");
    assert_eq!(
        (text(edge, "plan_id"), text(edge, "step_id")),
        ("p-1", "s-01")
    );
    assert_eq!(text(edge, "cmd"), "echo a");
    assert_eq!(text(edge, "unit"), daemon.plain.units()[0]);
    // It has failed, but it ran.
    assert_eq!(text(&edges[1], "step_id"), "s-02");
    assert!(!to_json_string(&edges[1]).contains("hunter2"));

    // The real store takes them, and leads from a package to the plan.
    let dir = Dir::new("st14-store");
    let store = Provenance::new(&dir.0);
    for edge in edges.iter() {
        store.record(edge).unwrap();
    }
    for edge in changed(&["+nginx 1.26".to_string()], edge) {
        store.record(&edge).unwrap();
    }
    let search = Search {
        uri: "package:nginx",
        direction: Direction::Ancestors,
        max_depth: 5,
        task: None,
    };
    let found = to_json_string(&store.lineage(&search, |_| None).unwrap());
    for part in [
        "plan:p-1/step:s-01",
        "\"plan:p-1\"",
        "echo a",
        "installed_by",
    ] {
        assert!(found.contains(part), "{part}: {found}");
    }
}

#[test]
fn a_step_that_did_not_start_has_made_nothing() {
    let dir = Dir::new("st14-never");
    let plain = Plain::new(&dir.0);
    let heard = Arc::new(Heard::default());
    let never = Always(outcome(End::NotStarted("no".to_string()), ""));
    let engine = engine_with(&dir, Box::new(never));
    let engine = engine.with_lineage(Arc::clone(&heard) as Arc<dyn Lineage>);
    let report = Daemon::of(dir, plain, engine).submit(r#"{"steps": [{"cmd": "true"}]}"#);
    assert_eq!(text(&report, "state"), "failed");
    assert!(heard.0.lock().unwrap().is_empty());
}

#[test]
fn packages_are_what_is_different_in_the_status_of_dpkg() {
    let entry = |name: &str, state: &str, version: &str| {
        format!("Package: {name}\nStatus: install ok {state}\nArchitecture: all\nVersion: {version}\nDescription: x\n Version: 9\n\n")
    };
    let before = entry("a", "installed", "1")
        + &entry("b", "installed", "1")
        + &entry("c", "installed", "1");
    let after = entry("a", "installed", "2")
        + &entry("b", "installed", "1")
        + &entry("d", "installed", "4")
        + &entry("e", "half-configured", "5")
        + &entry("c", "config-files", "1");
    let changes = installed(&before).changes(&installed(&after));
    assert_eq!(changes, ["a 1 -> 2", "+d 4", "-c"]);
    let step = json_object([
        ("subject_uri", "plan:p-1/step:s-01".into()),
        ("cmd", "x".into()),
        ("plan_id", "p-1".into()),
    ]);
    let edges = changed(&changes, &step);
    let short: Vec<_> = edges
        .iter()
        .map(|edge| {
            (
                text(edge, "subject_uri"),
                text(edge, "relation"),
                text(edge, "object_uri"),
            )
        })
        .collect();
    let step = "plan:p-1/step:s-01";
    assert_eq!(
        short,
        [
            ("package:a", "modified_by", step),
            ("package:d", "installed_by", step),
            ("package:c", "modified_by", step),
        ]
    );
    // Everything else is at the step already.
    let short = |edge: &Json| edge.get("cmd").or(edge.get("plan_id")).is_none();
    assert!(edges.iter().all(short));
}

/// `objstored` may start later or restart. That delays nobody.
#[test]
fn what_objstored_cannot_take_now_it_gets_later_and_once() {
    let dir = Dir::new("st14-late");
    let socket = dir.0.join("objstore.sock");
    let start = Instant::now();
    let lineage = Objstored::start(socket.clone()).unwrap();
    let edge = |id: &str| json_object([("subject_uri", id.into())]);
    lineage.record(vec![edge("a"), edge("refused"), edge("b")]);
    assert!(start.elapsed() < Duration::from_millis(200));
    std::thread::sleep(Duration::from_millis(300));
    // It ends after the first of them.
    let first = UnixListener::bind(&socket).unwrap();
    let (mut peer, _) = first.accept().unwrap();
    let mut line = String::new();
    let mut reader = BufReader::new(peer.try_clone().unwrap());
    reader.read_line(&mut line).unwrap();
    assert!(line.contains(r#""subject_uri":"a""#), "{line}");
    let id = json(&line).get("id").cloned().unwrap();
    writeln!(
        peer,
        "{}",
        to_json_string(&success_response(id, Json::Null))
    )
    .unwrap();
    drop((peer, reader, first));
    std::fs::remove_file(&socket).unwrap();
    let heard = Arc::new(Heard::default());
    let hears = Arc::clone(&heard);
    let mut router = Router::new();
    router.register("provenance.record", move |_, params| {
        let edge = params.clone();
        let refused = text(&edge, "subject_uri") == "refused";
        hears.record(vec![edge]);
        match refused {
            true => Err(RpcError::new(-32000, "no")),
            false => Ok(Json::Null),
        }
    });
    let me = PeerAuthenticator::new(AccessPolicy::same_user());
    let server = IpcServer::bind(&socket, Arc::new(router), me).unwrap();
    std::thread::spawn(move || server.serve());
    lineage.record(vec![edge("c")]);
    until(|| heard.0.lock().unwrap().len() >= 3);
    let heard = heard.0.lock().unwrap();
    let all: Vec<_> = heard.iter().map(|edge| text(edge, "subject_uri")).collect();
    assert_eq!(all, ["refused", "b", "c"]);
}

/// The same calls give answers of the same form, whatever is behind them.
#[test]
fn other_parts_need_no_other_calls() {
    let fields = |json: &Json| match json {
        Json::Object(fields) => fields.iter().map(|(key, _)| key.clone()).collect(),
        _ => Vec::new(),
    };
    let calls = |daemon: &Daemon| {
        let plan = |mode: &str| {
            let plan = format!(r#"{{"mode": "{mode}", "steps": [{{"argv": ["true"]}}]}}"#);
            json_object([("plan", json(&plan)), ("wait_s", 20.into())])
        };
        let tried = daemon.call("plan.dry_run", plan("dry_run"));
        assert_eq!(text(&tried, "state"), "awaiting_confirm", "{tried:?}");
        let ran = daemon.call("plan.submit", plan("execute"));
        assert_eq!(text(&ran, "state"), "succeeded", "{ran:?}");
        let health = daemon.call("health", json_object([]));
        (fields(&tried), fields(&ran), fields(&health))
    };
    let dir = Dir::new("st14-mock");
    let plain = Plain::new(&dir.0);
    let sink = InMemoryAuditSink::default();
    let engine = engine_with(&dir, Box::new(plain.clone()))
        .with_clones(Arc::new(InMemoryCloneBackend::default()))
        .with_audit(AuditTrail::new(Box::new(sink)));
    let mock = calls(&Daemon::of(dir, plain, engine));

    let dir = Dir::new("st14-real");
    let plain = Plain::new(&dir.0);
    let clones = common::clones(&dir);
    let file = dir.0.join("audit.jsonl");
    let sink = okham_core::audit_sink::LocalJsonlAuditSink::open(&file, 1 << 20).unwrap();
    let engine = engine_with(&dir, Box::new(plain.clone()))
        .with_clones(Arc::new(clones))
        .with_audit(AuditTrail::new(Box::new(sink)));
    // Only root is somebody in there.
    let daemon = Daemon::of(dir, plain, engine).of_root();
    assert_eq!(calls(&daemon), mock);
    assert!(std::fs::read_to_string(file)
        .unwrap()
        .contains("step.started"));
}
