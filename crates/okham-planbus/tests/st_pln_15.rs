//! ST-PLN.15 — the `plan` program.
//!
//! Acceptance criteria (STORIES.md):
//! - `plan submit plan.json --watch` prints push events live without polling `plan.get`.
//! - `plan dry-run` outputs structured diff report and check lint warnings.
//! - Subcommand outputs pass `databus validate`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, error_code, json, list, text, types, until, Dir, Plain, Served};
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ipc::{to_json_string, IpcServer, Json, Router};
use okham_core::seams::mock::InMemoryCloneBackend;
use okham_databus::registry::Registry;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// With copies that only know `true`, `false` and `touch`.
fn served(name: &str) -> Served {
    let dir = Dir::new(name);
    let engine = engine_with(&dir, Box::new(Plain::new(&dir.0)));
    let engine = engine.with_clones(Arc::new(InMemoryCloneBackend::default()));
    Served::of(dir, engine)
}

/// What `databus validate --schema=ID` says to these lines.
fn valid(id: &str, lines: &[Json]) {
    let text: String = lines
        .iter()
        .map(|line| to_json_string(line) + "\n")
        .collect();
    let registry = Registry::load(None).unwrap();
    let count = registry.validate(id, &mut text.as_bytes());
    assert_eq!(count.expect(&text), lines.len() as u64);
}

fn file(served: &Served, plan: &str) -> String {
    let file = served.dir.0.join("plan.json");
    std::fs::write(&file, plan).unwrap();
    file.display().to_string()
}

#[test]
fn watching_shows_every_event_when_it_happens() {
    let served = served("st15-watch");
    let plan = file(
        &served,
        r#"{"plan_id": "p-1", "steps": [{"cmd": "sleep 2"}, {"cmd": "exit 3"}]}"#,
    );
    let start = Instant::now();
    let mut program = Command::new(env!("CARGO_BIN_EXE_plan"))
        .args(["submit", &plan, "--watch"])
        .env("OKHAM_PLANBUS_SOCKET", &served.socket)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut events = Vec::new();
    let mut early = 0;
    for line in BufReader::new(program.stdout.take().unwrap()).lines() {
        events.push(json(&line.unwrap()));
        early += usize::from(start.elapsed() < Duration::from_millis(1500));
    }
    assert_eq!(
        types(&events),
        [
            "plan.accepted",
            "step.started",
            "step.succeeded",
            "step.started",
            "step.failed",
            "plan.done"
        ]
    );
    assert_eq!(early, 2, "while the first step runs");
    assert_eq!(program.wait().unwrap().code(), Some(1), "as without it");
    valid("planbus.event.v1", &events);
}

#[test]
fn watching_is_one_subscription_and_no_question_after_that() {
    let dir = Dir::new("st15-calls");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut router = Router::new();
    let heard = Arc::clone(&calls);
    router.register("plan.submit", move |_, params| {
        let wait = params.get("wait_s").and_then(Json::as_i64);
        heard.lock().unwrap().push(format!("submit {wait:?}"));
        Ok(json(
            r#"{"ok": true, "plan_id": "p-7", "state": "running"}"#,
        ))
    });
    let heard = Arc::clone(&calls);
    router.register_stream("plan.events.subscribe", move |_, params, stream| {
        let plan = text(params, "plan_id").to_string();
        heard.lock().unwrap().push(format!("subscribe {plan}"));
        for seq in 1..=3 {
            let event = format!(r#"{{"seq": {seq}, "type": "step.started", "summary": "x"}}"#);
            stream.send(&json(&event)).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(json(r#"{"ok": true, "state": "succeeded"}"#))
    });
    let me = PeerAuthenticator::new(AccessPolicy::same_user());
    let socket = dir.0.join("planbus.sock");
    let server = IpcServer::bind(&socket, Arc::new(router), me).unwrap();
    std::thread::spawn(move || server.serve());
    let out = Command::new(env!("CARGO_BIN_EXE_plan"))
        .args(["submit", "--watch", "--step=true"])
        .env("OKHAM_PLANBUS_SOCKET", &socket)
        .output()
        .unwrap();
    assert_eq!(out.stdout.split(|byte| *byte == b'\n').count(), 4);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(*calls.lock().unwrap(), ["submit Some(0)", "subscribe p-7"]);
}

#[test]
fn a_plan_that_is_not_taken_says_so_also_when_somebody_watches() {
    let served = served("st15-refused");
    let plan = file(&served, r#"{"steps": []}"#);
    let (lines, code) = served.plan(&["submit", "--watch", &plan]);
    assert_eq!((lines.len(), code), (1, 2));
    assert_eq!(error_code(&lines[0]), "PLAN_INVALID");
    let slow = file(&served, r#"{"steps": [{"cmd": "sleep 3"}]}"#);
    let (events, code) = served.plan(&["submit", "--watch", "--wait=1", &slow]);
    assert_eq!((events.len(), code), (2, 75), "it goes on");
    // There is nothing to watch in the others.
    let (lines, code) = served.plan(&["status", "--watch"]);
    assert_eq!((error_code(&lines[0]), code), ("PLAN_USAGE", 2));
}

#[test]
fn the_command_line_wins_over_the_mode_in_the_plan() {
    let served = served("st15-mode");
    let dry = file(
        &served,
        r#"{"mode": "dry_run", "steps": [{"argv": ["true"]}]}"#,
    );
    let state = |args: &[&str]| {
        let (lines, code) = served.plan(args);
        assert_eq!((lines.len(), code), (1, 0), "{lines:?}");
        text(&lines[0], "state").to_string()
    };
    assert_eq!(state(&["submit", &dry]), "awaiting_confirm");
    assert_eq!(state(&["submit", "--execute", &dry]), "succeeded");
    let real = file(&served, r#"{"steps": [{"argv": ["true"]}]}"#);
    assert_eq!(state(&["submit", "--dry-run", &real]), "awaiting_confirm");
    for both in [["submit", "--dry-run"], ["dry-run", "--wait=9"]] {
        let (lines, code) = served.plan(&[both[0], both[1], "--execute", &real]);
        assert_eq!((error_code(&lines[0]), code), ("PLAN_USAGE", 2));
    }
    let (events, code) = served.plan(&["dry-run", "--watch", &real]);
    assert_eq!(types(&events), ["plan.accepted", "plan.dry_run.ready"]);
    assert_eq!(code, 0);
}

#[test]
fn a_dry_run_shows_what_changes_and_which_checks_say_little() {
    let served = served("st15-dry");
    let plan = r#"{"steps": [{"argv": ["touch", "/etc/new"]}]}"#;
    let (lines, code) = served.plan(&["dry-run", &file(&served, plan)]);
    assert_eq!(code, 0, "{lines:?}");
    let report = &lines[0];
    let diffs = to_json_string(&Json::Array(list(report, "step_diffs").to_vec()));
    assert!(diffs.contains("\"added\":[\"/etc/new\"]"), "{diffs}");
    assert!(!list(report, "check_lint").is_empty());
    valid("planbus.report.v1", &lines);
}

#[test]
fn copies_can_be_listed_made_real_and_thrown_away() {
    let served = served("st15-clones");
    let plan = |id: &str| {
        let plan = format!(
            r#"{{"plan_id": "{id}", "speculative": true, "steps": [{{"cmd": "true"}}],
            "candidates": [{{"branch_id": "a", "confidence": 0.9, "steps": [{{"argv": ["true"]}}]}},
            {{"branch_id": "b", "confidence": 0.8, "steps": [{{"argv": ["true"]}}]}}]}}"#
        );
        served.plan(&["submit", &file(&served, &plan)]);
        let ready = || {
            let (lines, code) = served.plan(&["clone", "list", id]);
            assert_eq!(code, 0);
            valid("planbus.answer.v1", &lines);
            let clones = list(&lines[0], "clones");
            let ids = clones.iter().map(|one| text(one, "clone_id").to_string());
            ids.collect::<Vec<_>>()
        };
        until(|| ready().len() == 2);
        ready()
    };
    let clones = plan("p-a");
    let (lines, code) = served.plan(&["clone", "discard", "p-a", &clones[0]]);
    assert_eq!((lines[0].get("discarded"), code), (Some(&true.into()), 0));
    valid("planbus.answer.v1", &lines);
    let (lines, code) = served.plan(&["clone", "promote", "p-a", &clones[1]]);
    assert_eq!((lines[0].get("promoted"), code), (Some(&true.into()), 0));
    valid("planbus.report.v1", &lines);
    let (lines, code) = served.plan(&["clone", "promote", "p-a", &clones[1]]);
    assert_eq!((error_code(&lines[0]), code), ("PLAN_CLONE_NOT_FOUND", 1));
    for wrong in [
        &["clone"][..],
        &["clone", "promote", "p-a"],
        &["clone", "x"],
    ] {
        let (lines, code) = served.plan(wrong);
        assert_eq!((error_code(&lines[0]), code), ("PLAN_USAGE", 2));
        assert!(text(lines[0].get("error").unwrap(), "message").contains("plan clone"));
    }
}

#[test]
fn every_answer_passes_databus_validate() {
    let served = served("st15-valid");
    let good = file(
        &served,
        r#"{"plan_id": "p-1", "steps": [{"cmd": "seq 100000", "checks": ["true"]},
        {"cmd": "echo no; exit 3"}, {"cmd": "true"}]}"#,
    );
    let answers = |args: &[&str], id: &str| {
        let (lines, _) = served.plan(args);
        assert_eq!(text(&lines[0], "schema"), id, "{args:?}");
        valid(id, &lines);
    };
    let (report, step) = ("planbus.report.v1", "planbus.step.v1");
    let (answer, error) = ("planbus.answer.v1", "databus.error.v1");
    answers(&["check", &good], answer);
    answers(&["submit", &good], report);
    answers(&["status"], report);
    answers(&["show", "p-1", "s-01"], step);
    answers(&["show", "p-1", "s-02"], step);
    answers(&["submit", &good], error);
    answers(&["show", "p-1", "s-99"], error);
    answers(&["nonsense"], error);
    let (events, _) = served.plan(&["events", "p-1"]);
    valid("planbus.event.v1", &events);

    let check = r#"{"plan_id": "p-2", "steps": [{"cmd": "true", "checks":
        ["echo bad; false"]}, {"cmd": "true"}]}"#;
    answers(&["submit", &file(&served, check)], report);
    answers(&["show", "p-2", "s-01"], step);
    let new = served.dir.0.join("new").display().to_string();
    let tried = r#"{"plan_id": "p-3", "steps": [{"argv": ["touch", "NEW"]}]}"#;
    let tried = file(&served, &tried.replace("NEW", &new));
    answers(&["dry-run", &tried], report);
    answers(&["show", "p-3", "s-01"], step);
    answers(&["confirm", "p-3"], report);

    let slow = file(
        &served,
        r#"{"plan_id": "p-4", "steps": [{"cmd": "sleep 30"}]}"#,
    );
    answers(&["submit", "--wait=0", &slow], report);
    let next = r#"{"candidates": [{"branch_id": "a", "confidence": 0.9,
        "steps": [{"argv": ["true"]}]}]}"#;
    let next_file = served.dir.0.join("next.json");
    std::fs::write(&next_file, next).unwrap();
    answers(&["speculate", "p-4", next_file.to_str().unwrap()], answer);
    answers(&["cancel", "p-4", "--rollback"], report);
    answers(&["show", "p-4", "s-01"], step);
}
