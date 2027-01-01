//! ST-CTX.12 — the memory as a whole, with the real `ctxmgrd` and `ctx`.
//!
//! - All scenario suites pass cleanly on CPU-only CI runners.
//! - Quota test leaves zero orphan temp files.
//!
//! The contention for a graphics card belongs to ST-CTX.9 and comes with it.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{objstored, Daemon, Dir};
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::SnapshotId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::schema::Timestamp;
use okham_ctxmgr::engine::NoEngine;
use okham_ctxmgr::kv::Pool;
use okham_ctxmgr::service::Service;
use okham_ctxmgr::store::Store;
use okham_ctxmgr::tokens::{Counter, Estimate};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

/// The same numbers in each run.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % end
    }
}

fn text(text: &str) -> Json {
    json_object([("text", text.into())])
}

fn rows<'a>(answer: &'a Json, key: &str) -> &'a [Json] {
    match answer.get(key) {
        Some(Json::Array(rows)) => rows,
        _ => &[],
    }
}

fn number(answer: &Json, key: &str) -> i64 {
    let value = answer.get(key).and_then(Json::as_i64);
    value.unwrap_or_else(|| panic!("no {key} in {answer:?}"))
}

/// Run `ctx` and give back its line and its exit code.
fn ctx(daemon: &Daemon, args: &[&str]) -> (String, i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .args(args)
        .env("OKHAM_CTXMGR_SOCKET", &daemon.socket)
        .output()
        .unwrap();
    let line = String::from_utf8(output.stdout).unwrap();
    (line.trim_end().to_string(), output.status.code().unwrap())
}

#[test]
fn whatever_is_noted_no_window_gets_more_than_it_has_room_for() {
    let (dir, raw) = (Dir::new("ctx12"), Dir::new("ctx12-raw"));
    let daemon = Daemon::start(&dir.path, &objstored(&raw.path), 60);
    let mut random = Random(12);
    let words = [
        "port",
        "nginx",
        "/etc/x",
        "日本語",
        "\"\\\n",
        "🦀",
        "0815",
        "}{[",
        "é",
        "-",
        "eyJhbGci",
    ];
    for note in 0..500 {
        let length = [3, 30, 300, 700][random.below(4)];
        let said: Vec<_> = (0..length).map(|_| words[random.below(11)]).collect();
        let kind = ["fact", "decision", "constraint", "lesson"][random.below(4)];
        // What is from outside cannot be a rule.
        let taint = match kind {
            "fact" => ["agent_internal", "external"][random.below(2)],
            _ => "agent_internal",
        };
        let answer = daemon.call(
            "ctx.note.put",
            json_object([
                ("text", format!("port {note} {}", said.join(" ")).into()),
                ("kind", kind.into()),
                ("taint", taint.into()),
                ("source_refs", vec![format!("file:/etc/x{note}")].into()),
            ]),
        );
        assert_eq!(answer.get("ok"), Some(&true.into()), "{answer:?}");
    }
    let mut full = 0;
    for budget in (60..8_000).step_by(131).chain([2_000; 5]) {
        let query = format!("port {}", words[random.below(11)]);
        let option = format!("--budget-tokens={budget}");
        // What the agent reads is counted, and not what the daemon says about it.
        let (line, code) = ctx(&daemon, &["assemble", &option, "--", &query]);
        let used = Estimate.count(&line);
        if code != 0 {
            assert!(line.contains("CTX_BUDGET_SMALL"), "{budget}: {line}");
            continue;
        }
        assert!(used <= budget, "{used} of {budget}");
        full += u32::from(used * 10 >= budget * 8);
    }
    assert!(full > 40, "{full} bundles used what they had");
}

#[test]
fn an_index_that_is_lost_comes_back_and_answers_the_same() {
    let dir = Dir::new("ctx12");
    let nowhere = dir.path.join("no-objstored");
    let mut daemon = Daemon::start(&dir.path, &nowhere, 60);
    let mut random = Random(5);
    let words = ["port", "disk", "user", "mail", "cache", "log", "key", "web"];
    for note in 0..300 {
        let said: Vec<_> = (0..6).map(|_| words[random.below(8)]).collect();
        daemon.call("ctx.note.put", text(&format!("{note} {}", said.join(" "))));
    }
    let answers = |daemon: &Daemon| -> Vec<Json> {
        let ask = |a: &str, b: &str| {
            let query = format!("{a} {b}");
            daemon.call("ctx.search", json_object([("query", query.into())]))
        };
        let pairs = words.iter().zip(words.iter().skip(1));
        pairs.map(|(a, b)| ask(a, b)).collect()
    };
    let before = answers(&daemon);
    assert!(before.iter().all(|one| rows(one, "notes").len() == 10));
    // Gone, cut short, and full of something else.
    for damage in 0..3 {
        daemon.child.kill().unwrap();
        daemon.child.wait().unwrap();
        let index = dir.path.join("index.db");
        match damage {
            0 => fs::remove_file(&index).unwrap(),
            1 => {
                let file = fs::OpenOptions::new().write(true).open(&index).unwrap();
                file.set_len(5_000).unwrap();
            }
            _ => fs::write(&index, vec![7; 50_000]).unwrap(),
        }
        daemon = Daemon::start(&dir.path, &nowhere, 60);
        assert_eq!(answers(&daemon), before, "damage {damage}");
    }
}

#[test]
fn after_an_undo_no_bundle_has_a_note_of_the_undone_state() {
    let dir = Dir::new("ctx12");
    let store = Store::open(&dir.path).unwrap();
    let router = Service::new(store, Pool::new(Arc::new(NoEngine))).router();
    let ask = |uid: u32, method: &str, params: Json| -> Json {
        let caller = Caller::Host {
            credentials: PeerCredentials {
                pid: 1,
                uid,
                gid: uid,
            },
        };
        let params = to_json_string(&params);
        let line = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let answer = parse_json(&router.dispatch(&caller, &line).unwrap()).unwrap();
        answer.get("result").unwrap().clone()
    };
    let pause = || std::thread::sleep(Duration::from_millis(3));
    // A state, a step that changes a file, and a note about it. Five times.
    let mut states = Vec::new();
    for step in 0..5 {
        let state = SnapshotId::generate();
        states.push((state.clone(), Timestamp::now().to_rfc3339()));
        pause();
        let note = json_object([
            ("text", format!("app has value {step}").into()),
            ("snapshot_id", state.as_str().into()),
        ]);
        ask(1000, "ctx.note.put", note);
        let note = json_object([
            ("text", format!("app.conf says {step}").into()),
            (
                "source_refs",
                vec![format!("file:/nowhere/app{step}")].into(),
            ),
        ]);
        ask(1000, "ctx.note.put", note);
        pause();
    }
    let undo = |to: usize| {
        let files: Vec<_> = (to..5).map(|step| format!("/nowhere/app{step}")).collect();
        let undone = json_object([
            ("snapshot_id", states[to].0.as_str().into()),
            ("since", states[to].1.as_str().into()),
            ("at", Timestamp::now().to_rfc3339().into()),
            ("task_id", Json::Null),
            ("plan_id", Json::Null),
            ("files", files.into()),
            ("packages", Json::Array(Vec::new())),
            ("units", Json::Array(Vec::new())),
            ("more", false.into()),
        ]);
        let answer = ask(
            0,
            "ctx.invalidate_events",
            json_object([("undone", undone)]),
        );
        pause();
        number(&answer, "invalidated_count")
    };
    let seen = || {
        let query = [("query", "app".into()), ("budget_tokens", 5_000.into())];
        to_json_string(&ask(1000, "ctx.assemble", json_object(query)))
    };
    let has = |bundle: &str, step: usize| {
        let value = bundle.contains(&format!("has value {step}"));
        (value, bundle.contains(&format!("conf says {step}")))
    };
    assert!((0..5).all(|step| has(&seen(), step) == (true, true)));
    // Two steps, then one more after a new note.
    assert_eq!(undo(3), 3);
    let bundle = seen();
    assert!((0..3).all(|step| has(&bundle, step) == (true, true)));
    // The note with the state before the step can still hold. That about the file cannot.
    assert_eq!(has(&bundle, 3), (true, false), "{bundle}");
    assert_eq!(has(&bundle, 4), (false, false), "{bundle}");
    ask(1000, "ctx.note.put", text("app is written after the undo"));
    assert!(seen().contains("after the undo"));
    assert_eq!(undo(2), 2);
    let bundle = seen();
    assert_eq!(has(&bundle, 2), (true, false), "{bundle}");
    assert_eq!(has(&bundle, 3), (false, false), "{bundle}");
}

fn names(dir: &Path) -> Vec<String> {
    let files = fs::read_dir(dir).unwrap().map(Result::unwrap);
    let mut names: Vec<_> = files
        .map(|file| file.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn on_disk(dir: &Path) -> u64 {
    let ours = names(dir).into_iter().filter(|name| name.contains(".db"));
    ours.map(|name| fs::metadata(dir.join(name)).unwrap().len())
        .sum()
}

#[test]
fn a_flood_of_notes_stays_in_its_room_and_leaves_no_rubbish_even_if_it_is_killed() {
    const ROOM: u64 = 1_200 * 1024;
    let (dir, raw) = (Dir::new("ctx12"), Dir::new("ctx12-raw"));
    let socket = objstored(&raw.path);
    let quota = format!("--quota={ROOM}");
    let start = || Daemon::start_with(&dir.path, &socket, 60, &[&quota]);
    let mut daemon = start();
    let long: Vec<_> = (0..1_000).map(|word| format!("line{word}")).collect();
    let long = long.join(" ");
    let mut kept: Vec<(i64, String)> = Vec::new();
    for note in 0..400 {
        let said = format!("host{note} is down: {long}");
        // Each one replaces the one before, which then no longer holds.
        let mut fields = vec![("text".to_string(), said.as_str().into())];
        if let Some((id, _)) = kept.last() {
            fields.push(("supersedes".to_string(), (*id).into()));
        }
        let answer = daemon.call("ctx.note.put", Json::Object(fields));
        kept.push((number(&answer, "id"), said));
        if note % 90 == 89 {
            daemon.child.kill().unwrap();
            daemon.child.wait().unwrap();
            daemon = start();
        }
    }
    assert!(on_disk(&dir.path) <= ROOM, "{}", on_disk(&dir.path));
    drop(daemon);
    let daemon = start();
    let expected = [
        "ctx.db",
        "ctx.db-shm",
        "ctx.db-wal",
        "ctx.sock",
        "index.db",
        "index.db-shm",
        "index.db-wal",
    ];
    let left = names(&dir.path);
    assert!(
        left.iter().all(|name| expected.contains(&name.as_str())),
        "{left:?}"
    );
    for dir in [raw.path.clone(), raw.path.join("handles")] {
        if dir.is_dir() {
            let left = names(&dir);
            assert!(!left.iter().any(|name| name.contains("part")), "{left:?}");
        }
    }
    // Nothing is lost, wherever it is now. An outdated note can still be read in full.
    for (id, said) in kept.iter().step_by(9) {
        let note = daemon.call("ctx.note.get", json_object([("mem_id", (*id).into())]));
        let content = note.get("content").and_then(Json::as_str);
        assert_eq!(content, Some(said.as_str()), "{id}");
    }
}

#[test]
fn without_a_graphics_card_everything_goes_on() {
    let dir = Dir::new("ctx12");
    let daemon = Daemon::start(&dir.path, &dir.path.join("no-objstored"), 60);
    ctx(&daemon, &["note", "put", "nginx listens on 8080"]);
    let chat = dir.path.join("chat.json");
    std::fs::write(
        &chat,
        r#"{"messages": [{"role": "system", "content": "x"}]}"#,
    )
    .unwrap();
    let chat = chat.to_str().unwrap();
    let steps = ["s-1", "s-2", "s-3"];
    for step in steps {
        let pin = ["kv", "pin", chat];
        let (line, code) = ctx(&daemon, &pin);
        assert_eq!(code, 0, "{line}");
        assert!(line.contains(r#""backend":"none""#), "{line}");
        let (line, code) = ctx(&daemon, &["assemble", "--step", step, "nginx"]);
        assert!(code == 0 && line.contains("8080"), "{line}");
    }
    let (line, code) = ctx(&daemon, &["kv", "status"]);
    assert!(code == 0 && line.contains(r#""leases":[]"#), "{line}");
}
