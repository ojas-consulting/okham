//! ST-CAP.14 — No daemon does for a task what the task may not do itself.
//!
//! Acceptance criteria (STORIES.md):
//! - Task A attempting to read Task B's handle, cancel Task B's plan, delete Task B's snapshot, or
//!   read Task B's note fails with `CAP_PERMISSION_DENIED`.
//! - Submitting tainted `cmd` through `planbusd` is blocked by `taint.check_sink`.
//! - Simulating unreachable `capsd` in enforced mode denies mutating RPCs fail-closed.
//!
//! These are the methods of all four daemons as a caller gets them. That a blocked command goes on
//! after a person has allowed it is in `capsd.rs` of `okham-planbus`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

#[path = "../../okham-planbus/tests/common/namespaces.rs"]
mod namespaces;

use namespaces::{Dir, Plain};
use okham_caps::broker::{Broker, Routers};
use okham_caps::client::{validate, Permit};
use okham_caps::token::Key;
use okham_core::auth::{AccessPolicy, Caller, PeerAuthenticator, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcServer, Json, Router};
use okham_core::seams::CloneBackend;
use okham_core::taint::TaintLevel;
use okham_databus::error::ErrorEnvelope;
use okham_databus::wrap::Spill;
use okham_planbus::engine::Engine;
use okham_planbus::grant::Capsd;
use okham_planbus::store::Store as Plans;
use okham_rollback::clones::{Clones, Shelf};
use okham_rollback::overlay::Overlay;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const A: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const B: &str = "t-01BX5ZZKBKACTAV9WEVGEMMVRZ";
const DENIED: &str = "CAP_PERMISSION_DENIED";

const PEER: PeerCredentials = PeerCredentials {
    pid: 4711,
    uid: 1000,
    gid: 1000,
};

fn task(id: &str) -> Caller {
    Caller::Task {
        task_id: TaskId::parse_canonical(id).unwrap(),
        credentials: PEER,
    }
}

fn person() -> Caller {
    Caller::Host { credentials: PEER }
}

/// The token of a task is its name here. It may ask every daemon.
fn permit(_: u32, token: &str) -> Result<Permit, ErrorEnvelope> {
    let scopes = ["objstore:ro", "ctxmgr:notes"].map(str::to_string);
    Ok(Permit {
        task_id: TaskId::parse_canonical(token).unwrap(),
        paths: Vec::new(),
        scopes: scopes.to_vec(),
        max_taint_read: TaintLevel::TrustedSystem,
    })
}

/// `params` without the braces around them.
fn call(router: &Router, caller: &Caller, method: &str, params: &str) -> Json {
    let token = caller.task_id().map(|task| task.to_string());
    let mut params = match parse_json(&format!("{{{params}}}")).unwrap() {
        Json::Object(fields) => fields,
        other => panic!("{other:?}"),
    };
    params.extend(token.map(|token| ("cap_token".to_string(), token.into())));
    let request = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        ("params", Json::Object(params)),
    ]);
    let answer = router.dispatch(caller, &to_json_string(&request)).unwrap();
    let answer = parse_json(&answer).unwrap();
    let result = answer.get("result");
    result.unwrap_or_else(|| panic!("{answer:?}")).clone()
}

fn code(answer: &Json) -> &str {
    let error = answer.get("error").and_then(|error| error.get("code"));
    error.and_then(Json::as_str).unwrap_or("")
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    let text = answer.get(key).and_then(Json::as_str);
    text.unwrap_or_else(|| panic!("no {key} in {answer:?}"))
}

type Ask = fn(u32, &str) -> Result<Permit, ErrorEnvelope>;

fn objstored(dir: &Dir, ask: Ask) -> Router {
    use okham_objstore::{handles::Store, service::Service, tables};
    let store = Store::open(&dir.0.join("objects"), Duration::from_secs(3600), 1 << 30).unwrap();
    let service = Service::new(tables::system(), store).with_permits(ask);
    let service = service.with_observer(|_, _| Ok(()));
    service.router()
}

fn ctxmgrd(dir: &Dir, ask: Ask) -> Router {
    use okham_ctxmgr::{service::Service, store::Store};
    let home = dir.0.join("notes");
    std::fs::create_dir_all(&home).unwrap();
    let service = Service::new(
        Store::open(&home).unwrap(),
        okham_ctxmgr::kv::Pool::new(std::sync::Arc::new(okham_ctxmgr::engine::NoEngine)),
    );
    let service = service.with_permits(ask).with_observer(|_, _| Ok(()));
    service.router()
}

/// With the `capsd` that listens in this directory, or that does not.
fn planbusd(dir: &Dir) -> (Router, Plain) {
    let plain = Plain::new(&dir.0);
    let store = Plans::open(&dir.0.join("plans.db")).unwrap();
    let engine = Engine::new(store, Box::new(plain.clone()), "planbusd".into());
    let engine = engine.with_gate(Arc::new(Capsd::at(dir.0.join("caps.sock"))));
    (okham_planbus::service::router(&Arc::new(engine)), plain)
}

fn rollbackd(dir: &Dir) -> Router {
    let shelf: Shelf = Arc::new(|_: &str| Err::<Box<dyn Spill>, _>("no place".to_string()));
    let runner = Arc::new(Plain::new(&dir.0));
    let home = dir.0.join("clones");
    let clones = Clones::open(&home, runner, Path::new("rollbackd"), None, shelf.clone());
    let clones = Arc::new(clones.unwrap());
    let driver = Overlay::new(Arc::clone(&clones) as Arc<dyn CloneBackend>, &home);
    let service =
        okham_rollback::service::Service::new(Arc::new(driver), None, clones, shelf, &dir.0);
    Arc::new(service.unwrap()).router()
}

/// The real methods of `capsd`.
fn capsd(dir: &Dir) {
    let me = AccessPolicy::same_user();
    let broker = Broker::new(Key::generate().unwrap(), &dir.0).with_daemons(me.host_uids.clone());
    let Routers { agents, .. } = broker.routers();
    let door = PeerAuthenticator::new(me);
    let server = IpcServer::bind(&dir.0.join("caps.sock"), Arc::new(agents), door).unwrap();
    std::thread::spawn(move || server.serve());
}

// 1. What belongs to another task.

#[test]
fn a_task_cannot_read_the_handle_of_another() {
    let dir = Dir::new("cap14-handle");
    let router = objstored(&dir, permit);
    let made = call(&router, &task(B), "handle.create", r#""source": "of B""#);
    let handle = text(&made, "handle").to_string();
    let only = format!(r#""handle": "{handle}""#);
    let rows = format!(r#"{only}, "rows": [{{"line": "secret of B"}}]"#);
    for (method, params) in [("handle.append", &rows), ("handle.commit", &only)] {
        assert_eq!(code(&call(&router, &task(A), method, params)), DENIED);
        assert_eq!(code(&call(&router, &task(B), method, params)), "");
    }
    let query = format!(r#"{only}, "sql": "SELECT * FROM _handle""#);
    for (method, params) in [
        ("handle.query", &query),
        ("handle.read", &only),
        ("handle.inspect", &only),
        ("handle.pin", &only),
        ("handle.drop", &only),
    ] {
        let answer = call(&router, &task(A), method, params);
        assert_eq!(code(&answer), DENIED, "{method}: {answer:?}");
    }
    let mine = call(&router, &task(B), "handle.query", &query);
    assert!(to_json_string(&mine).contains("secret of B"), "{mine:?}");
}

#[test]
fn a_task_cannot_read_or_change_the_note_of_another() {
    let dir = Dir::new("cap14-note");
    let router = ctxmgrd(&dir, permit);
    let note = r#""text": "the port is 8080""#;
    let made = call(&router, &task(B), "ctx.note.put", note);
    let (name, number) = (text(&made, "mem_id"), made.get("id").unwrap());
    let named = format!(r#""mem_id": "{name}""#);
    for (method, params) in [
        ("ctx.note.get", named.clone()),
        ("ctx.note.invalidate", named.clone()),
        ("ctx.note.put", format!(r#"{note}, "supersedes": "{name}""#)),
        (
            "ctx.compact",
            format!(r#""item_ids": ["{name}"], "target_tokens": 40"#),
        ),
    ] {
        let answer = call(&router, &task(A), method, &params);
        assert_eq!(code(&answer), DENIED, "{method}: {answer:?}");
        assert!(!to_json_string(&answer).contains("8080"));
    }
    // Numbers can be guessed, so an answer about one does not say that there is a note.
    let number = format!(r#""mem_id": {}"#, to_json_string(number));
    let guessed = call(&router, &task(A), "ctx.note.get", &number);
    assert_eq!(code(&guessed), "CTX_NOT_FOUND");
    let nobody = r#""mem_id": "mem-01JZ0000000000000000000000""#;
    let nobody = call(&router, &task(A), "ctx.note.get", nobody);
    assert_eq!(code(&nobody), "CTX_NOT_FOUND");
    let mine = call(&router, &task(B), "ctx.note.get", &named);
    assert_eq!(text(&mine, "content"), "the port is 8080");
}

/// `planbusd` keeps no plans of tasks at all, so every plan belongs to someone else.
#[test]
fn a_task_cannot_touch_any_plan() {
    let dir = Dir::new("cap14-plan");
    capsd(&dir);
    let (router, plain) = planbusd(&dir);
    let plan = r#""plan": {"plan_id": "p-b", "steps": [{"cmd": "true"}]}, "wait_s": 30"#;
    let done = call(&router, &person(), "plan.submit", plan);
    assert_eq!(text(&done, "state"), "succeeded", "{done:?}");
    let clone = r#""clone_id": "cl-01JZ0000000000000000000000""#;
    for (method, more) in [
        ("plan.get", ""),
        ("plan.cancel", r#", "rollback": true"#),
        ("plan.confirm", ""),
        ("plan.speculate", r#", "candidates": []"#),
        ("plan.resume_after_grant", r#", "step_id": "s-01""#),
        ("plan.clone.promote", &format!(", {clone}")),
        ("plan.events.subscribe", ""),
    ] {
        let params = format!(r#""plan_id": "p-b"{more}"#);
        let answer = call(&router, &task(A), method, &params);
        assert_eq!(code(&answer), DENIED, "{method}: {answer:?}");
    }
    let ran = plain.units().len();
    let own = call(&router, &task(A), "plan.submit", plan);
    assert_eq!(code(&own), "PLAN_TASK_UNSUPPORTED");
    assert_eq!(plain.units().len(), ran);
}

/// Whoever goes back to an older state can change every file, so this is for no task.
#[test]
fn a_task_cannot_touch_any_snapshot() {
    let dir = Dir::new("cap14-snapshot");
    let router = rollbackd(&dir);
    let snapshot = r#""snapshot_id": "snap-01JZ0000000000000000000000""#;
    let clone = r#""clone_id": "cl-01JZ0000000000000000000000""#;
    let root = Caller::Task {
        task_id: TaskId::parse_canonical(A).unwrap(),
        credentials: PeerCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        },
    };
    for caller in [task(A), root] {
        for (method, params) in [
            ("snapshot.create", ""),
            ("snapshot.list", ""),
            ("snapshot.restore", snapshot),
            ("snapshot.pin", &format!(r#"{snapshot}, "pinned": false"#)),
            ("clone.create", ""),
            ("clone.exec", clone),
            ("clone.promote", clone),
            ("clone.destroy", clone),
            ("gc.run", ""),
            ("gc.policy.set", ""),
        ] {
            let answer = call(&router, &caller, method, params);
            assert_eq!(code(&answer), DENIED, "{method}: {answer:?}");
        }
    }
    let host = call(&router, &person(), "snapshot.list", "");
    assert_ne!(code(&host), DENIED, "{host:?}");
}

// 2. Commands from outside.

#[test]
fn a_command_from_outside_does_not_run() {
    let dir = Dir::new("cap14-tainted");
    capsd(&dir);
    let (router, plain) = planbusd(&dir);
    for inputs in [r#"["external"]"#, r#"["https://example.invalid/"]"#, "[{}]"] {
        let plan = format!(
            r#""plan": {{"steps": [{{"cmd": "true", "taint_inputs": {inputs}}}]}}, "wait_s": 30"#
        );
        let report = call(&router, &person(), "plan.submit", &plan);
        let state = text(&report, "state");
        assert!(["failed", "waiting_grant"].contains(&state), "{report:?}");
    }
    assert!(plain.units().is_empty());
}

// 3. Without `capsd`.

#[test]
fn without_capsd_no_daemon_does_anything_for_a_task() {
    fn gone(pid: u32, token: &str) -> Result<Permit, ErrorEnvelope> {
        validate(Path::new("/nonexistent/caps.sock"), pid, token)
    }
    let dir = Dir::new("cap14-gone");
    for (router, method, params) in [
        (objstored(&dir, gone), "handle.create", r#""source": "x""#),
        (objstored(&dir, gone), "query", r#""sql": "SELECT 1""#),
        (ctxmgrd(&dir, gone), "ctx.note.put", r#""text": "a note""#),
        (ctxmgrd(&dir, gone), "ctx.search", r#""query": "note""#),
    ] {
        let answer = call(&router, &task(A), method, params);
        assert_eq!(
            code(&answer),
            "CAP_CAPSD_UNREACHABLE",
            "{method}: {answer:?}"
        );
    }
}

/// Half a plan is worse than none, so this is said before the first step.
#[test]
fn without_capsd_no_plan_begins() {
    let dir = Dir::new("cap14-no-plan");
    let (router, plain) = planbusd(&dir);
    let plan = r#""plan": {"plan_id": "p-b", "steps": [{"cmd": "true"}]}, "wait_s": 30"#;
    let refused = call(&router, &person(), "plan.submit", plan);
    assert_eq!(code(&refused), "CAP_CAPSD_UNREACHABLE", "{refused:?}");
    let known = call(&router, &person(), "plan.get", r#""plan_id": "p-b""#);
    assert_eq!(code(&known), "PLAN_NOT_FOUND", "{known:?}");
    assert!(plain.units().is_empty());
    // The same plan is good as soon as it is back.
    capsd(&dir);
    let done = call(&router, &person(), "plan.submit", plan);
    assert_eq!(text(&done, "state"), "succeeded", "{done:?}");
}
