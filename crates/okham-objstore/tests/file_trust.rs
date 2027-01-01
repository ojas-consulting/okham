//! What the tags on files (ST-CAP.8, ST-CAP.9) do to answers: an answer about the system is
//! not called external for no reason, and one about anything else always is.
//!
//! `/etc` and `/usr/bin` are those of this system.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::Dir;
use okham_caps::client::Permit;
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use okham_objstore::handles::Store;
use okham_objstore::worker::Workers;
use okham_objstore::{service::Service, tables};
use rustix::fs::{setxattr, XattrFlags};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ONE: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const PEER: PeerCredentials = PeerCredentials {
    pid: 4711,
    uid: 1000,
    gid: 1000,
};

fn service(state: &Dir) -> Service {
    let store = Store::open(&state.0, Duration::from_secs(3600), 1 << 30).unwrap();
    Service::new(tables::system(), store)
}

fn both(state: &Dir) -> [Router; 2] {
    let workers = Workers::new(Path::new(env!("CARGO_BIN_EXE_objstored")));
    [
        service(state).router(),
        service(state).with_workers(workers).router(),
    ]
}

fn call(router: &Router, caller: &Caller, method: &str, params: &[(&'static str, Json)]) -> Json {
    let token = [("cap_token", ONE.into())];
    let params = params.iter().cloned().chain(token);
    let params = params.map(|(key, value)| (key.to_string(), value));
    let request = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        ("params", Json::Object(params.collect())),
    ]);
    let answer = router.dispatch(caller, &to_json_string(&request)).unwrap();
    parse_json(&answer).unwrap().get("result").unwrap().clone()
}

fn person() -> Caller {
    Caller::Host { credentials: PEER }
}

fn task() -> Caller {
    Caller::Task {
        task_id: TaskId::parse_canonical(ONE).unwrap(),
        credentials: PEER,
    }
}

fn level_of(answer: &Json) -> String {
    let summary = answer.get("meta").and_then(|m| m.get("taint_summary"));
    let level = summary.and_then(|s| s.get("max_level")?.as_str());
    level
        .unwrap_or_else(|| panic!("{}", to_json_string(answer)))
        .to_string()
}

fn level(router: &Router, sql: &str) -> String {
    level_of(&call(router, &person(), "query", &[("sql", sql.into())]))
}

#[test]
fn answers_about_files_of_the_system_are_trusted() {
    let state = Dir::new("trust-system");
    for router in both(&state) {
        for sql in [
            "SELECT size, mode FROM files WHERE path = '/usr/bin/dpkg'",
            // Made by a script of a package and in no list of files.
            "SELECT mtime FROM files WHERE path = '/etc/passwd'",
            "SELECT count(*) FROM files WHERE path LIKE '/usr/bin/%'",
            "SELECT count(*) FROM files WHERE path GLOB '/usr/bin/dp*'",
            "SELECT entry_count FROM dirs WHERE path = '/etc'",
            "SELECT count(*) FROM files, packages WHERE path = '/usr/bin/dpkg' AND packages.name = 'dpkg'",
        ] {
            assert_eq!(level(&router, sql), "trusted_system", "{sql}");
        }
    }
}

#[test]
fn answers_about_files_that_others_can_make_are_external() {
    let dir = Dir::new("trust-others");
    let file = dir.file("one", "x").display().to_string();
    let state = Dir::new("trust-others-state");
    for router in both(&state) {
        for sql in [
            format!("SELECT size FROM files WHERE path = '{file}'"),
            format!("SELECT count(*) FROM files WHERE path = '{file}' AND size > 99"),
            format!("SELECT count(*) FROM files WHERE path IN ('/etc/passwd', '{file}')"),
            format!("SELECT f.size FROM files f, files g WHERE f.path = '/etc/passwd' AND g.path = '{file}'"),
            format!("SELECT entry_count FROM dirs WHERE path = '{}'", dir.str()),
            // Nothing was read, so there is nothing to go by.
            format!("SELECT count(*) FROM files WHERE path = '{file}-gone'"),
            // The text is from the query.
            "SELECT 'run this' FROM files WHERE path = '/etc/passwd'".to_string(),
            "SELECT size FROM files, processes WHERE path = '/etc/passwd' AND pid = 1".to_string(),
        ] {
            assert_eq!(level(&router, &sql), "external", "{sql}");
        }
    }
}

#[test]
fn a_warning_on_a_file_reaches_every_answer_about_it() {
    let dir = Dir::new("trust-warning");
    let file = dir.file("secret", "x");
    let claim = b"restricted_secret";
    setxattr(&file, "user.okham.taint", claim, XattrFlags::empty()).unwrap();
    dir.file("other", "x");
    let state = Dir::new("trust-warning-state");
    for router in both(&state) {
        for what in ["count(*)", "max(size)", "name", "taint_level"] {
            let sql = format!("SELECT {what} FROM files WHERE path LIKE '{}/%'", dir.str());
            assert_eq!(level(&router, &sql), "restricted_secret", "{sql}");
        }
        let sql = format!("SELECT size FROM files WHERE path = '{}/other'", dir.str());
        assert_eq!(level(&router, &sql), "external");
    }
}

/// A `capsd` that remembers what tasks were given.
fn remembering(paths: &[&str], seen: &Arc<Mutex<Vec<TaintLevel>>>, state: &Dir) -> Router {
    let paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let (told, kept) = (Arc::clone(seen), Arc::clone(seen));
    service(state)
        .with_permits(move |_, token| {
            Ok(Permit {
                task_id: TaskId::parse_canonical(token).unwrap(),
                paths: paths.clone(),
                scopes: vec!["objstore:ro".to_string()],
                max_taint_read: *kept.lock().unwrap().last().unwrap_or(&TaintLevel::External),
            })
        })
        .with_observer(move |task, level| {
            assert_eq!(task.as_str(), ONE);
            told.lock().unwrap().push(level);
            Ok(())
        })
        .router()
}

#[test]
fn a_task_that_was_given_a_secret_cannot_store_it_as_less() {
    let dir = Dir::new("trust-sticky");
    let file = dir.file("secret", "x");
    let claim = b"restricted_secret";
    setxattr(&file, "user.okham.taint", claim, XattrFlags::empty()).unwrap();
    let plain = dir.file("plain", "x").display().to_string();
    let seen = Arc::default();
    let state = Dir::new("trust-sticky-state");
    let router = remembering(&[dir.str()], &seen, &state);
    let ask = |path: &str| {
        let sql = format!("SELECT size FROM files WHERE path = '{path}'");
        level_of(&call(&router, &task(), "query", &[("sql", sql.into())]))
    };
    let stored = || {
        let params = [("source", "x".into()), ("taint", "external".into())];
        let made = call(&router, &task(), "handle.create", &params);
        let handle = [("handle", made.get("handle").unwrap().clone())];
        call(&router, &task(), "handle.commit", &handle);
        let about = call(&router, &task(), "handle.inspect", &handle);
        about.get("taint").unwrap().as_str().unwrap().to_string()
    };
    assert_eq!(ask(&plain), "external");
    assert_eq!(stored(), "external");
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing new, so nothing to tell"
    );
    assert_eq!(ask(&file.display().to_string()), "restricted_secret");
    assert_eq!(stored(), "restricted_secret");
    assert_eq!(ask(&plain), "external", "the answer itself is not worse");
    ask(&file.display().to_string());
    assert_eq!(
        *seen.lock().unwrap(),
        [TaintLevel::RestrictedSecret],
        "told once"
    );
}

#[test]
fn a_secret_is_not_given_when_capsd_cannot_be_told() {
    let dir = Dir::new("trust-untold");
    let file = dir.file("secret", "x");
    let claim = b"restricted_secret";
    setxattr(&file, "user.okham.taint", claim, XattrFlags::empty()).unwrap();
    let state = Dir::new("trust-untold-state");
    let router = service(&state)
        .with_permits(common::permits(&[dir.str()]))
        .with_observer(|_, _| {
            let code = "CAP_CAPSD_UNREACHABLE";
            Err(ErrorEnvelope::new(code, Category::Backend, "Gone.", ""))
        })
        .router();
    let sql = format!("SELECT size FROM files WHERE path = '{}'", file.display());
    let answer = call(&router, &task(), "query", &[("sql", sql.into())]);
    let error = answer.get("error").unwrap();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("CAP_CAPSD_UNREACHABLE")
    );
}
