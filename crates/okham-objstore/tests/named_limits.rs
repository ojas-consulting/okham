//! What a task is not shown is named, with what would open it.
//!
//! An agent that gets less than it asked for, without a word or with a vague one, asks the
//! same again in other ways until its turns are used up.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::{permits, Dir};
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_objstore::handles::Store;
use okham_objstore::worker::Workers;
use okham_objstore::{service::Service, tables};
use std::path::Path;
use std::time::Duration;

const ONE: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";

const PEER: PeerCredentials = PeerCredentials {
    pid: 4711,
    uid: 1000,
    gid: 1000,
};

/// Both ways to run a query have to say the same.
fn both(state: &Dir, paths: &[&str]) -> [Router; 2] {
    let service = || {
        let store = Store::open(&state.0, Duration::from_secs(3600), 1 << 30).unwrap();
        Service::new(tables::system(), store).with_permits(permits(paths))
    };
    let workers = Workers::new(Path::new(env!("CARGO_BIN_EXE_objstored")));
    [service().router(), service().with_workers(workers).router()]
}

fn call(router: &Router, caller: &Caller, method: &str, sql: &str) -> Json {
    let request = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        (
            "params",
            json_object([("cap_token", ONE.into()), ("sql", sql.into())]),
        ),
    ]);
    let answer = router.dispatch(caller, &to_json_string(&request)).unwrap();
    parse_json(&answer).unwrap().get("result").unwrap().clone()
}

fn query(router: &Router, sql: &str) -> Json {
    let caller = Caller::Task {
        task_id: TaskId::parse_canonical(ONE).unwrap(),
        credentials: PEER,
    };
    call(router, &caller, "query", sql)
}

fn meta(answer: &Json, key: &str) -> Option<String> {
    let value = answer.get("meta").unwrap().get(key)?;
    Some(value.as_str().map_or(to_json_string(value), str::to_string))
}

fn hint(answer: &Json) -> String {
    let error = answer.get("error").unwrap();
    error.get("hint").unwrap().as_str().unwrap().to_string()
}

#[test]
fn a_wider_question_says_which_files_the_answer_is_about() {
    let dir = Dir::new("wider");
    dir.file("one/mine", "x");
    dir.file("other/private", "x");
    let one = format!("{}/one", dir.str());
    let state = Dir::new("wider-state");
    for router in both(&state, &[&one]) {
        for sql in [
            format!(
                "SELECT count(*) FROM files WHERE path LIKE '{}/%'",
                dir.str()
            ),
            "SELECT path FROM dirs WHERE full_scan = 1".to_string(),
        ] {
            let answer = query(&router, &sql);
            let limited = meta(&answer, "limited_to").expect("it is limited");
            assert_eq!(limited, format!(r#"["files at or below {one}"]"#));
            let note = meta(&answer, "note").unwrap();
            assert!(note.contains("`fs`"), "{note}");
            assert!(!to_json_string(&answer).contains("private"), "no names");
        }
    }
}

#[test]
fn an_answer_that_is_complete_says_nothing_about_limits() {
    let dir = Dir::new("whole");
    dir.file("one/mine", "x");
    let one = format!("{}/one", dir.str());
    let state = Dir::new("whole-state");
    for router in both(&state, &[&one]) {
        for sql in [
            format!("SELECT count(*) FROM files WHERE path LIKE '{one}/%'"),
            format!("SELECT size FROM files WHERE path = '{one}/mine'"),
            "SELECT count(*) FROM packages".to_string(),
        ] {
            let answer = query(&router, &sql);
            assert_eq!(meta(&answer, "limited_to"), None, "{sql}");
            assert_eq!(meta(&answer, "note"), None, "{sql}");
        }
        // Nor do people hear of it.
        let person = Caller::Host { credentials: PEER };
        let sql = "SELECT count(*) FROM processes";
        let answer = call(&router, &person, "query", sql);
        assert_eq!(meta(&answer, "limited_to"), None);
    }
}

#[test]
fn a_task_hears_that_it_sees_only_its_own_processes() {
    let state = Dir::new("processes");
    for router in both(&state, &[]) {
        let answer = query(&router, "SELECT count(*) FROM processes WHERE pid = 1");
        let limited = meta(&answer, "limited_to").unwrap();
        assert_eq!(limited, r#"["processes of this task"]"#);
        let note = meta(&answer, "note").unwrap();
        assert!(note.contains("--task-tables"), "{note}");
    }
}

#[test]
fn a_refusal_names_the_entry_that_would_open_the_path() {
    let dir = Dir::new("entry");
    dir.file("one/mine", "x");
    let one = format!("{}/one", dir.str());
    let state = Dir::new("entry-state");
    for router in both(&state, &[&one]) {
        for (place, wanted) in [
            ("path = '/etc/nginx/nginx.conf'", "/etc/nginx/nginx.conf"),
            ("dir = '/etc/nginx'", "/etc/nginx"),
            ("path LIKE '/etc/nginx/%'", "/etc/nginx"),
            ("path LIKE '/etc/nginx/a%'", "/etc/nginx"),
            ("path GLOB '/etc/nginx/*.conf'", "/etc/nginx"),
        ] {
            let sql = format!("SELECT size FROM files WHERE {place}");
            let hint = hint(&query(&router, &sql));
            let entry = format!(r#"{{"path":"{wanted}","mode":"ro"}}"#);
            assert!(hint.contains(&entry), "{sql}: {hint}");
            assert!(hint.contains(&one), "what it may see: {hint}");
            assert!(hint.contains("asking again"), "{hint}");
        }
    }
}

#[test]
fn a_refusal_does_not_say_whether_the_file_is_there() {
    let dir = Dir::new("there");
    let there = dir.file("there", "x").display().to_string();
    let state = Dir::new("there-state");
    let [router, _] = both(&state, &["/srv/app"]);
    let answer = |path: &str| {
        let sql = format!("SELECT size FROM files WHERE path = '{path}'");
        let error = query(&router, &sql).get("error").unwrap().clone();
        let text = |key| error.get(key).unwrap().as_str().unwrap().to_string();
        (text("message") + &text("hint")).replace(path, "PATH")
    };
    assert_eq!(answer(&there), answer(&format!("{}/gone", dir.str())));
}

#[test]
fn a_long_list_of_paths_is_cut() {
    let state = Dir::new("long");
    let paths: Vec<String> = (10..60).map(|n| format!("/srv/{n}")).collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let [router, _] = both(&state, &paths);
    let answer = query(&router, "SELECT count(*) FROM files WHERE full_scan = 1");
    let limited = meta(&answer, "limited_to").unwrap();
    assert!(limited.contains("/srv/19 and 40 more"), "{limited}");
    let hint = hint(&query(&router, "SELECT 1 FROM files WHERE path = '/etc'"));
    assert!(hint.contains("/srv/19 and 40 more"), "{hint}");
}
