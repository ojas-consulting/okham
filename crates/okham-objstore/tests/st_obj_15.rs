//! ST-OBJ.15 — the `objstored` daemon.
//!
//! The MVP starts it without `metrics`, `sockets` and lineage, which STORIES.md
//! lists as its dependencies; they add tables and methods, and change nothing here.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use okham_core::ipc::{json_object, IpcClient, Json};
use okham_databus::registry::Registry;

#[test]
fn the_query_of_the_spec_runs_over_the_socket() {
    let daemon = Daemon::start("spec-query");
    let file = daemon.dir.file("tree/x", "12345");
    let mut client = IpcClient::connect(&daemon.socket).unwrap();
    // SPEC.md: SELECT path, size, mtime, producer FROM files WHERE name = 'x'
    let sql = format!(
        "SELECT path, size, mtime, producer FROM files WHERE name = 'x' AND path LIKE '{}/%'",
        daemon.dir.str()
    );
    let result = client
        .call("query", Some(json_object([("sql", sql.into())])))
        .unwrap();
    let schema = Registry::load(None)
        .unwrap()
        .get("objstore.query_result.v1")
        .unwrap()
        .clone();
    assert_eq!(schema.check(&result), Ok(()));
    let rows = list(&result, "rows");
    let Json::Array(cells) = &rows[0] else {
        panic!("row")
    };
    assert_eq!(cells[..2], [file.to_str().unwrap().into(), 5.into()]);
    assert_eq!(
        list(&result, "columns"),
        ["path", "size", "mtime", "producer"].map(Json::from)
    );

    let plain = "SELECT path, size, mtime, producer FROM files WHERE name = 'x'";
    let explained = client
        .call("explain", Some(json_object([("sql", plain.into())])))
        .unwrap();
    assert_eq!(
        list(&explained, "tables_accessed"),
        [Json::from("files")],
        "a name is scope enough"
    );
}

#[test]
fn schemas_are_complete() {
    let daemon = Daemon::start("schemas");
    let (_, all) = daemon.obj(&["schema"]);
    let names: Vec<_> = list(&all, "tables")
        .iter()
        .map(|table| text(table, "name"))
        .collect();
    assert_eq!(
        names,
        [
            "files",
            "dirs",
            "processes",
            "packages",
            "systemd_units",
            "logs",
            "metrics",
            "sockets"
        ]
    );
    // Every column of DESIGN.md 3.1.3 for these tables.
    let design =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../DESIGN.md")).unwrap();
    for name in names {
        let (_, one) = daemon.obj(&["schema", &name]);
        let columns: Vec<_> = list(&one, "columns")
            .iter()
            .map(|column| text(column, "name"))
            .collect();
        let line = design
            .lines()
            .find(|line| line.starts_with(&format!("| `{name}` |")))
            .expect("in the design");
        let wanted = line
            .split('|')
            .nth(2)
            .unwrap()
            .split('`')
            .skip(1)
            .step_by(2);
        for column in wanted {
            assert!(
                columns.iter().any(|known| known == column),
                "{name}.{column}"
            );
        }
    }
    let (code, error) = daemon.obj(&["schema", "nope"]);
    assert_eq!(
        (code, text(error.get("error").unwrap(), "code")),
        (1, "OBJ_NOT_FOUND".into())
    );
}

#[test]
fn nothing_about_the_system_is_kept() {
    let daemon = Daemon::start("no-mirror");
    daemon.obj(&["SELECT count(*) FROM files WHERE path LIKE '/etc/%'"]);
    daemon.obj(&["SELECT count(*) FROM packages"]);
    let entries = std::fs::read_dir(daemon.dir.0.join("state")).unwrap();
    let names: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["handles"]);
}

#[test]
fn it_is_healthy_and_refuses_nonsense() {
    let daemon = Daemon::start("health");
    let mut client = IpcClient::connect(&daemon.socket).unwrap();
    let health = client.call("health", None).unwrap();
    assert_eq!(text(&health, "schema"), "core.health.v1");
    assert_eq!(text(&health, "daemon"), "objstored");
    let empty = client.call("query", Some(json_object([]))).unwrap();
    assert_eq!(
        text(empty.get("error").unwrap(), "code"),
        "OBJ_REQUEST_INVALID"
    );
    assert!(client.call("nope", None).is_err());
}

#[test]
fn several_can_ask_at_once() {
    let daemon = Daemon::start("parallel");
    let sql = "SELECT count(*) FROM files WHERE path LIKE '/etc/%'";
    let ask = || daemon.obj(&[sql]).1;
    let expected = list(&ask(), "rows");
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8).map(|_| scope.spawn(ask)).collect();
        for thread in threads {
            assert_eq!(list(&thread.join().unwrap(), "rows"), expected);
        }
    });
}

#[test]
fn one_task_cannot_touch_what_another_is_writing_or_has_written() {
    use okham_core::auth::{Caller, PeerCredentials};
    use okham_core::ids::TaskId;
    use okham_core::ipc::parse_json;
    use okham_objstore::{handles::Store, service::Service, tables};
    let dir = common::Dir::new("two-tasks");
    let store = Store::open(&dir.0, std::time::Duration::from_secs(60), 1 << 20).unwrap();
    let router = Service::new(tables::system(), store)
        .with_permits(common::permits(&[]))
        .with_planes(vec![1000])
        .router();
    let caller = |id: &str| Caller::Task {
        task_id: TaskId::parse_canonical(id).unwrap(),
        credentials: PeerCredentials {
            pid: 1,
            uid: 1000,
            gid: 1000,
        },
    };
    let (mine, other) = (
        caller("t-01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        caller("t-01BX5ZZKBKACTAV9WEVGEMMVRZ"),
    );
    let call = |caller: &Caller, method: &str, params: &str| {
        let token = format!(r#"{{"cap_token":"{}","#, caller.task_id().unwrap());
        let params = params.replacen('{', &token, 1);
        let line = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let answer = parse_json(&router.dispatch(caller, &line).unwrap()).unwrap();
        answer.get("result").unwrap().clone()
    };
    let ok = |answer: &Json| answer.get("ok") == Some(&true.into());

    let handle = text(&call(&mine, "handle.create", r#"{"source":"x"}"#), "handle");
    let rows = format!(r#"{{"handle":"{handle}","rows":[{{"a":1}}]}}"#);
    let only = format!(r#"{{"handle":"{handle}"}}"#);
    assert!(!ok(&call(&other, "handle.append", &rows)));
    assert!(!ok(&call(&other, "handle.commit", &only)));
    assert!(
        ok(&call(&mine, "handle.append", &rows)),
        "and it is still there"
    );
    assert_eq!(
        call(&mine, "handle.commit", &only).get("matches"),
        Some(&1.into())
    );
    // A task runs as a user that may, but it is a task.
    let for_other = r#"{"source":"x","owner":"uid:1"}"#;
    assert!(!ok(&call(&mine, "handle.create", for_other)));
    let query = format!(r#"{{"handle":"{handle}","sql":"SELECT * FROM _handle"}}"#);
    for (method, params) in [
        ("handle.read", &only),
        ("handle.inspect", &only),
        ("handle.query", &query),
        ("handle.drop", &only),
    ] {
        assert!(!ok(&call(&other, method, params)), "{method}");
        assert!(
            method == "handle.drop" || ok(&call(&mine, method, params)),
            "{method}"
        );
    }
}

/// `ctxmgrd` runs as a user of its own and stores for whoever asks it (ST-CTX.5).
#[test]
fn a_plane_daemon_stores_a_result_that_belongs_to_somebody_else() {
    use okham_core::auth::{Caller, PeerCredentials};
    use okham_core::ipc::parse_json;
    use okham_objstore::{handles::Store, service::Service, tables};
    let dir = common::Dir::new("for-others");
    let store = Store::open(&dir.0, std::time::Duration::from_secs(60), 1 << 20).unwrap();
    let router = Service::new(tables::system(), store)
        .with_planes(vec![990])
        .router();
    let caller = |uid: u32| Caller::Host {
        credentials: PeerCredentials {
            pid: 1,
            uid,
            gid: uid,
        },
    };
    let call = |uid: u32, method: &str, params: &str| {
        let line = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let answer = router.dispatch(&caller(uid), &line).unwrap();
        parse_json(&answer).unwrap().get("result").unwrap().clone()
    };
    let ok = |answer: &Json| answer.get("ok") == Some(&true.into());
    let for_daemon = r#"{"source":"x","owner":"uid:1"}"#;
    {
        let uid = 990;
        let handle = text(&call(uid, "handle.create", for_daemon), "handle");
        let only = format!(r#"{{"handle":"{handle}"}}"#);
        let rows = format!(r#"{{"handle":"{handle}","rows":[{{"a":1}}]}}"#);
        // Until it is finished it is in the hands of whoever writes it.
        assert!(!ok(&call(1, "handle.append", &rows)));
        assert!(ok(&call(uid, "handle.append", &rows)));
        assert!(ok(&call(uid, "handle.commit", &only)));
        assert!(ok(&call(1, "handle.read", &only)));
        assert!(!ok(&call(uid, "handle.read", &only)));
    }
    // Nobody else puts something into the list of others.
    // Not root and not the user of objstored either.
    let own = rustix::process::geteuid().as_raw();
    for uid in [1, 1001, 0, own] {
        let answer = call(uid, "handle.create", for_daemon);
        let error = answer.get("error").unwrap();
        assert_eq!(text(error, "category"), "permission");
    }
    for owner in [
        "root",
        "uid:",
        "uid:x",
        "task:",
        "uid:-1",
        "",
        "uid:3999999999",
    ] {
        let params = format!(r#"{{"source":"x","owner":"{owner}"}}"#);
        assert!(!ok(&call(990, "handle.create", &params)), "{owner}");
    }
}
