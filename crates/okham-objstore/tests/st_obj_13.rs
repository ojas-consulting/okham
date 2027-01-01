//! ST-OBJ.13 — a record of what made what.
//!
//! - Untrusted task caller invoking `provenance.record` is rejected with permission error.
//! - Trusted plane write persists all provenance fields including optional `nix_ref` and
//!   `taint_json`.
//! - Join helper populates `producer` column for `files` and `packages` virtual tables.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use common::{ask, column, Dir};
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcClient, Json, Router};
use okham_core::taint::TaintLevel;
use okham_objstore::engine::Engine;
use okham_objstore::handles::Store;
use okham_objstore::provenance::{Direction, Provenance, Search};
use okham_objstore::tables::{files::Files, packages::Packages};
use okham_objstore::{service::Service, tables};
use rusqlite::types::Value as Cell;
use std::sync::Arc;
use std::time::Duration;

const TASK: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";

fn router(dir: &Dir) -> Router {
    let store = Store::open(&dir.0, Duration::from_secs(3600), 1 << 30).unwrap();
    Service::new(tables::system(), store)
        .with_permits(common::permits(&[]))
        .router()
}

fn host(uid: u32) -> Caller {
    let credentials = PeerCredentials {
        pid: 1,
        uid,
        gid: uid,
    };
    Caller::Host { credentials }
}

/// `params` is JSON text.
fn record(router: &Router, caller: &Caller, params: &str) -> Json {
    let line =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"provenance.record","params":{params}}}"#);
    let answer = parse_json(&router.dispatch(caller, &line).unwrap()).unwrap();
    answer.get("result").unwrap().clone()
}

fn code(answer: &Json) -> String {
    let error = answer.get("error");
    error.map_or("none".to_string(), |error| text(error, "code"))
}

fn stored(dir: &Dir) -> Vec<Vec<Cell>> {
    let Ok(db) = rusqlite::Connection::open(dir.0.join("provenance.db")) else {
        return Vec::new();
    };
    let sql = "SELECT edge_id, subject_uri, relation, object_uri, cmd, unit, pid, task_id, plan_id,
               step_id, ts, parent_edge_id, taint_json, nix_ref FROM provenance_edges ORDER BY 1";
    let Ok(mut statement) = db.prepare(sql) else {
        return Vec::new();
    };
    let rows = statement.query_map([], |row| (0..14).map(|n| row.get(n)).collect());
    rows.unwrap().map(Result::unwrap).collect()
}

const EDGE: &str =
    r#""subject_uri":"file:/srv/report","relation":"created_by","object_uri":"plan:p-1""#;

#[test]
fn only_planes_may_record() {
    let dir = Dir::new("prov-who");
    let router = router(&dir);
    let task = Caller::Task {
        task_id: TaskId::parse_canonical(TASK).unwrap(),
        credentials: PeerCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        },
    };
    let with_token = format!(r#"{{{EDGE},"cap_token":"{TASK}"}}"#);
    let answer = record(&router, &task, &with_token);
    assert_eq!(code(&answer), "CAP_PERMISSION_DENIED", "even as root");
    let answer = record(&router, &task, &format!("{{{EDGE}}}"));
    assert_eq!(
        text(answer.get("error").unwrap(), "category"),
        "permission",
        "without a token"
    );
    let somebody = host(rustix::process::geteuid().as_raw() + 7);
    let answer = record(&router, &somebody, &format!("{{{EDGE}}}"));
    assert_eq!(code(&answer), "CAP_PERMISSION_DENIED", "another user");
    assert_eq!(stored(&dir), Vec::<Vec<Cell>>::new());

    let answer = record(&router, &host(0), &format!("{{{EDGE}}}"));
    assert_eq!(answer.get("ok"), Some(&true.into()), "{answer:?}");
    assert_eq!(answer.get("edge_id"), Some(&1.into()));
    assert_eq!(stored(&dir).len(), 1);
}

#[test]
fn every_field_is_kept() {
    let dir = Dir::new("prov-fields");
    let router = router(&dir);
    record(&router, &host(0), &format!("{{{EDGE}}}"));
    let full = r#"{"subject_uri":"file:/etc/nginx/nginx.conf","relation":"derived_from",
        "object_uri":"step:s-01","cmd":"curl -H 'Authorization: Bearer abcdefgh12345678' x",
        "unit":"nginx.service","pid":4242,"task_id":"t-01arz3ndektsv4rrffq69g5fav",
        "plan_id":"p-123","step_id":"s-01","ts":"2026-12-26T10:11:12.5Z","parent_edge_id":1,
        "taint_json":{"level":"external","source":"web"},
        "nix_ref":"/nix/store/0c1yjq7n8l1zhh5z5v0q0k0j1q5h7k3b-nginx-1.27"}"#;
    let answer = record(&router, &host(0), &full.replace('\n', " "));
    assert_eq!(answer.get("edge_id"), Some(&2.into()), "{answer:?}");
    let rows = stored(&dir);
    let text = |text: &str| Cell::Text(text.to_string());
    let Cell::Text(cmd) = &rows[1][4] else {
        panic!("{rows:?}")
    };
    assert!(cmd.starts_with("curl -H") && !cmd.contains("abcdefgh12345678"));
    assert_eq!(
        rows[1][..4],
        [
            Cell::Integer(2),
            text("file:/etc/nginx/nginx.conf"),
            text("derived_from"),
            text("step:s-01"),
        ]
    );
    assert_eq!(
        rows[1][5..],
        [
            text("nginx.service"),
            Cell::Integer(4242),
            text(TASK),
            text("p-123"),
            text("s-01"),
            text("2026-12-26T10:11:12.5Z"),
            Cell::Integer(1),
            text(r#"{"level":"external","source":"web"}"#),
            text("/nix/store/0c1yjq7n8l1zhh5z5v0q0k0j1q5h7k3b-nginx-1.27"),
        ]
    );
    // What was not said is not made up, apart from the time.
    let Cell::Text(ts) = &rows[0][10] else {
        panic!("{rows:?}")
    };
    assert!(ts.starts_with("20") && ts.ends_with('Z'), "{ts}");
    let unknown = [4, 5, 6, 7, 8, 9, 11, 12, 13];
    assert!(unknown.iter().all(|&n| rows[0][n] == Cell::Null));

    let db = rusqlite::Connection::open(dir.0.join("provenance.db")).unwrap();
    let mode: String = db
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    for name in ["subject_uri", "object_uri"] {
        let sql = format!("EXPLAIN QUERY PLAN SELECT * FROM provenance_edges WHERE {name} = 'x'");
        let plan: String = db.query_row(&sql, [], |row| row.get(3)).unwrap();
        assert!(plan.contains("USING INDEX"), "{plan}");
    }
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(dir.0.join("provenance.db")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

#[test]
fn what_is_not_right_is_refused_and_not_kept() {
    let dir = Dir::new("prov-wrong");
    let router = router(&dir);
    for (what, params) in [
        (
            "no object",
            r#"{"subject_uri":"file:/x","relation":"created_by"}"#.to_string(),
        ),
        (
            "no scheme",
            r#"{"subject_uri":"/x","relation":"created_by","object_uri":"plan:p-1"}"#.to_string(),
        ),
        (
            "other relation",
            r#"{"subject_uri":"file:/x","relation":"likes","object_uri":"plan:p-1"}"#.to_string(),
        ),
        ("unknown field", format!(r#"{{{EDGE},"comand":"ls"}}"#)),
        (
            "no such parent",
            format!(r#"{{{EDGE},"parent_edge_id":99}}"#),
        ),
        (
            "itself as parent",
            format!(r#"{{{EDGE},"parent_edge_id":1}}"#),
        ),
        (
            "no such level",
            format!(r#"{{{EDGE},"taint_json":{{"level":"fine"}}}}"#),
        ),
        (
            "taint as text",
            format!(r#"{{{EDGE},"taint_json":"external"}}"#),
        ),
        ("no task", format!(r#"{{{EDGE},"task_id":"me"}}"#)),
        ("no time", format!(r#"{{{EDGE},"ts":"yesterday"}}"#)),
        (
            "not in the store",
            format!(r#"{{{EDGE},"nix_ref":"/home/x"}}"#),
        ),
        ("pid as text", format!(r#"{{{EDGE},"pid":"1"}}"#)),
        (
            "too long",
            format!(
                r#"{{"subject_uri":"file:/{}","relation":"created_by","object_uri":"plan:p-1"}}"#,
                "x".repeat(10_000)
            ),
        ),
    ] {
        let answer = record(&router, &host(0), &params);
        assert_eq!(code(&answer), "OBJ_REQUEST_INVALID", "{what}: {answer:?}");
    }
    assert_eq!(stored(&dir).len(), 0);
}

#[test]
fn files_and_packages_say_what_made_them() {
    let dir = Dir::new("prov-join");
    let made = dir.file("data/made", "x");
    let packaged = dir.file("data/packaged", "x");
    dir.file("data/unknown", "x");
    dir.file("data/changed", "x");
    dir.file("dpkg/info/nginx.list", &format!("{}\n", packaged.display()));
    dir.file(
        "dpkg/status",
        "Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n\
         Package: hello\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2\n",
    );
    let router = router(&dir);
    for (subject, relation, object) in [
        (
            format!("file:{}", made.display()),
            "created_by",
            "step:s-01",
        ),
        (
            format!("file:{}", made.display()),
            "created_by",
            "step:s-02",
        ),
        (
            format!("file:{}", made.display()),
            "derived_from",
            "file:/srv/input",
        ),
        (
            format!("file:{}", packaged.display()),
            "created_by",
            "step:s-03",
        ),
        (
            format!("file:{}/data/changed", dir.str()),
            "modified_by",
            "step:s-04",
        ),
        ("package:nginx".to_string(), "installed_by", "plan:p-123"),
    ] {
        let params = format!(
            r#"{{"subject_uri":"{subject}","relation":"{relation}","object_uri":"{object}"}}"#
        );
        assert_eq!(code(&record(&router, &host(0), &params)), "none");
    }
    let edges = Provenance::new(&dir.0);
    let engine = Engine::new(vec![
        Arc::new(Files::with_dpkg_info(&dir.0.join("dpkg/info")).with_provenance(&edges)),
        Arc::new(Packages::with_dpkg(&dir.0.join("dpkg")).with_provenance(&edges)),
    ]);
    let sql = format!(
        "SELECT name || ' ' || coalesce(producer, '-') FROM files WHERE dir = '{}/data' ORDER BY 1",
        dir.str()
    );
    assert_eq!(
        column(&engine, &sql),
        // The last one that created it, and the package if it has one.
        [
            "changed -",
            "made step:s-02",
            "packaged package:nginx",
            "unknown -"
        ]
    );
    let sql = "SELECT name || ' ' || coalesce(producer, '-') FROM packages ORDER BY 1";
    assert_eq!(column(&engine, sql), ["hello -", "nginx plan:p-123"]);
    // A plane wrote the record, but the names in it can come from anywhere.
    let level = |sql: &str| ask(&engine, sql).unwrap().1.files;
    assert_eq!(
        level("SELECT name, producer FROM packages"),
        Some(TaintLevel::External)
    );
    assert_eq!(level("SELECT name FROM packages"), None);
}

#[test]
fn it_works_over_the_socket() {
    let daemon = Daemon::start("prov-socket");
    let file = daemon.dir.file("made", "x");
    let file = file.display();
    let sql = format!("SELECT producer FROM files WHERE path = '{file}'");
    let producer = || to_json_string(daemon.obj(&[&sql]).1.get("rows").unwrap());
    assert_eq!(producer(), "[[null]]", "nothing recorded yet");
    std::thread::scope(|scope| {
        for n in 0..8 {
            let (file, socket) = (&file, &daemon.socket);
            scope.spawn(move || {
                let params = json_object([
                    ("subject_uri", format!("file:{file}").into()),
                    ("relation", "created_by".into()),
                    ("object_uri", "plan:p-1".into()),
                    ("pid", (n + 1).into()),
                ]);
                let mut client = IpcClient::connect(socket).unwrap();
                let answer = client.call("provenance.record", Some(params)).unwrap();
                assert_eq!(answer.get("ok"), Some(&true.into()), "{answer:?}");
            });
        }
    });
    assert_eq!(producer(), r#"[["plan:p-1"]]"#);
    let state = daemon.dir.0.join("state");
    let db = rusqlite::Connection::open(state.join("provenance.db")).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM provenance_edges", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 8);
}

#[test]
fn a_broken_record_is_an_error_and_not_an_empty_answer() {
    let daemon = Daemon::start("prov-broken");
    let state = daemon.dir.0.join("state");
    std::fs::write(
        state.join("provenance.db"),
        "this is no database ".repeat(500),
    )
    .unwrap();
    let (code, answer) = daemon.obj(&["SELECT producer FROM files WHERE path = '/etc'"]);
    let error = answer.get("error").expect("an error");
    assert_eq!(
        (code, text(error, "code")),
        (1, "OBJ_BACKEND_UNAVAILABLE".to_string())
    );
    let (code, _) = daemon.obj(&["SELECT size FROM files WHERE path = '/etc'"]);
    assert_eq!(code, 0, "what does not need it still works");
}

#[test]
fn the_first_edges_can_come_at_the_same_moment() {
    let edge = |n: i64| {
        json_object([
            ("subject_uri", format!("file:/{n}").into()),
            ("relation", "created_by".into()),
            ("object_uri", "plan:p-1".into()),
        ])
    };
    for round in 0..30 {
        let dir = Dir::new(&format!("prov-first-{round}"));
        // What a crash while the file was made can leave behind.
        std::fs::write(dir.0.join("provenance.db.new"), "half a database").unwrap();
        let start = std::sync::Barrier::new(9);
        std::thread::scope(|scope| {
            for n in 0..8 {
                let (start, dir, edge) = (&start, &dir, &edge);
                scope.spawn(move || {
                    let edges = Provenance::new(&dir.0);
                    start.wait();
                    edges
                        .record(&edge(n))
                        .unwrap_or_else(|e| panic!("{}", e.message));
                });
            }
            // Whoever reads meanwhile sees no edges or some, and no half-made database.
            let edges = Provenance::new(&dir.0);
            start.wait();
            for _ in 0..20 {
                let search = Search {
                    uri: "plan:p-1",
                    direction: Direction::Descendants,
                    max_depth: 1,
                    task: None,
                };
                let found = edges.lineage(&search, |_| None);
                found.unwrap_or_else(|e| panic!("reading: {}", e.message));
            }
        });
        assert_eq!(stored(&dir).len(), 8);
        let names = std::fs::read_dir(&dir.0).unwrap();
        let mut names: Vec<_> = names.map(|e| e.unwrap().file_name()).collect();
        names.retain(|name| !name.to_string_lossy().starts_with("provenance.db-"));
        assert_eq!(names, ["provenance.db"], "nothing else stays");
    }
}
