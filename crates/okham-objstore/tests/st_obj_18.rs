//! ST-OBJ.18: a task gets what its token allows, and nothing of other tasks.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::{permits, Dir};
use okham_caps::client::Permit;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use okham_objstore::handles::Store;
use okham_objstore::worker::Workers;
use okham_objstore::{service::Service, tables};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const ONE: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const TWO: &str = "t-01BX5ZZKBKACTAV9WEVGEMMVRZ";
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

fn service(state: &Dir) -> Service {
    let store = Store::open(&state.0, Duration::from_secs(3600), 1 << 30).unwrap();
    Service::new(tables::system(), store)
}

/// Both ways to run a query have to keep the same rules.
fn both(state: &Dir, paths: &[&str]) -> [Router; 2] {
    let workers = Workers::new(Path::new(env!("CARGO_BIN_EXE_objstored")));
    [
        service(state).with_permits(permits(paths)).router(),
        service(state)
            .with_workers(workers)
            .with_permits(permits(paths))
            .router(),
    ]
}

/// A call with these parameters and nothing else.
fn raw(router: &Router, caller: &Caller, method: &str, params: Json) -> Json {
    let request = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        ("params", params),
    ]);
    let answer = router.dispatch(caller, &to_json_string(&request)).unwrap();
    parse_json(&answer).unwrap().get("result").unwrap().clone()
}

/// A call of a task with its token.
fn call(router: &Router, id: &str, method: &str, params: &[(&'static str, Json)]) -> Json {
    let token = [("cap_token", id.into())];
    let params = params.iter().cloned().chain(token);
    let params = params.map(|(key, value)| (key.to_string(), value));
    raw(router, &task(id), method, Json::Object(params.collect()))
}

fn query(router: &Router, sql: &str) -> Json {
    call(router, ONE, "query", &[("sql", sql.into())])
}

fn code(answer: &Json) -> &str {
    let error = answer.get("error").and_then(|error| error.get("code"));
    error.and_then(Json::as_str).unwrap_or("")
}

fn rows(answer: &Json) -> String {
    let rows = answer.get("rows");
    to_json_string(rows.unwrap_or_else(|| panic!("{}", to_json_string(answer))))
}

/// Two directories next to each other, whose names begin the same.
fn two_places(name: &str) -> (Dir, String, String) {
    let dir = Dir::new(&format!("places-{name}"));
    dir.file("one/mine", "x");
    dir.file("one/deep/er", "x");
    dir.file("one-more/private", "s3cr3t");
    let one = dir.0.join("one").display().to_string();
    let other = dir.0.join("one-more").display().to_string();
    (dir, one, other)
}

#[test]
fn a_task_sees_files_below_its_paths_and_no_others() {
    let (dir, one, _) = two_places("below");
    let state = Dir::new("below");
    let base = dir.str();
    for router in both(&state, &[&one]) {
        for sql in [
            format!("SELECT name FROM files WHERE path LIKE '{base}/%' ORDER BY name"),
            format!("SELECT name FROM files WHERE path LIKE '{base}/one%' ORDER BY name"),
            format!("SELECT name FROM files WHERE path GLOB '{base}/*' ORDER BY name"),
            "SELECT name FROM files WHERE full_scan = 1 ORDER BY name".to_string(),
        ] {
            let seen = rows(&query(&router, &sql));
            assert_eq!(seen, r#"[["deep"],["er"],["mine"],["one"]]"#, "{sql}");
        }
        let sql = "SELECT name FROM files WHERE name IN ('mine', 'private')";
        assert_eq!(rows(&query(&router, sql)), r#"[["mine"]]"#);
        // What a count says is also about its own only.
        let sql = format!("SELECT count(*) FROM files WHERE path LIKE '{base}/%'");
        assert_eq!(rows(&query(&router, &sql)), "[[4]]");
        let sql = format!("SELECT path FROM dirs WHERE path LIKE '{base}/%' ORDER BY path");
        let seen = rows(&query(&router, &sql));
        assert_eq!(seen, format!(r#"[["{one}"],["{one}/deep"]]"#));
        let sql = format!("SELECT sha256 IS NOT NULL, size FROM files WHERE path = '{one}/mine'");
        assert_eq!(rows(&query(&router, &sql)), "[[1,1]]");
        let sql = format!("SELECT entry_count FROM dirs WHERE path = '{one}'");
        assert_eq!(rows(&query(&router, &sql)), "[[2]]");
    }
}

#[test]
fn the_depth_counts_from_the_place_that_was_asked_for() {
    let (dir, one, _) = two_places("depth");
    let state = Dir::new("depth");
    let [router, _] = both(&state, &[&one]);
    let ask = |depth: u32| {
        let base = dir.str();
        let sql = format!(
            "SELECT name FROM files WHERE path GLOB '{base}/*' AND max_depth = {depth} ORDER BY name"
        );
        rows(&query(&router, &sql))
    };
    assert_eq!(ask(0), "[]");
    assert_eq!(ask(1), r#"[["one"]]"#);
    assert_eq!(ask(2), r#"[["deep"],["mine"],["one"]]"#);
    let sql = format!("SELECT name FROM files WHERE dir = '{}'", dir.str());
    assert_eq!(rows(&query(&router, &sql)), r#"[["one"]]"#);
}

#[test]
fn paths_inside_each_other_do_not_double_rows() {
    let (_dir, one, other) = two_places("double");
    let state = Dir::new("double");
    let deep = format!("{one}/deep");
    let [router, _] = both(&state, &[&deep, &one, &other, &one]);
    let sql = "SELECT name FROM files WHERE name IN ('er', 'private') ORDER BY name";
    assert_eq!(rows(&query(&router, sql)), r#"[["er"],["private"]]"#);
}

#[test]
fn asking_for_something_else_is_refused() {
    let (_dir, one, other) = two_places("else");
    let state = Dir::new("else");
    for router in both(&state, &[&one]) {
        for place in [
            format!("path = '{other}/private'"),
            format!("path = '{other}/missing'"),
            format!("dir = '{other}'"),
            format!("path LIKE '{other}/%'"),
            format!("path GLOB '{other}/*'"),
            format!("path = '{one}/../one-more/private'"),
            format!("dir = '{one}/deep/../../one-more'"),
            format!("path GLOB '{one}/../one-more/*'"),
            "path = 'etc/passwd'".to_string(),
            "path = '/proc/self/environ'".to_string(),
            format!("path = '{one}/mine' OR path = '{other}/private'"),
        ] {
            for what in ["sha256", "count(*)"] {
                let sql = format!("SELECT {what} FROM files WHERE {place}");
                assert_eq!(code(&query(&router, &sql)), DENIED, "{sql}");
            }
        }
        let sql = format!("SELECT entry_count FROM dirs WHERE path = '{other}'");
        assert_eq!(code(&query(&router, &sql)), DENIED);
    }
}

#[test]
fn links_do_not_lead_out() {
    let (_dir, one, other) = two_places("links");
    let state = Dir::new("links");
    let place = Path::new(&one);
    symlink(&other, place.join("way")).unwrap();
    symlink(format!("{other}/private"), place.join("file")).unwrap();
    for router in both(&state, &[&one]) {
        // The links are files of the task. What they point to is not.
        let sql = format!("SELECT type, sha256 FROM files WHERE path = '{one}/file'");
        assert_eq!(rows(&query(&router, &sql)), r#"[["symlink",null]]"#);
        for place in [
            format!("path = '{one}/way/private'"),
            format!("dir = '{one}/way' AND name = 'private'"),
            format!("path LIKE '{one}/way/%'"),
            format!("path GLOB '{one}/way/*' AND name = 'private'"),
        ] {
            let sql = format!("SELECT path, sha256 FROM files WHERE {place}");
            assert_eq!(rows(&query(&router, &sql)), "[]", "{sql}");
        }
        let sql = format!("SELECT entry_count FROM dirs WHERE path = '{one}/way'");
        assert_eq!(rows(&query(&router, &sql)), "[]");
    }
}

#[test]
fn a_path_that_became_a_link_leads_nowhere() {
    let (_dir, one, other) = two_places("became");
    let state = Dir::new("became");
    let granted = format!("{one}/deep");
    std::fs::remove_dir_all(&granted).unwrap();
    symlink(&other, &granted).unwrap();
    for router in both(&state, &[&granted]) {
        let sql = format!("SELECT path FROM files WHERE path LIKE '{granted}/%'");
        assert_eq!(rows(&query(&router, &sql)), "[]");
        let sql = "SELECT path FROM files WHERE name = 'private'";
        assert_eq!(rows(&query(&router, sql)), "[]");
    }
}

#[test]
fn a_token_without_paths_opens_no_files() {
    let state = Dir::new("nopaths");
    for router in both(&state, &[]) {
        for table in ["files", "dirs"] {
            let sql = format!("SELECT count(*) FROM {table} WHERE full_scan = 1");
            assert_eq!(code(&query(&router, &sql)), DENIED);
        }
        let answer = query(&router, "SELECT message FROM logs LIMIT 1");
        assert_eq!(code(&answer), "OBJ_TABLE_NOT_ALLOWED");
        let answer = query(&router, "SELECT count(*) > 0 FROM processes WHERE pid = 1");
        assert_eq!(rows(&answer), "[[0]]");
    }
}

#[test]
fn handles_of_another_task_are_refused() {
    let state = Dir::new("handles");
    let [router, _] = both(&state, &[]);
    let source = [("source", "test".into())];
    let made = call(&router, ONE, "handle.create", &source);
    let handle = made.get("handle").unwrap().clone();
    let row = json_object([("a", 1.into())]);
    let rows = [("handle", handle.clone()), ("rows", Json::Array(vec![row]))];
    assert_eq!(code(&call(&router, TWO, "handle.append", &rows)), DENIED);
    assert_eq!(code(&call(&router, ONE, "handle.append", &rows)), "");
    let only = [("handle", handle.clone())];
    assert_eq!(code(&call(&router, TWO, "handle.commit", &only)), DENIED);
    assert_eq!(code(&call(&router, ONE, "handle.commit", &only)), "");
    let sql = [("handle", handle), ("sql", "SELECT a FROM _handle".into())];
    for method in [
        "handle.inspect",
        "handle.read",
        "handle.query",
        "handle.drop",
    ] {
        assert_eq!(code(&call(&router, TWO, method, &sql)), DENIED, "{method}");
        assert_eq!(code(&call(&router, ONE, method, &sql)), "", "{method}");
    }
}

#[test]
fn a_count_over_external_rows_is_external() {
    let (_dir, one, _) = two_places("taint");
    let state = Dir::new("taint");
    for router in both(&state, &[&one]) {
        for sql in [
            format!("SELECT count(*) FROM files WHERE path LIKE '{one}/%'"),
            format!("SELECT count(*) AS name FROM packages, files WHERE path = '{one}'"),
            format!("SELECT 1 WHERE EXISTS (SELECT 1 FROM files WHERE path = '{one}')"),
        ] {
            let answer = query(&router, &sql);
            let summary = answer.get("meta").and_then(|m| m.get("taint_summary"));
            let level = summary.and_then(|s| s.get("max_level")).unwrap();
            assert_eq!(level.as_str(), Some("external"), "{sql}");
        }
    }
}

const PACKAGES: &str = "SELECT count(*) > 0 FROM packages";
const METHODS: [&str; 9] = [
    "query",
    "explain",
    "handle.inspect",
    "handle.read",
    "handle.query",
    "handle.drop",
    "handle.create",
    "handle.append",
    "handle.commit",
];

#[test]
fn without_a_good_token_there_is_nothing() {
    let state = Dir::new("token");
    let sql = || json_object([("sql", PACKAGES.into())]);
    let [router, _] = both(&state, &[]);
    for method in METHODS {
        let answer = raw(&router, &task(ONE), method, sql());
        assert_eq!(code(&answer), "CAP_TOKEN_MISSING", "{method}");
    }
    // It says TWO, and the process is in ONE.
    let foreign = json_object([("sql", PACKAGES.into()), ("cap_token", TWO.into())]);
    let answer = raw(&router, &task(ONE), "query", foreign);
    assert_eq!(code(&answer), "CAP_TOKEN_MISMATCH");
    // Without a capsd to ask, nobody can say what a task may do.
    let router = service(&state).router();
    for method in METHODS {
        let answer = call(&router, ONE, method, &[("sql", PACKAGES.into())]);
        assert_eq!(code(&answer), "CAP_CAPSD_UNREACHABLE", "{method}");
    }
    // Nobody asks a person for one.
    let host = Caller::Host { credentials: PEER };
    assert_eq!(rows(&raw(&router, &host, "query", sql())), "[[1]]");
}

#[test]
fn what_capsd_refuses_is_refused_and_written_down_without_the_token() {
    let state = Dir::new("refused");
    let sink = Arc::new(InMemoryAuditSink::default());
    struct Shared(Arc<InMemoryAuditSink>);
    impl AuditSink for Shared {
        fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
            self.0.append(event)
        }
    }
    let revoked = |pid: u32, _: &str| {
        assert_eq!(pid, PEER.pid);
        let error = ErrorEnvelope::new("CAP_TOKEN_REVOKED", Category::Security, "Over.", "Stop.");
        Err(error.exit(126))
    };
    let router = service(&state)
        .with_permits(revoked)
        .with_audit(Arc::new(AuditTrail::new(Box::new(Shared(Arc::clone(
            &sink,
        ))))))
        .router();
    assert_eq!(code(&query(&router, PACKAGES)), "CAP_TOKEN_REVOKED");
    let answer = call(&router, ONE, "handle.create", &[("source", "x".into())]);
    assert_eq!(code(&answer), "CAP_TOKEN_REVOKED");
    let events = sink.events();
    assert_eq!(events.len(), 2, "also calls without a query");
    for event in events {
        assert_eq!(event.event_type, "query.refused");
        assert!(!format!("{event:?}").contains("token\""));
    }
}

#[test]
fn a_task_needs_the_scope() {
    let state = Dir::new("scope");
    let router = service(&state)
        .with_permits(|_, token| {
            Ok(Permit {
                task_id: TaskId::parse_canonical(token).unwrap(),
                paths: Vec::new(),
                scopes: Vec::new(),
                max_taint_read: TaintLevel::External,
            })
        })
        .router();
    assert_eq!(code(&query(&router, PACKAGES)), DENIED);
}
