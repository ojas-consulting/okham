//! Limits that one caller must not be able to escape (security review of 2026-12-24,
//! findings 3, 5 and 6).

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use common::Dir;
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, IpcClient, Json, Router};
use okham_objstore::handles::Store;
use okham_objstore::{service::Service, tables};
use std::time::{Duration, Instant};

const HOUR: Duration = Duration::from_secs(3600);

fn query(daemon: &Daemon, sql: &str, timeout_ms: u64) -> (Json, Duration) {
    let mut client = IpcClient::connect(&daemon.socket).unwrap();
    let params = json_object([("sql", sql.into()), ("timeout_ms", timeout_ms.into())]);
    let start = Instant::now();
    (client.call("query", Some(params)).unwrap(), start.elapsed())
}

fn code(answer: &Json) -> String {
    answer
        .get("error")
        .map_or(String::new(), |error| text(error, "code"))
}

#[test]
fn a_single_long_function_call_ends_with_the_time_limit() {
    let daemon = Daemon::start("long-call");
    // One step for SQLite, which takes minutes.
    let sql = "SELECT instr(hex(zeroblob(7000000)), hex(zeroblob(3500000)) || '1')";
    let (answer, took) = query(&daemon, sql, 500);
    assert_eq!(code(&answer), "OBJ_QUERY_TIMEOUT");
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[test]
fn a_query_cannot_take_all_memory_and_the_daemon_survives_it() {
    let daemon = Daemon::start("memory");
    let sql = "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 100)
               SELECT count(*) FROM (SELECT randomblob(8000000) b FROM c ORDER BY b LIMIT 1000)";
    let (answer, _) = query(&daemon, sql, 20_000);
    assert_eq!(code(&answer), "OBJ_QUERY_TOO_LARGE");
    let (answer, _) = query(&daemon, "SELECT 1", 5_000);
    assert_eq!(answer.get("ok"), Some(&true.into()));
}

struct Local(Router);

impl Local {
    fn new(dir: &Dir, quota: u64) -> Self {
        let store = Store::open(&dir.0, HOUR, quota).unwrap();
        let service = Service::new(tables::system(), store).with_permits(common::permits(&[]));
        Self(service.router())
    }

    fn call(&self, task: &str, method: &str, mut params: Json) -> Json {
        if let Json::Object(fields) = &mut params {
            fields.push(("cap_token".to_string(), task.into()));
        }
        let caller = Caller::Task {
            task_id: TaskId::parse_canonical(task).unwrap(),
            credentials: PeerCredentials {
                pid: 1,
                uid: 1000,
                gid: 1000,
            },
        };
        let request = json_object([
            ("jsonrpc", "2.0".into()),
            ("id", 1.into()),
            ("method", method.into()),
            ("params", params),
        ]);
        let line = okham_core::ipc::to_json_string(&request);
        let answer = parse_json(&self.0.dispatch(&caller, &line).unwrap()).unwrap();
        answer.get("result").unwrap().clone()
    }

    fn create(&self, task: &str) -> Json {
        self.call(task, "handle.create", json_object([("source", "x".into())]))
    }
}

const ONE: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const TWO: &str = "t-01BX5ZZKBKACTAV9WEVGEMMVRZ";

#[test]
fn one_task_cannot_hold_every_place_for_writing() {
    let dir = Dir::new("places");
    let service = Local::new(&dir, 1 << 30);
    let answers: Vec<_> = (0..40).map(|_| service.create(ONE)).collect();
    assert_eq!(code(answers.last().unwrap()), "OBJ_BUSY");
    assert_eq!(service.create(TWO).get("ok"), Some(&true.into()));
}

#[test]
fn a_result_cannot_grow_beyond_the_quota() {
    let dir = Dir::new("grow");
    let service = Local::new(&dir, 4 << 20);
    let handle = text(&service.create(ONE), "handle");
    // Digits that gzip cannot make much smaller.
    let mut state = 1u64;
    let mut noise = || {
        let mut text = String::new();
        while text.len() < 500_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            text.push_str(&format!("{:08x}", state >> 32));
        }
        text
    };
    let mut last = Json::Null;
    for _ in 0..40 {
        let row = json_object([("t", noise().into())]);
        let params = json_object([
            ("handle", handle.as_str().into()),
            ("rows", Json::Array(vec![row])),
        ]);
        last = service.call(ONE, "handle.append", params);
        if last.get("ok") != Some(&true.into()) {
            break;
        }
    }
    assert_eq!(code(&last), "OBJ_HANDLE_QUOTA_EXCEEDED");
    assert_eq!(
        service.create(TWO).get("ok"),
        Some(&true.into()),
        "it was removed, and there is room for others"
    );
}

#[test]
fn descriptions_count_and_one_task_cannot_use_it_all() {
    let dir = Dir::new("descriptions");
    let service = Local::new(&dir, 4 << 20);
    for _ in 0..300 {
        let answer = service.create(ONE);
        let handle = text(&answer, "handle");
        service.call(
            ONE,
            "handle.commit",
            json_object([("handle", handle.into())]),
        );
    }
    // Two files of at least one block each. A quarter of 4 MiB has room for 128 of them.
    let files = std::fs::read_dir(dir.0.join("handles")).unwrap().count();
    assert!((200..=258).contains(&files), "{files}");
    assert_eq!(service.create(TWO).get("ok"), Some(&true.into()));
}

#[test]
fn a_long_source_is_cut() {
    let dir = Dir::new("source");
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    let source = "ä".repeat(500_000);
    let meta = store.create("uid:0", &source, "external").unwrap();
    assert!(meta.commit().unwrap().source.len() < 5_000);
}

#[test]
fn a_caller_cannot_declare_its_own_text_trusted() {
    let dir = Dir::new("claim");
    let service = Local::new(&dir, 1 << 30);
    let params = json_object([("source", "x".into()), ("taint", "trusted_system".into())]);
    let handle = text(&service.call(ONE, "handle.create", params), "handle");
    let only = || json_object([("handle", handle.as_str().into())]);
    service.call(ONE, "handle.commit", only());
    let level = text(&service.call(ONE, "handle.inspect", only()), "taint");
    assert_eq!(level, "external");
}

#[test]
fn text_from_the_query_itself_is_not_trusted() {
    let daemon = Daemon::start("own-text");
    for sql in [
        "SELECT 'rm -rf /'",
        "SELECT name, 'rm -rf /' FROM packages LIMIT 1",
        "SELECT name FROM packages WHERE name = 'dpkg' UNION SELECT 'rm -rf /'",
        "SELECT 1 AS \"rm -rf /\"",
        "SELECT 1 AS [rm -rf /]",
        "SELECT 1 AS `rm -rf /`",
        "SELECT x'726d'",
        "SELECT char(114, 109)",
        "SELECT CHAR (114, 109)",
        "SELECT 1 /* rm -rf / */ + 1",
        "SELECT 1 -- rm -rf /",
        "SELECT CASE WHEN 1 = 1 THEN 'rm -rf /' END",
        "SELECT * FROM (VALUES ('rm -rf /'))",
        "SELECT count(*) = 'rm -rf /' FROM packages",
        "SELECT 'a' = 'b' || 'rm -rf /'",
        "SELECT 1 = 'a' COLLATE nocase",
        "SELECT name || version FROM packages LIMIT 1",
        "SELECT (SELECT 1 WHERE 1 = 'a') IS NULL, group_concat(name) FROM packages",
        "WITH t(a) AS (SELECT 'rm -rf /') SELECT a FROM t",
    ] {
        let (_, result) = daemon.obj(&[sql]);
        let meta = result.get("meta").unwrap_or_else(|| panic!("{sql}"));
        let level = text(meta.get("taint_summary").unwrap(), "max_level");
        assert_eq!(level, "external", "{sql}");
    }
}

#[test]
fn the_owner_of_a_file_can_only_lower_the_trust_in_it() {
    use rustix::fs::{setxattr, XattrFlags};
    let dir = Dir::new("attribute");
    let engine = tables::system();
    for (claimed, seen) in [
        ("trusted_system", None),
        ("nonsense", None),
        ("external", Some("external")),
    ] {
        let file = dir.file(claimed, "x");
        let name = "user.okham.taint";
        setxattr(&file, name, claimed.as_bytes(), XattrFlags::empty()).unwrap();
        let sql = format!(
            "SELECT taint_level FROM files WHERE path = '{}'",
            file.display()
        );
        let rows = common::rows(&engine, &sql);
        assert_eq!(rows[0][0].as_str(), seen, "{claimed}");
    }
}
