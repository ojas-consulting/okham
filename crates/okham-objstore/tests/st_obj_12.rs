//! ST-OBJ.12 — stored results are cleaned up, and a full store makes room for new ones.
//!
//! - Expired unpinned handles are removed on GC; pinned expired handles survive.
//! - Synthetic flood hitting quota evicts oldest unpinned handles and stops cleanly with
//!   `OBJ_HANDLE_QUOTA_EXCEEDED` when only pinned handles remain.
//! - Audit directory paths are never touched by handle GC.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use common::Dir;
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_objstore::handles::{default_quota, Meta, Store};
use okham_objstore::{service::Service, tables};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const HOUR: Duration = Duration::from_secs(3600);
/// Two files of one block each.
const ONE_HANDLE: u64 = 8 * 1024;
const ME: &str = "uid:0";

/// Store one row. Waits a little, so that no two handles have the same age.
fn put(store: &Store, owner: &str) -> Result<Meta, String> {
    std::thread::sleep(Duration::from_millis(10));
    let mut draft = store.create(owner, "x", "external").map_err(|e| e.code)?;
    draft.add(&json_object([("n", 1.into())])).unwrap();
    Ok(draft.commit().unwrap())
}

fn there(store: &Store, meta: &Meta) -> bool {
    store.meta(&meta.handle, &meta.owner).is_ok()
}

fn names(dir: &Path) -> Vec<String> {
    let entries = fs::read_dir(dir).unwrap().flatten();
    let mut names: Vec<_> = entries
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Bytes that gzip cannot make much smaller.
fn noise(state: &mut u64) -> Json {
    let mut text = String::new();
    while text.len() < 500_000 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        text.push_str(&format!("{:08x}", *state >> 32));
    }
    json_object([("t", text.into())])
}

#[test]
fn expired_handles_go_and_pinned_ones_stay() {
    let dir = Dir::new("gc");
    let store = Store::open(&dir.0, Duration::ZERO, 1 << 30).unwrap();
    let (old, kept) = (put(&store, ME).unwrap(), put(&store, ME).unwrap());
    assert!(store.pin(&kept.handle, ME, true).unwrap().pinned);
    std::thread::sleep(Duration::from_millis(1100));
    let left: Vec<_> = store.clean().into_iter().map(|meta| meta.handle).collect();
    assert_eq!(left, [kept.handle.clone()]);
    assert!(!there(&store, &old));
    assert!(there(&store, &kept), "it can still be used");
    assert_eq!(names(&dir.0.join("handles")).len(), 2, "both files of one");

    // It also survives a restart.
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    assert!(there(&store, &kept));
    // Unpinned it gets the usual time again, and does not vanish at once.
    let meta = store.pin(&kept.handle, ME, false).unwrap();
    assert!(!meta.pinned && meta.expires > kept.expires + 3000);
    store.clean();
    assert!(there(&store, &kept));
}

#[test]
fn a_flood_removes_what_was_not_used_for_longest() {
    let dir = Dir::new("lru");
    // One owner has room for five.
    let store = Store::open(&dir.0, HOUR, 4 * 5 * ONE_HANDLE).unwrap();
    let first: Vec<_> = (0..5).map(|_| put(&store, ME).unwrap()).collect();
    assert!(first.iter().skip(1).all(|meta| there(&store, meta)));
    std::thread::sleep(Duration::from_millis(10));
    assert!(there(&store, &first[0]), "this uses it");
    let new = put(&store, ME).unwrap();
    assert!(!there(&store, &first[1]), "the oldest one that nobody used");
    assert!(there(&store, &first[0]) && there(&store, &new));

    for _ in 0..50 {
        put(&store, ME).unwrap();
        assert!(names(&dir.0.join("handles")).len() <= 10);
    }
}

#[test]
fn a_flood_stops_when_only_pinned_handles_are_left() {
    let dir = Dir::new("pinned");
    let store = Store::open(&dir.0, HOUR, 4 * 5 * ONE_HANDLE).unwrap();
    let mut pinned = Vec::new();
    let code = loop {
        match put(&store, ME) {
            Ok(meta) => pinned.push(store.pin(&meta.handle, ME, true).unwrap()),
            Err(code) => break code,
        }
        assert!(pinned.len() < 10, "it never stops");
    };
    assert_eq!(code, "OBJ_HANDLE_QUOTA_EXCEEDED");
    assert_eq!(pinned.len(), 5);
    assert!(pinned.iter().all(|meta| there(&store, meta)));
    assert_eq!(
        names(&dir.0.join("handles")).len(),
        10,
        "nothing half done is left"
    );
    // Others are not affected, and one place less is enough to go on.
    put(&store, "uid:1").unwrap();
    store.pin(&pinned[2].handle, ME, false).unwrap();
    put(&store, ME).unwrap();
    assert!(!there(&store, &pinned[2]));
}

#[test]
fn a_flood_of_one_owner_leaves_the_results_of_others() {
    let dir = Dir::new("others");
    let store = Store::open(&dir.0, HOUR, 4 * 5 * ONE_HANDLE).unwrap();
    let theirs = put(&store, "uid:1").unwrap();
    for _ in 0..20 {
        put(&store, ME).unwrap();
    }
    assert!(there(&store, &theirs), "although it is the oldest of all");
}

#[test]
fn a_full_store_removes_the_oldest_of_anyone() {
    let dir = Dir::new("anyone");
    let store = Store::open(&dir.0, HOUR, 4 * 5 * ONE_HANDLE).unwrap();
    let all: Vec<_> = (0..20)
        .map(|n| put(&store, &format!("uid:{}", n / 4)).unwrap())
        .collect();
    put(&store, "uid:77").unwrap();
    let left: Vec<_> = all.iter().map(|meta| there(&store, meta)).collect();
    assert_eq!((left[0], left[1..].contains(&false)), (false, false));
}

#[test]
fn a_long_result_makes_room_while_it_grows() {
    let dir = Dir::new("grows");
    // 4 MiB for one owner.
    let store = Store::open(&dir.0, HOUR, 16 << 20).unwrap();
    let mut state = 1;
    let mut long = |rows: usize| {
        let mut draft = store.create(ME, "x", "external").unwrap();
        for _ in 0..rows {
            draft.add(&noise(&mut state)).map_err(|error| error.code)?;
        }
        Ok::<_, String>(draft.commit().unwrap())
    };
    let (first, second) = (long(8).unwrap(), long(8).unwrap());
    let third = long(8).unwrap();
    assert!(!there(&store, &first));
    assert!(there(&store, &second) && there(&store, &third));
    // This one is too long for an empty store, too.
    assert_eq!(long(60).unwrap_err(), "OBJ_HANDLE_QUOTA_EXCEEDED");
    assert!(!names(&dir.0.join("handles"))
        .iter()
        .any(|name| name.ends_with(".part")));
}

#[test]
fn some_of_the_disk_stays_free() {
    let dir = Dir::new("floor");
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    let old = put(&store, ME).unwrap();
    let strict = Store::open(&dir.0, HOUR, 1 << 30).unwrap().keep_free(100);
    let error = strict.create(ME, "x", "external").err().unwrap();
    assert_eq!(error.code, "OBJ_HANDLE_QUOTA_EXCEEDED");
    assert!(error.message.contains("disk"), "{}", error.message);
    assert!(there(&store, &old), "removing it would not have helped");
    assert!(names(&dir.0.join("handles")).len() == 2);
}

#[test]
fn the_quota_fits_the_disk() {
    let dir = Dir::new("default");
    let quota = default_quota(&dir.0).unwrap();
    let output = std::process::Command::new("df")
        .args(["-B1", "--output=size"])
        .arg(&dir.0)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let size: u64 = text.lines().last().unwrap().trim().parse().unwrap();
    assert_eq!(quota, (size / 20).min(4 << 30));
}

#[test]
fn only_files_of_handles_are_ever_removed() {
    let dir = Dir::new("audit");
    let audit = dir.0.join("audit");
    fs::create_dir(&audit).unwrap();
    // The worst case: the store is a link to the audit log.
    std::os::unix::fs::symlink(&audit, dir.0.join("handles")).unwrap();
    let meta = r#"{"handle":"objstore://q/../audit.jsonl","owner":"uid:0","source":"x","taint":"external","columns":[],"rows":0,"bytes":0,"bytes_stored":0,"expires":1}"#;
    let files = [
        "audit.jsonl",
        "audit.1.jsonl.gz",
        "audit.part",
        "audit.json",
        "9f3a5c0011223344.json",
        "9f3a5c0011223344.json.gz",
    ];
    for name in files {
        fs::write(audit.join(name), meta).unwrap();
    }
    let store = Store::open(&dir.0, Duration::ZERO, 4 * 5 * ONE_HANDLE).unwrap();
    for _ in 0..20 {
        let _ = put(&store, ME);
    }
    std::thread::sleep(Duration::from_millis(1100));
    store.clean();
    assert_eq!(names(&audit), {
        let mut all = files.to_vec();
        all.sort_unstable();
        all
    });
}

#[test]
fn the_daemon_removes_expired_handles_without_being_asked() {
    let daemon = Daemon::start_with("timer", &["--handle-ttl=1"]);
    let long = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 500) SELECT n FROM c";
    let (_, answer) = daemon.obj(&[long]);
    assert!(answer.get("handle").is_some(), "{answer:?}");
    let handles = daemon.dir.0.join("state/handles");
    let start = Instant::now();
    while !names(&handles).is_empty() {
        assert!(start.elapsed() < Duration::from_secs(8), "still there");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn handles_are_listed_and_pinned_by_command() {
    let daemon = Daemon::start("pin");
    let long = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 500) SELECT n FROM c";
    let handle = text(&daemon.obj(&[long]).1, "handle");
    let (code, answer) = daemon.obj(&["handle", "pin", &handle]);
    assert_eq!((code, answer.get("pinned")), (0, Some(&true.into())));
    assert_eq!(answer.get("expires_at"), Some(&Json::Null));
    let (code, answer) = daemon.obj(&["handle", "list"]);
    assert_eq!(code, 0);
    assert_eq!(answer.get("count"), Some(&1.into()));
    let row = to_json_string(&list(&answer, "rows")[0]);
    assert!(row.contains(&handle) && row.contains("WITH RECURSIVE") && row.contains("true"));
    let (_, answer) = daemon.obj(&["handle", "unpin", &handle]);
    assert_eq!(answer.get("pinned"), Some(&false.into()));
    assert!(text(&answer, "expires_at").ends_with('Z'));
    daemon.obj(&["handle", "drop", &handle]);
    let (code, answer) = daemon.obj(&["handle", "pin", &handle]);
    assert_eq!(code, 1);
    assert_eq!(text(answer.get("error").unwrap(), "code"), "OBJ_NOT_FOUND");
    let (_, answer) = daemon.obj(&["handle", "list"]);
    assert_eq!(list(&answer, "rows").len(), 0);
}

#[test]
fn a_task_cannot_pin_because_nobody_could_remove_it_later() {
    let task = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let dir = Dir::new("task-pin");
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    let own = put(&store, &format!("task:{task}")).unwrap();
    let foreign = put(&store, "uid:1000").unwrap();
    let service = Service::new(tables::system(), store).with_permits(common::permits(&[]));
    let router = service.router();
    let caller = Caller::Task {
        task_id: TaskId::parse_canonical(task).unwrap(),
        credentials: PeerCredentials {
            pid: 1,
            uid: 1000,
            gid: 1000,
        },
    };
    let call = |method: &str, handle: &str| {
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{"handle":"{handle}","cap_token":"{task}"}}}}"#
        );
        let answer = parse_json(&router.dispatch(&caller, &line).unwrap()).unwrap();
        answer.get("result").unwrap().clone()
    };
    for handle in [&own.handle, &foreign.handle] {
        let answer = call("handle.pin", handle);
        let error = answer.get("error").expect("refused");
        assert_eq!(text(error, "code"), "CAP_PERMISSION_DENIED");
    }
    let listed = to_json_string(&call("handle.list", ""));
    assert!(listed.contains(&own.handle) && !listed.contains(&foreign.handle));
}

#[test]
fn a_flood_of_tiny_results_is_limited_by_their_number() {
    let dir = Dir::new("number");
    let store = Store::open(&dir.0, HOUR, 1 << 40).unwrap();
    let first = put(&store, ME).unwrap();
    let pinned = put(&store, ME).unwrap();
    store.pin(&pinned.handle, ME, true).unwrap();
    // Copies are quicker than a thousand real ones.
    let handles = dir.0.join("handles");
    let id = |handle: &str| handle.rsplit('/').next().unwrap().to_string();
    let text = fs::read_to_string(handles.join(format!("{}.json", id(&first.handle)))).unwrap();
    for n in 0..998 {
        let new = format!("{n:016x}");
        let text = text.replace(&id(&first.handle), &new);
        fs::write(handles.join(format!("{new}.json")), text).unwrap();
        fs::write(handles.join(format!("{new}.jsonl.gz")), "").unwrap();
    }
    put(&store, "uid:1").unwrap();
    assert!(there(&store, &first), "a thousand are fine");
    put(&store, ME).unwrap();
    assert_eq!(store.list(ME).len(), 1000);
    assert!(there(&store, &first) && there(&store, &pinned));
}
