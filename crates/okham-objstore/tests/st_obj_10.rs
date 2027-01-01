//! ST-OBJ.10 — results that are too long are stored behind a handle.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::{json_object, Json};
use okham_objstore::handles::Store;
use std::time::Duration;

const HOUR: Duration = Duration::from_secs(3600);

fn row(n: u64) -> Json {
    json_object([("n", n.into()), ("text", format!("line number {n}").into())])
}

fn files(dir: &Dir) -> Vec<String> {
    let entries = std::fs::read_dir(dir.0.join("handles")).unwrap();
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn ten_thousand_rows_are_stored_exactly_and_smaller() {
    let dir = Dir::new("store");
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    let mut draft = store.create("uid:0", "a test", "trusted_system").unwrap();
    let mut bytes = 0;
    for n in 1..=10_000 {
        bytes += okham_core::ipc::to_json_string(&row(n)).len() as u64 + 1;
        draft.add(&row(n)).unwrap();
    }
    assert!(
        files(&dir).iter().all(|name| name.ends_with(".part")),
        "nothing to see before it is complete"
    );
    let meta = draft.commit().unwrap();
    assert!(meta.handle.starts_with("objstore://q/"));
    assert_eq!((meta.rows, meta.bytes), (10_000, bytes));
    assert!(
        meta.bytes_stored < bytes / 2,
        "{} of {bytes}",
        meta.bytes_stored
    );
    assert_eq!(meta.columns, ["n", "text"]);
    let (_, rows) = store.rows(&meta.handle, "uid:0").unwrap();
    let rows: Vec<_> = rows.collect();
    assert_eq!((rows.len(), &rows[9_999]), (10_000, &row(10_000)));
}

#[test]
fn a_draft_that_is_given_up_leaves_nothing() {
    let dir = Dir::new("given-up");
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    let mut draft = store.create("uid:0", "x", "external").unwrap();
    draft.add(&row(1)).unwrap();
    let handle = draft.handle().to_string();
    drop(draft);
    assert_eq!(files(&dir), Vec::<String>::new());
    assert_eq!(
        store.meta(&handle, "uid:0").unwrap_err().code,
        "OBJ_NOT_FOUND"
    );
}

#[test]
fn handles_survive_a_restart_but_halves_do_not() {
    let dir = Dir::new("restart");
    let handle = {
        let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
        let mut draft = store.create("uid:0", "x", "external").unwrap();
        draft.add(&row(1)).unwrap();
        let meta = draft.commit().unwrap();
        // As if it had been killed at the worst moments.
        std::fs::write(dir.0.join("handles/aaaaaaaaaaaaaaaa.part"), "x").unwrap();
        std::fs::write(dir.0.join("handles/bbbbbbbbbbbbbbbb.jsonl.gz"), "x").unwrap();
        meta.handle
    };
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    assert_eq!(store.meta(&handle, "uid:0").unwrap().rows, 1);
    assert_eq!(files(&dir).len(), 2, "{:?}", files(&dir));
}

#[test]
fn old_handles_make_room_and_a_full_store_says_so() {
    let dir = Dir::new("quota");
    let store = Store::open(&dir.0, Duration::ZERO, 1 << 30).unwrap();
    let old = store
        .create("uid:0", "x", "external")
        .unwrap()
        .commit()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(
        store.meta(&old.handle, "uid:0").unwrap_err().code,
        "OBJ_NOT_FOUND",
        "expired"
    );
    let _ = store.create("uid:0", "x", "external").unwrap();
    assert!(!files(&dir)
        .iter()
        .any(|name| old.handle.contains(name.split('.').next().unwrap())));

    let dir = Dir::new("full");
    let full = Store::open(&dir.0, HOUR, 10).unwrap();
    let mut draft = full.create("uid:0", "x", "external").unwrap();
    draft.add(&row(1)).unwrap();
    let handle = draft.commit().unwrap().handle;
    full.pin(&handle, "uid:0", true).unwrap();
    let error = full.create("uid:0", "x", "external").err().unwrap();
    assert_eq!(error.code, "OBJ_HANDLE_QUOTA_EXCEEDED");
}

#[test]
fn nobody_else_can_use_a_handle() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("owner");
    let store = Store::open(&dir.0, HOUR, 1 << 30).unwrap();
    let owner = "task:t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let handle = store
        .create(owner, "x", "external")
        .unwrap()
        .commit()
        .unwrap()
        .handle;
    assert!(store.meta(&handle, owner).is_ok());
    let other = store
        .meta(&handle, "task:t-01BX5ZZKBKACTAV9WEVGEMMVRZ")
        .unwrap_err();
    let missing = store
        .meta("objstore://q/00000000000000aa", owner)
        .unwrap_err();
    // The name is random, so that it exists is known only to those who were given it.
    assert_eq!(other.code, "CAP_PERMISSION_DENIED");
    assert_eq!(missing.code, "OBJ_NOT_FOUND");
    for path in ["objstore://q/../../etc/passwd", "/etc/passwd", ""] {
        assert_eq!(
            store.meta(path, owner).unwrap_err().code,
            "OBJ_HANDLE_INVALID",
            "{path}"
        );
    }
    let mode = std::fs::metadata(dir.0.join("handles"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}
