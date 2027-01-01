//! ST-OBJ.11 — reading, querying and dropping a handle.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use okham_core::ipc::Json;

/// 100,000 rows, made by the query itself.
const MANY: &str = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 100000) \
                    SELECT n, 'row ' || n AS label, CASE n % 2 WHEN 0 THEN NULL ELSE n / 2.0 END AS half FROM c";

#[test]
fn a_large_result_can_be_queried_again() {
    let daemon = Daemon::start("handle-query");
    let (code, result) = daemon.obj(&[MANY]);
    assert_eq!((code, result.get("rows")), (0, Some(&0.into())));
    let handle = text(&result, "handle");
    let meta = result.get("meta").unwrap();
    assert_eq!(meta.get("matches"), Some(&100_000.into()));

    let sql = "SELECT label, half FROM _handle WHERE n > 500 AND n % 1000 = 1 ORDER BY n LIMIT 20";
    let (code, found) = daemon.obj(&["handle", "query", &handle, sql]);
    assert_eq!(code, 0);
    let rows = list(&found, "rows");
    assert_eq!(rows.len(), 20);
    assert_eq!(
        rows[0],
        Json::Array(vec!["row 1001".into(), Json::Number(500.5)])
    );

    let (_, again) = daemon.obj(&[
        "handle",
        "query",
        &handle,
        "SELECT n FROM _handle WHERE half IS NULL",
    ]);
    let smaller = text(&again, "handle");
    assert_ne!(smaller, handle, "a result of a handle can be a handle");
    assert_eq!(
        again.get("meta").unwrap().get("matches"),
        Some(&50_000.into())
    );
    let (code, _) = daemon.obj(&["handle", "inspect", &handle]);
    assert_eq!(code, 0, "the first one is still there");

    let (code, error) = daemon.obj(&["handle", "query", &handle, "DELETE FROM _handle"]);
    assert_eq!(code, 126);
    assert_eq!(
        text(error.get("error").unwrap(), "code"),
        "OBJ_QUERY_FORBIDDEN"
    );
}

#[test]
fn reading_goes_page_by_page() {
    let daemon = Daemon::start("handle-read");
    let handle = text(&daemon.obj(&[MANY]).1, "handle");
    let page = |offset: &str, limit: &str| {
        let (code, page) = daemon.obj(&["handle", "read", &handle, offset, limit]);
        assert_eq!(code, 0);
        assert_eq!(page.get("total_matches"), Some(&100_000.into()));
        let first = list(&page, "rows").first().map(|row| match row {
            Json::Array(cells) => cells[0].clone(),
            _ => Json::Null,
        });
        (
            list(&page, "rows").len(),
            first,
            page.get("next_offset").cloned().unwrap(),
        )
    };
    assert_eq!(
        page("--offset=0", "--limit=50"),
        (50, Some(1.into()), 50.into())
    );
    assert_eq!(
        page("--offset=50", "--limit=7"),
        (7, Some(51.into()), 57.into())
    );
    assert_eq!(
        page("--offset=99995", "--limit=50"),
        (5, Some(99_996.into()), Json::Null)
    );
    assert_eq!(page("--offset=200000", "--limit=50"), (0, None, Json::Null));
    let (rows, _, next) = page("--offset=0", "--limit=100000");
    assert!(
        rows < 2000,
        "a page stays small whatever the limit is: {rows}"
    );
    assert_eq!(next, rows.into());
}

#[test]
fn a_dropped_handle_is_gone() {
    let daemon = Daemon::start("handle-drop");
    let handle = text(&daemon.obj(&[MANY]).1, "handle");
    let (code, dropped) = daemon.obj(&["handle", "drop", &handle]);
    assert_eq!((code, dropped.get("dropped")), (0, Some(&true.into())));
    for action in ["read", "inspect", "drop"] {
        let (code, error) = daemon.obj(&["handle", action, &handle]);
        assert_eq!(code, 1);
        assert_eq!(
            text(error.get("error").unwrap(), "code"),
            "OBJ_NOT_FOUND",
            "{action}"
        );
    }
    let left = std::fs::read_dir(daemon.dir.0.join("state/handles"))
        .unwrap()
        .count();
    assert_eq!(left, 0);
}
