//! ST-OBJ.2 — queries end in time, and `files` needs a scope.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_databus::error::ErrorEnvelope;
use okham_objstore::engine::Engine;
use okham_objstore::table::*;
use okham_objstore::tables::files::Files;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn timed(engine: &Engine, sql: &str, limit: u64) -> (ErrorEnvelope, Duration) {
    let start = Instant::now();
    let error = engine.query(sql, Duration::from_millis(limit), &mut |_, _| Ok(()));
    (error.expect_err("no timeout"), start.elapsed())
}

#[test]
fn a_query_that_computes_for_ever_is_stopped() {
    let engine = Engine::new(Vec::new());
    let sql =
        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c";
    let (error, took) = timed(&engine, sql, 200);
    assert_eq!(
        (error.code.as_str(), error.exit_code, error.retryable),
        ("OBJ_QUERY_TIMEOUT", Some(124), true)
    );
    assert!(error.hint.contains("WHERE"));
    assert!(took < Duration::from_millis(450), "{took:?}");
}

/// Never finds a row, like a search on a very large disk.
struct Endless;

impl Table for Endless {
    fn name(&self) -> &'static str {
        "endless"
    }
    fn about(&self) -> &'static str {
        ""
    }
    fn columns(&self) -> &[Column] {
        static X: [Column; 1] = [Column {
            name: std::borrow::Cow::Borrowed("x"),
            kind: "TEXT",
            about: "",
            setting: false,
        }];
        &X
    }
    fn rows(&self, _: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let scan = Arc::clone(scan);
        Ok(Box::new(std::iter::from_fn(move || {
            while !scan.is_late() {
                std::thread::sleep(Duration::from_millis(5));
            }
            None
        })))
    }
}

#[test]
fn a_scan_that_finds_nothing_in_time_is_a_timeout_not_an_empty_result() {
    let (error, took) = timed(&engine(Endless), "SELECT x FROM endless", 200);
    assert_eq!(error.code, "OBJ_QUERY_TIMEOUT");
    assert!(took < Duration::from_millis(450), "{took:?}");
}

#[test]
fn the_whole_disk_has_to_be_asked_for() {
    let engine = engine(Files::default());
    for sql in [
        "SELECT * FROM files",
        "SELECT path FROM files WHERE size > 1000000",
        "SELECT path FROM files WHERE path LIKE '%.conf'",
        "SELECT path FROM files WHERE path LIKE '/etc/%' OR size > 5",
        "SELECT path FROM files WHERE path LIKE '/%'",
        "SELECT path FROM files WHERE full_scan = 0",
    ] {
        let start = Instant::now();
        let error = ask(&engine, sql).expect_err(sql);
        assert_eq!(error.code, "OBJ_QUERY_UNBOUNDED", "{sql}");
        assert!(error.hint.contains("full_scan = 1"));
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "refused before reading"
        );
    }
    for sql in [
        "SELECT path FROM files WHERE path LIKE '/etc/%'",
        "SELECT path FROM files WHERE path GLOB '/etc/*.conf'",
        "SELECT path FROM files WHERE path = '/etc/passwd'",
        "SELECT path FROM files WHERE path IN ('/etc/passwd', '/etc/group')",
        "SELECT path FROM files WHERE dir = '/etc'",
        "SELECT path FROM files WHERE name = 'passwd' AND max_depth = 2",
        "SELECT path FROM files WHERE max_depth = 1",
    ] {
        assert!(!rows(&engine, sql).is_empty(), "{sql}");
    }
}

#[test]
fn a_pattern_for_the_folder_is_a_place_too() {
    let top = std::env::temp_dir().join(format!("okham-st2-{}", std::process::id()));
    let deep = top.join("a/b");
    std::fs::create_dir_all(&deep).unwrap();
    for file in [top.join("one"), top.join("a/two"), deep.join("three")] {
        std::fs::write(file, "x").unwrap();
    }
    let engine = engine(Files::default());
    let top = top.to_str().unwrap();
    let names = |condition: &str| {
        let condition = condition.replace("TOP", top);
        let sql = format!("SELECT name FROM files WHERE {condition} ORDER BY name");
        let rows = rows(&engine, &sql).into_iter().flatten();
        let names = rows.map(|name| name.as_str().unwrap().to_string());
        names.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(names("dir LIKE 'TOP/%'"), "b three two");
    assert_eq!(names("dir LIKE 'TOP%'"), "a b one three two");
    assert_eq!(names("dir GLOB 'TOP/*'"), "b three two");
    let whole = "a b one three two";
    let both = "path LIKE 'TOP/%' AND dir LIKE '%b'";
    assert_eq!(names(both), "three");
    assert_eq!(names("path GLOB 'TOP/*' AND dir GLOB '*b'"), "three");
    assert_eq!(names("dir = 'TOP' OR dir LIKE 'TOP/%'"), whole);
    assert_eq!(names("dir LIKE 'TOP/a%' OR path LIKE 'TOP/%'"), whole);
    std::fs::remove_dir_all(top).unwrap();
}

#[test]
fn the_refusal_has_the_query_in_a_form_that_runs() {
    let engine = engine(Files::default());
    for (sql, runs) in [
        (
            "SELECT path FROM files WHERE name LIKE '%x%' OR dir LIKE '%x%' ORDER BY path LIMIT 3",
            "SELECT path FROM files WHERE (name LIKE '%x%' OR dir LIKE '%x%') AND full_scan = 1 \
             ORDER BY path LIMIT 3",
        ),
        (
            "select count(*) from files",
            "select count(*) from files WHERE full_scan = 1",
        ),
        (
            "SELECT path FROM files WHERE name LIKE '% where ''order by%';",
            "SELECT path FROM files WHERE (name LIKE '% where ''order by%') AND full_scan = 1",
        ),
        (
            "SELECT type, count(*) FROM files GROUP BY type",
            "SELECT type, count(*) FROM files WHERE full_scan = 1 GROUP BY type",
        ),
    ] {
        let error = ask(&engine, sql).expect_err(sql);
        assert!(error.hint.contains(runs), "{sql}: {}", error.hint);
        // Reading everything takes a while. That it is not refused is seen at once.
        let short = Duration::from_millis(30);
        if let Err(error) = engine.query(runs, short, &mut |_, _| Ok(())) {
            assert_eq!(error.code, "OBJ_QUERY_TIMEOUT", "{runs}: {}", error.message);
        }
    }
    // Where it is not certain what belongs where, no query is made up.
    for sql in [
        "SELECT f.path FROM files f JOIN packages p ON f.producer = p.name",
        "SELECT path FROM files WHERE size > 5 UNION SELECT path FROM files WHERE size = 1",
        "SELECT (SELECT count(*) FROM files) AS n",
        "SELECT path FROM files -- WHERE",
    ] {
        let Err(error) = ask(&engine, sql) else {
            panic!("{sql}")
        };
        if error.code == "OBJ_QUERY_UNBOUNDED" {
            assert!(!error.hint.contains("SELECT"), "{sql}: {}", error.hint);
            assert!(error.hint.contains("full_scan = 1"), "{sql}");
        }
    }
}
