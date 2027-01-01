//! ST-OBJ.1 — read-only SQL. ST-OBJ.2 has the limits.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_databus::error::ErrorEnvelope;
use okham_objstore::engine::Engine;
use okham_objstore::table::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// 1, 2, 3 ... with a note of what it was asked for.
#[derive(Default)]
struct Numbers {
    scans: AtomicUsize,
    last: Mutex<Request>,
}

struct Shared(Arc<Numbers>);

impl Table for Shared {
    fn name(&self) -> &'static str {
        "numbers"
    }
    fn about(&self) -> &'static str {
        "Numbers."
    }
    fn columns(&self) -> &[Column] {
        const fn column(name: &'static str, kind: &'static str, setting: bool) -> Column {
            Column {
                name: std::borrow::Cow::Borrowed(name),
                kind,
                about: "",
                setting,
            }
        }
        static COLUMNS: [Column; 3] = [
            column("n", "INTEGER", false),
            column("word", "TEXT", false),
            column("most", "INTEGER", true),
        ];
        &COLUMNS
    }
    fn narrows(&self, column: &str, op: Op) -> bool {
        column == "n" && op == Op::Eq || column == "word" && op == Op::Like
    }
    fn ordered_by(&self) -> Option<&'static str> {
        Some("n")
    }
    fn rows(&self, request: &Request, _: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        self.0.scans.fetch_add(1, Ordering::Relaxed);
        *self.0.last.lock().unwrap() = request.clone();
        let most = match request.equal("most") {
            Some(Value::Int(most)) => *most,
            _ => 5,
        };
        let row = |n: i64| vec![Value::Int(n), Value::Text(format!("w{n}")), Value::Null];
        Ok(if request.reverse {
            Box::new((1..=most).rev().map(row))
        } else {
            Box::new((1..=most).map(row))
        })
    }
}

fn numbers() -> (Arc<Numbers>, Engine) {
    let numbers = Arc::new(Numbers::default());
    (Arc::clone(&numbers), engine(Shared(numbers)))
}

#[test]
fn select_with_and_explain_give_columns_and_rows() {
    let (_, engine) = numbers();
    let (found, facts) = ask(&engine, "SELECT n, word AS w FROM numbers WHERE n > 3").unwrap();
    assert_eq!(facts.columns, ["n", "w"]);
    assert_eq!(facts.tables, ["numbers"]);
    assert_eq!(found[0], [Value::Int(4), Value::Text("w4".into())]);
    assert_eq!(
        column(
            &engine,
            "WITH t AS (SELECT n*2 AS d FROM numbers) SELECT max(d) FROM t"
        ),
        ["10"]
    );
    assert_eq!(column(&engine, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<4) SELECT count(*) FROM c"), ["4"]);
    assert!(!rows(&engine, "EXPLAIN SELECT n FROM numbers").is_empty());
}

#[test]
fn everything_that_is_not_reading_is_forbidden() {
    let (numbers, engine) = numbers();
    for sql in [
        "DROP TABLE numbers",
        "CREATE TABLE t(x)",
        "CREATE TEMP TABLE t AS SELECT 1",
        "INSERT INTO numbers VALUES (1, 'x')",
        "UPDATE numbers SET n = 1",
        "DELETE FROM numbers",
        "ATTACH '/tmp/x.db' AS x",
        "PRAGMA journal_mode=DELETE",
        "PRAGMA table_info(numbers)",
        "SELECT load_extension('x')",
        "BEGIN",
        "VACUUM INTO '/tmp/x.db'",
        "SELECT 1; SELECT 2",
        "SELECT 1; DROP TABLE numbers",
    ] {
        let error = ask(&engine, sql).expect_err(sql);
        assert_eq!(
            error.code, "OBJ_QUERY_FORBIDDEN",
            "{sql}: {}",
            error.message
        );
        assert_eq!(error.exit_code, Some(126));
    }
    assert_eq!(
        numbers.scans.load(Ordering::Relaxed),
        0,
        "refused before anything was read"
    );
}

#[test]
fn a_wrong_query_says_what_is_wrong() {
    let (_, engine) = numbers();
    let error = |sql: &str| ask(&engine, sql).expect_err(sql);
    assert!(error("SELECT x FROM numbers")
        .hint
        .contains("obj schema TABLE"));
    let nothing = error("SELECT 1 FROM nowhere");
    assert!(nothing.hint.contains("obj schema"), "{nothing:?}");
    assert!(error("SELEC 1").message.contains("syntax error"));
    for sql in ["", "  ", "SELECT x FROM numbers"] {
        assert_eq!(error(sql).code, "OBJ_QUERY_INVALID", "{sql:?}");
    }
}

#[test]
fn explain_reads_nothing() {
    let (numbers, engine) = numbers();
    let (plan, tables) = engine.explain("SELECT n FROM numbers WHERE n = 2").unwrap();
    assert!(plan[0].contains("numbers"), "{plan:?}");
    assert_eq!(tables, ["numbers"]);
    assert_eq!(numbers.scans.load(Ordering::Relaxed), 0);
    assert_eq!(
        engine.explain("DELETE FROM numbers").unwrap_err().code,
        "OBJ_QUERY_FORBIDDEN"
    );
}

#[test]
fn a_table_learns_what_the_query_needs() {
    let (numbers, engine) = numbers();
    let request = |sql: &str| {
        rows(&engine, sql);
        numbers.last.lock().unwrap().clone()
    };
    let found = request("SELECT word FROM numbers WHERE n = 2 AND word LIKE 'w%' AND word > 'a'");
    let terms: Vec<_> = found
        .terms
        .iter()
        .map(|t| (t.column.as_str(), t.op, t.value.clone()))
        .collect();
    assert_eq!(
        terms,
        [
            ("n", Op::Eq, Value::Int(2)),
            ("word", Op::Like, "w%".into())
        ]
    );
    assert_eq!(found.used, ["n", "word"]);

    let either = "SELECT n FROM numbers WHERE n = 1 OR length(word) + n = 5";
    assert_eq!(
        request(either).terms,
        [],
        "neither has to be true, so neither may narrow the scan"
    );
    assert_eq!(
        column(
            &engine,
            "SELECT n FROM numbers WHERE n = 1 OR word LIKE 'w3%'"
        ),
        ["1", "3"]
    );
    assert!(request("SELECT n FROM numbers ORDER BY n DESC LIMIT 1").reverse);
    assert_eq!(
        column(&engine, "SELECT n FROM numbers ORDER BY n DESC LIMIT 2"),
        ["5", "4"]
    );
    assert!(!request("SELECT n FROM numbers ORDER BY word DESC").reverse);
}

#[test]
fn a_setting_is_not_compared_with_the_rows() {
    let (_, engine) = numbers();
    assert_eq!(
        column(&engine, "SELECT n FROM numbers WHERE most = 2"),
        ["1", "2"]
    );
    let (_, facts) = ask(&engine, "SELECT * FROM numbers").unwrap();
    assert_eq!(facts.columns, ["n", "word"], "and * does not show it");
}
