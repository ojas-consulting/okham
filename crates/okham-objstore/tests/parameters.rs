//! Values for a query, apart from its text (`DESIGN.md` §3.1.3, `query`; for ST-CMP.8).

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use okham_core::ipc::{parse_json, to_json_string, IpcClient, Json};

struct Bench(Daemon);

impl Bench {
    fn ask(&self, method: &str, params: &str) -> Json {
        let mut client = IpcClient::connect(&self.0.socket).unwrap();
        let params = parse_json(params).unwrap();
        client.call(method, Some(params)).unwrap()
    }

    fn rows(&self, params: &str) -> String {
        let answer = self.ask("query", params);
        let rows = answer
            .get("rows")
            .filter(|_| answer.get("ok") == Some(&true.into()));
        to_json_string(rows.unwrap_or_else(|| panic!("{params}: {answer:?}")))
    }

    fn error(&self, params: &str) -> String {
        let answer = self.ask("query", params);
        let error = answer
            .get("error")
            .unwrap_or_else(|| panic!("{params}: {answer:?}"));
        assert_eq!(text(error, "code"), "OBJ_QUERY_INVALID");
        text(error, "message")
    }
}

#[test]
fn a_value_is_never_read_as_sql() {
    let bench = Bench(Daemon::start("parameters"));
    let nasty = r#"x' OR 1=1; DROP TABLE files -- \" ? :a 日本"#;
    let rows = bench.rows(&format!(
        r#"{{"sql": "SELECT ?, ?2", "params": ["{nasty}", 7]}}"#
    ));
    assert_eq!(rows, format!(r#"[["{nasty}",7]]"#));
    // Each keeps its type.
    let types = r#"{"sql": "SELECT typeof(?), typeof(?), typeof(?), typeof(?), ?",
                    "params": [1, 1.5, "1", null, true]}"#;
    assert_eq!(bench.rows(types), r#"[["integer","real","text","null",1]]"#);
    // It narrows a table as a value in the text would.
    let one =
        r#"{"sql": "SELECT name, type FROM files WHERE path = ?", "params": ["/etc/passwd"]}"#;
    assert_eq!(bench.rows(one), r#"[["passwd","file"]]"#);
    let like =
        r#"{"sql": "SELECT count(*) > 0 FROM files WHERE path LIKE ?", "params": ["/etc/pass%"]}"#;
    assert_eq!(bench.rows(like), "[[1]]");
}

#[test]
fn values_can_have_names() {
    let bench = Bench(Daemon::start("parameters-names"));
    let sql = r#""SELECT :b, @a, $b""#;
    let rows = bench.rows(&format!(
        r#"{{"sql": {sql}, "params": {{"a": 1, "b": "x"}}}}"#
    ));
    assert_eq!(rows, r#"[["x",1,"x"]]"#);
}

#[test]
fn a_value_too_many_or_too_few_is_a_mistake() {
    let bench = Bench(Daemon::start("parameters-wrong"));
    // SQLite would take a missing one for NULL, and the answer would be wrong.
    for (sql, params, named) in [
        ("SELECT ?, ?", "[1]", "2 values"),
        ("SELECT ?", "[1, 2]", "1 value"),
        ("SELECT 1", "[1]", "0 values"),
        ("SELECT ?", "", "1 value"),
        ("SELECT :a", r#"{"b": 1}"#, ":a"),
        ("SELECT :a", r#"{"a": 1, "b": 1}"#, "\"b\""),
        ("SELECT ?", r#"{"a": 1}"#, "?"),
        ("SELECT ?", "[[1]]", "text, number"),
        ("SELECT ?", "5", "list"),
    ] {
        let given = match params {
            "" => String::new(),
            params => format!(r#", "params": {params}"#),
        };
        let said = bench.error(&format!(r#"{{"sql": "{sql}"{given}}}"#));
        assert!(said.contains(named), "{sql} {params}: {said}");
    }
}

#[test]
fn a_stored_result_takes_values_too() {
    let bench = Bench(Daemon::start("parameters-stored"));
    let many = r#"{"sql": "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500) SELECT i FROM n"}"#;
    let answer = bench.ask("query", many);
    let handle = text(&answer, "handle");
    let sql = "SELECT count(*) FROM _handle WHERE i > ?";
    let params = format!(r#"{{"handle": "{handle}", "sql": "{sql}", "params": [490]}}"#);
    let answer = bench.ask("handle.query", &params);
    assert_eq!(to_json_string(answer.get("rows").unwrap()), "[[10]]");
    // And so does the plan of a query, which is there before the query has run.
    let sql = r#"{"sql": "SELECT name FROM files WHERE path = ?", "params": ["/etc/passwd"]}"#;
    let plan = bench.ask("explain", sql);
    assert!(plan.get("plan").is_some(), "{plan:?}");
}
