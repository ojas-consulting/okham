//! ST-OBJ.16 — the `obj` command.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use okham_core::ipc::parse_json;
use okham_databus::registry::Registry;

#[test]
fn answers_are_valid_and_small() {
    let daemon = Daemon::start("obj-small");
    let registry = Registry::load(None).unwrap();
    let (code, output) =
        daemon.obj_text(&["SELECT path, size FROM files WHERE path LIKE '/etc/%'"]);
    assert_eq!(code, 0);
    assert_eq!(
        registry
            .validate("objstore.query_result.v1", &mut output.as_bytes())
            .unwrap(),
        1
    );
    assert!(output.len() <= 16 * 1024 + 1024, "{}", output.len());

    let sql = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 101) SELECT n FROM c";
    let (_, over) = daemon.obj(&[sql]);
    assert_eq!(
        over.get("rows"),
        Some(&0.into()),
        "101 rows are more than 100"
    );
    let meta = over.get("meta").unwrap();
    assert_eq!(
        list(meta, "sample").len(),
        3,
        "enough to see what it looks like"
    );
    let (_, under) = daemon.obj(&["--max-inline-rows=200", sql]);
    assert_eq!(list(&under, "rows").len(), 101);
    let (_, few_bytes) = daemon.obj(&["--max-inline-bytes=100", "--max-inline-rows=200", sql]);
    assert!(few_bytes.get("handle").is_some());
}

#[test]
fn errors_have_an_exit_code_and_an_envelope() {
    let daemon = Daemon::start("obj-errors");
    let registry = Registry::load(None).unwrap();
    for (args, code, name) in [
        (vec!["DROP TABLE files"], 126, "OBJ_QUERY_FORBIDDEN"),
        (vec!["SELECT nope FROM files WHERE path = '/'"], 2, "OBJ_QUERY_INVALID"),
        (vec!["SELECT * FROM files"], 2, "OBJ_QUERY_UNBOUNDED"),
        (vec!["--timeout=1", "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c) SELECT max(n) FROM c"], 124, "OBJ_QUERY_TIMEOUT"),
        (vec![], 2, "OBJ_USAGE"),
        (vec!["handle", "frob", "x"], 2, "OBJ_USAGE"),
        (vec!["--nope", "SELECT 1"], 2, "OBJ_USAGE"),
        (vec!["handle", "read", "x"], 2, "OBJ_HANDLE_INVALID"),
    ] {
        let (exit, output) = daemon.obj_text(&args);
        let error = registry.validate("databus.error.v1", &mut output.as_bytes());
        assert!(error.is_ok(), "{args:?}: {output}");
        assert_eq!(exit, code, "{output}");
        assert!(output.contains(name), "{output}");
    }
}

#[test]
fn without_the_daemon_it_says_what_to_do() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_obj"))
        .arg("SELECT 1")
        .env("OKHAM_OBJSTORE_SOCKET", "/nonexistent.sock")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text.contains("OBJ_BACKEND_UNAVAILABLE") && text.contains("objstored"),
        "{text}"
    );
}

#[test]
fn a_person_can_have_a_table() {
    let daemon = Daemon::start("obj-table");
    let (code, output) = daemon.obj_text(&[
        "--format=table",
        "SELECT 1 AS id, 'a' AS name UNION SELECT 20, NULL",
    ]);
    assert_eq!(
        (code, output.as_str()),
        (0, "id  name\n--  ----\n1   a\n20  \n(2 rows)\n")
    );
}

#[test]
fn it_tells_how_far_the_answer_can_be_trusted() {
    let daemon = Daemon::start("obj-taint");
    let level = |sql: &str| {
        let (_, result) = daemon.obj(&[sql]);
        text(
            result.get("meta").unwrap().get("taint_summary").unwrap(),
            "max_level",
        )
    };
    assert_eq!(level("SELECT count(*) FROM packages"), "trusted_system");
    assert_eq!(
        level("SELECT name FROM processes LIMIT 1"),
        "external",
        "anyone can choose a name"
    );
    let both = "SELECT count(*) FROM packages, processes WHERE packages.name = processes.name";
    assert_eq!(level(both), "external", "the least trusted source decides");
    assert_eq!(level("SELECT 1"), "trusted_system");
    let filtered = "SELECT name FROM packages WHERE name = 'dpkg' AND version NOT LIKE '%;%'";
    assert_eq!(level(filtered), "trusted_system", "only compares with it");
}

/// Agents write `--timeout 30`. To hear that there is no such option would be wrong.
#[test]
fn an_option_without_its_equals_sign_is_told_how_to_write_it() {
    let daemon = Daemon::start("cli_equals");
    for name in ["timeout", "format", "limit", "max-inline-rows"] {
        let option = format!("--{name}");
        let (code, answer) = daemon.obj_text(&[&option, "30", "SELECT 1"]);
        assert_eq!(code, 2, "{answer}");
        assert!(answer.contains(&format!("{option}=")), "{answer}");
        assert!(!answer.contains("There is no option"), "{answer}");
    }
}

#[test]
fn the_default_leaves_out_what_an_agent_does_not_need() {
    let daemon = Daemon::start("obj-short");
    let registry = Registry::load(None).unwrap();
    let short = |sql: &str| {
        let (code, output) = daemon.obj_text(&["--format=jsonl", sql]);
        let valid = registry.validate("databus.short.v1", &mut output.as_bytes());
        assert_eq!((code, valid.unwrap()), (0, 1), "{output}");
        output
    };
    assert_eq!(
        short("SELECT 1 AS n"),
        "{\"columns\":[\"n\"],\"rows\":[[1]],\"taint\":\"trusted_system\"}\n"
    );
    let external = short("SELECT name FROM processes WHERE pid = 1");
    assert!(!external.contains("taint"), "{external}");
    let sql = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 101) SELECT n FROM c";
    let stored = parse_json(short(sql).trim()).unwrap();
    assert_eq!(stored.get("rows"), Some(&0.into()));
    assert!(text(&stored, "handle").starts_with("objstore://q/"));
    let meta = stored.get("meta").unwrap();
    assert_eq!(meta.get("matches"), Some(&101.into()));
    assert_eq!(list(meta, "sample").len(), 3);
    // An error is the same in both.
    let (code, error) = daemon.obj_text(&["--format=jsonl", "DROP TABLE files"]);
    let valid = registry.validate("databus.error.v1", &mut error.as_bytes());
    assert_eq!((code, valid.unwrap()), (126, 1), "{error}");
}

#[test]
fn the_full_answer_can_be_asked_for() {
    let daemon = Daemon::start("obj-full");
    let (_, by_variable) = daemon.obj_text(&["SELECT 1"]);
    let (_, by_option) = daemon.obj_text(&["--format=full", "SELECT 1"]);
    for output in [by_variable, by_option] {
        assert!(output.contains("objstore.query_result.v1"), "{output}");
        assert!(output.contains("elapsed_ms"), "{output}");
    }
}
