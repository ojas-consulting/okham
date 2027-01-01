//! ST-OBJ.7 — `logs`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_objstore::engine::Engine;
use okham_objstore::table::Value;
use okham_objstore::tables::logs::Logs;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

/// A journal with one entry per second, made by a shell loop that never ends.
fn journal(script: &'static str) -> (Arc<Mutex<Vec<String>>>, Engine) {
    let called = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&called);
    let logs = Logs::with(Arc::new(move |args: &[String]| {
        *log.lock().unwrap() = args.to_vec();
        Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }));
    (called, engine(logs))
}

const ENDLESS: &str = r#"i=0; while :; do i=$((i+1)); echo "{\"__REALTIME_TIMESTAMP\":\"$((1798032997000000+i*1000000))\",\"__MONOTONIC_TIMESTAMP\":\"$((i*1000))\",\"__CURSOR\":\"c$i\",\"_SYSTEMD_UNIT\":\"a.service\",\"PRIORITY\":\"6\",\"_PID\":\"9\",\"MESSAGE\":\"entry $i\"}"; done"#;

#[test]
fn a_limit_ends_the_reading() {
    let (called, engine) = journal(ENDLESS);
    let found = rows(
        &engine,
        "SELECT ts, message, mono_ns, cursor, structured_json FROM logs LIMIT 2",
    );
    assert_eq!(
        found[1][..4],
        [
            "2026-12-23T13:36:39.000000Z".into(),
            "entry 2".into(),
            Value::Int(2_000_000),
            "c2".into()
        ]
    );
    assert!(found[1][4].as_str().unwrap().contains("__CURSOR"));
    let args = called.lock().unwrap().join(" ");
    assert!(
        !args.contains("--output-fields"),
        "all fields are needed: {args}"
    );
}

#[test]
fn conditions_become_options() {
    let (called, engine) = journal("true");
    let args = |sql: &str| {
        rows(&engine, sql);
        called.lock().unwrap()[2..].join(" ")
    };
    let fields = args("SELECT message FROM logs");
    assert!(fields.starts_with("--output-fields=MESSAGE,"), "{fields}");
    let with = |sql: &str| args(sql).replace(&fields, "").trim().to_string();
    assert_eq!(
        with("SELECT message FROM logs WHERE unit = 'nginx.service'"),
        "--unit=nginx.service"
    );
    assert_eq!(
        with("SELECT message FROM logs WHERE priority <= 3"),
        "--priority=0..3"
    );
    assert_eq!(
        with("SELECT message FROM logs WHERE priority < 4"),
        "--priority=0..3"
    );
    assert_eq!(
        with("SELECT message FROM logs WHERE ts >= '2026-12-23T13:36:37.5Z'"),
        "--since=2026-12-23 13:36:37 UTC"
    );
    assert_eq!(
        with("SELECT message FROM logs WHERE ts > '2026-12-23'"),
        "--since=2026-12-23 00:00:00 UTC"
    );
    assert_eq!(
        with("SELECT message FROM logs WHERE ts > 'yesterday; rm'"),
        "",
        "SQLite still compares it"
    );
    assert_eq!(
        with("SELECT message FROM logs WHERE unit = 'a' OR priority <= 3"),
        "--priority=0..3",
        "two scans, this is the second"
    );
    assert_eq!(
        with("SELECT message FROM logs ORDER BY ts DESC LIMIT 5"),
        "--reverse"
    );
}

#[test]
fn an_empty_journal_and_a_missing_one_are_different() {
    let (_, engine) = journal("echo '-- No entries --' >&2");
    assert!(rows(&engine, "SELECT * FROM logs").is_empty());
    let (_, engine) =
        journal("echo 'No journal files were found.' >&2; echo '-- No entries --' >&2");
    let error = ask(&engine, "SELECT * FROM logs").unwrap_err();
    assert_eq!(error.code, "OBJ_BACKEND_UNAVAILABLE");
    let (_, engine) = journal("echo 'Failed to add match: Invalid argument' >&2; exit 1");
    assert!(ask(&engine, "SELECT * FROM logs")
        .unwrap_err()
        .message
        .contains("Invalid argument"));
}

#[test]
fn a_time_can_be_written_in_the_usual_ways() {
    // The entries are from 13:36:38, :39, :40 ... Compared as text, a space comes before
    // the `T` and every one of these would be wrong without a word.
    let (called, engine) = journal(ENDLESS);
    let first = |condition: &str| {
        column(
            &engine,
            &format!("SELECT message FROM logs WHERE {condition} LIMIT 1"),
        )
    };
    for ts in [
        "2026-12-23T13:36:40Z",
        "2026-12-23 13:36:40",
        "2026-12-23 13:36:40Z",
        "2026-12-23 13:36:40 UTC",
        "2026-12-23T13:36:40.000",
        "2026-12-23T19:06:40+05:30",
    ] {
        assert_eq!(first(&format!("ts >= '{ts}'")), ["entry 3"], "{ts}");
        let since = "--since=2026-12-23 13:36:40 UTC".to_string();
        assert!(called.lock().unwrap().contains(&since), "{ts}");
        assert_eq!(first(&format!("ts = '{ts}'")), ["entry 3"], "{ts}");
        assert_eq!(
            column(
                &engine,
                &format!("SELECT sum(ts < '{ts}') FROM (SELECT ts FROM logs LIMIT 9)")
            ),
            ["2"],
            "{ts}"
        );
    }
    assert_eq!(first("ts > '2026-12-23 13:36:40.5'"), ["entry 4"]);
    assert_eq!(first("ts > '2026-12-23 13:36'"), ["entry 1"]);
    assert_eq!(
        first("ts BETWEEN '2026-12-23 13:36:41' AND '2026-12-23 13:36:42'"),
        ["entry 4"]
    );
}
