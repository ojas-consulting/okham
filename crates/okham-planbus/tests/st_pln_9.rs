//! ST-PLN.9 — typed checks with a time limit of their own.
//!
//! Acceptance criteria (STORIES.md):
//! - All 6 types of checks pass and fail as they should.
//! - A check that hangs is stopped after `check_timeout_s` and has failed.
//! - A check that fails triggers the rollback hook with `rollback_on_fail: true`. There is
//!   no `rollbackd` yet, so here: the plan fails and says that nothing was undone.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{list, outcome, plan, text, Daemon};
use okham_planbus::check::{address, argv, http_status, verdict};
use okham_planbus::plan::Check;
use okham_planbus::runner::End;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;

fn check(text: &str) -> Check {
    let plan = plan(&format!(
        r#"{{"steps": [{{"cmd": "x", "checks": [{text}]}}]}}"#
    ));
    plan.steps[0].checks[0].clone()
}

/// Whether a check passes if its command ends like this.
fn passes(text: &str, code: i32, stdout: &str) -> Result<(), String> {
    verdict(&check(text), &outcome(End::Exited(code), stdout), 15)
}

#[test]
fn each_type_passes_and_fails() {
    const SHELL: &str = r#""test -e /x""#;
    assert!(passes(SHELL, 0, "").is_ok());
    assert_eq!(passes(SHELL, 1, "").unwrap_err(), "exit code 1");

    const SQL: &str =
        r#"{"type": "objstore_sql", "sql": "SELECT count(*) FROM x", "expect": ">= 1"}"#;
    assert!(passes(SQL, 0, r#"{"ok":true,"columns":["n"],"rows":[[2]]}"#).is_ok());
    assert_eq!(passes(SQL, 0, r#"{"rows":[[0]]}"#).unwrap_err(), "it is 0");
    assert_eq!(
        passes(SQL, 0, r#"{"rows":[]}"#).unwrap_err(),
        "the query gave no rows"
    );
    let refused = okham_databus::error::ErrorEnvelope::new(
        "OBJ_SQL",
        okham_databus::error::Category::Validation,
        "There is no table x.",
        "",
    );
    let refused = okham_core::ipc::to_json_string(&refused.to_json());
    assert_eq!(passes(SQL, 2, &refused).unwrap_err(), "There is no table x");

    const ACTIVE: &str = r#"{"type": "systemd_active", "unit": "nginx"}"#;
    assert!(passes(ACTIVE, 0, "active\n").is_ok());
    assert_eq!(
        passes(ACTIVE, 3, "failed\n").unwrap_err(),
        "the unit is failed"
    );

    const HTTP: &str = r#"{"type": "http", "url": "http://localhost/", "status": 204}"#;
    assert!(passes(HTTP, 0, "204\n").is_ok());
    assert!(passes(HTTP, 0, "500\n").is_err());
    assert_eq!(passes(HTTP, 1, "").unwrap_err(), "no answer");

    const JSON: &str = r#"{"type": "json_assert", "cmd": "x", "path": "a[1].b", "expect": "ok"}"#;
    assert!(passes(JSON, 0, r#"{"a": [0, {"b": "ok"}]}"#).is_ok());
    assert_eq!(
        passes(JSON, 0, r#"{"a": [0, {"b": "no"}]}"#).unwrap_err(),
        "it is \"no\""
    );
    assert!(passes(JSON, 0, r#"{"a": []}"#)
        .unwrap_err()
        .contains("nothing at"));
    assert!(passes(JSON, 0, "oops")
        .unwrap_err()
        .contains("did not print JSON"));

    let hash = "ab".repeat(32);
    let file = format!(r#"{{"type": "file_exists_hash", "path": "/x", "sha256": "{hash}"}}"#);
    assert!(passes(&file, 0, &format!("{hash}  /x\n")).is_ok());
    assert!(passes(&file, 0, &format!("{}  /x\n", "cd".repeat(32))).is_err());
    assert!(passes(&file, 1, "").unwrap_err().contains("not there"));
}

#[test]
fn whatever_is_not_a_clear_yes_is_a_no() {
    let check = check(r#""true""#);
    for end in [
        End::Signaled(9),
        End::OutOfTime,
        End::OutOfMemory,
        End::NotStarted(String::new()),
    ] {
        assert!(
            verdict(&check, &outcome(end.clone(), ""), 15).is_err(),
            "{end:?}"
        );
    }
}

/// `planbusd` is root. What it looks at itself could be out of reach for the agent.
#[test]
fn every_check_is_a_command_for_the_user() {
    for text in [
        r#""x""#,
        r#"{"type": "objstore_sql", "sql": "SELECT 1", "expect": 1}"#,
        r#"{"type": "systemd_active", "unit": "x"}"#,
        r#"{"type": "http", "url": "http://x/"}"#,
        r#"{"type": "json_assert", "cmd": "x", "expect": 1}"#,
        r#"{"type": "file_exists_hash", "path": "/x"}"#,
    ] {
        let argv = argv(&check(text), Path::new("/usr/libexec/okham/planbusd"));
        assert!(argv[0].starts_with('/'), "{argv:?}");
    }
}

#[test]
fn a_web_server_is_asked_for_its_status() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let thread = std::thread::spawn(move || {
        let (mut client, _) = server.accept().unwrap();
        let mut asked = [0; 1024];
        let length = client.read(&mut asked).unwrap();
        client
            .write_all(b"HTTP/1.1 418 I'm a teapot\r\n\r\n")
            .unwrap();
        String::from_utf8_lossy(&asked[..length]).into_owned()
    });
    assert_eq!(
        http_status(&format!("http://127.0.0.1:{port}/a?b#c")),
        Ok(418)
    );
    assert!(thread.join().unwrap().starts_with("GET /a?b HTTP/1.1\r\n"));
    assert!(
        http_status(&format!("http://127.0.0.1:{port}/")).is_err(),
        "nobody is there now"
    );

    let address = |url| address(url).map(|(host, path)| format!("{host} {path}"));
    assert_eq!(address("http://a.b").unwrap(), "a.b:80 /");
    assert_eq!(address("http://[::1]:8080/x").unwrap(), "[::1]:8080 /x");
    assert_eq!(address("http://[::1]/x").unwrap(), "[::1]:80 /x");
    for bad in [
        "https://a/",
        "a",
        "http://",
        "http://a:b/",
        "http://a/\r\nX: y",
        "http://u@a/",
    ] {
        assert_eq!(address(bad), None, "{bad:?}");
    }
}

#[test]
fn a_check_that_hangs_is_stopped() {
    let daemon = Daemon::new("st9-hang");
    let start = std::time::Instant::now();
    let report = daemon
        .submit(r#"{"steps": [{"cmd": "true", "checks": ["sleep 60"], "check_timeout_s": 2}]}"#);
    assert!(start.elapsed().as_secs() < 20);
    assert_eq!(text(&report, "state"), "failed");
    let failed = &list(&list(&report, "steps")[0], "checks_failed")[0];
    assert_eq!(text(failed, "why"), "no result within 2 s");
}

#[test]
fn all_checks_run_and_only_the_failed_ones_are_told() {
    let daemon = Daemon::new("st9-all");
    let report = daemon.submit(
        r#"{"steps": [
            {"cmd": "echo hi", "rollback_on_fail": true, "checks":
                ["true && test 1 = 1", "echo broken >&2; exit 4",
                 {"type": "file_exists_hash", "path": "/nowhere"}]},
            {"cmd": "echo never"}]}"#,
    );
    assert_eq!(report.get("ok"), Some(&false.into()));
    let step = &list(&report, "steps")[0];
    assert_eq!(step.get("checks_passed").and_then(|n| n.as_i64()), Some(1));
    let failed = list(step, "checks_failed");
    assert_eq!(failed.len(), 2, "{failed:?}");
    assert_eq!(
        (text(&failed[0], "why"), text(&failed[0], "output")),
        ("exit code 4", "broken")
    );
    assert_eq!(
        list(&report, "steps").len(),
        1,
        "the second step did not run"
    );
    let warnings = okham_core::ipc::to_json_string(report.get("warnings").unwrap());
    assert!(
        warnings.contains("Nothing is rolled back without rollbackd"),
        "{warnings}"
    );
}
