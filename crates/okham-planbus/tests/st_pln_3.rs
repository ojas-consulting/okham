//! ST-PLN.3 — checks that cannot fail are found when a plan is submitted.
//!
//! Acceptance criteria (STORIES.md):
//! - Every trivial check is found (`true`, `:`, empty, `echo ok`, whitespace).
//! - Real checks pass without a warning.
//! - The strict policy refuses `system_package` with `checks: ["true"]`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::plan;
use okham_core::ipc::to_json_string;
use okham_planbus::lint;

fn warnings(checks: &str, impact: &str, strict: bool) -> Result<Vec<String>, String> {
    let plan = plan(&format!(
        r#"{{"steps": [{{"cmd": "x", "impact_class": "{impact}", "checks": {checks}}}]}}"#
    ));
    lint::plan(&plan, strict).map_err(|error| error.code)
}

const TRIVIAL: [&str; 16] = [
    "true",
    ":",
    "",
    "   ",
    "/bin/true",
    "/usr/bin/true",
    "echo ok",
    "echo",
    "printf done",
    "exit 0",
    "exit",
    "# nothing",
    "true # sure",
    "true; echo ok",
    "systemctl is-active nginx || true",
    "false || :",
];

#[test]
fn trivial_checks_are_found() {
    assert_eq!(warnings("[]", "user_tmp", false).unwrap().len(), 1);
    for check in TRIVIAL {
        let checks = format!("[{}]", to_json_string(&check.into()));
        assert_eq!(
            warnings(&checks, "user_tmp", false).unwrap().len(),
            1,
            "{check:?}"
        );
        let strict = warnings(&checks, "system_package", true);
        assert_eq!(strict, Err("PLAN_CHECK_VACUOUS".to_string()), "{check:?}");
    }
}

#[test]
fn real_checks_are_left_alone() {
    for check in [
        r#""systemctl is-active nginx""#,
        r#""test -f /etc/nginx/nginx.conf""#,
        r#""echo $(systemctl is-active nginx) | grep -qx active""#,
        r#""echo ok && false""#,
        r#""false; exit 1""#,
        r#"{"type": "objstore_sql", "sql": "SELECT 1", "expect": ">= 1"}"#,
        r#"{"type": "http", "url": "http://localhost/"}"#,
        r#"{"type": "json_assert", "cmd": "x", "path": "a", "expect": 1}"#,
        r#"{"type": "systemd_active", "unit": "nginx"}"#,
        r#"{"type": "file_exists_hash", "path": "/etc/passwd"}"#,
    ] {
        let found = warnings(&format!("[{check}]"), "system_package", true);
        assert_eq!(found, Ok(Vec::new()), "{check}");
    }
}

#[test]
fn strict_is_about_changes_to_the_system() {
    let refused = Err("PLAN_CHECK_VACUOUS".to_string());
    assert_eq!(warnings("[]", "system_config", true), refused);
    assert!(warnings(r#"["true"]"#, "user_tmp", true).is_ok());
    // One that can fail is enough.
    assert!(warnings(r#"["true", "test -e /x"]"#, "system_service", true).is_ok());
    assert_eq!(
        warnings("[]", "read_only", true),
        Ok(Vec::new()),
        "there is nothing to check"
    );
}

/// The warnings are in the answer that the agent pays for.
#[test]
fn many_steps_without_checks_are_one_warning() {
    let plan = plan(r#"{"steps": [{"cmd": "a"}, {"cmd": "b"}, {"cmd": "c"}]}"#);
    let warnings = lint::plan(&plan, false).unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("s-01, s-02, s-03"), "{warnings:?}");
}
