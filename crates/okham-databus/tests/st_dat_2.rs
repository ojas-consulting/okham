//! ST-DAT.2 — `databus.error.v1` and the exit-code mapper.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_databus::error::*;

fn field<'a>(json: &'a Json, key: &str) -> &'a Json {
    json.get("error").and_then(|e| e.get(key)).expect(key)
}

#[test]
fn every_category_has_its_name_and_a_hint() {
    let names = [
        "validation",
        "not_found",
        "permission",
        "security",
        "budget",
        "conflict",
        "timeout",
        "io",
        "backend",
        "parse",
        "internal",
    ];
    assert_eq!(Category::ALL.map(Category::name), names);
    for category in Category::ALL {
        let json = ErrorEnvelope::new("DATABUS_X", category, "it broke", "do this").to_json();
        assert_eq!(json.get("ok"), Some(&Json::Bool(false)));
        assert_eq!(json.get("schema"), Some(&"databus.error.v1".into()));
        assert_eq!(field(&json, "category"), &category.name().into());
        assert_eq!(field(&json, "hint"), &"do this".into());
        let trace = field(&json, "trace_id")
            .as_str()
            .expect("trace")
            .to_string();
        assert!(trace.starts_with("tr-") && trace.len() == 29, "{trace}");
        let back = parse_json(&to_json_string(&json)).expect("json");
        assert_eq!(
            ErrorEnvelope::from_json(&back).expect("error").to_json(),
            json
        );
    }
}

#[test]
fn an_empty_hint_is_replaced_not_passed_on() {
    let json = ErrorEnvelope::new("DATABUS_X", Category::Io, "it broke", " ").to_json();
    assert!(!field(&json, "hint")
        .as_str()
        .expect("hint")
        .trim()
        .is_empty());
}

#[test]
fn starting_a_program_that_fails_gives_the_shell_exit_codes() {
    use std::io::{Error, ErrorKind};
    let missing = ErrorEnvelope::cannot_start("frob", &Error::from(ErrorKind::NotFound));
    assert_eq!(missing.code, "DATABUS_COMMAND_NOT_FOUND");
    assert_eq!((missing.exit_code, missing.retryable), (Some(127), false));
    assert_eq!(missing.category, Category::NotFound);
    let denied = ErrorEnvelope::cannot_start("frob", &Error::from(ErrorKind::PermissionDenied));
    assert_eq!((denied.exit_code, denied.retryable), (Some(126), false));
    assert_eq!(denied.category, Category::Permission);
}

#[test]
fn errno_values_map_to_category_and_retryable() {
    // (errno, category, exit code, retryable)
    let table = [
        (2, Category::NotFound, 1, false),
        (13, Category::Permission, 126, false),
        (1, Category::Permission, 1, false),
        (110, Category::Timeout, 124, true),
        (11, Category::Conflict, 1, true),
        (16, Category::Conflict, 1, true),
        (28, Category::Io, 1, false),
        (111, Category::Backend, 1, true),
        (22, Category::Validation, 2, false),
    ];
    for (errno, category, exit_code, retryable) in table {
        let error = ErrorEnvelope::from_errno(errno, "reading x");
        assert_eq!(error.category, category, "errno {errno}");
        assert_eq!(error.exit_code, Some(exit_code), "errno {errno}");
        assert_eq!(error.retryable, retryable, "errno {errno}");
        assert_eq!(error.errno, Some(errno));
    }
}

#[test]
fn a_failed_command_keeps_its_exit_code() {
    for code in [1, 2, 3, 100, 126, 127, 255] {
        let error = ErrorEnvelope::command_failed("tool", End::Exited(code), "");
        assert_eq!(error.exit_code, Some(code));
        assert!(!error.hint.trim().is_empty());
    }
    let killed = ErrorEnvelope::command_failed("tool", End::Signaled(9), "");
    assert_eq!(killed.exit_code, Some(137));
    assert!(killed.message.contains("SIGKILL"), "{}", killed.message);
    let late = ErrorEnvelope::command_failed("tool", End::TimedOut(30), "");
    assert_eq!((late.exit_code, late.retryable), (Some(124), true));
    assert_eq!(late.category, Category::Timeout);
}

#[test]
fn stderr_decides_what_kind_of_failure_it_was() {
    let of = |stderr| ErrorEnvelope::command_failed("tool", End::Exited(1), stderr);
    let prompt = of("sudo: a terminal is required to read the password");
    assert_eq!(prompt.code, "DATABUS_INTERACTIVE_PROMPT");
    assert!(!prompt.retryable);
    let tty = of("mock: cannot open /dev/tty: No such device or address");
    assert_eq!(tty.code, "DATABUS_INTERACTIVE_PROMPT");
    let lock = of("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 812");
    assert_eq!((lock.category, lock.retryable), (Category::Conflict, true));
    let denied = of("cat: /etc/shadow: Permission denied");
    assert_eq!(denied.category, Category::Permission);
    let missing = of("ls: cannot access '/nope': No such file or directory");
    assert_eq!(missing.category, Category::NotFound);
    let unknown = of("E: Unable to locate package tree");
    assert_eq!(unknown.category, Category::NotFound);
    assert!(unknown.hint.contains("apt-get update"));
    assert_eq!(of("something else").code, "DATABUS_COMMAND_FAILED");
}

#[test]
fn optional_fields_appear_only_when_known() {
    let mut error = ErrorEnvelope::new("DATABUS_X", Category::Parse, "m", "h");
    let text = to_json_string(&error.to_json());
    assert!(
        !text.contains("errno") && !text.contains("raw_handle"),
        "{text}"
    );
    error.raw_handle = Some("objstore://q/4e1c0000".to_string());
    error.details = json_object([("line", 3.into())]);
    let json = error.to_json();
    assert_eq!(field(&json, "raw_handle"), &"objstore://q/4e1c0000".into());
    assert_eq!(field(&json, "details").get("line"), Some(&3.into()));
}
