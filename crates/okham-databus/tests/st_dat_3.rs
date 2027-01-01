//! ST-DAT.3 — schema registry, `databus validate` and `databus schemas`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ipc::{parse_json, Json};
use okham_databus::registry::*;
use std::path::PathBuf;

fn check(schema: &str, value: &str) -> Result<(), String> {
    let schema = Schema::parse(schema).expect("schema");
    schema.check(&parse_json(value).expect("value"))
}

#[test]
fn each_keyword_is_enforced() {
    // (schema, passes, fails)
    let table = [
        (r#"{"type":"object"}"#, "{}", "[]"),
        (r#"{"type":["string","null"]}"#, "null", "1"),
        (r#"{"type":"integer"}"#, "3", "3.5"),
        (r#"{"type":"number"}"#, "3.5", "true"),
        (r#"{"required":["a"]}"#, r#"{"a":1}"#, r#"{"b":1}"#),
        (
            r#"{"properties":{"a":{"type":"string"}}}"#,
            r#"{"b":1}"#,
            r#"{"a":1}"#,
        ),
        (
            r#"{"properties":{"a":{}},"additionalProperties":false}"#,
            r#"{"a":1}"#,
            r#"{"b":1}"#,
        ),
        (r#"{"items":{"type":"integer"}}"#, "[1,2]", r#"[1,"2"]"#),
        (r#"{"const":"x"}"#, r#""x""#, r#""y""#),
        (r#"{"enum":[1,"x"]}"#, r#""x""#, "2"),
        (r#"{"minimum":0}"#, "0", "-1"),
        (r#"{"minLength":1}"#, r#""a""#, r#""""#),
        (
            r#"{"anyOf":[{"type":"integer"},{"type":"null"}]}"#,
            "null",
            r#""x""#,
        ),
        (
            r##"{"$ref":"#/$defs/p","$defs":{"p":{"minimum":1}}}"##,
            "1",
            "0",
        ),
    ];
    for (schema, passes, fails) in table {
        assert_eq!(check(schema, passes), Ok(()), "{schema} on {passes}");
        assert!(check(schema, fails).is_err(), "{schema} on {fails}");
    }
}

#[test]
fn the_error_says_where() {
    let schema = r#"{"properties":{"a":{"items":{"properties":{"b":{"type":"string"}}}}}}"#;
    let error = check(schema, r#"{"a":[{"b":"x"},{"b":7}]}"#).unwrap_err();
    assert!(
        error.contains("a[1].b") && error.contains("string"),
        "{error}"
    );
}

#[test]
fn a_keyword_this_validator_does_not_know_is_refused_at_load() {
    // Ignoring it would mean saying "valid" about something nobody checked.
    let error = Schema::parse(r#"{"properties":{"a":{"pattern":"^x"}}}"#).unwrap_err();
    assert!(error.contains("pattern"), "{error}");
    assert!(Schema::parse(r##"{"$ref":"#/$defs/nope"}"##).is_err());
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("databus-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn schemas_come_from_the_directory_and_from_the_program() {
    let dir = dir("registry");
    std::fs::write(
        dir.join("demo.thing.v1.json"),
        r#"{"title":"A thing","type":"object"}"#,
    )
    .unwrap();
    std::fs::write(dir.join("notes.txt"), "not a schema").unwrap();
    let registry = Registry::load(Some(&dir)).expect("registry");
    assert!(registry.get("demo.thing.v1").is_ok());
    assert!(registry.get("databus.record.v1").is_ok(), "built in");
    let ids: Vec<_> = registry.ids().collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);

    std::fs::write(dir.join("demo.broken.v1.json"), "{").unwrap();
    let error = Registry::load(Some(&dir)).expect_err("refused");
    assert!(error.contains("demo.broken.v1"), "{error}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn another_major_version_is_a_mismatch_not_a_missing_schema() {
    let registry = Registry::load(None).expect("registry");
    let code = |id: &str| registry.get(id).expect_err("refused").code;
    assert_eq!(code("databus.record.v2"), "DATABUS_SCHEMA_MISMATCH");
    assert_eq!(code("nobody.knows.v1"), "DATABUS_SCHEMA_UNKNOWN");
    assert_eq!(code("not a tag"), "DATABUS_SCHEMA_UNKNOWN");
}

const RECORD: &str = r#"{"ok":true,"schema":"databus.record.v1","payload_schema":"raw.lines.v1","seq":0,"ts":"2026-12-19T06:15:12Z","kind":"record","taint":{"level":"trusted_system"},"data":{"stream":"stdout","lines":["x"]}}"#;

#[test]
fn a_stream_is_checked_line_by_line() {
    let registry = Registry::load(None).expect("registry");
    let validate = |schema: &str, text: &str| registry.validate(schema, &mut text.as_bytes());
    assert_eq!(
        validate("databus.record.v1", &format!("{RECORD}\n{RECORD}\n")).unwrap(),
        2
    );

    let bad = RECORD.replace(r#""seq":0"#, r#""seq":"zero""#);
    let error = validate("databus.record.v1", &format!("{RECORD}\n{bad}\n")).unwrap_err();
    assert_eq!(error.code, "DATABUS_SCHEMA_INVALID");
    assert_eq!(error.details.get("line"), Some(&Json::Integer(2)));

    let error = validate("databus.record.v1", &format!("{RECORD}\nnot json\n")).unwrap_err();
    assert_eq!(error.code, "DATABUS_PARSE_ERROR");
    assert_eq!(error.details.get("line"), Some(&Json::Integer(2)));

    let newer = RECORD.replace("databus.record.v1", "databus.record.v2");
    let error = validate("databus.record.v1", &newer).unwrap_err();
    assert_eq!(error.code, "DATABUS_SCHEMA_MISMATCH");
}

#[test]
fn the_payload_is_checked_too_also_when_it_is_a_table() {
    let registry = Registry::load(None).expect("registry");
    let validate = |text: &str| registry.validate("databus.record.v1", &mut text.as_bytes());
    let bad = RECORD.replace(r#""stream":"stdout""#, r#""stream":"sideways""#);
    let error = validate(&bad).unwrap_err();
    assert!(error.message.contains("stream"), "{}", error.message);

    let table = |action: &str| {
        RECORD.replace("raw.lines.v1", "apt.package_action.v1").replace(
            r#"{"stream":"stdout","lines":["x"]}"#,
            &format!(r#"{{"columns":["action","package","version"],"rows":[["install","a",null],["{action}","b",null]]}}"#),
        )
    };
    assert!(
        validate(&table("remove")).is_ok(),
        "null in a table means: not there"
    );
    assert!(validate(&table("explode")).is_err());
}

#[cfg(target_os = "linux")]
mod common;

#[cfg(target_os = "linux")]
#[test]
fn the_program_lists_describes_and_validates() {
    use std::io::Write;
    let list = common::databus(&["schemas", "list"], &[]);
    let ids: Vec<_> = list
        .lines
        .iter()
        .filter_map(|line| line.get("id")?.as_str())
        .collect();
    assert!(
        ids.contains(&"databus.record.v1") && list.code == 0,
        "{ids:?}"
    );
    let one = common::databus(&["schemas", "describe", "raw.lines.v1"], &[]);
    assert!(one.lines[0].get("properties").is_some());
    let newer = common::databus(&["schemas", "describe", "raw.lines.v2"], &[]);
    assert_eq!(
        (newer.code, newer.error("code")),
        (1, "DATABUS_SCHEMA_MISMATCH".into())
    );

    for (text, code, says) in [(RECORD, 0, "\"valid_lines\":1"), ("{}", 1, "\"line\":1")] {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_databus"))
            .args(["validate", "--schema=databus.record.v1"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let printed = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(code), "{printed}");
        assert!(printed.contains(says), "{printed}");
    }
}
