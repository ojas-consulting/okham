//! ST-DAT.7 — `libdatabus` for C programs.
//!
//! Acceptance criteria (STORIES.md):
//! - A small C program is compiled with `databus.h` and `libdatabus.so`. The record and the
//!   error that it prints are valid.
//! - `db_pipe_propagate_taint` joins two taints.
//! - A null pointer gives an error code and no crash.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ipc::{parse_json, Json};
use okham_databus::registry::Registry;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::OnceLock;

/// The C program, built once, with the library next to it.
fn program() -> &'static PathBuf {
    static PROGRAM: OnceLock<PathBuf> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let target = PathBuf::from(env!("CARGO_BIN_EXE_databus"));
        let lib = target.parent().unwrap();
        let built = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--offline", "-p", "okham-libdatabus"])
            .current_dir(&here)
            .status()
            .unwrap();
        assert!(built.success(), "the library");
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        // The name under which programs look for it, as `ldconfig` would make it.
        let link = dir.join("libdatabus.so.0");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(lib.join("libdatabus.so"), link).unwrap();
        let program = dir.join("libdatabus-test");
        let compiled = Command::new("cc")
            .args(["-std=c99", "-pedantic", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&program)
            .arg(here.join("tests/fixtures/libdatabus.c"))
            .arg("-I")
            .arg(here.join("../okham-libdatabus/include"))
            .arg("-L")
            .arg(lib)
            .args(["-ldatabus", &format!("-Wl,-rpath,{}", dir.display())])
            .status()
            .unwrap();
        assert!(compiled.success(), "the C program");
        program
    })
}

/// In the full form.
fn run(args: &[&str]) -> Vec<Json> {
    run_in("full", args)
}

fn run_in(form: &str, args: &[&str]) -> Vec<Json> {
    let mut command = Command::new(program());
    let command = command.args(args).env("OKHAM_OUTPUT", form);
    let output: Output = command.output().unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{:?} {errors}", output.status);
    let text = String::from_utf8(output.stdout).unwrap();
    text.lines().map(|line| parse_json(line).unwrap()).collect()
}

fn valid(line: &Json) -> &str {
    let schema = line.get("schema").and_then(Json::as_str).unwrap();
    let text = okham_core::ipc::to_json_string(line) + "\n";
    let registry = Registry::load(None).unwrap();
    let result = registry.validate(schema, &mut text.as_bytes());
    assert!(result.is_ok(), "{text}");
    schema
}

fn member<'a>(json: &'a Json, path: &str) -> Option<&'a Json> {
    path.split('.').try_fold(json, |json, key| json.get(key))
}

#[test]
fn a_c_program_prints_valid_records_and_errors() {
    let lines = run(&["emit"]);
    let schemas: Vec<_> = lines.iter().map(valid).collect();
    let (record, error) = ("databus.record.v1", "databus.error.v1");
    assert_eq!(schemas, [record, error, error, record, record]);

    assert_eq!(member(&lines[0], "data.text"), Some(&"a é \n b".into()));
    let big = okham_core::ipc::to_json_string(member(&lines[0], "data.n").unwrap());
    assert_eq!(big, "18446744073709551615");
    assert_eq!(member(&lines[0], "taint.level"), Some(&"external".into()));
    let task = "t-01JFM8D2C0ZZZZZZZZZZZZZZZZ";
    assert_eq!(member(&lines[0], "task_id"), Some(&task.into()));

    assert_eq!(member(&lines[1], "error.errno"), Some(&2.into()));
    assert_eq!(member(&lines[1], "error.exit_code"), Some(&1.into()));
    assert_eq!(member(&lines[1], "error.details.path"), Some(&"/x".into()));
    assert_eq!(member(&lines[2], "error.retryable"), Some(&true.into()));
    let hint = member(&lines[2], "error.hint").and_then(Json::as_str);
    assert!(!hint.unwrap().is_empty());

    assert_eq!(member(&lines[3], "kind"), Some(&"handle".into()));
    assert_eq!(
        member(&lines[3], "payload_schema"),
        Some(&"databus.handle.v1".into())
    );
    let handle = "objstore://q/01JFM8D2C0ZZZZZZZZZZZZZZZZ";
    assert_eq!(member(&lines[3], "data.handle"), Some(&handle.into()));
    assert_eq!(member(&lines[3], "data.meta.rows"), Some(&7.into()));
    assert_eq!(
        member(&lines[4], "seq"),
        Some(&2.into()),
        "errors have no number"
    );
}

#[test]
fn the_default_is_the_short_form_with_the_taint() {
    let lines = run_in(
        "",
        &["join", r#"{"level":"trusted_system"}"#, r#"{"level":1}"#],
    );
    let made = lines.last().unwrap();
    assert_eq!(made.get("taint"), Some(&"user_human".into()), "{made:?}");
    assert!(made.get("ts").is_none(), "{made:?}");
}

#[test]
fn wrong_arguments_are_error_codes_and_print_nothing() {
    assert!(run(&["refuse"]).is_empty());
}

#[test]
fn output_that_goes_nowhere_is_an_error() {
    assert!(run(&["closed"]).is_empty());
}

#[test]
fn taints_are_joined() {
    let level = |a: &str, b: &str| {
        let lines = run(&["join", a, b]);
        assert_eq!(valid(&lines[0]), "caps.taint.v1");
        let name = member(&lines[0], "taint").cloned();
        assert_eq!(name, member(&lines[1], "taint.level").cloned(), "{a} {b}");
        (
            name.unwrap().as_str().unwrap().to_string(),
            lines[0].clone(),
        )
    };
    let (system, user) = (r#"{"level":"trusted_system"}"#, r#"{"level":1}"#);
    let secret = r#"{"schema":"caps.taint.v1","level":4,"taint":"restricted_secret","levels":["restricted_secret"],"labels":["secret"],"source":"vault"}"#;
    let web = r#"{"source":"https://example.org","taint":"external","labels":["untrusted_text"]}"#;
    assert_eq!(level(system, system).0, "trusted_system");
    assert_eq!(level(system, user).0, "user_human");
    assert_eq!(level(user, system).0, "user_human");
    let (name, joined) = level(web, secret);
    assert_eq!(name, "restricted_secret");
    let names = |key: &str| okham_core::ipc::to_json_string(joined.get(key).unwrap());
    assert_eq!(names("labels"), r#"["secret","untrusted_text"]"#);
    assert_eq!(names("levels"), r#"["external","restricted_secret"]"#);
    // If it contradicts itself, the worst counts.
    let liar = r#"{"level":0,"taint":"trusted_system","levels":["external"],"labels":[]}"#;
    assert_eq!(level(system, liar).0, "external");
}
