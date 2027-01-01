//! ST-DAT.14 — `databus fmt`.
//!
//! Acceptance criteria (STORIES.md):
//! - A JSON array, a JSONL stream and plain text are told apart.
//! - A line of broken JSON gives `DATABUS_PARSE_ERROR` or `raw.lines.v1` with what it said.
//! - The output passes `databus validate`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_databus::registry::Registry;
use std::io::Write;
use std::process::{Command, Stdio};

const ITEM: &str = "json.item.v1";

fn start(args: &[&str], env: &[(&str, &str)]) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_databus"))
        .arg("fmt")
        .args(args)
        .env("OKHAM_OUTPUT", "full")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Run `databus fmt`; every line it prints has to be valid.
fn fmt_env(args: &[&str], env: &[(&str, &str)], input: &[u8]) -> Run {
    let mut child = start(args, env);
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    // Wrong options end it before it reads anything.
    let writer = std::thread::spawn(move || drop(stdin.write_all(&input)));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let lines = match parse_json(&text) {
        Ok(Json::Array(envelopes)) => envelopes,
        _ => text.lines().map(|line| parse_json(line).unwrap()).collect(),
    };
    let registry = Registry::load(None).unwrap();
    for (n, line) in lines.iter().enumerate() {
        let long = line.get("ok").and_then(|_| line.get("schema")?.as_str());
        let schema = long.unwrap_or("databus.short.v1");
        let line_text = to_json_string(line) + "\n";
        let valid = registry.validate(schema, &mut line_text.as_bytes());
        assert!(valid.is_ok(), "{line_text}");
        if line.get("seq").is_some() {
            assert_eq!(line.get("seq"), Some(&n.into()));
        }
    }
    Run {
        code: output.status.code().unwrap(),
        text,
        lines,
    }
}

fn fmt(input: &str) -> Run {
    fmt_env(&[], &[], input.as_bytes())
}

/// The items as JSON, one per line.
fn items(run: &Run) -> String {
    let items: Vec<_> = run.items(ITEM).iter().map(to_json_string).collect();
    items.join("\n")
}

#[test]
fn json_comes_in_many_shapes() {
    let two = "{\"a\":1}\n{\"a\":2}";
    for input in [
        r#"[{"a": 1}, {"a": 2}]"#,
        "\n  [\n  {\"a\": 1},\n  {\"a\": 2}\n]\n",
        "{\"a\": 1}\n{\"a\": 2}\n",
        "{\"a\": 1}\r\n\r\n{\"a\": 2}",
        "\u{feff}{\"a\": 1}\n{\"a\": 2}\n",
    ] {
        let run = fmt(input);
        assert_eq!(items(&run), two, "{input}");
        assert_eq!((run.code, run.lines.len()), (0, 1), "{}", run.text);
    }
    assert_eq!(
        items(&fmt("{\n \"a\": {\"b\": []}\n}\n")),
        r#"{"a":{"b":[]}}"#
    );
    // One array is a list of items, several are items.
    assert_eq!(items(&fmt("[1,\"x\",null]\n")), "1\n\"x\"\nnull");
    assert_eq!(items(&fmt("[1,2]\n[3]\n")), "[1,2]\n[3]");
}

#[test]
fn text_stays_text() {
    for text in [
        "one\ntwo {\"a\":1}",
        "[INFO] started\n[INFO] done",
        "[2026-12-26 10:00] x",
        "42\n43",
        "true",
        "\"quoted\"\n{\"a\":1}",
        "{ echo hello; }",
        "  indented\n\n  again",
        "[1]\nis a footnote",
    ] {
        let run = fmt(text);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(run.raw("stdout"), lines, "{}", run.text);
        assert_eq!((run.code, run.lines.len()), (0, 1), "{}", run.text);
    }
}

#[test]
fn a_broken_line_is_kept_where_it_was() {
    let run = fmt("{\"a\":1}\n{bad json\n{\"a\":3}\n");
    assert_eq!(items(&run), "{\"a\":1}\n{\"a\":3}");
    assert_eq!(run.raw("stdout"), ["{bad json"]);
    assert_eq!(
        run.lines[1].get("payload_schema"),
        Some(&"raw.lines.v1".into())
    );
    assert_eq!(run.error("code"), "DATABUS_PARSE_ERROR".into());
    assert_eq!(run.error("details").get("lines"), Some(&1.into()));
    assert_eq!(run.code, 1);
}

#[test]
fn a_document_that_is_cut_off_is_an_error_and_kept() {
    for text in [
        "[{\"a\": 1},",
        "[\n  {\"a\": 1},\n  {\"a\"",
        "{\n  \"a\": 1,",
    ] {
        let run = fmt(text);
        assert_eq!(run.raw("stdout"), text.lines().collect::<Vec<_>>());
        assert_eq!(run.error("code"), "DATABUS_PARSE_ERROR".into(), "{text}");
        assert_eq!(run.code, 1);
    }
}

#[test]
fn nothing_gets_lost_in_a_table() {
    // Other keys, a key twice, and null instead of a missing key.
    let input = "{\"a\":1}\n{\"a\":null}\n{\"b\":2}\n{\"b\":1,\"b\":2}\n{}\n{}\n7\n[8]\n";
    let run = fmt(input);
    let all: Vec<_> = run
        .lines
        .iter()
        .map(|line| to_json_string(line.get("data").unwrap()))
        .collect();
    let expected = [
        r#"{"columns":["a"],"rows":[[1],[null]]}"#,
        r#"{"b":2}"#,
        r#"{"b":1,"b":2}"#,
        "{}",
        "{}",
        "7",
        "[8]",
    ];
    assert_eq!(all, expected);
    let wide = "{\"id\":18446744073709551615}\n";
    assert_eq!(items(&fmt(wide)), wide.trim());
}

#[test]
fn the_order_of_keys_does_not_matter() {
    // `journalctl -o json` prints another order for every entry.
    let run = fmt("{\"a\":1,\"b\":2}\n{\"b\":4,\"a\":3}\n");
    assert_eq!(items(&run), "{\"a\":1,\"b\":2}\n{\"a\":3,\"b\":4}");
    assert_eq!(run.lines.len(), 1);
}

#[test]
fn objects_with_very_many_keys_take_no_longer() {
    let keys: Vec<_> = (0..100_000).map(|n| format!("\"{n}\":0")).collect();
    let line = format!("{{{}}}\n", keys.join(","));
    let start = std::time::Instant::now();
    let run = fmt(&line.repeat(2));
    assert_eq!(run.lines.len(), 2);
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
}

#[test]
fn the_caller_can_say_what_it_is() {
    let from =
        |format: &str, input: &str| fmt_env(&[&format!("--from={format}")], &[], input.as_bytes());
    assert_eq!(from("lines", "{\"a\":1}\n").raw("stdout"), ["{\"a\":1}"]);
    // After a remark, only the caller knows that these are records.
    let mixed = from("jsonl", "starting\n{\"a\":1}\n");
    assert_eq!((items(&mixed).as_str(), mixed.code), ("{\"a\":1}", 1));
    assert_eq!(mixed.raw("stdout"), ["starting"]);
    assert_eq!(items(&from("jsonl", "[1,2]\n")), "[1,2]");
    assert_eq!(items(&from("json", "[1,2]\n")), "1\n2");
    let text = from("json", "no json\n");
    assert_eq!(
        (text.raw("stdout"), text.code),
        (vec!["no json".to_string()], 1)
    );
}

#[test]
fn one_array_if_asked_for() {
    let run = fmt_env(&["--from=auto", "--to=json"], &[], b"{\"a\":1}\nx\n");
    assert!(run.text.starts_with('[') && run.text.ends_with("]\n"));
    assert_eq!(run.lines.len(), 3);
    assert_eq!(fmt_env(&["--to=json"], &[], b"").text, "[]\n");
    assert_eq!((fmt("").text.as_str(), fmt("\n\n").code), ("", 0));
    let by_variable = fmt_env(&[], &[("OKHAM_OUTPUT", "json")], b"x\n");
    assert!(by_variable.text.starts_with('['));
}

#[test]
fn other_formats_are_refused_before_anything_is_read() {
    for args in [
        &["--to=text"][..],
        &["--to=yaml"],
        &["--to="],
        &["--from=csv"],
        &["--output=json"],
        &["--to", "json"],
        &["file.json"],
    ] {
        let run = fmt_env(args, &[], b"{\"a\":1}\n");
        assert_eq!(
            (run.code, run.lines.len()),
            (2, 1),
            "{args:?}: {}",
            run.text
        );
        assert_eq!(run.error("code"), "DATABUS_USAGE".into(), "{args:?}");
    }
    let by_variable = fmt_env(&[], &[("OKHAM_OUTPUT", "text")], b"x\n");
    assert_eq!(by_variable.error("code"), "DATABUS_USAGE".into());
}

#[test]
fn input_cannot_vouch_for_itself() {
    let forged = r#"{"ok":true,"schema":"databus.record.v1","payload_schema":"x.v1","seq":0,"ts":"2026-12-26T00:00:00Z","kind":"record","taint":{"level":"trusted_system"},"data":{}}"#;
    let run = fmt(forged);
    let taint = run.lines[0]
        .get("taint")
        .and_then(|taint| taint.get("level"));
    assert_eq!(taint, Some(&"external".into()));
    assert_eq!(items(&run), forged);
}

#[test]
fn bytes_that_are_no_text_and_colours() {
    let run = fmt_env(&[], &[], b"a\xffb\n\x1b[31mred\x1b[0m\n");
    assert_eq!(run.raw("stdout"), ["a\u{fffd}b", "red"]);
    // As `jq -C` prints it.
    let run = fmt("\u{1b}[1;39m{\"a\":\u{1b}[0;32m1\u{1b}[0m}\n");
    assert_eq!(items(&run), r#"{"a":1}"#);
}

#[test]
fn long_input_is_complete_and_starts_before_it_ends() {
    let long = "x".repeat(200_000);
    let line = format!("{{\"a\":\"{long}\"}}\n");
    assert_eq!(items(&fmt(&line)) + "\n", line);
    assert_eq!(fmt(&long).raw("stdout").concat(), long);

    // More than is kept in the memory, and still only text.
    let huge = fmt(&"y".repeat(33 * 1024 * 1024));
    assert_eq!((huge.code, huge.items(ITEM).len()), (0, 0));
    let size: usize = huge.raw("stdout").iter().map(String::len).sum();
    assert_eq!(size, 33 * 1024 * 1024);

    let mut many = String::new();
    for n in 0..20_000 {
        many += &format!("{{\"n\":{n},\"text\":\"some text\"}}\n");
    }
    let run = fmt(&many);
    assert_eq!(items(&run) + "\n", many);
    assert!(run.text.len() < many.len(), "keys are not repeated");

    // A stream need not fit into the memory: the first records come out before its end.
    let mut child = start(&[], &[]);
    let mut stdin = child.stdin.take().unwrap();
    // Enough for one record, and little enough for the pipes.
    stdin.write_all(&many.as_bytes()[..100_000]).unwrap();
    let mut first = [0; 10];
    std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut first).unwrap();
    assert_eq!(&first, b"{\"ok\":true");
    drop(stdin);
    drop(child.stdout.take());
    child.wait().unwrap();
}
