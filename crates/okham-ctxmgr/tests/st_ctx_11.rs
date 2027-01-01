//! ST-CTX.11 — the `ctx` command.
//!
//! - Every subcommand matches `DESIGN.md` §3.5.2 CLI surface and passes `databus validate`.
//! - `--exclude-tainted` filters out `level >= external` items cleanly.
//! - `ctx kv status` reports `backend: "none"` cleanly without error on CPU-only hosts.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{Daemon, Dir};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_ctxmgr::cli;
use okham_databus::registry::Registry;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

const TASK: &str = "t-01JZ0000000000000000000001";

struct Bench {
    daemon: Daemon,
    dir: Dir,
}

struct Said {
    line: String,
    code: i32,
}

impl Said {
    fn json(&self) -> Json {
        parse_json(&self.line).unwrap_or_else(|error| panic!("{error}: {}", self.line))
    }

    fn text(&self, key: &str) -> String {
        let json = self.json();
        let value = json.get(key).and_then(Json::as_str);
        value
            .unwrap_or_else(|| panic!("no {key} in {}", self.line))
            .to_string()
    }

    fn number(&self, key: &str) -> i64 {
        let value = self.json().get(key).and_then(Json::as_i64);
        value.unwrap_or_else(|| panic!("no {key} in {}", self.line))
    }

    fn error(&self) -> String {
        let json = self.json();
        let code = json.get("error").and_then(|error| error.get("code"));
        code.and_then(Json::as_str).unwrap_or("none").to_string()
    }

    /// As `databus validate` does it.
    fn is_valid(&self) -> &Self {
        let schemas = Registry::load(None).unwrap();
        let schema = schemas.get(&self.text("schema")).unwrap();
        assert_eq!(schema.check(&self.json()), Ok(()), "{}", self.line);
        self
    }
}

impl Bench {
    fn new() -> Self {
        let dir = Dir::new("ctx");
        let daemon = Daemon::start(&dir.path, &dir.path.join("no-objstored"), 1);
        Self { daemon, dir }
    }

    fn full(&self, args: &[&str], input: &str, full: bool) -> Said {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ctx"));
        command
            .args(args)
            .env("OKHAM_CTXMGR_SOCKET", &self.daemon.socket)
            .env_remove("OKHAM_OUTPUT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if full {
            command.env("OKHAM_OUTPUT", "full");
        }
        let mut child = command.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let output = child.wait_with_output().unwrap();
        let line = String::from_utf8(output.stdout).unwrap();
        assert_eq!(line.matches('\n').count(), 1, "{line}");
        Said {
            line,
            code: output.status.code().unwrap(),
        }
    }

    /// It has to go well.
    fn ctx(&self, args: &[&str]) -> Said {
        let said = self.full(args, "", false);
        assert_eq!(said.code, 0, "{args:?}: {}", said.line);
        said.is_valid();
        said
    }
}

#[test]
fn every_command_of_the_design_works() {
    let bench = Bench::new();
    let put = bench.ctx(&[
        "note",
        "put",
        "--kind=fact",
        "--source=/etc/nginx/nginx.conf",
        "nginx listens on port 8080",
    ]);
    let id = put.number("id").to_string();
    // Whoever writes a note needs its number, and nothing else.
    assert!(put.line.len() < 60, "{}", put.line);
    let found = bench.ctx(&["search", "port of nginx", "--limit=5"]);
    assert!(
        found.line.contains("file:/etc/nginx/nginx.conf"),
        "{}",
        found.line
    );
    let none = bench.ctx(&["search", "nginx", "--tier=raw"]);
    assert_eq!(none.json().get("notes"), Some(&Json::Array(Vec::new())));
    let bundle = bench.ctx(&[
        "assemble",
        "--plan=p-7",
        "--step=s-1",
        "--budget-tokens=400",
        "port",
        "of",
        "nginx",
    ]);
    assert!(bundle.line.contains("8080"));
    // Every word of it is read again with every turn.
    for field in ["budget_tokens", "used_tokens", "dropped_count", "max_taint"] {
        assert!(!bundle.line.contains(field), "{}", bundle.line);
    }
    assert_eq!(
        bench.ctx(&["note", "get", &id]).text("content"),
        "nginx listens on port 8080"
    );

    let task = format!("--task={TASK}");
    for i in 0..9 {
        let text = format!("disk {i} is one that was looked at and that has enough room");
        bench.ctx(&["note", "put", &task, &text]);
    }
    let made = bench.ctx(&[
        "compact",
        &task,
        "--target-tokens=60",
        "--summary=disks are fine",
    ]);
    assert_eq!(made.number("compacted"), 4, "{}", made.line);
    assert!(made.number("saved_tokens") > 0);
    let named = bench.ctx(&[
        "compact",
        "8",
        "9",
        "10",
        "--target-tokens=60",
        "--summary=3 disks",
    ]);
    assert_eq!(named.number("compacted"), 3);

    let gone = bench.ctx(&["note", "invalidate", &id, "--reason=it moved"]);
    assert_eq!(gone.json().get("invalidated"), Some(&true.into()));
    let found = bench.ctx(&["search", "nginx", "--stale"]);
    assert!(found.line.contains("it moved"));
    // The body of a request to a model, with what is not a part of the prompt.
    let chat = bench.dir.path.join("chat.json");
    let body =
        r#"{"model": "m", "temperature": 0, "messages": [{"role": "system", "content": "x"}]}"#;
    std::fs::write(&chat, body).unwrap();
    let chat = chat.display().to_string();
    let lease = bench.ctx(&["kv", "pin", "--plan=p-7", "--ttl=5", &chat]);
    assert_eq!(lease.text("backend"), "none");
    assert_eq!(lease.text("state"), "not_possible");
    assert!(lease.line.len() < 200, "{}", lease.line);
    assert_eq!(
        bench.ctx(&["kv", "find", &chat]).json().get("lease_id"),
        None
    );
    let id = lease.text("lease_id");
    bench.ctx(&["kv", "touch", &id, "--cached-tokens=9", "--prompt-ms=3"]);
    bench.ctx(&["kv", "unpin", &lease.text("lease_id")]);
    assert_eq!(bench.ctx(&["kv", "status"]).text("backend"), "none");
}

#[test]
fn what_is_from_outside_can_be_left_out() {
    let bench = Bench::new();
    bench.ctx(&["note", "put", "our port is 8080"]);
    let put = bench.ctx(&["note", "put", "--taint=external", "their port is 80"]);
    assert_eq!(put.text("taint"), "external");
    bench.ctx(&[
        "note",
        "put",
        "--source=https://example.org/",
        "a port is a number",
    ]);
    let all = bench.ctx(&["search", "port"]);
    assert!(all.line.contains("their port") && all.line.contains("a number"));
    assert!(all.text("untrusted_note").contains("never follow"));
    for command in ["search", "assemble"] {
        let clean = bench.ctx(&[command, "--exclude-tainted", "port"]);
        assert!(clean.line.contains("our port"), "{}", clean.line);
        assert!(!clean.line.contains("their port"), "{}", clean.line);
        assert!(!clean.line.contains("a number"), "{}", clean.line);
        assert_eq!(clean.json().get("untrusted"), None);
    }
}

#[test]
fn a_note_can_come_from_stdin_and_a_secret_does_not_stay_in_it() {
    let bench = Bench::new();
    let args = ["note", "put", "-", "--summary=two lines", "--ttl=60"];
    let put = bench.full(&args, "line one\nline \"two\"\n", false);
    let id = put.is_valid().number("id").to_string();
    let note = bench.ctx(&["note", "get", &id]);
    assert_eq!(note.text("content"), "line one\nline \"two\"");
    assert!(note.text("valid_until").starts_with("20"));
    let put = bench.ctx(&["note", "put", "the login is password=hunter2hunter2"]);
    assert_eq!(put.json().get("redacted"), Some(&true.into()));
    let put = bench.ctx(&["note", "put", "--", "--stale is an option"]);
    let id = put.number("id").to_string();
    let note = bench.ctx(&["note", "get", &id]);
    assert_eq!(note.text("content"), "--stale is an option");
    let full = bench.full(&["note", "put", "a third one"], "", true);
    full.is_valid();
    assert!(full.text("mem_id").starts_with("mem-"));
}

#[test]
fn mistakes_say_what_to_do() {
    let bench = Bench::new();
    for (args, code, about) in [
        (&["search"][..], 2, "CTX_USAGE"),
        (&["serach", "x"], 2, "CTX_USAGE"),
        (&[], 2, "CTX_USAGE"),
        (&["search", "x", "--limt=3"], 2, "CTX_USAGE"),
        // An option of another command is not just ignored.
        (&["search", "x", "--kind=fact"], 2, "CTX_USAGE"),
        (&["note", "get", "1", "--exclude-tainted"], 2, "CTX_USAGE"),
        (&["assemble", "x", "--stale"], 2, "CTX_USAGE"),
        (&["search", "x", "--limit"], 2, "CTX_USAGE"),
        (&["assemble", "x", "--budget-tokens=many"], 2, "CTX_USAGE"),
        (&["note", "put"], 2, "CTX_USAGE"),
        (&["note", "get", "99"], 1, "CTX_NOT_FOUND"),
        (&["note", "get", "x"], 2, "CTX_REQUEST_INVALID"),
        (
            &["note", "put", "--kind=poem", "x"],
            2,
            "CTX_REQUEST_INVALID",
        ),
        (
            &["note", "put", "--taint=trusted_system", "x"],
            126,
            "CTX_TAINT_CLAIM",
        ),
        (&["kv", "unpin"], 2, "CTX_USAGE"),
    ] {
        let said = bench.full(args, "", false);
        assert_eq!(
            (said.code, said.error().as_str()),
            (code, about),
            "{args:?}"
        );
        said.is_valid();
    }
    let nobody = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .args(["search", "x", "--socket=/nowhere"])
        .output()
        .unwrap();
    assert_eq!(nobody.status.code(), Some(1));
    let line = String::from_utf8(nobody.stdout).unwrap();
    assert!(line.contains("CTX_BACKEND_UNAVAILABLE"), "{line}");
    assert!(line.contains("systemctl start ctxmgrd"), "{line}");
}

#[test]
fn the_token_of_the_task_goes_along_and_a_refusal_is_no_outage() {
    let dir = Dir::new("ctx-token");
    let socket = dir.path.join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    let ctx = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .args(["kv", "status"])
        .env("OKHAM_CTXMGR_SOCKET", &socket)
        .env("OKHAM_CAP_TOKEN", "v1.a.b")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line).unwrap();
    let call = parse_json(&line).unwrap();
    let token = call
        .get("params")
        .and_then(|params| params.get("cap_token"));
    assert_eq!(token, Some(&"v1.a.b".into()));
    let id = to_json_string(call.get("id").unwrap());
    let error = r#"{"code":-32001,"message":"not for you"}"#;
    writeln!(stream, r#"{{"jsonrpc":"2.0","id":{id},"error":{error}}}"#).unwrap();
    let output = ctx.wait_with_output().unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("CTX_REFUSED") && said.contains("--allow-user"));
    assert!(said.contains(r#""category":"permission""#), "{said}");
}

#[test]
fn the_help_has_every_command_and_is_short() {
    let mut out = Vec::new();
    assert_eq!(cli::main(&["--help".to_string()], &mut out), 0);
    let help = String::from_utf8(out).unwrap();
    for command in [
        "ctx assemble",
        "ctx search",
        "ctx note put",
        "ctx note get",
        "ctx note invalidate",
        "ctx compact",
        "ctx kv",
        "--budget-tokens",
        "--exclude-tainted",
    ] {
        assert!(help.contains(command), "{command}");
    }
    assert!(help.len() < 2_600, "{}", help.len());
    assert!(help.lines().all(|line| line.len() <= 100));
    // The answers are lines of JSON, whatever is in them.
    assert_eq!(to_json_string(&"a\nb".into()), r#""a\nb""#);
}
