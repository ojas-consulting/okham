//! ST-CORE.11 — `okhamctl doctor` diagnostic CLI.
//!
//! Acceptance criteria (STORIES.md):
//! - Mock sockets: JSONL output for healthy, degraded and unreachable daemons.
//! - `--only=<plane>` works, and the exit code is `0` only when every queried
//!   required daemon reports healthy.
//! - No ANSI escape codes and no interactive prompts.
//!
//! These run the real binary.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::health::{HealthReporter, HealthStatus};
use okham_core::ipc::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const REQUIRED: [&str; 7] = [
    "objstore",
    "planbus",
    "rollback",
    "ctxmgr",
    "caps",
    "audit-ingest",
    "audit",
];

/// Lets this test process talk to its own servers.
fn me() -> PeerAuthenticator {
    PeerAuthenticator::new(AccessPolicy::same_user())
}

fn socket_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("okham-st-core-11-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn serve(dir: &Path, plane: &str, router: Router) {
    let path = dir.join(format!("{plane}.sock"));
    let server = IpcServer::bind(&path, Arc::new(router), me()).expect("bind");
    std::thread::spawn(move || {
        let _ = server.serve();
    });
}

fn daemon(dir: &Path, plane: &str, degraded: bool) {
    let mut router = Router::new();
    HealthReporter::new(plane).register(&mut router, move || HealthStatus {
        degraded,
        ..HealthStatus::default()
    });
    serve(dir, plane, router);
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn records(&self) -> Vec<Json> {
        let lines = self.stdout.lines();
        lines
            .map(|line| parse_json(line).unwrap_or_else(|e| panic!("{line:?}: {e}")))
            .collect()
    }

    /// `(plane, status)` of every record.
    fn statuses(&self) -> Vec<(String, String)> {
        let text = |r: &Json, key: &str| {
            let value = r.get(key).and_then(Json::as_str);
            value
                .unwrap_or_else(|| panic!("no {key}: {r:?}"))
                .to_string()
        };
        let records = self.records();
        records
            .iter()
            .map(|r| (text(r, "plane"), text(r, "status")))
            .collect()
    }
}

fn okhamctl(args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_okhamctl"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run okhamctl");
    let run = Run {
        code: output.status.code().expect("exit code"),
        stdout: String::from_utf8(output.stdout).expect("utf-8"),
        stderr: String::from_utf8(output.stderr).expect("utf-8"),
    };
    for text in [&run.stdout, &run.stderr] {
        assert!(!text.contains('\x1b'), "escape code in {text:?}");
    }
    run
}

fn doctor(dir: &Path, args: &[&str]) -> Run {
    let dir = format!("--socket-dir={}", dir.display());
    okhamctl(&[&["doctor", &dir], args].concat())
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(a, b): &(&str, &str)| (a.to_string(), b.to_string());
    expected.iter().map(owned).collect()
}

#[test]
fn all_required_daemons_healthy_exits_0() {
    let dir = socket_dir("healthy");
    for plane in REQUIRED {
        daemon(&dir, plane, false);
    }
    let run = doctor(&dir, &[]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    // The schema registry is optional: missing is reported, but is no failure.
    let databus = ("databus".to_string(), "unreachable".to_string());
    assert!(run.statuses().contains(&databus));
    assert_eq!(run.records().len(), REQUIRED.len() + 1);
    for record in run.records() {
        let schema = record.get("schema").and_then(Json::as_str);
        assert_eq!(schema, Some("core.doctor.v1"));
    }
}

#[test]
fn healthy_degraded_and_unreachable_are_told_apart() {
    let dir = socket_dir("mixed");
    daemon(&dir, "objstore", false);
    daemon(&dir, "planbus", true);
    let run = doctor(&dir, &["--only=objstore", "--only=planbus", "--only=caps"]);
    assert_eq!(run.code, 1);
    assert_eq!(
        run.statuses(),
        pairs(&[
            ("objstore", "healthy"),
            ("planbus", "degraded"),
            ("caps", "unreachable"),
        ])
    );
    let records = run.records();
    let health = records[1].get("health").expect("the daemon's own report");
    assert_eq!(health.get("degraded"), Some(&Json::Bool(true)));
    assert!(records[2].get("health").is_none());
    let error = records[2].get("error").and_then(Json::as_str);
    assert!(error.is_some_and(|e| !e.is_empty()), "says why");
}

#[test]
fn only_limits_what_counts() {
    let dir = socket_dir("only");
    daemon(&dir, "objstore", false);
    assert_eq!(doctor(&dir, &["--only=objstore"]).code, 0);
    assert_eq!(doctor(&dir, &["--only", "objstore"]).code, 0);
    assert_eq!(doctor(&dir, &["--only=caps"]).code, 1);
    // Whoever asks for an optional daemon by name wants to know if it is down.
    assert_eq!(doctor(&dir, &["--only=databus"]).code, 1);
}

#[test]
fn degraded_alone_is_not_healthy() {
    let dir = socket_dir("degraded");
    daemon(&dir, "rollback", true);
    assert_eq!(doctor(&dir, &["--only=rollback"]).code, 1);
}

#[test]
fn a_daemon_that_never_answers_does_not_hang_the_doctor() {
    let dir = socket_dir("hung");
    // Accepts connections (the kernel does that), but nobody reads them.
    let _hung = UnixListener::bind(dir.join("caps.sock")).expect("bind");
    let started = Instant::now();
    let run = doctor(&dir, &["--only=caps"]);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(run.statuses(), pairs(&[("caps", "unreachable")]));
    assert_eq!(run.code, 1);
}

#[test]
fn answers_that_are_not_a_health_report_are_not_healthy() {
    let dir = socket_dir("odd");
    // No `health` method.
    serve(&dir, "caps", Router::new());
    // One with the wrong content.
    let mut router = Router::new();
    router.register("health", |_, _| Ok(Json::Object(Vec::new())));
    serve(&dir, "objstore", router);
    // Not JSON-RPC at all, and trying to write to the operator's terminal.
    let listener = UnixListener::bind(dir.join("audit.sock")).expect("bind");
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = String::new();
        let _ = BufReader::new(&stream).read_line(&mut request);
        let _ = stream.write_all(b"\x1b[2J hello\n");
    });
    let run = doctor(&dir, &["--only=caps", "--only=objstore", "--only=audit"]);
    assert_eq!(run.code, 1);
    assert_eq!(
        run.statuses(),
        pairs(&[
            ("objstore", "invalid"),
            ("caps", "invalid"),
            ("audit", "invalid")
        ])
    );
}

/// `audit-ingestd` takes events and has no other method (ST-AUD.8).
#[test]
fn the_writer_of_the_audit_log_is_well_when_it_refuses_the_question() {
    let dir = socket_dir("ingest");
    serve(&dir, "audit-ingest", Router::new());
    let run = doctor(&dir, &["--only=audit-ingest"]);
    assert_eq!(run.statuses(), pairs(&[("audit-ingest", "healthy")]));
    assert_eq!(run.code, 0);
    let note = run.records()[0].get("note").cloned();
    assert!(note.is_some_and(|note| note.as_str().is_some()));

    // Any other error is one.
    let dir = socket_dir("ingest-broken");
    let mut router = Router::new();
    router.register("health", |_, _| {
        Err(okham_core::ipc::RpcError::new(-32603, "broken"))
    });
    serve(&dir, "audit-ingest", router);
    let run = doctor(&dir, &["--only=audit-ingest"]);
    assert_eq!(run.statuses(), pairs(&[("audit-ingest", "invalid")]));
    assert_eq!(run.code, 1);
}

#[test]
fn wrong_usage_exits_2_and_says_how() {
    for args in [
        &[][..],
        &["frobnicate"],
        &["doctor", "--only=nonsense"],
        &["doctor", "--only"],
        &["doctor", "--frob"],
    ] {
        let run = okhamctl(args);
        assert_eq!(run.code, 2, "{args:?}");
        assert_eq!(run.stdout, "", "{args:?}: errors do not mix with records");
        assert!(run.stderr.contains("usage: okhamctl doctor"), "{args:?}");
    }
    let help = okhamctl(&["--help"]);
    assert_eq!(help.code, 0);
    assert!(help.stdout.contains("usage: okhamctl doctor"));
}
