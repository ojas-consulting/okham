//! ST-AUD.8 — `audit-ingestd` writes the audit log, and the daemons send it their events.
//!
//! - Any non-`audit.append` RPC sent to `audit-ingest.sock` is rejected unconditionally.
//! - All plane daemons emit through `AuditdSink` with zero caller API changes.
//! - Mutation/grant events wait for durable append acknowledgment and fail closed if ingest is
//!   down.
//! - Not in the story: some room stays reserved for the log, so that a full disk can be cleaned
//!   up. Old logs without a redactor can be cleaned or removed.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{lines, numbered, record, Dir};
use okham_audit::ingest::{unit_of, Ingest};
use okham_audit::intake::{Intake, Limits};
use okham_audit::keys::{FileKey, Signer};
use okham_audit::old_logs::{self, OldLog};
use okham_audit::policy::Policy;
use okham_audit::record::Record;
use okham_audit::redact::Redactor;
use okham_audit::segments::{Segments, RESERVE};
use okham_core::audit_client::{AuditdSink, Installed};
use okham_core::auth::{AccessPolicy, Caller, PeerAuthenticator, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, IpcClient, IpcServer, Json, TransportError};
use okham_core::seams::{AuditEvent, AuditSink};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn segments(dir: &Path) -> Segments {
    let key: Arc<dyn Signer> = Arc::new(FileKey::open_or_create(&dir.join("keys")).unwrap());
    Segments::open(dir, key).unwrap()
}

/// An ingest whose disk can be broken.
fn ingest(dir: &Path, broken: &Arc<AtomicBool>) -> Arc<Ingest> {
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let mut log = segments(dir);
    let broken = Arc::clone(broken);
    let write = move |drafts| match broken.load(Ordering::SeqCst) {
        true => Err("the disk is broken".to_string()),
        false => log.append(drafts).map(drop),
    };
    let room = Box::new(|| true);
    Arc::new(Ingest::new(Intake::start(
        redactor,
        Limits::default(),
        Box::new(write),
        room,
    )))
}

fn serve(ingest: &Arc<Ingest>, socket: &Path) {
    let policy = AccessPolicy {
        tasks: false,
        ..AccessPolicy::same_user()
    };
    let door = PeerAuthenticator::new(policy);
    let server = IpcServer::bind(socket, Arc::new(ingest.router()), door).unwrap();
    std::thread::spawn(move || server.serve());
}

fn happened(kind: &str, text: &str) -> AuditEvent {
    AuditEvent::on_host(kind, json_object([("command", text.into())]))
}

fn records(dir: &Path) -> Vec<Record> {
    lines(dir, 1).iter().map(|line| record(line)).collect()
}

fn kinds(dir: &Path) -> Vec<String> {
    let records = records(dir).into_iter();
    records.map(|record| record.draft.event_type).collect()
}

#[test]
fn there_is_no_way_but_to_append() {
    let dir = Dir::new("aud8-only");
    let ingest = ingest(&dir.0, &Arc::default());
    let socket = dir.0.join("s");
    serve(&ingest, &socket);
    let mut client = IpcClient::connect(&socket).unwrap();
    for method in [
        "audit.query",
        "audit.tail",
        "audit.export",
        "audit.verify",
        "audit.delete",
        "audit.truncate",
        "audit.rotate",
        "audit.Append",
        "health",
        "",
    ] {
        let params = json_object([("event", happened("a.b", "x").to_json())]);
        let answer = client.call(method, Some(params)).unwrap_err();
        let TransportError::Remote { code, .. } = answer else {
            panic!("{method}: {answer}")
        };
        assert_eq!(code, -32601, "{method}");
    }
    for params in [
        Json::Null,
        json_object([]),
        json_object([("event", "x".into())]),
        json_object([("event", happened("a.b", "x").to_json())]),
    ] {
        client.call("audit.append", Some(params)).unwrap_err();
    }
    assert_eq!(kinds(&dir.0), ["audit.opened"]);
}

#[test]
fn an_event_is_on_the_disk_when_the_daemon_goes_on() {
    let dir = Dir::new("aud8-write");
    let ingest = ingest(&dir.0, &Arc::default());
    let socket = dir.0.join("s");
    serve(&ingest, &socket);
    let sink = AuditdSink::new(&socket);
    let secret = "AKIAIOSFODNN7EXAMPLE";
    let mut event = happened("step.started", &format!("deploy {secret}"));
    // Who reports it is not up to them.
    if let Json::Object(fields) = &mut event.detail {
        fields.push(("source".to_string(), "capsd".into()));
    }
    sink.append(&event).unwrap();
    let records = records(&dir.0);
    let last = &records.last().unwrap().draft;
    assert_eq!(last.event_type, "step.started");
    assert_ne!(last.source, "capsd");
    let text = std::fs::read_to_string(dir.0.join("audit.seg.1.jsonl")).unwrap();
    assert!(!text.contains(secret), "{text}");
}

#[test]
fn a_change_is_refused_when_it_cannot_be_written() {
    let dir = Dir::new("aud8-closed");
    let broken = Arc::new(AtomicBool::new(false));
    let ingest = ingest(&dir.0, &broken);
    let socket = dir.0.join("s");
    let sink = AuditdSink::new(&socket).with_patience(Duration::from_millis(200));
    // Nobody is there. The first one waits a moment, because an upgrade restarts it.
    let started = Instant::now();
    let why = sink
        .append(&happened("step.started", "a"))
        .unwrap_err()
        .to_string();
    assert!(why.contains("systemctl status audit-ingestd"), "{why}");
    assert!(started.elapsed() >= Duration::from_millis(200));
    // The others do not.
    let started = Instant::now();
    sink.append(&happened("step.started", "b")).unwrap_err();
    assert!(started.elapsed() < Duration::from_millis(150));

    serve(&ingest, &socket);
    sink.append(&happened("step.started", "c")).unwrap();
    let records = records(&dir.0);
    let gap = &records[records.len() - 2].draft;
    assert_eq!(gap.event_type, "audit.gap_detected");
    assert_eq!(gap.detail.get("missing").and_then(Json::as_i64), Some(2));

    broken.store(true, Ordering::SeqCst);
    let why = sink
        .append(&happened("step.started", "d"))
        .unwrap_err()
        .to_string();
    assert!(why.contains("the disk is broken"), "{why}");
    // What only was read goes on, and the log says how much is missing.
    sink.append(&happened("query.asked", "e")).unwrap();
    broken.store(false, Ordering::SeqCst);
    sink.append(&happened("step.started", "f")).unwrap();
}

#[test]
fn a_restart_of_the_daemon_is_no_gap() {
    let dir = Dir::new("aud8-again");
    let sink = {
        let first = ingest(&dir.0, &Arc::default());
        let socket = dir.0.join("s");
        serve(&first, &socket);
        let sink = AuditdSink::new(&socket);
        for _ in 0..3 {
            sink.append(&happened("step.started", "a")).unwrap();
        }
        sink
    };
    std::fs::remove_file(dir.0.join("s")).unwrap();
    let (again, socket) = (dir.0.join("again"), dir.0.join("s"));
    std::fs::create_dir(&again).unwrap();
    let after = again.clone();
    // It is back a little later, and has forgotten everything.
    let back = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let second = ingest(&after, &Arc::default());
        serve(&second, &socket);
    });
    sink.append(&happened("step.started", "b")).unwrap();
    back.join().unwrap();
    assert_eq!(kinds(&again), ["audit.opened", "step.started"]);
}

#[test]
fn the_unit_of_a_daemon_is_its_name() {
    let at = |path: &str| unit_of(&format!("0::{path}\n"));
    for (path, unit) in [
        ("/system.slice/planbusd.service", Some("planbusd")),
        ("/system.slice/capsd.service", Some("capsd")),
        ("/system.slice/capsd.service/deep", None),
        (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/capsd.service",
            None,
        ),
        ("/user.slice/user-0.slice/session-3.scope", None),
        ("/system.slice/x\u{1b}[2J.service", None),
        ("/", None),
    ] {
        assert_eq!(at(path).as_deref(), unit, "{path}");
    }
    assert_eq!(unit_of(""), None);
}

#[test]
fn tasks_do_not_write_to_the_log() {
    let policy = AccessPolicy {
        tasks: false,
        ..AccessPolicy::default()
    };
    let credentials = PeerCredentials {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    let task_id = TaskId::generate();
    let task = Caller::Task {
        task_id,
        credentials,
    };
    assert!(policy.admit(&task).is_err());
    // The unit starts it with that policy.
    let unit = std::fs::read_to_string(repo("crates/okham-audit/src/bin/audit-ingestd.rs"));
    assert!(unit.unwrap().contains("tasks: false"));
}

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

/// Every program of another crate that writes events.
#[test]
fn all_daemons_use_it() {
    let mut opened = Vec::new();
    let mut todo = vec![repo("crates")];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() && !path.ends_with("tests") && !path.ends_with("target") {
                todo.push(path);
            } else if path.extension().is_some_and(|end| end == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let name = path.file_name().unwrap().to_str().unwrap().to_string();
                assert!(
                    !text.contains("LocalJsonlAuditSink::open(") || name.starts_with("audit_"),
                    "{name} writes past audit-ingestd"
                );
                if text.contains("audit_client::open(") {
                    opened.push(name);
                }
            }
        }
    }
    opened.sort();
    let all = [
        "audit-bridge.rs",
        "audit.rs",
        "capsd.rs",
        "ctxmgrd.rs",
        "objstored.rs",
        "planbusd.rs",
        "rollbackd.rs",
    ];
    assert_eq!(opened, all);
}

/// Without the package of the audit log the daemons write a file each, as before.
#[test]
fn it_is_used_as_soon_as_it_is_installed() {
    let dir = Dir::new("aud8-installed");
    let (program, socket) = (dir.0.join("audit-ingestd"), dir.0.join("s"));
    let own = dir.0.join("audit.jsonl");
    let at = Installed {
        program: program.clone(),
        socket: socket.clone(),
    };
    let sink = at.open(&own, 1 << 20).unwrap();
    sink.append(&happened("step.started", "a")).unwrap();
    let count = || {
        std::fs::read_to_string(&own)
            .unwrap_or_default()
            .lines()
            .count()
    };
    assert_eq!(count(), 1);
    // Now a change needs the daemon, and nothing is written twice.
    std::fs::write(&program, "").unwrap();
    let ingest = ingest(&dir.0, &Arc::default());
    serve(&ingest, &socket);
    sink.append(&happened("step.started", "b")).unwrap();
    assert_eq!((count(), kinds(&dir.0).len()), (1, 2));
    std::fs::remove_file(&socket).unwrap();
    sink.append(&happened("step.started", "c")).unwrap_err();
    assert_eq!(count(), 1);
}

/// An undo that a crash has interrupted is finished before any daemon runs.
#[test]
fn what_happened_before_the_daemon_ran_gets_into_the_log_later() {
    let dir = Dir::new("aud8-early");
    let (program, socket) = (dir.0.join("audit-ingestd"), dir.0.join("s"));
    std::fs::write(&program, "").unwrap();
    let own = dir.0.join("audit.jsonl");
    let at = Installed { program, socket };
    let early = at.open_early(&own).unwrap();
    early.append(&happened("rollback.restored", "a")).unwrap();
    early.append(&happened("rollback.restored", "b")).unwrap();
    assert!(!own.exists());
    let ingest = ingest(&dir.0, &Arc::default());
    serve(&ingest, &at.socket);
    let sink = at.open(&own, 1 << 20).unwrap();
    sink.append(&happened("step.started", "c")).unwrap();
    let all = [
        "audit.opened",
        "rollback.restored",
        "rollback.restored",
        "step.started",
    ];
    assert_eq!(kinds(&dir.0), all);
    // Only once.
    let sink = at.open(&own, 1 << 20).unwrap();
    sink.append(&happened("step.started", "d")).unwrap();
    assert_eq!(kinds(&dir.0).len(), 5);
}

fn reserved(path: &Path) -> u64 {
    let file = std::fs::metadata(path).unwrap();
    (file.blocks() * 512).saturating_sub(file.len())
}

#[test]
fn room_for_the_records_of_a_clean_up_is_kept() {
    let dir = Dir::new("aud8-reserve");
    let full = Arc::new(AtomicBool::new(false));
    let is_full = Arc::clone(&full);
    let mut log = segments(&dir.0)
        .with_max_bytes(8_000)
        .with_room(Box::new(move || !is_full.load(Ordering::SeqCst)));
    let first = dir.0.join("audit.seg.1.jsonl");
    log.append(vec![numbered(1)]).unwrap();
    if reserved(&first) == 0 {
        eprintln!("not tested: this file system reserves nothing");
        return;
    }
    assert!(reserved(&first) >= RESERVE, "{}", reserved(&first));
    // What is not written yet does not show.
    assert_eq!(lines(&dir.0, 1).len(), 2);
    for number in 0..20 {
        log.append(vec![numbered(number)]).unwrap();
    }
    // A closed file needs no more room, the open one does.
    assert!(reserved(&first) < 64 << 10, "{}", reserved(&first));
    let newest = |dir: &Dir| {
        let epochs = (1..).take_while(|n| dir.0.join(format!("audit.seg.{n}.jsonl")).exists());
        epochs.last().unwrap()
    };
    let last = newest(&dir);
    assert!(last > 1);
    let path = dir.0.join(format!("audit.seg.{last}.jsonl"));
    assert!(reserved(&path) >= RESERVE);
    // The reserve is of the file that is open, so there is no new one while the disk is full.
    full.store(true, Ordering::SeqCst);
    for number in 0..20 {
        log.append(vec![numbered(number)]).unwrap();
    }
    assert_eq!(newest(&dir), last);
    full.store(false, Ordering::SeqCst);
    log.append(vec![numbered(1)]).unwrap();
    assert_eq!(newest(&dir), last + 1);
}

const OLD: &str = r#"{"schema":"audit.event.v1","event_id":"ev-01ARZ3NDEKTSV4RRFFQ69G5FAV","ts":"2026-12-01T00:00:00Z","mono_ns":1,"event_type":"step.started","detail":{"command":"deploy --password=hunter2-hunter2"}}"#;

fn old(dir: &Dir) -> PathBuf {
    let logs = dir.0.join("logs");
    for (daemon, name, mode) in [
        ("planbus", "audit.jsonl", 0o640),
        ("planbus", "audit.jsonl.1", 0o644),
        ("caps", "refused.jsonl", 0o600),
        ("audit", "audit.seg.1.jsonl", 0o640),
    ] {
        std::fs::create_dir_all(logs.join(daemon)).unwrap();
        let path = logs.join(daemon).join(name);
        std::fs::write(&path, format!("{OLD}\nhalf a line hunter2-hunter2\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    std::os::unix::fs::symlink("/etc/passwd", logs.join("caps/audit.jsonl")).unwrap();
    logs
}

#[test]
fn old_logs_are_found_and_cleaned() {
    let dir = Dir::new("aud8-old");
    let logs = old(&dir);
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let found = old_logs::find(&logs, &redactor).unwrap();
    let names: Vec<_> = found
        .iter()
        .map(|log| log.path.strip_prefix(&logs).unwrap().to_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "caps/refused.jsonl",
            "planbus/audit.jsonl",
            "planbus/audit.jsonl.1"
        ]
    );
    let open: Vec<_> = found.iter().map(|log: &OldLog| log.others_read).collect();
    assert_eq!(open, [false, false, true]);
    // What is no event could have anything in it.
    assert!(found.iter().all(|log| (log.lines, log.secrets) == (2, 2)));

    for log in &found {
        old_logs::redact(&log.path, &redactor).unwrap();
        let text = std::fs::read_to_string(&log.path).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        // The rest is still there, and what is no event is not kept as it was.
        assert!(text.contains("deploy") && text.contains("2026-12-01"));
        assert_eq!(text.lines().count(), 2);
        parse_json(text.lines().next().unwrap()).unwrap();
        let mode = std::fs::metadata(&log.path).unwrap().mode() & 0o777;
        assert_eq!(mode & 0o007, 0, "{mode:o}");
    }
    assert!(old_logs::find(&logs, &redactor)
        .unwrap()
        .iter()
        .all(|log| log.secrets == 0));
    // The audit log itself is none of them.
    let own = std::fs::read_to_string(logs.join("audit/audit.seg.1.jsonl")).unwrap();
    assert!(own.contains("hunter2"));
}

/// 16 at once, so that they share the writes.
#[test]
fn many_daemons_at_once_lose_nothing() {
    let dir = Dir::new("aud8-many");
    let ingest = ingest(&dir.0, &Arc::default());
    let socket = dir.0.join("s");
    serve(&ingest, &socket);
    let errors = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                let sink = AuditdSink::new(&socket);
                for _ in 0..25 {
                    if let Err(error) = sink.append(&happened("step.started", "x")) {
                        errors.lock().unwrap().push(error.to_string());
                    }
                }
            });
        }
    });
    assert_eq!(*errors.lock().unwrap(), Vec::<String>::new());
    let kinds = kinds(&dir.0);
    assert_eq!(kinds.len(), 401);
    assert!(!kinds.contains(&"audit.gap_detected".to_string()));
}
