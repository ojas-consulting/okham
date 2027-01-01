//! What `objstored` writes to the audit log, and that secrets stay out of what it keeps.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;

use common::daemon::{text, Daemon};
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{AccessPolicy, Caller, PeerAuthenticator, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, IpcClient, IpcServer, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_objstore::{handles::Store, service::Service, tables};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Shared(Arc<InMemoryAuditSink>);

impl AuditSink for Shared {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

fn trail() -> (Arc<InMemoryAuditSink>, Arc<AuditTrail>) {
    let sink = Arc::new(InMemoryAuditSink::default());
    let trail = AuditTrail::new(Box::new(Shared(Arc::clone(&sink))));
    (sink, Arc::new(trail))
}

#[test]
fn queries_are_written_down() {
    let daemon = Daemon::start("audit");
    daemon.obj(&["SELECT 1 AS token='S3CR3T'"]);
    daemon.obj(&["SELECT count(*) FROM packages"]);
    let log = std::fs::read_to_string(daemon.dir.0.join("audit")).unwrap();
    let lines: Vec<Json> = log.lines().map(|line| parse_json(line).unwrap()).collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(!log.contains("S3CR3T"), "{log}");
    assert_eq!(text(&lines[1], "event_type"), "query.asked");
    let detail = lines[1].get("detail").unwrap();
    assert_eq!(text(detail, "sql"), "SELECT count(*) FROM packages");
}

#[test]
fn a_task_that_asks_for_too_much_is_written_down() {
    let dir = common::Dir::new("audit-task");
    let store = Store::open(&dir.0, Duration::from_secs(60), 1 << 20).unwrap();
    let (sink, trail) = trail();
    let router = Service::new(tables::system(), store)
        .with_permits(common::permits(&[]))
        .with_audit(trail)
        .router();
    let task_id = TaskId::generate();
    let credentials = PeerCredentials {
        pid: 1,
        uid: 1000,
        gid: 1000,
    };
    let caller = Caller::Task {
        task_id: task_id.clone(),
        credentials,
    };
    let line = r#"{"jsonrpc":"2.0","id":1,"method":"query","params":{"sql":"SELECT * FROM logs","cap_token":"ID"}}"#;
    let line = line.replace("ID", task_id.as_str());
    router.dispatch(&caller, &line).unwrap();
    let events = sink.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "query.refused");
    assert_eq!(events[0].task_id, Some(task_id));
    assert_eq!(text(&events[0].detail, "error"), "OBJ_TABLE_NOT_ALLOWED");
}

#[test]
fn who_is_refused_is_written_down() {
    let dir = common::Dir::new("audit-refused");
    let socket = dir.0.join("s");
    let (sink, trail) = trail();
    let nobody = AccessPolicy {
        tasks: false,
        host_uids: [].into(),
        others: false,
    };
    let server = IpcServer::bind(
        &socket,
        Arc::new(Router::new()),
        PeerAuthenticator::new(nobody),
    )
    .unwrap()
    .with_audit(trail);
    std::thread::spawn(move || server.serve());
    let answer = IpcClient::connect(&socket).unwrap().call("health", None);
    assert!(answer.is_err());
    let start = Instant::now();
    while sink.events().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }
    let event = &sink.events()[0];
    assert_eq!(event.event_type, "caller.refused");
    assert!(event.detail.get("uid").and_then(Json::as_i64).is_some());
}

#[test]
fn a_stored_result_does_not_keep_the_secrets_of_its_command() {
    let daemon = Daemon::start("redact");
    let mut client = IpcClient::connect(&daemon.socket).unwrap();
    let source = "curl --token=S3CR3T https://me:S3CR3T@example.org/";
    let params = json_object([("source", source.into())]);
    let created = client.call("handle.create", Some(params)).unwrap();
    let only = || Some(json_object([("handle", text(&created, "handle").into())]));
    client.call("handle.commit", only()).unwrap();
    let shown = client.call("handle.inspect", only()).unwrap();
    assert_eq!(
        text(&shown, "source"),
        "curl --token=*** https://me:***@example.org/"
    );
}
