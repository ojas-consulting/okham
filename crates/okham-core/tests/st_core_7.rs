//! ST-CORE.7 — Daemon `health` RPC handler and `sd_notify` watchdog helper.
//!
//! Acceptance criteria (STORIES.md):
//! - The `health` response includes `schema`, a UTC timestamp, `uptime_s`,
//!   `queue_depth`, `errors`, `degraded` and `quotas`.
//! - A mock Unix datagram `NOTIFY_SOCKET` receives `READY=1` and `WATCHDOG=1`.
//! - A missing `NOTIFY_SOCKET` is a clean no-op for local dev runs.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::health::*;
use okham_core::ipc::*;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Lets this test process talk to its own servers.
fn me() -> PeerAuthenticator {
    PeerAuthenticator::new(AccessPolicy::same_user())
}

fn temp_path(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("okham-st-core-7-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir.join("sock")
}

fn mock_notify_socket(tag: &str) -> (PathBuf, UnixDatagram) {
    let path = temp_path(tag);
    let socket = UnixDatagram::bind(&path).expect("bind mock NOTIFY_SOCKET");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    (path, socket)
}

fn receive(socket: &UnixDatagram) -> String {
    let mut buffer = [0u8; 64];
    let length = socket.recv(&mut buffer).expect("datagram");
    String::from_utf8_lossy(&buffer[..length]).into_owned()
}

#[test]
fn health_rpc_reports_every_required_field() {
    let path = temp_path("rpc");
    let queued = Arc::new(AtomicU64::new(3));
    let mut router = Router::new();
    let live = Arc::clone(&queued);
    HealthReporter::new("objstored").register(&mut router, move || HealthStatus {
        queue_depth: live.load(Ordering::SeqCst),
        errors: 2,
        degraded: true,
        quotas: [("handles_pct".to_string(), 12.5)].into(),
    });
    let server = IpcServer::bind(&path, Arc::new(router), me()).expect("bind");
    std::thread::spawn(move || {
        let _ = server.serve();
    });

    let mut client = IpcClient::connect(&path).expect("connect");
    let health = client.call("health", None).expect("health reply");
    let int = |key: &str| health.get(key).and_then(Json::as_i64);
    let text = |key: &str| health.get(key).and_then(Json::as_str);
    assert_eq!(text("schema"), Some("core.health.v1"));
    assert_eq!(text("daemon"), Some("objstored"));
    let ts = text("ts").expect("timestamp");
    assert!(ts.starts_with("20") && ts.ends_with('Z'), "{ts}");
    assert_eq!(int("uptime_s"), Some(0));
    assert!(int("mono_ns").is_some_and(|ns| ns > 0));
    assert_eq!(int("queue_depth"), Some(3));
    assert_eq!(int("errors"), Some(2));
    assert_eq!(health.get("degraded"), Some(&Json::Bool(true)));
    let quotas = health.get("quotas").expect("quotas");
    assert_eq!(quotas.get("handles_pct"), Some(&Json::Number(12.5)));

    // The numbers are read when asked for, not when the handler is registered.
    queued.store(0, Ordering::SeqCst);
    let later = client.call("health", None).expect("health reply");
    assert_eq!(later.get("queue_depth").and_then(Json::as_i64), Some(0));
}

#[test]
fn notifications_reach_the_mock_socket() {
    let (path, socket) = mock_notify_socket("path");
    let notifier = Notifier::new(Some(path.as_os_str())).expect("notifier");
    assert!(notifier.ready().expect("sent"));
    assert_eq!(receive(&socket), "READY=1");
    assert!(notifier.watchdog().expect("sent"));
    assert_eq!(receive(&socket), "WATCHDOG=1");
    assert!(notifier.stopping().expect("sent"));
    assert_eq!(receive(&socket), "STOPPING=1");
}

#[cfg(target_os = "linux")]
#[test]
fn notifications_reach_an_abstract_socket() {
    // systemd hands out abstract addresses, written with a leading `@`, to
    // services that cannot see the host's file system.
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    let name = format!("okham-st-core-7-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(&name).expect("address");
    let socket = UnixDatagram::bind_addr(&address).expect("bind");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let notifier = Notifier::new(Some(format!("@{name}").as_ref())).expect("notifier");
    assert!(notifier.ready().expect("sent"));
    assert_eq!(receive(&socket), "READY=1");
}

#[test]
fn notify_socket_comes_from_the_environment() {
    let (path, socket) = mock_notify_socket("env");
    std::env::set_var("NOTIFY_SOCKET", &path);
    let notifier = Notifier::from_env().expect("notifier");
    std::env::remove_var("NOTIFY_SOCKET");
    assert!(notifier.ready().expect("sent"));
    assert_eq!(receive(&socket), "READY=1");

    let without = Notifier::from_env().expect("no NOTIFY_SOCKET is fine");
    assert!(!without.ready().expect("no-op"));
}

#[test]
fn missing_notify_socket_is_a_no_op() {
    for unset in [None, Some("".as_ref())] {
        let notifier = Notifier::new(unset).expect("no-op notifier");
        assert!(!notifier.ready().expect("no-op"));
        assert!(!notifier.watchdog().expect("no-op"));
        assert!(!notifier.stopping().expect("no-op"));
    }
}

#[test]
fn unusable_notify_socket_is_an_error_not_a_silent_no_op() {
    assert!(Notifier::new(Some("relative/path".as_ref())).is_err());
    let (path, socket) = mock_notify_socket("gone");
    let notifier = Notifier::new(Some(path.as_os_str())).expect("notifier");
    drop(socket);
    assert!(notifier.ready().is_err());
}

#[test]
fn watchdog_interval_is_half_the_systemd_timeout() {
    let seconds = |usec, pid| watchdog_interval(usec, pid, 77).map(|d| d.as_secs());
    assert_eq!(seconds(Some("30000000"), None), Some(15));
    assert_eq!(seconds(Some("30000000"), Some("77")), Some(15));
    // Meant for another process: this one must not answer for it.
    assert_eq!(seconds(Some("30000000"), Some("78")), None);
    for absent in [None, Some(""), Some("0"), Some("soon")] {
        assert_eq!(seconds(absent, None), None, "{absent:?}");
    }
}
