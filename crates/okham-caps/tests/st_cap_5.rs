//! ST-CAP.5 — only the hosts in the manifest, and no devices.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::egress::Gate;
use okham_caps::manifest::{Endpoint, Manifest};
use okham_caps::sandbox::properties;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// What a task gets back for `request`.
fn ask(allowed: &[String], request: &str) -> String {
    let allowed = allowed.iter().map(|text| Endpoint::parse(text).unwrap());
    let gate = Gate::new(allowed.collect());
    let (mut task, host) = UnixStream::pair().unwrap();
    let served = std::thread::spawn(move || gate.serve(host));
    task.write_all(request.as_bytes()).unwrap();
    task.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = String::new();
    task.read_to_string(&mut answer).unwrap();
    served.join().unwrap();
    answer
}

/// A server that sends back what it gets.
fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let (mut from, mut to) = (client.try_clone().unwrap(), client);
            let _ = std::io::copy(&mut from, &mut to);
        }
    });
    port
}

#[test]
fn only_the_exact_host_and_port_is_reached() {
    let (port, other) = (echo(), echo());
    let allowed = [format!("127.0.0.1:{port}")];
    let good = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\nhello");
    assert_eq!(ask(&allowed, &good), "HTTP/1.1 200 OK\r\n\r\nhello");
    for target in [
        format!("127.0.0.1:{other}"),
        format!("localhost:{port}"),
        format!("127.0.0.2:{port}"),
        format!("[::1]:{port}"),
        "example.org:443".to_string(),
    ] {
        let answer = ask(&allowed, &format!("CONNECT {target} HTTP/1.1\r\n\r\n"));
        assert!(answer.starts_with("HTTP/1.1 403 "), "{target}: {answer}");
        assert!(answer.contains("CAP_EGRESS_DENIED"), "{answer}");
    }
    // The header does not decide.
    let trick = format!("CONNECT 127.0.0.1:{other} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    assert!(ask(&allowed, &trick).starts_with("HTTP/1.1 403 "));
}

#[test]
fn a_name_that_leads_to_this_machine_is_not_followed() {
    let port = echo();
    let allowed = [format!("localhost:{port}")];
    let answer = ask(
        &allowed,
        &format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n"),
    );
    assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
}

#[test]
fn nonsense_gets_an_answer_and_no_connection() {
    let get = ask(&[], "GET http://example.org/ HTTP/1.1\r\n\r\n");
    assert!(get.starts_with("HTTP/1.1 405 "), "{get}");
    for wrong in ["", "CONNECT", "CONNECT x HTTP/1.1\r\n\r\n", "\r\n\r\n"] {
        let answer = ask(&[], wrong);
        assert!(answer.starts_with("HTTP/1.1 4"), "{wrong:?}: {answer}");
    }
}

#[test]
fn a_task_has_no_network_and_no_devices_of_its_own() {
    let text = r#"{"schema": "caps.manifest.v1", "expires_at": "2026-12-24T04:00:00Z",
        "capabilities": {"devices": [], "net": {"egress_allow": ["deb.debian.org:443"],
                                                "egress_deny": ["0.0.0.0/0"]}}}"#;
    let manifest = Manifest::parse(text, 1_798_081_200).unwrap();
    let all = properties(
        &manifest,
        Path::new("/run/x"),
        Path::new("/usr/bin/cap"),
        true,
    );
    let has = |key: &str, value: &str| all.iter().any(|(k, v)| k == key && v == value);
    // Also with hosts that are allowed: the way there leads through the gate.
    assert!(has("PrivateNetwork", "yes") && has("PrivateDevices", "yes"));
    assert!(!all.iter().any(|(key, _)| key == "DeviceAllow"));
}
