//! ST-CORE.5 — NDJSON UDS JSON-RPC transport and 1 MiB frame guard.
//!
//! Acceptance criteria (STORIES.md):
//! - Round-trip RPC over a temp UDS socket with concurrent clients.
//! - A frame of `1 MiB + 1` bytes is rejected with a structured error pointing
//!   to handle spill, without buffering unbounded memory.
//! - No socket code path binds `0.0.0.0` or any TCP port by default.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ipc::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Barrier};
use std::time::Duration;

/// Lets this test process talk to its own servers.
fn me() -> PeerAuthenticator {
    PeerAuthenticator::new(AccessPolicy::same_user())
}

fn socket_path(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("okham-st-core-5-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir.join("core.sock")
}

fn echo_server(tag: &str) -> PathBuf {
    let path = socket_path(tag);
    let mut router = Router::new();
    router.register("echo", |_, params| Ok(params.clone()));
    let server = IpcServer::bind(&path, Arc::new(router), me()).expect("bind temp socket");
    std::thread::spawn(move || {
        let _ = server.serve();
    });
    path
}

#[test]
fn round_trip_with_concurrent_clients() {
    const CLIENTS: usize = 8;
    let path = echo_server("concurrent");
    let all_answered = Arc::new(Barrier::new(CLIENTS));
    let (tx, rx) = mpsc::channel();
    for i in 0..CLIENTS {
        let (path, all_answered, tx) = (path.clone(), Arc::clone(&all_answered), tx.clone());
        std::thread::spawn(move || {
            let mut client = IpcClient::connect(&path).expect("connect");
            let params = Json::Object(vec![("i".into(), Json::Number(i as f64))]);
            let result = client.call("echo", Some(params.clone()));
            let _ = tx.send(result.map(|r| r == params));
            // Stay connected until everyone has an answer: a server that
            // only serves one connection at a time cannot get past this.
            all_answered.wait();
        });
    }
    drop(tx);
    for _ in 0..CLIENTS {
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => panic!("echo returned different params"),
            Ok(Err(e)) => panic!("call failed: {e}"),
            Err(_) => panic!("clients did not all get replies while connected together"),
        }
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn oversize_frame_is_rejected_with_spill_hint() {
    let path = echo_server("oversize");
    let stream = UnixStream::connect(&path).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    // MAX_FRAME_BYTES + 1 payload bytes before the newline. Written from a
    // thread because the server stops reading once the cap is hit.
    let mut writer = stream.try_clone().expect("clone");
    let sender = std::thread::spawn(move || {
        let body = vec![b'x'; MAX_FRAME_BYTES + 1];
        let _ = writer.write_all(&body);
        let _ = writer.write_all(b"\n");
    });
    let mut reader = BufReader::new(stream);
    let frame =
        read_frame(&mut reader, MAX_FRAME_BYTES).expect("server answers with an error frame");
    let reply = parse_json(std::str::from_utf8(&frame).expect("utf-8 reply")).expect("JSON reply");
    let error = reply.get("error").expect("structured JSON-RPC error");
    assert_eq!(
        error.get("code").and_then(Json::as_i64),
        Some(RPC_FRAME_TOO_LARGE)
    );
    let message = error.get("message").and_then(Json::as_str).unwrap_or("");
    assert!(
        message.contains("spill"),
        "message points at handle spill: {message}"
    );
    assert!(
        message.contains("objstore://"),
        "message names the handle scheme: {message}"
    );
    drop(reader);
    let _ = sender.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn server_answers_every_request_sent_in_one_write() {
    let path = echo_server("pipelined");
    let mut stream = UnixStream::connect(&path).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let batch = (1..=3)
        .map(|id| format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"echo\"}}\n"))
        .collect::<Vec<_>>()
        .concat();
    stream.write_all(batch.as_bytes()).expect("send batch");

    let mut replies = BufReader::new(stream).lines();
    for id in 1..=3 {
        let line = replies
            .next()
            .expect("connection stays open")
            .unwrap_or_else(|e| panic!("no reply to request {id}: {e}"));
        let reply = parse_json(&line).expect("JSON reply");
        assert_eq!(reply.get("id").and_then(Json::as_i64), Some(id));
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn client_reads_every_frame_that_arrives_in_one_write() {
    let path = socket_path("client-pipelined");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream.write_all(b"first\nsecond\n").expect("send frames");
        // Returning closes the socket, so a lost frame shows up as Eof.
    });
    let mut client = IpcClient::connect(&path).expect("connect");
    assert_eq!(client.recv_frame(), Ok(b"first".to_vec()));
    assert_eq!(client.recv_frame(), Ok(b"second".to_vec()));
    assert_eq!(client.recv_frame(), Err(TransportError::Eof));
    let _ = peer.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn deeply_nested_frame_gets_a_parse_error_and_the_daemon_survives() {
    // 100 KB of `[` is far below the 1 MiB cap, so the frame guard lets it
    // through. A parser that recurses once per bracket overflows the stack,
    // which aborts the whole process, not just this connection.
    let path = echo_server("deep-nesting");
    let mut hostile = UnixStream::connect(&path).expect("connect");
    hostile
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let mut frame = vec![b'['; 100_000];
    frame.push(b'\n');
    hostile.write_all(&frame).expect("send nested frame");

    let mut line = String::new();
    BufReader::new(hostile)
        .read_line(&mut line)
        .expect("daemon answers");
    let reply = parse_json(&line).expect("JSON reply");
    assert_eq!(
        reply
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Json::as_i64),
        Some(RPC_PARSE_ERROR)
    );

    let mut other = IpcClient::connect(&path).expect("daemon still accepts");
    assert_eq!(other.call("echo", Some(Json::Null)), Ok(Json::Null));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn large_request_id_is_echoed_exactly() {
    let path = echo_server("large-id");
    let mut client = IpcClient::connect(&path).expect("connect");
    client
        .send_line(r#"{"jsonrpc":"2.0","id":9007199254740993,"method":"echo"}"#)
        .expect("send");
    let reply = String::from_utf8(client.recv_frame().expect("reply")).expect("utf-8");
    assert!(reply.contains(r#""id":9007199254740993,"#), "{reply}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn reply_over_the_cap_becomes_an_error_and_the_connection_stays_open() {
    let path = socket_path("big-reply");
    let mut router = Router::new();
    router.register("big", |_, _| Ok(Json::String("x".repeat(MAX_FRAME_BYTES))));
    router.register("small", |_, _| Ok(Json::Bool(true)));
    let server = IpcServer::bind(&path, Arc::new(router), me()).expect("bind");
    std::thread::spawn(move || {
        let _ = server.serve();
    });

    let mut client = IpcClient::connect(&path).expect("connect");
    match client.call("big", None) {
        Err(TransportError::Remote { code, message }) => {
            assert_eq!(code, RPC_FRAME_TOO_LARGE);
            assert!(message.contains("objstore://"), "{message}");
        }
        other => panic!("expected a structured error, got {other:?}"),
    }
    assert_eq!(client.call("small", None), Ok(Json::Bool(true)));
    let _ = std::fs::remove_file(&path);
}

fn bind_empty(path: &std::path::Path) -> Result<IpcServer, TransportError> {
    IpcServer::bind(path, Arc::new(Router::new()), me())
}

#[test]
fn bind_refuses_to_replace_a_regular_file() {
    let path = socket_path("bind-file");
    std::fs::write(&path, "precious").expect("write file");
    assert!(bind_empty(&path).is_err());
    assert_eq!(std::fs::read_to_string(&path).expect("kept"), "precious");
}

#[test]
fn bind_refuses_to_replace_a_symlink() {
    let path = socket_path("bind-link");
    let target = path.with_file_name("target.sock");
    drop(std::os::unix::net::UnixListener::bind(&target).expect("stale socket"));
    std::os::unix::fs::symlink(&target, &path).expect("symlink");
    assert!(bind_empty(&path).is_err());
    assert_eq!(std::fs::read_link(&path).expect("kept"), target);
}

#[test]
fn bind_refuses_to_take_over_a_running_server() {
    let path = echo_server("bind-live");
    assert!(bind_empty(&path).is_err());
    let mut client = IpcClient::connect(&path).expect("first server still there");
    assert_eq!(client.call("echo", Some(Json::Null)), Ok(Json::Null));
}

#[test]
fn every_local_user_can_reach_the_socket() {
    // Connecting takes write permission, and agent tasks run as other users than
    // the daemon. Who gets in is up to authentication, not to the file mode.
    use std::os::unix::fs::PermissionsExt;
    let path = socket_path("mode");
    let _server = bind_empty(&path).expect("bind");
    let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o666);
}

#[test]
fn bind_replaces_a_stale_socket() {
    // What a daemon leaves behind when it is killed.
    let path = socket_path("bind-stale");
    drop(std::os::unix::net::UnixListener::bind(&path).expect("first bind"));
    assert!(path.exists(), "the socket file outlives its listener");
    assert!(bind_empty(&path).is_ok());
}

#[test]
fn client_reports_why_a_server_hung_up() {
    // A server that refuses a caller answers and closes without reading. The
    // client's request then fails to send, but the reason is already waiting.
    let path = socket_path("hung-up");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    let mut client = IpcClient::connect(&path).expect("connect");
    let (mut stream, _) = listener.accept().expect("accept");
    stream
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"no\"}}\n",
        )
        .expect("refuse");
    drop(stream);
    assert_eq!(
        client.call("echo", None),
        Err(TransportError::Remote {
            code: RPC_UNAUTHORIZED,
            message: "no".to_string()
        })
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_caller_with_too_many_connections_is_turned_away() {
    // Without a limit, opening connections until the daemon runs out of file
    // descriptors takes it away from everybody.
    let path = echo_server("flood");
    let mut open: Vec<_> = (0..MAX_CONNECTIONS_PER_CALLER)
        .map(|_| IpcClient::connect(&path).expect("connect"))
        .collect();
    for client in &mut open {
        assert_eq!(client.call("echo", None), Ok(Json::Null));
    }
    for _ in 0..3 * MAX_CONNECTIONS_PER_CALLER {
        match IpcClient::connect(&path)
            .expect("connect")
            .call("echo", None)
        {
            Err(TransportError::Remote { code, .. }) => assert_eq!(code, RPC_BUSY),
            other => panic!("expected RPC_BUSY, got {other:?}"),
        }
    }
    // The open ones still work, and closing them makes room.
    assert_eq!(open[0].call("echo", None), Ok(Json::Null));
    drop(open);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while IpcClient::connect(&path)
        .expect("connect")
        .call("echo", None)
        != Ok(Json::Null)
    {
        assert!(
            std::time::Instant::now() < deadline,
            "slots never came back"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_panicking_handler_costs_one_connection_and_no_slot() {
    let path = socket_path("panic");
    let mut router = Router::new();
    router.register("panic", |_, _| panic!("this panic is part of the test"));
    router.register("ok", |_, _| Ok(Json::Bool(true)));
    let server = IpcServer::bind(&path, Arc::new(router), me()).expect("bind");
    std::thread::spawn(move || {
        let _ = server.serve();
    });
    for _ in 0..2 * MAX_CONNECTIONS_PER_CALLER {
        let mut client = IpcClient::connect(&path).expect("connect");
        assert!(client.call("panic", None).is_err());
    }
    let mut client = IpcClient::connect(&path).expect("connect");
    assert_eq!(client.call("ok", None), Ok(Json::Bool(true)));
    let _ = std::fs::remove_file(&path);
}

/// Counts up to `params.to`, or for ever, and says when it has noticed that nobody listens.
fn counting_server(tag: &str) -> (PathBuf, mpsc::Receiver<()>) {
    let path = socket_path(tag);
    let mut router = Router::new();
    let (gone, noticed) = mpsc::channel();
    let gone = std::sync::Mutex::new(gone);
    router.register_stream("count", move |_, params, stream| {
        let to = params.get("to").and_then(Json::as_i64);
        for n in 1..=to.unwrap_or(1) {
            let sent = stream.send(&n.into());
            sent.map_err(|error| RpcError::new(1, error.to_string()))?;
        }
        while to.is_none() && stream.is_open() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = gone.lock().unwrap().send(());
        Ok("done".into())
    });
    let server = IpcServer::bind(&path, Arc::new(router), me()).expect("bind temp socket");
    std::thread::spawn(move || {
        let _ = server.serve();
    });
    (path, noticed)
}

#[test]
fn a_stream_brings_values_one_by_one_and_then_the_answer() {
    let (path, _noticed) = counting_server("stream");
    let mut client = IpcClient::connect(&path).unwrap();
    let mut seen = Vec::new();
    let params = json_object([("to", 3.into())]);
    let answer = client.stream("count", Some(params.clone()), &mut |value| {
        seen.push(value.as_i64().unwrap());
        true
    });
    assert_eq!(answer, Ok(Some("done".into())));
    assert_eq!(seen, [1, 2, 3]);
    // The connection is still good for something else.
    let error = client.call("nothing", None).unwrap_err();
    assert!(
        matches!(error, TransportError::Remote { code, .. } if code == RPC_METHOD_NOT_FOUND),
        "{error}"
    );
    // Whoever wants only an answer does not take a value for it.
    assert_eq!(client.call("count", Some(params)), Ok("done".into()));
}

#[test]
fn a_stream_notices_that_nobody_listens_any_more() {
    let (path, noticed) = counting_server("stream-gone");
    let mut client = IpcClient::connect(&path).unwrap();
    assert_eq!(client.stream("count", None, &mut |_| false), Ok(None));
    assert!(noticed.try_recv().is_err(), "the client is still there");
    drop(client);
    noticed
        .recv_timeout(Duration::from_secs(5))
        .expect("the handler ends");
}

#[test]
fn read_frame_stops_at_the_cap() {
    // The guard must reject as soon as the limit is crossed, not after
    // reading the whole (possibly endless) line into memory.
    struct Endless(usize);
    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(b'x');
            self.0 += buf.len();
            assert!(
                self.0 < 64 * MAX_FRAME_BYTES,
                "reader kept consuming past the cap"
            );
            Ok(buf.len())
        }
    }
    let mut source = std::io::BufReader::new(Endless(0));
    match read_frame(&mut source, MAX_FRAME_BYTES) {
        Err(TransportError::FrameTooLarge { limit }) => assert_eq!(limit, MAX_FRAME_BYTES),
        other => panic!("expected FrameTooLarge, got {other:?}"),
    }
    let message = TransportError::FrameTooLarge {
        limit: MAX_FRAME_BYTES,
    }
    .to_string();
    assert!(message.contains("spill"), "{message}");
}

#[test]
fn no_tcp_in_okham_core() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(&src).expect("src dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read source");
        for needle in ["TcpListener", "TcpStream", "UdpSocket", "0.0.0.0"] {
            assert!(
                !text.contains(needle),
                "{} mentions {needle}; the core transport must be UDS-only",
                path.display()
            );
        }
    }
}
