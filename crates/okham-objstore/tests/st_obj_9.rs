//! ST-OBJ.9 — `sockets`.
//!
//! Acceptance criteria (STORIES.md):
//! - Opening a localhost TCP listener in a test appears immediately in
//!   `SELECT * FROM sockets WHERE local_port = <p>`.
//! - IPv4, IPv6, and Unix domain socket fixtures decode cleanly.
//! - Unreadable foreign `/proc/<pid>/fd` leaves `pid: null` without aborting the scan.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_objstore::table::{ForTasks, Table, Value};
use okham_objstore::tables::sockets::{Family, Kernel, Protocol, SockDiag, Sockets};
use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

/// A kernel that answers with these messages.
struct Recorded(Vec<(Family, Protocol, Vec<u8>)>);

impl SockDiag for Recorded {
    fn dump(&self, family: Family, protocol: Protocol) -> io::Result<Vec<u8>> {
        let same = |entry: &&(Family, Protocol, Vec<u8>)| (entry.0, entry.1) == (family, protocol);
        Ok(self
            .0
            .iter()
            .find(same)
            .map(|entry| entry.2.clone())
            .unwrap_or_default())
    }
}

struct Refused;

impl SockDiag for Refused {
    fn dump(&self, _: Family, _: Protocol) -> io::Result<Vec<u8>> {
        Err(io::Error::from_raw_os_error(2))
    }
}

fn attribute(kind: u16, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(4 + data.len()).unwrap();
    let mut bytes = [length.to_ne_bytes(), kind.to_ne_bytes()].concat();
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

/// `struct nlmsghdr` and what follows it.
fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(16 + payload.len())
        .unwrap()
        .to_ne_bytes()
        .to_vec();
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(&[0; 10]);
    bytes.extend_from_slice(payload);
    bytes
}

struct Inet<'a> {
    family: u8,
    state: u8,
    local: (&'a [u8], u16),
    remote: (&'a [u8], u16),
    inode: u32,
    group: Option<u64>,
}

impl Inet<'_> {
    /// `struct inet_diag_msg`.
    fn bytes(&self) -> Vec<u8> {
        let address = |bytes: &[u8]| {
            let mut whole = bytes.to_vec();
            whole.resize(16, 0);
            whole
        };
        let mut bytes = vec![self.family, self.state, 0, 0];
        bytes.extend_from_slice(&self.local.1.to_be_bytes());
        bytes.extend_from_slice(&self.remote.1.to_be_bytes());
        bytes.extend(address(self.local.0));
        bytes.extend(address(self.remote.0));
        bytes.extend_from_slice(&[0; 12 + 16]); // Interface, cookie, timer, queues, uid.
        bytes.extend_from_slice(&self.inode.to_ne_bytes());
        assert_eq!(bytes.len(), 72);
        bytes.extend(attribute(8, &[0])); // INET_DIAG_SHUTDOWN
        if let Some(group) = self.group {
            bytes.extend(attribute(21, &group.to_ne_bytes()));
        }
        message(20, &bytes)
    }
}

/// `struct unix_diag_msg`.
fn unix(kind: u8, state: u8, inode: u32, name: &[u8], peer: Option<u32>) -> Vec<u8> {
    let mut bytes = vec![1, kind, state, 0];
    bytes.extend_from_slice(&inode.to_ne_bytes());
    bytes.extend_from_slice(&[0; 8]);
    if !name.is_empty() {
        bytes.extend(attribute(0, name));
    }
    if let Some(peer) = peer {
        bytes.extend(attribute(2, &peer.to_ne_bytes()));
    }
    message(20, &bytes)
}

const ALL: &str = "SELECT inode, family, proto, local_addr, local_port, remote_addr, remote_port, \
                   state FROM sockets ORDER BY inode";

fn with(kernel: impl SockDiag + 'static) -> Sockets {
    Sockets::with(
        Box::new(kernel),
        "/nonexistent".as_ref(),
        "/nonexistent".as_ref(),
    )
}

fn cells<const N: usize>(cells: [Value; N]) -> Vec<Value> {
    cells.to_vec()
}

// 1. At once.

#[test]
fn a_new_listener_is_there_at_once_with_its_owner() {
    let engine = engine(Sockets::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let sql = format!(
        "SELECT family, proto, local_addr, remote_addr, remote_port, state, pid FROM sockets \
         WHERE local_port = {port}"
    );
    let expected = cells([
        "inet".into(),
        "tcp".into(),
        "127.0.0.1".into(),
        Value::Null,
        Value::Null,
        "LISTEN".into(),
        std::process::id().into(),
    ]);
    assert_eq!(rows(&engine, &sql), [expected]);

    let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let from = client.local_addr().unwrap().port();
    let ends = "SELECT local_port, state FROM sockets WHERE remote_port";
    let found = rows(&engine, &format!("{ends} = {port} AND state = 'ESTAB'"));
    assert_eq!(found, [[from.into_value(), "ESTAB".into()]]);
    drop((client, listener));
    assert!(rows(&engine, &format!("{sql} AND state = 'LISTEN'")).is_empty());
}

trait IntoValue {
    fn into_value(self) -> Value;
}

impl IntoValue for u16 {
    fn into_value(self) -> Value {
        Value::Int(self.into())
    }
}

#[test]
fn udp_and_unix_sockets_of_this_process_are_there() {
    let engine = engine(Sockets::default());
    let udp = UdpSocket::bind("[::1]:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let sql = "SELECT family, local_addr, state FROM sockets WHERE proto = 'udp' AND local_port";
    let expected = cells(["inet6".into(), "::1".into(), "UNCONN".into()]);
    assert_eq!(rows(&engine, &format!("{sql} = {port}")), [expected]);

    let dir = Dir::new("sockets");
    let path = dir.0.join("a.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let client = UnixStream::connect(&path).unwrap();
    let (server, _) = listener.accept().unwrap();
    let pid = std::process::id();
    let sql = format!(
        "SELECT state, count(*) FROM sockets WHERE family = 'unix' AND pid = {pid} AND \
         (local_addr = '{0}' OR remote_addr = '{0}') GROUP BY 1 ORDER BY 1",
        path.display()
    );
    // The client is known by whom it talks to.
    let expected = [
        cells(["ESTAB".into(), Value::Int(2)]),
        cells(["LISTEN".into(), Value::Int(1)]),
    ];
    assert_eq!(rows(&engine, &sql), expected);
    drop((client, server));

    let name = format!("okham-{pid}");
    let address = SocketAddr::from_abstract_name(&name).unwrap();
    let _hidden = UnixListener::bind_addr(&address).unwrap();
    let sql = format!("SELECT proto FROM sockets WHERE local_addr = '@{name}'");
    assert_eq!(column(&engine, &sql), ["stream"]);
}

// 2. The messages.

#[test]
fn addresses_of_every_family_are_read() {
    let mut v6 = [0; 16];
    v6[..2].copy_from_slice(&[0x20, 0x01]);
    v6[15] = 7;
    let mut mapped = [0; 16];
    mapped[10..].copy_from_slice(&[255, 255, 10, 0, 0, 9]);
    let tcp = [
        Inet {
            family: 2,
            state: 10,
            local: (&[0; 4], 80),
            remote: (&[0; 4], 0),
            inode: 1,
            group: None,
        },
        Inet {
            family: 2,
            state: 1,
            local: (&[10, 0, 0, 1], 80),
            remote: (&[10, 0, 0, 2], 40000),
            inode: 2,
            group: None,
        },
        // It has ended and belongs to nobody any more.
        Inet {
            family: 2,
            state: 6,
            local: (&[10, 0, 0, 1], 80),
            remote: (&[10, 0, 0, 3], 40001),
            inode: 0,
            group: None,
        },
    ];
    let tcp6 = [Inet {
        family: 10,
        state: 8,
        local: (&v6, 443),
        remote: (&mapped, 65535),
        inode: 3,
        group: None,
    }];
    let udp = [Inet {
        family: 2,
        state: 7,
        local: (&[127, 0, 0, 53], 53),
        remote: (&[0; 4], 0),
        inode: 4,
        group: None,
    }];
    let join = |all: &[Inet<'_>]| all.iter().flat_map(Inet::bytes).collect::<Vec<u8>>();
    let sockets = [
        unix(1, 10, 5, b"/run/a.sock\0", None),
        unix(1, 1, 6, b"/run/a.sock\0", Some(7)),
        unix(1, 1, 7, b"", Some(6)),
        unix(2, 7, 8, b"\0hidden\0x", None),
        unix(5, 7, 9, b"", None),
    ];
    let kernel = Recorded(vec![
        (Family::Inet, Protocol::Tcp, join(&tcp)),
        (Family::Inet6, Protocol::Tcp, join(&tcp6)),
        (Family::Inet, Protocol::Udp, join(&udp)),
        (Family::Unix, Protocol::Any, sockets.concat()),
    ]);
    let none = Value::Null;
    let inet = |inode,
                family: &str,
                proto: &str,
                local: (&str, i64),
                remote: Option<(&str, i64)>,
                state: &str| {
        let remote = remote.map_or((Value::Null, Value::Null), |(a, p)| {
            (a.into(), Value::Int(p))
        });
        let inode = if inode == 0 {
            Value::Null
        } else {
            Value::Int(inode)
        };
        cells([
            inode,
            family.into(),
            proto.into(),
            local.0.into(),
            Value::Int(local.1),
            remote.0,
            remote.1,
            state.into(),
        ])
    };
    let unix = |inode, proto: &str, local: Value, remote: Value, state: &str| {
        cells([
            Value::Int(inode),
            "unix".into(),
            proto.into(),
            local,
            Value::Null,
            remote,
            Value::Null,
            state.into(),
        ])
    };
    let expected = [
        inet(
            0,
            "inet",
            "tcp",
            ("10.0.0.1", 80),
            Some(("10.0.0.3", 40001)),
            "TIME-WAIT",
        ),
        inet(1, "inet", "tcp", ("0.0.0.0", 80), None, "LISTEN"),
        inet(
            2,
            "inet",
            "tcp",
            ("10.0.0.1", 80),
            Some(("10.0.0.2", 40000)),
            "ESTAB",
        ),
        inet(
            3,
            "inet6",
            "tcp",
            ("2001::7", 443),
            Some(("::ffff:10.0.0.9", 65535)),
            "CLOSE-WAIT",
        ),
        inet(4, "inet", "udp", ("127.0.0.53", 53), None, "UNCONN"),
        unix(5, "stream", "/run/a.sock".into(), none.clone(), "LISTEN"),
        unix(6, "stream", "/run/a.sock".into(), none.clone(), "ESTAB"),
        unix(7, "stream", none.clone(), "/run/a.sock".into(), "ESTAB"),
        unix(8, "dgram", "@hidden@x".into(), none.clone(), "UNCONN"),
        unix(9, "seqpacket", none.clone(), none, "UNCONN"),
    ];
    assert_eq!(rows(&engine(with(kernel)), ALL), expected);
}

#[test]
fn a_message_that_is_cut_off_or_lies_about_its_length_is_no_panic() {
    let whole = Inet {
        family: 2,
        state: 10,
        local: (&[1; 4], 1),
        remote: (&[0; 4], 0),
        inode: 1,
        group: Some(1),
    }
    .bytes();
    let good = whole.clone();
    for cut in 0..whole.len() {
        let mut bytes = good.clone();
        bytes.extend_from_slice(&whole[..cut]);
        let kernel = Recorded(vec![(Family::Inet, Protocol::Tcp, bytes)]);
        assert_eq!(rows(&engine(with(kernel)), ALL).len(), 1, "{cut}");
    }
    for (at, value) in [
        (0, 0),
        (0, 255),
        (3, 255),
        (88, 0),
        (88, 255),
        (89, 255),
        (16, 99),
        (17, 77),
    ] {
        let mut bytes = whole.clone();
        bytes[at] = value;
        let kernel = Recorded(vec![(Family::Inet, Protocol::Tcp, bytes)]);
        assert!(rows(&engine(with(kernel)), ALL).len() <= 1);
    }
}

#[test]
fn a_kernel_that_does_not_answer_is_an_error_and_not_an_empty_table() {
    let error = ask(&engine(with(Refused)), ALL).unwrap_err();
    assert_eq!(error.code, "OBJ_BACKEND_UNAVAILABLE");
    assert!(error.message.contains("sockets"), "{}", error.message);
}

// 3. Whose it is.

/// `/proc` and the control groups of a machine on which not all of `/proc` is readable.
fn machine(name: &str) -> (Dir, Sockets) {
    let dir = Dir::new(&format!("sockets-{name}"));
    let service = "cgroup/system.slice/nginx.service";
    let task = "cgroup/okham.slice/okham-t01ARZ3NDEKTSV4RRFFQ69G5FAV.slice/step.scope";
    dir.file("cgroup/cgroup.controllers", "pids\n");
    dir.file(&format!("{service}/pids.current"), "1");
    dir.file(&format!("{task}/pids.current"), "1");
    let group = |path: &str| Some(std::fs::metadata(dir.0.join(path)).unwrap().ino());
    for (pid, inodes, cgroup) in [
        ("90", &[11][..], "0::/system.slice/nginx.service\n"),
        ("100", &[11, 12], "0::/system.slice/nginx.service\n"),
        ("200", &[13], "0::/user.slice/private.scope\n"),
    ] {
        dir.file(&format!("proc/{pid}/cgroup"), cgroup);
        std::fs::create_dir(dir.0.join(format!("proc/{pid}/fd"))).unwrap();
        for inode in inodes {
            let link = dir.0.join(format!("proc/{pid}/fd/{inode}"));
            symlink(format!("socket:[{inode}]"), link).unwrap();
        }
    }
    let listen = |inode, group| {
        Inet {
            family: 2,
            state: 10,
            local: (&[0; 4], 80),
            remote: (&[0; 4], 0),
            inode,
            group,
        }
        .bytes()
    };
    let tcp = [
        listen(11, group(service)),
        listen(12, None),
        listen(13, None),
        listen(14, group(task)),
        listen(15, Some(1)),
    ];
    let kernel = Recorded(vec![(Family::Inet, Protocol::Tcp, tcp.concat())]);
    let table = Sockets::with(Box::new(kernel), &dir.0.join("proc"), &dir.0.join("cgroup"));
    (dir, table)
}

const OWNERS: &str = "SELECT inode, pid, unit, task_id FROM sockets ORDER BY inode";

#[test]
fn a_socket_knows_its_process_its_service_and_its_task() {
    let (dir, table) = machine("owner");
    // As for the processes of somebody else.
    let private = dir.0.join("proc/200/fd");
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000)).unwrap();
    let hidden = std::fs::read_dir(&private).is_err();
    let found = rows(&engine(table), OWNERS);
    let nginx = || Value::from("nginx.service");
    // Two processes have number 11. The first one has the lowest number.
    assert_eq!(
        found[0],
        cells([Value::Int(11), Value::Int(90), nginx(), Value::Null])
    );
    assert_eq!(
        found[1],
        cells([Value::Int(12), Value::Int(100), nginx(), Value::Null])
    );
    if hidden {
        assert_eq!(
            found[2],
            cells([Value::Int(13), Value::Null, Value::Null, Value::Null])
        );
    }
    // Nobody can see the process, and the kernel still says which group it is.
    let task = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
    assert_eq!(
        found[3],
        cells([
            Value::Int(14),
            Value::Null,
            "step.scope".into(),
            task.into()
        ])
    );
    // The group is gone.
    assert_eq!(
        found[4],
        cells([Value::Int(15), Value::Null, Value::Null, Value::Null])
    );
}

#[test]
fn a_task_sees_its_own_sockets_only() {
    let (_dir, table) = machine("tasks");
    let ForTasks::Own { is_own, called, .. } = table.for_tasks() else {
        panic!("not decided");
    };
    assert_eq!(called, Some("sockets of this task"));
    let all = rows(&engine(table), "SELECT * FROM sockets");
    let own = all
        .iter()
        .filter(|row| is_own(row, "t-01ARZ3NDEKTSV4RRFFQ69G5FAV"));
    assert_eq!(
        own.map(|row| &row[0]).collect::<Vec<_>>(),
        [&Value::Int(14)]
    );
}

#[test]
fn the_kernel_is_asked_only_for_what_the_query_needs() {
    /// Fails for everything but UDP.
    struct OnlyUdp;
    impl SockDiag for OnlyUdp {
        fn dump(&self, _: Family, protocol: Protocol) -> io::Result<Vec<u8>> {
            let refused = io::ErrorKind::PermissionDenied;
            (protocol == Protocol::Udp)
                .then(Vec::new)
                .ok_or(refused.into())
        }
    }
    let engine = engine(with(OnlyUdp));
    assert!(rows(&engine, "SELECT * FROM sockets WHERE proto = 'udp'").is_empty());
    assert!(ask(&engine, "SELECT * FROM sockets WHERE family = 'inet'").is_err());
    assert!(rows(&engine, "SELECT * FROM sockets WHERE proto = 'sctp'").is_empty());
}

#[test]
fn it_agrees_with_the_tables_of_the_kernel() {
    let _listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let expected = || {
        let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
        let lines = table
            .lines()
            .skip(1)
            .map(|line| line.split_whitespace().collect::<Vec<_>>());
        let mut inodes: Vec<_> = lines
            .filter(|w| w[3] == "0A")
            .map(|w| w[9].to_string())
            .collect();
        inodes.sort();
        inodes
    };
    let engine = engine(Sockets::with(
        Box::new(Kernel),
        "/proc".as_ref(),
        "/sys/fs/cgroup".as_ref(),
    ));
    let sql = "SELECT CAST(inode AS TEXT) FROM sockets WHERE family = 'inet' AND proto = 'tcp' \
               AND state = 'LISTEN' ORDER BY 1";
    // Other tests open and close sockets at the same time.
    let agrees = (0..20).any(|_| expected() == column(&engine, sql));
    assert!(agrees);
}
