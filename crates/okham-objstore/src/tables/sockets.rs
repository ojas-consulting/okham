//! `sockets` (ST-OBJ.9): who listens and who talks to whom.
//!
//! The kernel is asked through netlink, as `ss` does. See `sock_diag(7)`.

use super::{column, metrics, processes};
use crate::access::text_in;
use crate::table::{Column, ForTasks, Op, Request, Rows, Scan, Table, Value};
use okham_databus::error::ErrorEnvelope;
use rustix::net::{self, netlink, sockopt, AddressFamily, RecvFlags, SendFlags};
use rustix::net::{SocketFlags, SocketType};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

static COLUMNS: [Column; 11] = [
    column(
        "inode",
        "INTEGER",
        "Number of the socket; null when it has ended",
    ),
    column("family", "TEXT", "inet (IPv4), inet6 or unix"),
    column(
        "proto",
        "TEXT",
        "tcp or udp; for unix stream, dgram or seqpacket",
    ),
    column(
        "local_addr",
        "TEXT",
        "Its address. 0.0.0.0 and :: are all addresses. For unix the path, or @name",
    ),
    column("local_port", "INTEGER", "Its port"),
    column(
        "remote_addr",
        "TEXT",
        "The other end; null if there is none. For unix the path of the other end",
    ),
    column("remote_port", "INTEGER", "The port of the other end"),
    column(
        "state",
        "TEXT",
        "As ss writes it: LISTEN, ESTAB, UNCONN (udp that waits for anyone), TIME-WAIT, \
         CLOSE-WAIT, SYN-SENT, SYN-RECV, FIN-WAIT-1, FIN-WAIT-2, LAST-ACK, CLOSING",
    ),
    column(
        "pid",
        "INTEGER",
        "The process, the first one if there are more. Null if this user may not see it: \
         then take unit",
    ),
    column(
        "unit",
        "TEXT",
        "The systemd unit it belongs to. Its main_pid is in systemd_units",
    ),
    column("task_id", "TEXT", "The agent task it belongs to"),
];

const PID_HINT: &str =
    "Take unit instead, or as root: ss -p. The main_pid of a unit is in systemd_units.";

/// What kind of address a socket has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Family {
    Inet,
    Inet6,
    Unix,
}

impl Family {
    fn name(self) -> &'static str {
        match self {
            Family::Inet => "inet",
            Family::Inet6 => "inet6",
            Family::Unix => "unix",
        }
    }
}

/// What is spoken over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Streams between two addresses.
    Tcp,
    /// Single packets.
    Udp,
    /// Unix sockets come all together.
    Any,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Any => "",
        }
    }
}

/// Everything there is to ask for.
const KINDS: [(Family, Protocol); 5] = [
    (Family::Inet, Protocol::Tcp),
    (Family::Inet6, Protocol::Tcp),
    (Family::Inet, Protocol::Udp),
    (Family::Inet6, Protocol::Udp),
    (Family::Unix, Protocol::Any),
];

/// Asks for all sockets of one kind.
pub trait SockDiag: Send + Sync {
    /// The messages of the kernel, one behind the other, each with its header.
    ///
    /// # Errors
    ///
    /// The kernel does not answer, or refuses.
    fn dump(&self, family: Family, protocol: Protocol) -> io::Result<Vec<u8>>;
}

/// The kernel that runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct Kernel;

const HEADER: usize = 16;
const ERROR: u16 = 2;
const DONE: u16 = 3;
const BY_FAMILY: u16 = 20;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const ALL: u16 = 0x301;

impl SockDiag for Kernel {
    fn dump(&self, family: Family, protocol: Protocol) -> io::Result<Vec<u8>> {
        let mut request = match family {
            Family::Inet | Family::Inet6 => {
                // struct inet_diag_req_v2: which family, protocol and states. The rest is for
                // a single socket.
                let family = if family == Family::Inet { 2 } else { 10 };
                let protocol = if protocol == Protocol::Tcp { 6 } else { 17 };
                let mut request = vec![0; 56];
                (request[0], request[1]) = (family, protocol);
                request[4..8].fill(0xff);
                request
            }
            Family::Unix => {
                // struct unix_diag_req, with UDIAG_SHOW_NAME and UDIAG_SHOW_PEER.
                let mut request = vec![0; 24];
                request[0] = 1;
                request[4..8].fill(0xff);
                request[12..16].copy_from_slice(&5_u32.to_ne_bytes());
                request
            }
        };
        let length = u32::try_from(HEADER + request.len()).unwrap_or(0);
        let mut message = length.to_ne_bytes().to_vec();
        message.extend_from_slice(&BY_FAMILY.to_ne_bytes());
        message.extend_from_slice(&ALL.to_ne_bytes());
        message.extend_from_slice(&[0; 8]);
        message.append(&mut request);

        let flags = SocketFlags::CLOEXEC;
        let diag = Some(netlink::SOCK_DIAG);
        let socket = net::socket_with(AddressFamily::NETLINK, SocketType::DGRAM, flags, diag)?;
        let patience = Some(Duration::from_secs(5));
        sockopt::set_socket_timeout(&socket, sockopt::Timeout::Recv, patience)?;
        let kernel = netlink::SocketAddrNetlink::new(0, 0);
        net::sendto(&socket, &message, SendFlags::empty(), &kernel)?;
        let mut answer = Vec::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let (_, size) = net::recv(&socket, &mut buffer[..], RecvFlags::empty())?;
            let part = buffer.get(..size).unwrap_or(&buffer);
            if part.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            for (kind, payload) in messages(part) {
                match kind {
                    DONE => {
                        answer.extend_from_slice(part);
                        return Ok(answer);
                    }
                    ERROR => {
                        let number = u32_at(payload, 0).map_or(5, |number| number as i32);
                        return Err(io::Error::from_raw_os_error(number.saturating_neg()));
                    }
                    _ => {}
                }
            }
            answer.extend_from_slice(part);
        }
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn port_at(bytes: &[u8], at: usize) -> Option<u16> {
    u16_at(bytes, at).map(u16::from_be)
}

/// Cuts `bytes` into pieces that say themselves how long they are. `next` gives the length
/// of a piece, and what it is. It ends at the first one that cannot be right.
struct Pieces<'a> {
    bytes: &'a [u8],
    header: usize,
    next: fn(&[u8]) -> Option<(usize, u16)>,
}

impl<'a> Iterator for Pieces<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (length, kind) = (self.next)(self.bytes)?;
        let payload = self.bytes.get(self.header..length)?;
        // Each begins at a multiple of 4.
        let next = length.checked_add(3)? & !3;
        self.bytes = self.bytes.get(next..).unwrap_or_default();
        Some((kind, payload))
    }
}

/// The kind and the content of each message.
fn messages(bytes: &[u8]) -> Pieces<'_> {
    Pieces {
        bytes,
        header: HEADER,
        next: |bytes| Some((usize::try_from(u32_at(bytes, 0)?).ok()?, u16_at(bytes, 4)?)),
    }
}

/// The kind and the content of each attribute.
fn attributes(bytes: &[u8]) -> Pieces<'_> {
    Pieces {
        bytes,
        header: 4,
        next: |bytes| Some((u16_at(bytes, 0)?.into(), u16_at(bytes, 2)?)),
    }
}

#[derive(Debug, Default)]
struct Socket {
    inode: u32,
    family: &'static str,
    proto: &'static str,
    local: (Option<String>, Option<u16>),
    remote: (Option<String>, Option<u16>),
    state: &'static str,
    /// The control group, as its number.
    group: Option<u64>,
    /// The other end of a unix socket.
    peer: Option<u32>,
}

fn state(number: u8) -> Option<&'static str> {
    Some(match number {
        1 => "ESTAB",
        2 => "SYN-SENT",
        // 12 is one that the kernel has not finished yet.
        3 | 12 => "SYN-RECV",
        4 => "FIN-WAIT-1",
        5 => "FIN-WAIT-2",
        6 => "TIME-WAIT",
        7 => "UNCONN",
        8 => "CLOSE-WAIT",
        9 => "LAST-ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        _ => return None,
    })
}

/// `struct inet_diag_msg` and its attributes.
fn inet(bytes: &[u8], proto: &'static str) -> Option<Socket> {
    const SIZE: usize = 72;
    const GROUP: u16 = 21;
    let attributes = attributes(bytes.get(SIZE..)?);
    let family = match bytes[0] {
        2 => Family::Inet,
        10 => Family::Inet6,
        _ => return None,
    };
    let address = |at: usize| -> Option<IpAddr> {
        Some(if family == Family::Inet {
            Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(at..at + 4)?).ok()?).into()
        } else {
            Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(at..at + 16)?).ok()?).into()
        })
    };
    let (local, remote) = (address(8)?, address(24)?);
    let (local_port, remote_port) = (port_at(bytes, 4)?, port_at(bytes, 6)?);
    let is_connected = remote_port != 0 || !remote.is_unspecified();
    let group = attributes.into_iter().find(|(kind, _)| *kind == GROUP);
    Some(Socket {
        inode: u32_at(bytes, SIZE - 4)?,
        family: family.name(),
        proto,
        local: (Some(local.to_string()), Some(local_port)),
        remote: (
            is_connected.then(|| remote.to_string()),
            is_connected.then_some(remote_port),
        ),
        state: state(bytes[1])?,
        group: group.and_then(|(_, id)| Some(u64::from_ne_bytes(id.try_into().ok()?))),
        peer: None,
    })
}

/// `struct unix_diag_msg` and its attributes.
fn unix(bytes: &[u8]) -> Option<Socket> {
    const SIZE: usize = 16;
    const NAME: u16 = 0;
    const PEER: u16 = 2;
    let mut socket = Socket {
        inode: u32_at(bytes, 4)?,
        family: Family::Unix.name(),
        proto: match bytes[1] {
            1 => "stream",
            2 => "dgram",
            5 => "seqpacket",
            _ => return None,
        },
        state: state(bytes[2])?,
        ..Socket::default()
    };
    for (kind, value) in attributes(bytes.get(SIZE..)?) {
        match kind {
            NAME => socket.local.0 = name(value),
            PEER => socket.peer = u32_at(value, 0),
            _ => {}
        }
    }
    Some(socket)
}

/// A path ends with a NUL. A name that is no file begins with one, and `ss` writes `@`.
fn name(bytes: &[u8]) -> Option<String> {
    let bytes = if bytes.first() == Some(&0) {
        bytes
    } else {
        bytes.split(|byte| *byte == 0).next()?
    };
    let name = String::from_utf8_lossy(bytes).replace('\0', "@");
    (!name.is_empty()).then_some(name)
}

/// The `sockets` table.
pub struct Sockets {
    diag: Box<dyn SockDiag>,
    proc: PathBuf,
    cgroup: PathBuf,
}

impl Default for Sockets {
    fn default() -> Self {
        Self::with(
            Box::new(Kernel),
            "/proc".as_ref(),
            "/sys/fs/cgroup".as_ref(),
        )
    }
}

impl Sockets {
    /// Ask something else than the kernel, and look into other directories.
    pub fn with(diag: Box<dyn SockDiag>, proc: &Path, cgroup: &Path) -> Self {
        Self {
            diag,
            proc: proc.to_path_buf(),
            cgroup: cgroup.to_path_buf(),
        }
    }

    /// The first process that has each socket open, as far as this user may see it.
    fn processes(&self, scan: &Scan) -> HashMap<u32, u32> {
        let entries = std::fs::read_dir(&self.proc)
            .into_iter()
            .flatten()
            .flatten();
        let mut pids: Vec<u32> = entries
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .collect();
        pids.sort_unstable();
        let mut found = HashMap::new();
        for pid in pids {
            if scan.is_late() {
                break;
            }
            let open = std::fs::read_dir(self.proc.join(pid.to_string()).join("fd"));
            for file in open.into_iter().flatten().flatten() {
                let Ok(target) = std::fs::read_link(file.path()) else {
                    continue;
                };
                let inode = target.to_str().and_then(|target| {
                    let number = target.strip_prefix("socket:[")?.strip_suffix(']')?;
                    number.parse().ok()
                });
                if let Some(inode) = inode {
                    found.entry(inode).or_insert(pid);
                }
            }
        }
        found
    }
}

/// Finds out whose a socket is.
struct Owners<'a> {
    table: &'a Sockets,
    processes: HashMap<u32, u32>,
    /// The number of a control group is the inode of its directory.
    groups: HashMap<u64, String>,
}

impl Owners<'_> {
    /// Process, unit and task.
    fn of(&self, socket: &Socket) -> [Value; 3] {
        let pid = self
            .processes
            .get(&socket.inode)
            .filter(|_| socket.inode != 0);
        let of_process = pid.and_then(|pid| {
            let file = self.table.proc.join(pid.to_string()).join("cgroup");
            let file = std::fs::read_to_string(file).ok()?;
            processes::cgroup_path(&file).map(str::to_string)
        });
        // systemd opens some sockets and gives them to a service. Then the process knows
        // better than the socket.
        let group = of_process.or_else(|| self.groups.get(&socket.group?).cloned());
        let group = group.unwrap_or_default();
        [
            pid.copied().into(),
            processes::unit(&group).into(),
            processes::task(&group).into(),
        ]
    }
}

impl Table for Sockets {
    fn name(&self) -> &'static str {
        "sockets"
    }

    fn about(&self) -> &'static str {
        "Every TCP, UDP and unix socket: which ports are open, and who talks to whom."
    }

    fn columns(&self) -> &[Column] {
        &COLUMNS
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        ["family", "proto"].contains(&column) && op == Op::Eq
    }

    fn magnitude(&self) -> f64 {
        1_000.0
    }

    fn key(&self) -> &'static [&'static str] {
        // One that has ended has no number.
        &[
            "family",
            "proto",
            "inode",
            "local_addr",
            "local_port",
            "remote_addr",
            "remote_port",
        ]
    }

    fn for_tasks(&self) -> ForTasks {
        ForTasks::Own {
            is_own: |row, task| text_in(row, &COLUMNS, "task_id") == Some(task),
            needs: &["task_id"],
            called: Some("sockets of this task"),
        }
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let asked = |column: &str, name: &str| {
            let value = request.equal(column);
            value.map_or(true, |value| value.as_str() == Some(name))
        };
        let mut sockets = Vec::new();
        for (family, protocol) in KINDS {
            let is_unix = family == Family::Unix;
            let of_unix = || {
                ["stream", "dgram", "seqpacket"]
                    .iter()
                    .any(|p| asked("proto", p))
            };
            let proto = if is_unix {
                of_unix()
            } else {
                asked("proto", protocol.name())
            };
            if !proto || !asked("family", family.name()) {
                continue;
            }
            let answer = self.diag.dump(family, protocol).map_err(|error| {
                let what = format!("The sockets of the kernel ({})", family.name());
                let hint = "It needs netlink, which some containers do not have. Try \
                            `databus wrap -- ss -tulpn`.";
                crate::table::unavailable(&what, &error.to_string(), hint)
            })?;
            let of_family = messages(&answer).filter(|(kind, _)| *kind == BY_FAMILY);
            sockets.extend(of_family.filter_map(|(_, payload)| match family {
                Family::Unix => unix(payload),
                _ => inet(payload, protocol.name()),
            }));
        }
        let names: HashMap<u32, String> = sockets
            .iter()
            .filter_map(|socket| Some((socket.inode, socket.local.0.clone()?)))
            .collect();
        for socket in &mut sockets {
            if let Some(peer) = socket.peer {
                socket.remote.0 = names.get(&peer).cloned();
            }
        }
        let is_used = ["pid", "unit", "task_id"]
            .iter()
            .any(|column| request.uses(column));
        let mut owners = Owners {
            table: self,
            processes: HashMap::new(),
            groups: HashMap::new(),
        };
        if is_used {
            owners.processes = self.processes(scan);
            let groups = metrics::groups(&self.cgroup, scan).into_iter();
            owners.groups = groups
                .filter_map(|(dir, path)| Some((std::fs::metadata(dir).ok()?.ino(), path)))
                .collect();
        }
        let with_pid = request.uses("pid");
        let row = |socket: Socket| {
            let [pid, unit, task] = owners.of(&socket);
            // One that has ended belongs to nobody, and that is no secret.
            if with_pid && pid == Value::Null && socket.inode != 0 {
                scan.unreadable("sockets.pid", PID_HINT);
            }
            let port = |port: Option<u16>| Value::from(port.map(u32::from));
            vec![
                Some(socket.inode).filter(|inode| *inode != 0).into(),
                socket.family.into(),
                socket.proto.into(),
                socket.local.0.into(),
                port(socket.local.1),
                socket.remote.0.into(),
                port(socket.remote.1),
                socket.state.into(),
                pid,
                unit,
                task,
            ]
        };
        let rows: Vec<_> = sockets.into_iter().map(row).collect();
        Ok(Box::new(rows.into_iter()))
    }
}
