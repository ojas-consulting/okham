//! The way out (ST-CAP.5).
//!
//! The task has a network of its own with nothing in it. If the manifest allows hosts,
//! there is an HTTP proxy at `127.0.0.1` in the sandbox. It passes every connection
//! through the control socket to `cap` on the host, which connects to what the manifest
//! names, and to nothing else. Names are looked up on the host, so there is no way out
//! over DNS either.
//!
//! Only `CONNECT` is understood, which programs use for `https`. A program that does not
//! know about proxies has no network: the failure is on the safe side.

use crate::audit::Log;
use crate::manifest::Endpoint;
use crate::sandbox::CONTROL;
use okham_core::ipc::json_object;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(10);
/// How long the request may be.
const LONGEST: usize = 8 * 1024;
/// Connections of one task at the same time.
const MOST: usize = 64;

/// Inside: pass connections on to the host.
pub(crate) fn forward(listener: &TcpListener) {
    for client in listener.incoming().flatten() {
        let Ok(host) = UnixStream::connect(CONTROL) else {
            continue;
        };
        std::thread::spawn(move || {
            let _ = both_ways(client, host);
        });
    }
}

/// The hosts that a task may connect to.
#[derive(Debug, Default)]
pub struct Gate {
    allowed: Vec<Endpoint>,
    open: AtomicUsize,
    log: Option<Arc<Log>>,
}

impl Gate {
    /// Open for these.
    pub fn new(allowed: Vec<Endpoint>) -> Self {
        Self {
            allowed,
            open: AtomicUsize::new(0),
            log: None,
        }
    }

    /// Write down who is asked for.
    pub fn with_log(mut self, log: Arc<Log>) -> Self {
        self.log = Some(log);
        self
    }

    fn note(&self, what: &str, target: &Endpoint) {
        if let Some(log) = &self.log {
            let host = target.host.as_str().into();
            let port = i64::from(target.port).into();
            log.note(what, json_object([("host", host), ("port", port)]));
        }
    }

    /// On the host: answer one connection from the task.
    pub fn serve(&self, mut task: UnixStream) {
        if self.open.fetch_add(1, Ordering::Relaxed) >= MOST {
            refuse(
                &mut task,
                "503 Service Unavailable",
                "Too many connections.",
            );
        } else {
            match self.connect(&mut task) {
                Ok(host) => {
                    let _ = task.set_read_timeout(None);
                    if task.write_all(b"HTTP/1.1 200 OK\r\n\r\n").is_ok() {
                        let _ = both_ways(host, task);
                    }
                }
                Err((status, why)) => refuse(&mut task, status, &why),
            }
        }
        self.open.fetch_sub(1, Ordering::Relaxed);
    }

    fn connect(&self, task: &mut UnixStream) -> Result<TcpStream, (&'static str, String)> {
        let head = request(task).ok_or(("400 Bad Request", "No request.".to_string()))?;
        let line = head.lines().next().unwrap_or("");
        let mut words = line.split(' ');
        let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        if method != "CONNECT" {
            let why = "Only https is possible, which uses CONNECT.".to_string();
            return Err(("405 Method Not Allowed", why));
        }
        let target = Endpoint::parse(target)
            .ok_or(("400 Bad Request", "The host is not understood.".to_string()))?;
        if !self.allowed.contains(&target) {
            self.note("egress.refused", &target);
            let (host, port) = (target.host, target.port);
            let why = format!("CAP_EGRESS_DENIED: {host}:{port} is not in egress_allow.");
            return Err(("403 Forbidden", why));
        }
        self.note("egress.allowed", &target);
        let addresses = (target.host.as_str(), target.port).to_socket_addrs();
        let addresses = addresses.map_err(|error| ("502 Bad Gateway", error.to_string()))?;
        let mut last = "CAP_EGRESS_DENIED: the name leads to this machine.".to_string();
        for address in addresses.filter(|address| may_reach(&target.host, address.ip())) {
            match TcpStream::connect_timeout(&address, PATIENCE) {
                Ok(host) => return Ok(host),
                Err(error) => last = error.to_string(),
            }
        }
        Err(("502 Bad Gateway", last))
    }
}

/// Whoever owns a name decides where it leads. It must not lead to services that are
/// only for this machine, or to the metadata of a cloud. An address in the manifest is
/// meant as it is.
fn may_reach(host: &str, address: IpAddr) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let address = match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    };
    let local = match address {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    !(local || address.is_loopback() || address.is_unspecified() || address.is_multicast())
}

/// Everything up to the empty line, and not a byte more: what follows is for the host.
fn request(task: &mut UnixStream) -> Option<String> {
    task.set_read_timeout(Some(PATIENCE)).ok()?;
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= LONGEST || task.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).ok()
}

fn refuse(task: &mut UnixStream, status: &str, why: &str) {
    let length = why.len() + 1;
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{why}\n"
    );
    let _ = task.write_all(answer.as_bytes());
}

fn both_ways(tcp: TcpStream, unix: UnixStream) -> std::io::Result<()> {
    let (mut from_tcp, mut to_unix) = (tcp.try_clone()?, unix.try_clone()?);
    let there = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_tcp, &mut to_unix);
        let _ = to_unix.shutdown(Shutdown::Write);
    });
    let (mut from_unix, mut to_tcp) = (unix, tcp);
    let _ = std::io::copy(&mut from_unix, &mut to_tcp);
    let _ = to_tcp.shutdown(Shutdown::Write);
    let _ = there.join();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // panicking on bad input is the point of a test
mod tests {
    use super::may_reach;

    #[test]
    fn a_name_cannot_lead_to_this_machine() {
        let reach = |host: &str, address: &str| may_reach(host, address.parse().unwrap());
        for local in [
            "127.0.0.1",
            "127.9.9.9",
            "0.0.0.0",
            "169.254.169.254",
            "::1",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(!reach("example.org", local), "{local}");
        }
        assert!(reach("example.org", "93.184.216.34"));
        assert!(reach("intranet.example.org", "10.0.0.7"));
        assert!(reach("127.0.0.1", "127.0.0.1"), "the manifest says so");
    }
}
