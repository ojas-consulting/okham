//! `ss` as records (ST-DAT.13).
//!
//! Two things in a line are up to whoever opened the socket: the name of a unix socket
//! and the name of the program. Both can look like other parts of the line. The name of a
//! socket can even hold a line end, so after the first line that makes no sense no other
//! is believed.

use okham_core::ipc::{json_object, Json};
use std::ffi::OsString;

/// A socket.
pub const SOCKET: &str = "ss.socket.v1";

/// Linux keeps no more of the name of a program.
const NAME_LENGTH: usize = 15;

/// The arguments with ports as numbers and a heading, and the protocol if only one was
/// asked for: `ss` does not print it then. `None` for details that a record has no place
/// for.
pub fn adapt(args: &[OsString]) -> Option<(Vec<OsString>, Option<&'static str>)> {
    const LONG: [(&str, char); 14] = [
        ("--all", 'a'),
        ("--dccp", 'd'),
        ("--ipv4", '4'),
        ("--ipv6", '6'),
        ("--listening", 'l'),
        ("--no-header", 'H'),
        ("--numeric", 'n'),
        ("--oneline", 'O'),
        ("--processes", 'p'),
        ("--raw", 'w'),
        ("--sctp", 'S'),
        ("--tcp", 't'),
        ("--udp", 'u'),
        ("--unix", 'x'),
    ];
    const PROTOCOLS: [(char, &str); 6] = [
        ('S', "sctp"),
        ('d', "dccp"),
        ('t', "tcp"),
        ('u', "udp"),
        ('w', "raw"),
        ('x', "unix"),
    ];
    let mut kept = vec![OsString::from("-n")];
    let mut protocols = Vec::new();
    for arg in args {
        let word = arg.to_str()?;
        if !word.starts_with('-') {
            kept.push(arg.clone()); // A filter.
            continue;
        }
        let letters = match LONG.iter().find(|(long, _)| *long == word) {
            Some((_, letter)) => letter.to_string(),
            None => word[1..].to_string(),
        };
        let good = |c| "46HOSadlnptuwx".contains(c);
        (!letters.is_empty() && letters.chars().all(good)).then_some(())?;
        for (letter, name) in PROTOCOLS {
            if letters.contains(letter) && !protocols.contains(&name) {
                protocols.push(name);
            }
        }
        let rest = letters.replace('H', "");
        if !rest.is_empty() {
            kept.push(format!("-{rest}").into());
        }
    }
    let protocol = match protocols[..] {
        [one] => Some(one),
        _ => None,
    };
    Some((kept, protocol))
}

/// Reads the lines of `ss`.
#[derive(Debug)]
pub struct Sockets {
    protocol: Option<&'static str>,
    /// Whether the lines have a protocol and a state.
    heading: Option<(bool, bool)>,
    broken: bool,
}

impl Sockets {
    /// `protocol` is that of every socket, if `ss` does not print it.
    pub fn new(protocol: Option<&'static str>) -> Self {
        Self {
            protocol,
            heading: None,
            broken: false,
        }
    }

    /// Take a line. `Ok(None)` for the heading.
    pub fn take(&mut self, line: &str) -> Option<Option<Json>> {
        let Some(heading) = self.heading else {
            let words: Vec<_> = line.split_whitespace().collect();
            self.heading = Some((words.contains(&"Netid"), words.contains(&"State")));
            self.broken = !words.contains(&"Recv-Q");
            return (!self.broken).then_some(None);
        };
        let row = if self.broken {
            None
        } else {
            self.row(line, heading)
        };
        self.broken = row.is_none();
        row.map(Some)
    }

    fn row(&self, line: &str, (netid, state): (bool, bool)) -> Option<Json> {
        let mut rest = line;
        let mut word = || {
            let (word, after) = rest.trim_start_matches(' ').split_once(' ')?;
            rest = after;
            Some(word)
        };
        let mut fields = Vec::new();
        let mut add = |name: &str, value: Json| fields.push((name.to_string(), value));
        let protocol = if netid { Some(word()?) } else { self.protocol };
        if let Some(protocol) = protocol {
            add("protocol", protocol.into());
        }
        if state {
            add("state", word()?.into());
        }
        add("recv_q", word()?.parse::<i64>().ok()?.into());
        add("send_q", word()?.parse::<i64>().ok()?.into());

        let rest = rest.trim_matches(' ');
        let unix = protocol.is_some_and(|name| name.starts_with("u_") || name == "unix");
        let read = |text: &str| {
            if unix {
                unix_names(text)
            } else {
                addresses(text, protocol)
            }
        };
        let (names, processes) = if rest.ends_with("))") {
            // From the end: what comes before the real list may look like one.
            let mut starts = rest.rmatch_indices(" users:((").map(|(at, _)| at);
            starts.find_map(|at| {
                let processes = processes(&rest[at + " users:(".len()..])?;
                Some((read(rest[..at].trim_end_matches(' '))?, Some(processes)))
            })?
        } else {
            (read(rest)?, None)
        };
        fields.extend(names);
        fields.extend(processes.map(|list| ("processes".to_string(), list)));
        Some(Json::Object(fields))
    }
}

type Fields = Vec<(String, Json)>;

/// `<name> <inode> * <inode of the peer>`.
fn unix_names(text: &str) -> Option<Fields> {
    let mut fields = Vec::new();
    let (rest, peer) = text.rsplit_once(' ')?;
    let rest = rest.trim_end_matches(' ').strip_suffix(" *")?;
    let (name, inode) = rest.trim_end_matches(' ').rsplit_once(' ')?;
    let number = |text: &str| text.parse::<i64>().ok();
    let (inode, peer) = (number(inode)?, number(peer)?);
    if name != "*" {
        fields.push(("local_addr".to_string(), name.into()));
    }
    fields.push(("inode".to_string(), inode.into()));
    if peer != 0 {
        fields.push(("peer_inode".to_string(), peer.into()));
    }
    Some(fields)
}

/// `<address>:<port>  <address>:<port>`.
fn addresses(text: &str, protocol: Option<&str>) -> Option<Fields> {
    // Netlink and packet sockets have other things there, such as the name of a device.
    let other = protocol.is_some_and(|name| {
        ["nl", "p_", "v_", "xdp", "ti"]
            .iter()
            .any(|start| name.starts_with(start))
    });
    let words: Vec<_> = text.split_whitespace().collect();
    let [local, peer] = words[..] else {
        return None;
    };
    let mut fields = Vec::new();
    for (side, word) in [("local", local), ("peer", peer)] {
        if other && word == "*" {
            continue;
        }
        let split = word.rsplit_once(':').and_then(|(address, port)| {
            let port = match port {
                "*" => None,
                port => Some(port.parse::<u32>().ok()?),
            };
            Some((address, port))
        });
        let (address, port) = match split {
            None if other => (word, None),
            split => split?,
        };
        let address = address.replace(['[', ']'], "");
        (!address.is_empty()).then_some(())?;
        fields.push((format!("{side}_addr"), address.into()));
        if let Some(port) = port {
            fields.push((format!("{side}_port"), i64::from(port).into()));
        }
    }
    Some(fields)
}

/// `("sshd",pid=700,fd=3),("systemd",pid=1,fd=52))`, all of it.
fn processes(text: &str) -> Option<Json> {
    let mut list = Vec::new();
    let mut rest = text;
    loop {
        rest = rest.strip_prefix("(\"")?;
        // The name may contain what follows a name.
        let ends = rest.match_indices("\",pid=").map(|(at, _)| at);
        let (item, after) = ends
            .take_while(|at| rest[..*at].chars().count() <= NAME_LENGTH)
            .find_map(|at| {
                let (pid, more) = rest[at + "\",pid=".len()..].split_once(",fd=")?;
                let (fd, more) = more.split_once(')')?;
                let (pid, fd) = (pid.parse::<i64>().ok()?, fd.parse::<i64>().ok()?);
                (at > 0 && (more == ")" || more.starts_with(",("))).then_some(())?;
                let name = rest[..at].into();
                let item = json_object([("name", name), ("pid", pid.into()), ("fd", fd.into())]);
                Some((item, more))
            })?;
        list.push(item);
        if after == ")" {
            return Some(Json::Array(list));
        }
        rest = &after[1..];
    }
}
