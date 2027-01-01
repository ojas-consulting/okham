//! What the kernel reports about agent tasks (ST-AUD.6).
//!
//! `etc/okham.rules` says what it reports. One event comes as several records with the same
//! number, and those of several events can come mixed. The kernel names the AppArmor profile of
//! the process, and that has the task in it, so the task is known also if the process is gone
//! before anybody can look at it. Without AppArmor the slice of the process says it.
//!
//! The numbers have no holes, so a hole is something that did not arrive. What the kernel threw
//! away has no number; it says so in its own log.

use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{identify, PeerCredentials, OKHAM_SLICE};
use okham_core::ids::TaskId;
use okham_core::ipc::Json;
use okham_core::schema::Timestamp;
use okham_core::seams::{AuditEvent, SeamError};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Finds the task of a process.
pub type FindTask = dyn Fn(u32) -> Option<TaskId> + Send;

/// So many events may wait for their other records.
const WAITING: usize = 4_096;
/// So much of one argument is kept, in bytes.
const ARGUMENT: usize = 1_024;
/// So much of all arguments together.
const ARGUMENTS: usize = 4_096;
/// `connect` on a socket that does not wait.
const IN_PROGRESS: i64 = 115;

/// What starts a program in a sandbox. No task can put something else there.
const LAUNCHER: &str = "/run/okham/cap";

/// The records that count, with their numbers from `linux/audit.h`.
const KINDS: [(u16, &str); 6] = [
    (1300, "SYSCALL"),
    (1306, "SOCKADDR"),
    (1307, "CWD"),
    (1309, "EXECVE"),
    (1320, "EOE"),
    (1400, "AVC"),
];

/// The system calls of the rule `okham-privileged`, on x86-64 and on ARM.
const PRIVILEGED: [(&str, u64, u64); 15] = [
    ("mount", 165, 40),
    ("umount2", 166, 39),
    ("pivot_root", 155, 41),
    ("setns", 308, 268),
    ("unshare", 272, 97),
    ("ptrace", 101, 117),
    ("bpf", 321, 280),
    ("init_module", 175, 105),
    ("finit_module", 313, 273),
    ("delete_module", 176, 106),
    ("kexec_load", 246, 104),
    ("reboot", 169, 142),
    ("swapon", 167, 224),
    ("swapoff", 168, 225),
    ("perf_event_open", 298, 241),
];

/// The records of one event so far.
#[derive(Default)]
struct Parts {
    wall_ns: u64,
    syscall: Option<BTreeMap<String, String>>,
    refused: Option<BTreeMap<String, String>>,
    args: BTreeMap<usize, Argument>,
    argc: usize,
    cwd: Option<String>,
    address: Option<(String, u16)>,
    /// A socket that is no address in a network.
    local: bool,
}

#[derive(Default)]
struct Argument {
    text: Vec<u8>,
    /// How long it was.
    bytes: usize,
}

/// Puts the records of the kernel together.
pub struct Kernel {
    find: Box<FindTask>,
    waiting: BTreeMap<u64, Parts>,
    /// Numbers after `next` that were there.
    seen: BTreeSet<u64>,
    /// The first number that was not there yet.
    next: Option<u64>,
    /// The highest number at the last [`Kernel::tick`].
    last_tick: u64,
    newest: u64,
    lost: u64,
}

impl std::fmt::Debug for Kernel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kernel")
            .field("waiting", &self.waiting.len())
            .finish_non_exhaustive()
    }
}

impl Kernel {
    /// Start with nothing. `find` is asked if the kernel names no AppArmor profile of a task.
    pub fn new(find: Box<FindTask>) -> Self {
        Self {
            find,
            waiting: BTreeMap::new(),
            seen: BTreeSet::new(),
            next: None,
            last_tick: 0,
            newest: 0,
            lost: 0,
        }
    }

    /// How many events wait for more records.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Read a line of the log of auditd, or what a plugin of auditd gets.
    pub fn line(&mut self, line: &str) -> Vec<AuditEvent> {
        let split = |line: &str| {
            let (kind, rest) = line.strip_prefix("type=")?.split_once(" msg=")?;
            // auditd gives its own reports a number that is not from the kernel.
            (!kind.starts_with("DAEMON")).then(|| (kind.to_string(), rest.to_string()))
        };
        match split(line) {
            Some((kind, rest)) => self.record(&kind, &rest),
            None => Vec::new(),
        }
    }

    /// Read a message of the kernel, `kind` is its number.
    pub fn message(&mut self, kind: u16, text: &str) -> Vec<AuditEvent> {
        let name = KINDS.iter().find(|(number, _)| *number == kind);
        self.record(name.map_or("", |(_, name)| name), text)
    }

    /// `text` is `audit(SECONDS.MILLISECONDS:NUMBER): …`.
    fn record(&mut self, kind: &str, text: &str) -> Vec<AuditEvent> {
        let Some((wall_ns, serial, body)) = stamp(text) else {
            return Vec::new();
        };
        self.count(serial);
        if !KINDS.iter().any(|(_, name)| *name == kind) {
            return Vec::new();
        }
        if kind == "EOE" {
            let parts = self.waiting.remove(&serial);
            return parts
                .and_then(|parts| self.event(parts))
                .into_iter()
                .collect();
        }
        // auditd puts its own explanations behind this sign.
        let body = body.split('\u{1d}').next().unwrap_or_default();
        let mut early = Vec::new();
        if self.waiting.len() >= WAITING && !self.waiting.contains_key(&serial) {
            if let Some((_, parts)) = self.waiting.pop_first() {
                early.extend(self.event(parts));
            }
        }
        let parts = self.waiting.entry(serial).or_default();
        parts.wall_ns = wall_ns;
        parts.add(kind, body);
        early
    }

    fn count(&mut self, serial: u64) {
        self.newest = self.newest.max(serial);
        let next = self.next.get_or_insert(serial);
        if serial >= *next {
            self.seen.insert(serial);
        }
        while self.seen.first() == Some(next) {
            self.seen.pop_first();
            *next += 1;
        }
    }

    /// To be called every few seconds: what still waits since the last time gets no more
    /// records, and a number that is still missing does not come any more.
    pub fn tick(&mut self) -> Vec<AuditEvent> {
        let events = self.settle(self.last_tick);
        self.last_tick = self.newest;
        events
    }

    /// Nothing comes any more.
    pub fn finish(&mut self) -> Vec<AuditEvent> {
        self.settle(self.newest)
    }

    fn settle(&mut self, end: u64) -> Vec<AuditEvent> {
        let later = self.waiting.split_off(&(end + 1));
        let over = std::mem::replace(&mut self.waiting, later);
        let mut events: Vec<_> = over
            .into_values()
            .filter_map(|parts| self.event(parts))
            .collect();
        let Some(next) = &mut self.next else {
            return events;
        };
        let mut missing = 0;
        while let Some(serial) = self.seen.first().copied().filter(|serial| *serial <= end) {
            missing += serial - *next;
            *next = serial + 1;
            self.seen.pop_first();
        }
        if missing > 0 {
            events.push(gap("missing", Some(missing)));
        }
        events
    }

    /// Read a line of `/dev/kmsg`. The kernel says there how much it threw away, because more
    /// came than was read. It does not say it every time, so it can be more.
    pub fn kmsg(&mut self, line: &str) -> Option<AuditEvent> {
        let (head, text) = line.split_once(';')?;
        // Programs can write there too, but not in the name of the kernel.
        let from: u32 = head.split(',').next()?.parse().ok()?;
        let rest = text.strip_prefix("audit: audit_lost=")?;
        let lost = rest.split(' ').next()?.parse().ok()?;
        let new = u64::checked_sub(lost, self.lost)?;
        if from >= 8 || new == 0 {
            return None;
        }
        self.lost = lost;
        Some(gap("at_least", Some(new)))
    }

    /// The bridge was too slow, and the kernel does not say how much is missing.
    pub fn overrun(&self) -> AuditEvent {
        gap("missing", None)
    }

    /// `None` if it is about no agent task, or says nothing.
    fn event(&self, parts: Parts) -> Option<AuditEvent> {
        let (kind, task, detail) = match (&parts.refused, &parts.syscall) {
            (Some(refused), _) => {
                let text = |name: &str| refused.get(name).map(String::as_str).map(Json::from);
                let detail = [
                    ("comm", text("comm")),
                    ("mask", text("denied_mask")),
                    ("name", text("name")),
                    ("operation", text("operation")),
                    ("pid", number(refused, "pid").map(integer)),
                ];
                (
                    "kernel.refused",
                    task_of(refused.get("profile")?)?,
                    some(detail),
                )
            }
            (None, Some(call)) => {
                let kind = match call.get("key")?.as_str() {
                    "okham-exec" => "kernel.exec",
                    "okham-connect" => "kernel.connect",
                    "okham-privileged" => "kernel.privileged",
                    _ => return None,
                };
                // The start of a sandbox is in the log already, from who starts it.
                let is_launcher = call.get("exe").is_some_and(|exe| exe == LAUNCHER);
                if (kind == "kernel.connect" && parts.local) || is_launcher {
                    return None;
                }
                let pid = number(call, "pid")?;
                let named = call.get("subj").and_then(|subj| task_of(subj));
                let task = named.or_else(|| (self.find)(u32::try_from(pid).ok()?))?;
                (kind, task, parts.detail(kind, call))
            }
            (None, None) => return None,
        };
        let mut event = AuditEvent::new(&task, kind, detail);
        event.ts = Timestamp::from_parts(parts.wall_ns, event.ts.mono_ns());
        Some(event)
    }
}

impl Parts {
    fn add(&mut self, kind: &str, body: &str) {
        let fields = fields(body);
        match kind {
            "SYSCALL" => self.syscall = Some(texts(fields)),
            "AVC" => {
                let fields = texts(fields);
                if fields.get("apparmor").is_some_and(|what| what == "DENIED") {
                    self.refused = Some(fields);
                }
            }
            "CWD" => self.cwd = texts(fields).remove("cwd"),
            "SOCKADDR" => {
                let saddr = fields.iter().find(|(name, _)| *name == "saddr");
                let bytes = saddr
                    .and_then(|(_, value)| unhex(value))
                    .unwrap_or_default();
                self.address = address(&bytes);
                self.local = bytes.starts_with(&[1, 0]) || bytes.starts_with(&[16, 0]);
            }
            "EXECVE" => {
                for (name, value) in fields {
                    if name == "argc" {
                        self.argc = value.parse().unwrap_or_default();
                    } else if let Some(index) = argument(name) {
                        self.argument(index, value);
                    }
                }
            }
            _ => {}
        }
    }

    fn argument(&mut self, index: usize, value: &str) {
        let kept: usize = self.args.values().map(|arg| arg.text.len()).sum();
        if kept >= ARGUMENTS || (self.args.len() >= 64 && !self.args.contains_key(&index)) {
            return;
        }
        let bytes = bytes(value);
        let arg = self.args.entry(index).or_default();
        arg.bytes += bytes.len();
        let room = ARGUMENT.saturating_sub(arg.text.len()).min(bytes.len());
        arg.text.extend_from_slice(&bytes[..room]);
    }

    fn detail(&self, kind: &str, call: &BTreeMap<String, String>) -> Json {
        let is_exec = kind == "kernel.exec";
        let error = call.get("exit").and_then(|exit| exit.parse::<i64>().ok());
        let error = error
            .filter(|exit| *exit < 0 && -exit != IN_PROGRESS)
            .map(|exit| Json::Integer(i128::from(-exit)));
        let argv = self.args.values().map(|arg| {
            let text = String::from_utf8_lossy(&arg.text);
            match arg.bytes > arg.text.len() {
                true => Json::from(format!("{text}… ({} bytes)", arg.bytes)),
                false => Json::from(text.into_owned()),
            }
        });
        let argv = (is_exec && !self.args.is_empty()).then(|| Json::Array(argv.collect()));
        let more = is_exec && self.argc > self.args.len();
        let address = self.address.as_ref();
        some([
            (
                "address",
                address.map(|(address, _)| address.as_str().into()),
            ),
            ("argc", more.then_some(Json::Integer(self.argc as i128))),
            ("argv", argv),
            (
                "cwd",
                self.cwd.as_deref().filter(|_| is_exec).map(Json::from),
            ),
            ("error", error),
            ("exe", call.get("exe").map(|exe| exe.as_str().into())),
            ("pid", number(call, "pid").map(integer)),
            ("port", address.map(|(_, port)| integer((*port).into()))),
            ("ppid", number(call, "ppid").map(integer)),
            (
                "syscall",
                (kind == "kernel.privileged").then(|| call_name(call).into()),
            ),
            ("uid", number(call, "uid").map(integer)),
        ])
    }
}

/// The task of a process, from its slice. Only as long as it runs.
pub fn task_of_process(pid: u32) -> Option<TaskId> {
    let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    if !groups.contains(OKHAM_SLICE) {
        return None;
    }
    let credentials = PeerCredentials {
        pid,
        uid: 0,
        gid: 0,
    };
    identify(&credentials, &groups).ok()?.task_id().cloned()
}

/// Write events, not too many of one task.
///
/// # Errors
///
/// Fails if one of them could not be written.
pub fn write(trail: &AuditTrail, events: Vec<AuditEvent>) -> Result<(), SeamError> {
    events.iter().try_for_each(|event| {
        let task = event.task_id.as_ref().map(|task| format!("task:{task}"));
        trail.record(task.as_deref().unwrap_or("kernel"), event)
    })
}

fn gap(how: &str, many: Option<u64>) -> AuditEvent {
    let detail = some([(how, many.map(integer)), ("from", Some("kernel".into()))]);
    AuditEvent::on_host("audit.gap_detected", detail)
}

fn some<const N: usize>(fields: [(&str, Option<Json>); N]) -> Json {
    let there = fields.into_iter();
    let there = there.filter_map(|(name, value)| Some((name.to_string(), value?)));
    Json::Object(there.collect())
}

fn integer(number: u64) -> Json {
    Json::Integer(number.into())
}

/// The profile of a task is `okham-t<ULID>`.
fn task_of(profile: &str) -> Option<TaskId> {
    let body = profile.strip_prefix("okham-t")?;
    let task = TaskId::parse(&format!("t-{body}")).ok()?;
    (task.is_ulid() && task.body() == body).then_some(task)
}

/// `audit(SECONDS.MILLISECONDS:NUMBER): …` as nanoseconds, the number and the rest.
fn stamp(text: &str) -> Option<(u64, u64, &str)> {
    let (stamp, body) = text.strip_prefix("audit(")?.split_once("):")?;
    let (time, serial) = stamp.split_once(':')?;
    let (seconds, millis) = time.split_once('.')?;
    let (seconds, millis): (u64, u64) = (seconds.parse().ok()?, millis.parse().ok()?);
    let nanos = seconds.checked_mul(1_000)?.checked_add(millis)?;
    Some((nanos.checked_mul(1_000_000)?, serial.parse().ok()?, body))
}

/// The fields of a record. Quotes stay around a value: without them it is in hexadecimal.
fn fields(body: &str) -> Vec<(&str, &str)> {
    let mut all = Vec::new();
    let mut rest = body.trim_start();
    while let Some((name, value)) = rest.split_once('=') {
        let end = match value.strip_prefix('"') {
            // The kernel writes a text with a quote in it in hexadecimal.
            Some(text) => text.find('"').map_or(value.len(), |end| end + 2),
            None => value.find(' ').unwrap_or(value.len()),
        };
        let (value, after) = value.split_at(end);
        // Behind a word that is no field comes the next one.
        all.push((name.rsplit(' ').next().unwrap_or(name), value));
        rest = after.trim_start();
    }
    all
}

/// Every field once, with its text.
fn texts(fields: Vec<(&str, &str)>) -> BTreeMap<String, String> {
    let named = |name: &str| ["exe", "comm", "cwd", "name", "key", "profile"].contains(&name);
    let mut all = BTreeMap::new();
    for (name, value) in fields {
        let text = match value.starts_with('"') || named(name) {
            true => String::from_utf8_lossy(&bytes(value)).into_owned(),
            false => value.to_string(),
        };
        // The first one is from the kernel in any case.
        all.entry(name.to_string()).or_insert(text);
    }
    all
}

/// A text in quotes, or in hexadecimal.
fn bytes(value: &str) -> Vec<u8> {
    match value.strip_prefix('"') {
        Some(text) => text.strip_suffix('"').unwrap_or(text).into(),
        None => unhex(value).unwrap_or_else(|| value.into()),
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |sign: u8| (sign as char).to_digit(16);
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|pair| match pair {
            [a, b] => u8::try_from(digit(*a)? * 16 + digit(*b)?).ok(),
            _ => None,
        })
        .collect()
}

/// `a0` and `a0[3]` are for argument 0. `a0_len` is none.
fn argument(name: &str) -> Option<usize> {
    let name = name.strip_prefix('a')?;
    name.split('[').next()?.parse().ok()
}

/// The address and the port in a `struct sockaddr`.
fn address(bytes: &[u8]) -> Option<(String, u16)> {
    let port = u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?]);
    let address = match bytes.get(..2)? {
        [2, 0] => Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(4..8)?).ok()?).to_string(),
        [10, 0] => Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(8..24)?).ok()?).to_string(),
        _ => return None,
    };
    Some((address, port))
}

fn number(fields: &BTreeMap<String, String>, name: &str) -> Option<u64> {
    fields.get(name)?.parse().ok()
}

fn call_name(call: &BTreeMap<String, String>) -> String {
    let number = number(call, "syscall").unwrap_or_default();
    let known =
        PRIVILEGED
            .iter()
            .find(|(_, x86, arm)| match call.get("arch").map(String::as_str) {
                Some("c000003e") => *x86 == number,
                Some("c00000b7") => *arm == number,
                _ => false,
            });
    known.map_or_else(
        || format!("number {number}"),
        |(name, ..)| (*name).to_string(),
    )
}
