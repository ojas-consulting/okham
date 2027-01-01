//! The first program in the sandbox. It checks the sandbox and starts the command.
//!
//! systemd skips some protections where a kernel or a container does not support them,
//! and only writes that to its log. So what counts is what can be seen from here. If
//! anything is missing the command is not started.
//!
//! This program stays while the command runs. If `cap` outside ends, for example with
//! Ctrl-C, the connection to it breaks, this program ends, and systemd stops the task.

use crate::egress::forward;
use crate::manifest::Manifest;
use crate::sandbox::{control_group, CONTROL, CTXMGR, ENDED, JOURNAL, OBJSTORE, WORK};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_databus::error::ErrorEnvelope;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::Command;

/// The namespaces that the task must not share with the host.
const NAMESPACES: [&str; 4] = ["ipc", "mnt", "net", "uts"];
/// All that may be in the root directory, apart from what the manifest names. systemd
/// adds an empty `root`.
const ROOT: [&str; 16] = [
    "bin", "dev", "etc", "lib", "lib32", "lib64", "libx32", "proc", "root", "run", "sbin", "sys",
    "tmp", "usr", "work", "var",
];

/// Where the task finds programs, after the shims if there are any.
const PROGRAMS: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";

fn namespace(name: &str) -> String {
    let link = std::fs::read_link(format!("/proc/self/ns/{name}"));
    link.map_or(String::new(), |link| link.to_string_lossy().into_owned())
}

/// What the check needs to know from outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// The namespaces of the host, in the order `ipc`, `mnt`, `net`, `uts`.
    pub host_namespaces: Vec<String>,
    /// The control group of the task.
    pub control_group: String,
    /// The names in the root directory because of the manifest.
    pub visible: Vec<String>,
    /// Places that no program may be started from.
    pub no_programs: Vec<String>,
    /// Whether the limits have to be there.
    pub limits: bool,
    /// The AppArmor profile that has to be on.
    pub apparmor: Option<String>,
}

impl Expected {
    /// For a task with this manifest, as seen by a process of the host.
    pub fn of(manifest: &Manifest, limits: bool, apparmor: bool) -> Self {
        let paths = || manifest.mounts.iter().map(|mount| mount.path.clone());
        let first = |path: String| path.split('/').nth(1).map(str::to_string);
        let own = [WORK, "/dev/shm", "/run"].map(str::to_string);
        Self {
            host_namespaces: NAMESPACES.iter().map(|name| namespace(name)).collect(),
            control_group: control_group(&manifest.task_id),
            visible: paths().filter_map(first).collect(),
            no_programs: match manifest.programs {
                Some(_) => paths().chain(own).collect(),
                None => Vec::new(),
            },
            limits,
            apparmor: apparmor.then(|| crate::apparmor::name(&manifest.task_id)),
        }
    }

    pub(crate) fn to_json(&self) -> Json {
        json_object([
            ("host_namespaces", self.host_namespaces.clone().into()),
            ("control_group", self.control_group.as_str().into()),
            ("visible", self.visible.clone().into()),
            ("no_programs", self.no_programs.clone().into()),
            ("limits", self.limits.into()),
            ("apparmor", self.apparmor.clone().into()),
        ])
    }

    fn from_json(json: &Json) -> Option<Self> {
        Some(Self {
            host_namespaces: texts(json.get("host_namespaces")?)?,
            control_group: json.get("control_group")?.as_str()?.to_string(),
            visible: texts(json.get("visible")?)?,
            no_programs: texts(json.get("no_programs")?)?,
            limits: json.get("limits") != Some(&Json::Bool(false)),
            apparmor: match json.get("apparmor")? {
                Json::Null => None,
                name => Some(name.as_str()?.to_string()),
            },
        })
    }
}

fn texts(json: &Json) -> Option<Vec<String>> {
    let Json::Array(items) = json else {
        return None;
    };
    let text = |item: &Json| item.as_str().map(str::to_string);
    items.iter().map(text).collect()
}

/// A line of `/proc/self/mountinfo`.
struct Mounted<'a> {
    place: &'a str,
    options: &'a str,
    rest: &'a str,
}

impl<'a> Mounted<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let mut fields = line.splitn(7, ' ').skip(4);
        Some(Self {
            place: fields.next()?,
            options: fields.next()?,
            rest: fields.next()?,
        })
    }

    fn has(&self, option: &str) -> bool {
        self.options.split(',').any(|one| one == option)
    }
}

/// Everything about this process that is not as it should be in a sandbox.
pub fn problems(expected: &Expected) -> Vec<String> {
    let mut problems = Vec::new();
    let mut check = |good: bool, what: &str| {
        if !good {
            problems.push(what.to_string());
        }
    };
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();

    let status = read("/proc/self/status");
    let field = |name: &str| {
        let mut lines = status.lines().filter_map(|line| line.split_once(':'));
        let value = lines.find_map(|(key, value)| (key == name).then_some(value));
        value.unwrap_or("").trim().to_string()
    };
    let ids = field("Uid") + " " + &field("Gid");
    let mut ids = ids.split_whitespace();
    check(
        ids.clone().count() == 8 && ids.all(|id| id != "0"),
        "it runs as root",
    );
    let none = |name: &str| u64::from_str_radix(&field(name), 16) == Ok(0);
    let sets = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
    check(sets.iter().all(|set| none(set)), "it has capabilities");
    check(field("NoNewPrivs") == "1", "it can gain privileges");
    check(field("Seccomp") == "2", "system calls are not filtered");

    if let Some(profile) = &expected.apparmor {
        let own = read("/proc/self/attr/apparmor/current");
        let good = own.trim() == format!("{profile} (enforce)");
        check(good, "its AppArmor profile is not on");
    }

    let groups = read("/proc/self/cgroup");
    let group = groups.lines().find_map(|line| line.strip_prefix("0::"));
    check(
        group == Some(expected.control_group.as_str()),
        "it is not in the control group of the task",
    );
    if expected.limits {
        for file in ["memory.max", "memory.swap.max", "pids.max", "cpu.max"] {
            let value = read(&format!("/sys/fs/cgroup{}/{file}", expected.control_group));
            let limited = !value.is_empty() && !value.starts_with("max");
            check(limited, &format!("there is no limit in {file}"));
        }
    }

    for (index, name) in NAMESPACES.iter().enumerate() {
        let (here, host) = (namespace(name), expected.host_namespaces.get(index));
        let separate =
            !here.is_empty() && host.is_some_and(|host| !host.is_empty() && *host != here);
        check(separate, &format!("it shares the {name} namespace"));
    }
    let devices = read("/proc/self/net/dev");
    let mut devices = devices
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next());
    check(devices.all(|name| name.trim() == "lo"), "it has a network");

    let known = |name: &str| ROOT.contains(&name) || expected.visible.iter().any(|v| v == name);
    let strange = match std::fs::read_dir("/") {
        Ok(entries) => entries
            .map(|entry| {
                entry.map_or(String::new(), |entry| {
                    entry.file_name().to_string_lossy().into_owned()
                })
            })
            .filter(|name| !known(name))
            .collect(),
        Err(error) => vec![error.to_string()],
    };
    check(
        strange.is_empty(),
        &format!("it sees more than it should in /: {}", strange.join(" ")),
    );
    let mounts = read("/proc/self/mountinfo");
    let mounts: Vec<Mounted> = mounts.lines().filter_map(Mounted::parse).collect();
    // The deepest one that a path is in, and of those in the same place the last.
    let of = |path: &str| {
        let around = mounts
            .iter()
            .filter(|m| Path::new(path).starts_with(m.place));
        around.max_by_key(|mount| mount.place.len())
    };
    for place in ["/", "/usr", "/etc", "/tmp", "/var/tmp"] {
        let read_only = of(place).is_some_and(|mount| mount.has("ro"));
        check(read_only, &format!("it can write to {place}"));
    }
    let sockets = ["dev-log", "socket", "stdout"].map(|name| Path::new(JOURNAL).join(name));
    check(
        !sockets.iter().any(|socket| socket.exists()),
        "it can write to the log of the system",
    );
    let limited =
        |mount: &Mounted<'_>| mount.rest.contains("- tmpfs ") && mount.rest.contains("size=");
    check(
        [WORK, "/dev/shm"]
            .iter()
            .all(|place| of(place).is_some_and(limited)),
        "temporary files have no limit",
    );
    for place in &expected.no_programs {
        let closed = of(place).is_some_and(|mount| mount.has("noexec"));
        check(closed, &format!("it can start any program from {place}"));
    }
    problems
}

/// What `cap --ended` does, which systemd runs when all processes of the task are gone.
pub(crate) fn ended() -> i32 {
    let result = std::env::var("SERVICE_RESULT").unwrap_or_default();
    let sent = UnixDatagram::unbound().and_then(|socket| {
        socket.set_nonblocking(true)?;
        socket.send_to(result.as_bytes(), ENDED)
    });
    i32::from(sent.is_err())
}

/// What `cap --inside` does. `expected` is the JSON of [`Expected`]. Gives back the exit
/// code for the command.
pub(crate) fn main(expected: &str) -> i32 {
    let Ok(control) = UnixStream::connect(CONTROL) else {
        return 126; // `cap` notices that nobody came.
    };
    run(expected, &control).unwrap_or_else(|problem| {
        let _ = writeln!(&control, "FAILED {}", problem.replace('\n', " "));
        126
    })
}

fn run(expected: &str, control: &UnixStream) -> Result<i32, String> {
    let expected = parse_json(expected).ok();
    let expected = expected.as_ref().and_then(Expected::from_json);
    let problems = problems(&expected.ok_or("its settings are incomplete")?);
    if !problems.is_empty() {
        return Err(problems.join(", "));
    }
    let text = |error: std::io::Error| error.to_string();
    let mut answer = control;
    writeln!(answer, "READY").map_err(text)?;
    let mut orders = BufReader::new(control.try_clone().map_err(text)?);
    let mut line = String::new();
    orders.read_line(&mut line).map_err(text)?;
    let order = parse_json(&line).map_err(|error| error.to_string())?;
    let argv = order.get("argv").and_then(texts).unwrap_or_default();
    let (program, args) = argv.split_first().ok_or("there is no command")?;
    let variable = |key: &str| order.get(key).and_then(Json::as_str).unwrap_or("");

    std::thread::spawn(move || {
        // Nothing more comes. This ends when `cap` does.
        let _ = orders.read(&mut [0]);
        std::process::exit(126);
    });

    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", okham_compat::overlay(Path::new("/"), 0, PROGRAMS))
        .env("HOME", WORK)
        .env("TMPDIR", WORK)
        .env("LANG", "C.UTF-8")
        .env("OKHAM_MODE", "agent")
        // The usual places are links that are not in here.
        .env("OKHAM_OBJSTORE_SOCKET", format!("{OBJSTORE}/objstore.sock"))
        .env("OKHAM_CTXMGR_SOCKET", format!("{CTXMGR}/ctxmgr.sock"))
        .env("OKHAM_TASK_ID", variable("task_id"));
    // Its own token. Nobody else could do anything with it.
    if let Some(token) = order.get("cap_token").and_then(Json::as_str) {
        command.env(okham_core::auth::TOKEN_VARIABLE, token);
    }
    if order.get("proxy") == Some(&Json::Bool(true)) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(text)?;
        let port = listener.local_addr().map_err(text)?.port();
        std::thread::spawn(move || forward(&listener));
        let proxy = format!("http://127.0.0.1:{port}");
        for name in ["https_proxy", "HTTPS_PROXY", "ALL_PROXY"] {
            command.env(name, &proxy);
        }
    }
    command.process_group(0);
    match command.status() {
        Ok(status) => Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))),
        Err(error) => {
            let envelope = ErrorEnvelope::cannot_start(program, &error);
            eprintln!("{}", to_json_string(&envelope.to_json()));
            Ok(envelope.exit_code.unwrap_or(126))
        }
    }
}
