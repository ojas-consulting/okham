//! `caps.manifest.v1`: what one task may do (`DESIGN.md` §3.6.3).
//!
//! What is not understood or cannot be enforced yet is refused. A limit that is
//! accepted and then ignored would be worse than none.

use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, Json};
use okham_databus::error::{Category, ErrorEnvelope};
use std::path::{Component, Path};

/// The value of `schema`.
pub const SCHEMA: &str = "caps.manifest.v1";
/// The only profile for system calls that there is.
pub const SYSCALL_PROFILE: &str = "okham-default-v1";

/// A file or directory of the system that the task gets to see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// An absolute path. It has the same place in the sandbox.
    pub path: String,
    /// Whether the task may change it. The permissions of the file still count.
    pub writable: bool,
}

/// A host that the task may connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// A name or an address, in lower case and without brackets.
    pub host: String,
    /// The TCP port.
    pub port: u16,
}

/// The limits. All of them always apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budgets {
    /// Seconds until the task is stopped.
    pub wall_time_s: u64,
    /// Seconds of processor time. The task is slowed down so that it cannot get more
    /// within `wall_time_s`.
    pub cpu_s: u64,
    /// Memory, with everything in `/tmp`.
    pub mem_mb: u64,
    /// Processes and threads.
    pub pids: u64,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            wall_time_s: 600,
            cpu_s: 120,
            mem_mb: 1024,
            pids: 256,
        }
    }
}

/// A manifest that was checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    /// The task. A new one if the manifest names none.
    pub task_id: TaskId,
    /// What it sees of the file system, apart from `/usr`.
    pub mounts: Vec<Mount>,
    /// Whom it may connect to. Nobody by default.
    pub egress: Vec<Endpoint>,
    /// The programs it may start. `None` for all in `/usr`.
    pub programs: Option<Vec<String>>,
    /// Whether it may ask `objstored`.
    pub objstore: bool,
    /// Whether it may keep notes with `ctxmgrd`.
    pub ctxmgr: bool,
    /// Its limits.
    pub budgets: Budgets,
}

fn invalid(message: &str) -> ErrorEnvelope {
    let hint = "The format is caps.manifest.v1, see DESIGN.md 3.6.3.";
    ErrorEnvelope::new("CAP_MANIFEST_INVALID", Category::Validation, message, hint).exit(2)
}

/// Correct, but nothing would enforce it.
fn unsupported(what: &str) -> ErrorEnvelope {
    let message = format!("{what} cannot be enforced yet.");
    let hint = "Leave it out. The task then runs without it.";
    ErrorEnvelope::new(
        "CAP_MANIFEST_UNSUPPORTED",
        Category::Validation,
        &message,
        hint,
    )
    .exit(2)
}

/// One JSON object, whose fields all have to be known.
struct Fields<'a> {
    name: &'a str,
    json: Option<&'a Json>,
}

impl<'a> Fields<'a> {
    fn of(name: &'a str, json: Option<&'a Json>, known: &[&str]) -> Result<Self, ErrorEnvelope> {
        match json {
            None | Some(Json::Null) => Ok(Self { name, json: None }),
            Some(Json::Object(fields)) => {
                let mut seen = Vec::new();
                for (key, _) in fields {
                    if !known.contains(&key.as_str()) {
                        return Err(invalid(&format!("There is no field {key:?} in {name}.")));
                    }
                    if seen.contains(&key) {
                        return Err(invalid(&format!("{key:?} is in {name} twice.")));
                    }
                    seen.push(key);
                }
                Ok(Self { name, json })
            }
            Some(_) => Err(invalid(&format!("{name} has to be an object."))),
        }
    }

    fn get(&self, key: &str) -> Option<&'a Json> {
        self.json?.get(key).filter(|value| !value.is_null())
    }

    fn text(&self, key: &str) -> Result<Option<&'a str>, ErrorEnvelope> {
        let text = |value: &'a Json| {
            let wrong = || invalid(&format!("{key:?} in {} has to be a text.", self.name));
            value.as_str().ok_or_else(wrong)
        };
        self.get(key).map(text).transpose()
    }

    fn list(&self, key: &str) -> Result<Option<&'a [Json]>, ErrorEnvelope> {
        match self.get(key) {
            None => Ok(None),
            Some(Json::Array(items)) => Ok(Some(items)),
            Some(_) => Err(invalid(&format!(
                "{key:?} in {} has to be a list.",
                self.name
            ))),
        }
    }

    fn texts(&self, key: &str) -> Result<Option<Vec<&'a str>>, ErrorEnvelope> {
        let wrong = || invalid(&format!("{key:?} in {} has to hold texts.", self.name));
        let Some(items) = self.list(key)? else {
            return Ok(None);
        };
        let texts = items.iter().map(|item| item.as_str().ok_or_else(wrong));
        texts.collect::<Result<_, _>>().map(Some)
    }

    /// From 1. A limit of zero means "no limit" to some of what enforces it.
    fn number(&self, key: &str, default: u64, most: u64) -> Result<u64, ErrorEnvelope> {
        let Some(value) = self.get(key) else {
            return Ok(default);
        };
        let number = value.as_i64().and_then(|number| u64::try_from(number).ok());
        let number = number.filter(|number| (1..=most).contains(number));
        number.ok_or_else(|| invalid(&format!("{key:?} has to be a number from 1 to {most}.")))
    }
}

impl Manifest {
    /// Check a manifest. `now` is in seconds since 1970.
    ///
    /// # Errors
    ///
    /// Fails for everything that is unknown, expired, unsafe or not enforced.
    pub fn parse(text: &str, now: u64) -> Result<Self, ErrorEnvelope> {
        let json = parse_json(text).map_err(|error| invalid(&error.to_string()))?;
        let top = Fields::of(
            "the manifest",
            Some(&json),
            &[
                "schema",
                "task_id",
                "parent_task_id",
                "capabilities",
                "budgets",
                "allow_ambient_root",
                "expires_at",
            ],
        )?;
        if top.text("schema")? != Some(SCHEMA) {
            return Err(invalid(&format!("\"schema\" has to be {SCHEMA:?}.")));
        }
        match top.get("allow_ambient_root") {
            None | Some(Json::Bool(false)) => {}
            _ => {
                return Err(ErrorEnvelope::new(
                    "CAP_AMBIENT_ROOT_DENIED",
                    Category::Security,
                    "No task may run as root.",
                    "Give it the files and hosts that it needs in `capabilities`.",
                )
                .exit(126))
            }
        }
        let id = |key: &str| {
            let wrong = |_| invalid(&format!("{key:?} is not a task id such as t-01ARZ3..."));
            let id = top.text(key)?.map(TaskId::parse_canonical);
            let id = id.transpose().map_err(wrong)?;
            // Only this kind has a place in the control groups.
            match id {
                Some(id) if !id.is_ulid() => Err(invalid(&format!("{key:?} has to be a ULID."))),
                id => Ok(id),
            }
        };
        id("parent_task_id")?;
        let expires = top.text("expires_at")?;
        let expires = expires.ok_or_else(|| invalid("\"expires_at\" is missing."))?;
        let expires = seconds(expires)
            .ok_or_else(|| invalid("\"expires_at\" has to look like 2026-12-31T12:00:00Z."))?;
        let left = expires.checked_sub(now).filter(|left| *left > 0);
        let left = left.ok_or_else(|| invalid("The manifest has expired."))?;
        let budgets = budgets(&top, left)?;

        let may = Fields::of(
            "capabilities",
            top.get("capabilities"),
            &[
                "fs",
                "net",
                "devices",
                "allow_exec_bins",
                "syscall_profile",
                "ipc_scopes",
            ],
        )?;
        if may.list("devices")?.is_some_and(|list| !list.is_empty()) {
            return Err(unsupported("Access to devices"));
        }
        if let Some(profile) = may.text("syscall_profile")? {
            if profile != SYSCALL_PROFILE {
                let message = format!("There is no syscall profile {profile:?}.");
                return Err(crate::init_failed(&message));
            }
        }
        let (mut objstore, mut ctxmgr) = (false, false);
        for scope in may.texts("ipc_scopes")?.unwrap_or_default() {
            match scope {
                "objstore:ro" => objstore = true,
                "ctxmgr:notes" => ctxmgr = true,
                "databus:rw" => {} // A program in /usr, no daemon.
                _ => return Err(unsupported(&format!("The scope {scope:?}"))),
            }
        }
        let programs = may.texts("allow_exec_bins")?;
        let programs = programs.map(|programs| programs.into_iter().map(program).collect());
        Ok(Self {
            task_id: id("task_id")?.unwrap_or_else(TaskId::generate),
            mounts: mounts(&may)?,
            egress: egress(&may)?,
            programs: programs.transpose()?,
            objstore,
            ctxmgr,
            budgets,
        })
    }
}

impl Manifest {
    /// Check a manifest for a task that has its id already. The manifest may leave it out,
    /// but not name another one.
    ///
    /// # Errors
    ///
    /// The same as for [`Manifest::parse`].
    pub fn parse_for(task: &TaskId, text: &str, now: u64) -> Result<Self, ErrorEnvelope> {
        let mut manifest = Self::parse(text, now)?;
        let json = parse_json(text).map_err(|error| invalid(&error.to_string()))?;
        let named = json.get("task_id").is_some_and(|id| !id.is_null());
        if named && manifest.task_id != *task {
            return Err(invalid("\"task_id\" is that of another task."));
        }
        manifest.task_id = task.clone();
        Ok(manifest)
    }

    /// What the task may do, in the format of `capabilities` in the manifest. This is
    /// what its token says.
    pub fn capabilities(&self) -> Json {
        let mount = |mount: &Mount| {
            let mode = if mount.writable { "rw" } else { "ro" };
            json_object([("path", mount.path.as_str().into()), ("mode", mode.into())])
        };
        let hosts: Vec<_> = self.egress.iter().map(Endpoint::to_string).collect();
        let scopes = [
            (self.objstore, "objstore:ro"),
            (self.ctxmgr, "ctxmgr:notes"),
        ];
        let scopes = scopes.into_iter().filter(|(may, _)| *may);
        let scopes: Vec<_> = scopes.map(|(_, scope)| scope).collect();
        json_object([
            ("fs", Json::Array(self.mounts.iter().map(mount).collect())),
            ("net", json_object([("egress_allow", hosts.into())])),
            ("allow_exec_bins", self.programs.clone().into()),
            ("ipc_scopes", scopes.into()),
        ])
    }
}

fn budgets(top: &Fields<'_>, left: u64) -> Result<Budgets, ErrorEnvelope> {
    let limits = Fields::of(
        "budgets",
        top.get("budgets"),
        &[
            "wall_time_s",
            "cpu_s",
            "mem_mb",
            "pids",
            "disk_mb",
            "tokens",
            "cost_usd",
        ],
    )?;
    for key in ["disk_mb", "tokens", "cost_usd"] {
        if limits.get(key).is_some() {
            return Err(unsupported(&format!("The limit {key:?}")));
        }
    }
    let default = Budgets::default();
    const MONTH: u64 = 31 * 24 * 3600;
    Ok(Budgets {
        wall_time_s: limits
            .number("wall_time_s", default.wall_time_s, MONTH)?
            .min(left),
        cpu_s: limits.number("cpu_s", default.cpu_s, 1024 * MONTH)?,
        mem_mb: limits.number("mem_mb", default.mem_mb, 1 << 24)?,
        pids: limits.number("pids", default.pids, 1 << 22)?,
    })
}

/// systemd gets paths in lists, where spaces, colons, quotes and percent signs mean
/// something. Paths with them are refused instead of escaped.
fn plain_path(path: &str) -> Result<&str, ErrorEnvelope> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@,=".contains(c);
    let parts = || Path::new(path).components();
    let normal = parts().all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
    let same = parts().collect::<std::path::PathBuf>().to_str() == Some(path);
    if path.starts_with('/') && path != "/" && path.chars().all(plain) && normal && same {
        Ok(path)
    } else {
        Err(invalid(&format!(
            "{path:?} is not a plain absolute path. Allowed are letters, digits and /._-+@,="
        )))
    }
}

fn program(path: &str) -> Result<String, ErrorEnvelope> {
    let path = plain_path(path)?;
    if !path.starts_with("/usr/") {
        return Err(invalid(&format!(
            "{path:?} in \"allow_exec_bins\" is not in /usr."
        )));
    }
    Ok(path.to_string())
}

/// The sandbox makes its own. A socket in `/run`, such as that of systemd or Docker,
/// would be a way out even when it can only be read.
const CLOSED: [&str; 8] = [
    "/proc", "/sys", "/dev", "/run", "/tmp", "/work", "/var/run", "/var/tmp",
];
/// Too much to be meant, or what the system itself is made of.
const NEVER_WRITABLE: [&str; 9] = [
    "/usr", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/efi", "/lib32", "/libx32",
];
const TOO_WIDE: [&str; 9] = [
    "/etc", "/var", "/var/lib", "/home", "/root", "/srv", "/opt", "/mnt", "/media",
];

fn mounts(may: &Fields<'_>) -> Result<Vec<Mount>, ErrorEnvelope> {
    let mut mounts: Vec<Mount> = Vec::new();
    for item in may.list("fs")?.unwrap_or_default() {
        let entry = Fields::of("\"fs\"", Some(item), &["path", "mode"])?;
        let path = entry.text("path")?;
        let path = plain_path(path.ok_or_else(|| invalid("An entry of \"fs\" has no path."))?)?;
        let writable = match entry.text("mode")? {
            Some("ro") => false,
            Some("rw") => true,
            _ => return Err(invalid(&format!("The mode of {path} has to be ro or rw."))),
        };
        let under = |list: &[&str]| list.iter().any(|top| Path::new(path).starts_with(top));
        if under(&CLOSED) || (writable && (under(&NEVER_WRITABLE) || TOO_WIDE.contains(&path))) {
            let how = if writable { " to write to" } else { "" };
            return Err(ErrorEnvelope::new(
                "CAP_PATH_DENIED",
                Category::Security,
                &format!("No task may have {path}{how}."),
                "Name the directory that the task works on, such as /srv/app.",
            )
            .exit(126));
        }
        if mounts.iter().any(|mount| mount.path == path) {
            return Err(invalid(&format!("{path} is in \"fs\" twice.")));
        }
        mounts.push(Mount {
            path: path.to_string(),
            writable,
        });
    }
    Ok(mounts)
}

impl Endpoint {
    /// `example.org:443`, `192.0.2.1:443` or `[2001:db8::1]:443`.
    pub fn parse(text: &str) -> Option<Self> {
        let (host, port) = text.rsplit_once(':')?;
        let port = port.bytes().all(|b| b.is_ascii_digit()).then_some(port)?;
        let port = port.parse().ok().filter(|port| *port != 0)?;
        let host = match host.strip_prefix('[') {
            Some(rest) => {
                let address = rest.strip_suffix(']')?;
                address.parse::<std::net::Ipv6Addr>().ok()?.to_string()
            }
            None => {
                let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
                let good = !host.is_empty() && host.len() < 254 && host.chars().all(plain);
                good.then(|| host.trim_end_matches('.').to_ascii_lowercase())?
            }
        };
        (!host.is_empty()).then_some(Self { host, port })
    }
}

/// The way [`Endpoint::parse`] reads it.
impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

fn egress(may: &Fields<'_>) -> Result<Vec<Endpoint>, ErrorEnvelope> {
    let net = Fields::of(
        "\"net\"",
        may.get("net"),
        &["egress_allow", "egress_deny", "listen_ports"],
    )?;
    if net
        .list("listen_ports")?
        .is_some_and(|ports| !ports.is_empty())
    {
        return Err(unsupported("Listening on ports"));
    }
    // Everything is denied already. A rule against a part of what is allowed is not.
    for denied in net.texts("egress_deny")?.unwrap_or_default() {
        if !["0.0.0.0/0", "::/0"].contains(&denied) {
            return Err(unsupported(&format!(
                "The rule {denied:?} in \"egress_deny\""
            )));
        }
    }
    let endpoint = |text: &str| {
        let wrong = || {
            invalid(&format!(
                "{text:?} is not a host and port such as deb.debian.org:443."
            ))
        };
        Endpoint::parse(text).ok_or_else(wrong)
    };
    let allowed = net.texts("egress_allow")?.unwrap_or_default();
    allowed.into_iter().map(endpoint).collect()
}

/// `2026-12-31T12:00:00Z` as seconds since 1970.
fn seconds(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let shape = b"dddd-dd-ddTdd:dd:ddZ";
    let fits = |(byte, shape): (&u8, &u8)| match shape {
        b'd' => byte.is_ascii_digit(),
        shape => byte == shape,
    };
    if bytes.len() != shape.len() || !bytes.iter().zip(shape).all(fits) {
        return None;
    }
    let number = |from: usize, to: usize| text[from..to].parse::<u64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let leap = |year: u64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in = |month: u64| match month {
        2 => 28 + u64::from(leap(year)),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    let valid = year >= 1970 && (1..=12).contains(&month) && (1..=days_in(month)).contains(&day);
    if !valid || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let years: u64 = (1970..year).map(|year| 365 + u64::from(leap(year))).sum();
    let days = years + (1..month).map(days_in).sum::<u64>() + day - 1;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::seconds;

    #[test]
    fn times_are_read_strictly() {
        assert_eq!(seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(seconds("2024-02-29T23:59:59Z"), Some(1_709_251_199));
        assert_eq!(seconds("2026-12-24T03:00:00Z"), Some(1_798_081_200));
        for wrong in [
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-24T24:00:00Z",
            "2026-12-24 03:00:00Z",
            "2026-12-24T03:00:00+01:00",
            "+026-12-24T03:00:00Z",
            "",
        ] {
            assert_eq!(seconds(wrong), None, "{wrong}");
        }
    }
}
