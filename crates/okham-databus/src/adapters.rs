//! Tools whose output this crate understands (ST-DAT.10, ST-DAT.11).
//!
//! First choice is the JSON a tool can print itself, then its status file
//! descriptor, then a reader of our own ([`files`], [`ps`], [`ss`], [`grep`]), then
//! Debian's `jc` package. The rest stays plain lines. An adapter only ever changes options
//! for the *format*: `apt-get` does not get `-y`, because confirming is the caller's
//! decision.

use crate::files::{self, Listing};
use crate::{grep, ps, ss};
use okham_core::ipc::{json_object, Json};
use okham_core::schema::Timestamp;
use std::ffi::OsString;

/// Lines nobody understands.
pub const RAW: &str = "raw.lines.v1";
/// Steps of `apt-get` and `dpkg`.
pub const APT: &str = "apt.package_action.v1";
/// Anything `jc` can read.
pub const JC: &str = "jc.item.v1";

const IP: &str = "ip.object.v1";
const UNIT: &str = "systemd.unit.v1";
const PROPERTIES: &str = "systemd.properties.v1";
const JOURNAL: &str = "journal.entry.v1";
const LSBLK: &str = "lsblk.device.v1";
const FINDMNT: &str = "findmnt.mount.v1";

/// Every schema an adapter can name.
pub const SCHEMAS: [&str; 14] = [
    RAW,
    APT,
    JC,
    IP,
    UNIT,
    PROPERTIES,
    JOURNAL,
    LSBLK,
    FINDMNT,
    files::ENTRY,
    files::FILESYSTEM,
    ps::PROCESS,
    ss::SOCKET,
    grep::MATCH,
];

/// How to read the stdout of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// As lines.
    Raw,
    /// One JSON document. The items are in this member, or are the document.
    Document(Option<&'static str>),
    /// One journal entry per line.
    Journal,
    /// `Key=Value` lines, with an empty line between objects.
    Properties,
    /// `apt-get` with a status file descriptor.
    Apt,
    /// `dpkg` with a status file descriptor.
    Dpkg,
    /// Give it to `jc --<parser>`.
    Jc(&'static str),
    /// Files, with a NUL after every name.
    Files(Listing),
    /// `df` with our columns.
    Df,
    /// `ps` with these columns.
    Ps(ps::Columns),
    /// `ss`, with the protocol if it does not print it.
    Ss(Option<&'static str>),
    /// `grep`, and whether it prints paths.
    Grep(bool),
}

/// A command line that was made ready for its reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapted {
    /// What to run. [`STATUS_FD`] stands for the number of the status descriptor.
    pub args: Vec<OsString>,
    /// How to read it.
    pub reader: Reader,
    /// The schema of the items.
    pub schema: &'static str,
    /// More variables for its environment.
    pub env: &'static [(&'static str, &'static str)],
}

/// Placeholder in [`Adapted::args`].
pub const STATUS_FD: &str = "{status-fd}";

/// Commands that `jc` reads, and the options with which it can. Only those that describe the
/// system in columns: for a plain list of names, lines are shorter than JSON. With other
/// options it often gives an empty object and no error, or numbers in an unknown unit. `*` is
/// any option.
/// Not `w`: it leaves out the line with the load, and without a terminal the columns move.
/// Not `lscpu`: `jc` 1.25 does not know its format.
/// Not `lsof`: it drops the NODE column of a socket, which says TCP or UDP.
/// Not `last`: "still logged in" becomes the time "still" and the duration "logged".
/// Not `ss`: our own reader leaves only calls that `jc` cannot read either.
const JC_PARSERS: [(&str, &str); 15] = [
    ("arp", "an"),
    ("df", "ial"),
    ("du", "acklsxSLPDd"),
    ("free", "kltw"),
    ("id", ""),
    ("lsmod", ""),
    ("mount", "lt"),
    ("netstat", "tulnpaWr"),
    ("ps", "*"),
    ("route", "ne"),
    ("sysctl", "aAer"),
    ("timedatectl", ""),
    ("uptime", ""),
    ("vmstat", "anwdt"),
    ("who", "abHu"),
];

/// Whether `jc` can read what this command prints.
fn jc_reads(program: &str, words: &[&str]) -> bool {
    const LONG: [&str; 5] = [
        "--all",
        "--exclude",
        "--max-depth",
        "--summarize",
        "--total",
    ];
    let Some((_, letters)) = JC_PARSERS.iter().find(|(name, _)| *name == program) else {
        return false;
    };
    let known = |word: &&str| match (word.strip_prefix("--"), word.strip_prefix('-')) {
        _ if *letters == "*" => true,
        (Some(_), _) => program == "du" && LONG.contains(&word.split('=').next().unwrap_or(word)),
        (_, Some(short)) => short
            .chars()
            .all(|c| letters.contains(c) || (c.is_ascii_digit() && program != "du")),
        _ => true,
    };
    let names = words.iter().filter(|word| !word.starts_with('-'));
    let too_many = match program {
        "id" => names.count() > 1,
        "timedatectl" => names.clone().any(|verb| *verb != "status"),
        _ => false,
    };
    !too_many && words.iter().all(known)
}

/// Questions about the tool itself, and `findmnt --verify`, which ends with 1 if it is also
/// asked for JSON.
fn is_about_itself(program: &str, args: &[OsString]) -> bool {
    let about = |arg: &OsString| arg == "--version" || arg == "--help";
    let others: &[&str] = match program {
        "findmnt" => &["--verify", "-x"],
        "ip" => &["-V", "-Version"],
        _ => &[],
    };
    let other = |arg: &OsString| others.iter().any(|other| arg == other);
    args.iter().any(about) || args.iter().any(other)
}

/// Choose the adapter for `program` (its name without directory) and `args`.
pub fn adapt(program: &str, args: &[OsString]) -> Adapted {
    if !program.is_empty() && is_about_itself(program, args) {
        return adapt("", args);
    }
    if let Some(adapted) = files::adapt(program, args) {
        return adapted;
    }
    let own = match program {
        "ps" => ps::adapt(args).map(|(args, columns)| (args, Reader::Ps(columns), ps::PROCESS)),
        "ss" => ss::adapt(args).map(|(args, protocol)| (args, Reader::Ss(protocol), ss::SOCKET)),
        "grep" | "egrep" | "fgrep" => {
            grep::adapt(args).map(|(args, names)| (args, Reader::Grep(names), grep::MATCH))
        }
        _ => None,
    };
    if let Some((args, reader, schema)) = own {
        return Adapted {
            args,
            reader,
            schema,
            env: &[],
        };
    }
    let words: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
    let words: Vec<&str> = words.iter().map(|word| word.as_ref()).collect();
    let has = |options: &[&str]| words.iter().any(|word| options.contains(word));
    let mut adapted = Adapted {
        args: args.to_vec(),
        reader: Reader::Raw,
        schema: RAW,
        env: &[],
    };
    let mut choose = |reader, schema, extra: &[&str]| {
        let extra = extra.iter().map(OsString::from);
        adapted.args = extra.chain(args.iter().cloned()).collect();
        adapted.reader = reader;
        adapted.schema = schema;
    };
    match program {
        "ip" if has(&["-j", "-json", "--json"]) => choose(Reader::Document(None), IP, &[]),
        "ip" => choose(Reader::Document(None), IP, &["-j"]),
        "lsblk" if !has(&["-J", "--json", "-P", "--pairs", "-r", "--raw"]) => {
            choose(Reader::Document(Some("blockdevices")), LSBLK, &["-J"]);
        }
        "findmnt" if !has(&["-J", "--json", "-P", "--pairs", "-r", "--raw"]) => {
            // Not with --list: then it ends with 1 if there is none of the wanted kind.
            choose(Reader::Document(Some("filesystems")), FINDMNT, &["-J"]);
        }
        "systemctl" if !words.iter().any(|word| is_output_option(word)) => {
            match systemctl_verb(&words) {
                None | Some("list-units" | "list-unit-files" | "list-timers" | "list-sockets") => {
                    choose(Reader::Document(None), UNIT, &["--output=json"]);
                }
                // With these it prints values without their names.
                Some("show")
                    if !has(&["--value"]) && !words.iter().any(|w| w.starts_with("-P")) =>
                {
                    choose(Reader::Properties, PROPERTIES, &[]);
                }
                _ => {}
            }
        }
        "journalctl" if !words.iter().any(|word| is_output_option(word)) && !is_other(&words) => {
            let fields =
                "--output-fields=MESSAGE,PRIORITY,UNIT,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_PID";
            choose(Reader::Journal, JOURNAL, &["-o", "json", fields]);
        }
        "apt-get" if apt_changes_packages(&words) => {
            let fd = format!("APT::Status-Fd={STATUS_FD}");
            choose(Reader::Apt, APT, &["-o", &fd, "-o", "Dpkg::Use-Pty=0"]);
        }
        "dpkg" if dpkg_changes_packages(&words) => {
            choose(Reader::Dpkg, APT, &["--status-fd", STATUS_FD]);
        }
        "dpkg" if has(&["-l", "--list"]) => choose(Reader::Jc("dpkg-l"), JC, &[]),
        "df" if words.iter().any(|word| word.starts_with("--output")) => {}
        _ if jc_reads(program, &words) => {
            let known = JC_PARSERS.iter().find(|(name, _)| *name == program);
            if let Some((parser, _)) = known {
                choose(Reader::Jc(parser), JC, &[]);
                if *parser == "du" {
                    // Whatever the environment says, its records are in KiB.
                    adapted.env = &[("DU_BLOCK_SIZE", "1K")];
                }
            }
        }
        _ => {}
    }
    adapted
}

fn is_output_option(word: &str) -> bool {
    word.starts_with("--output") || (word.starts_with("-o") && !word.starts_with("--"))
}

/// The first word that is neither an option nor the value of one.
fn systemctl_verb<'a>(words: &[&'a str]) -> Option<&'a str> {
    const WITH_VALUE: [&str; 9] = [
        "-t", "-p", "-P", "-H", "-M", "-n", "-s", "--type", "--state",
    ];
    let mut skip = false;
    words.iter().copied().find(|word| {
        let value = std::mem::replace(&mut skip, WITH_VALUE.contains(word));
        !value && !word.starts_with('-')
    })
}

/// `journalctl` calls that do not print entries.
fn is_other(words: &[&str]) -> bool {
    const OTHER: [&str; 11] = [
        "--list-boots",
        "--disk-usage",
        "--verify",
        "--rotate",
        "--flush",
        "--sync",
        "--header",
        "--fields",
        "-N",
        "-F",
        "--help",
    ];
    let prefixed = |word: &&str| word.starts_with("--vacuum") || word.starts_with("--field=");
    words
        .iter()
        .any(|word| OTHER.contains(word) || prefixed(word))
}

fn apt_changes_packages(words: &[&str]) -> bool {
    const VERBS: [&str; 10] = [
        "install",
        "reinstall",
        "remove",
        "purge",
        "upgrade",
        "dist-upgrade",
        "full-upgrade",
        "autoremove",
        "update",
        "build-dep",
    ];
    const SIMULATE: [&str; 5] = [
        "-s",
        "--simulate",
        "--dry-run",
        "--just-print",
        "--print-uris",
    ];
    words.iter().any(|word| VERBS.contains(word)) && !words.iter().any(|w| SIMULATE.contains(w))
}

fn dpkg_changes_packages(words: &[&str]) -> bool {
    const ACTIONS: [&str; 8] = [
        "--install",
        "--unpack",
        "--configure",
        "--remove",
        "--purge",
        "-i",
        "-r",
        "-P",
    ];
    words.iter().any(|word| ACTIONS.contains(word))
}

/// An item of `jc` with the unit of its sizes, where the command does not print it.
pub fn with_unit(parser: &str, mut item: Json) -> Json {
    if let (true, Json::Object(fields)) = (["du", "free"].contains(&parser), &mut item) {
        fields.push(("unit".to_string(), "KiB".into()));
    }
    item
}

/// A line of `systemctl list-timers` with times that can be read. systemd gives microseconds,
/// says 0 for never, and its `left` and `passed` are not what they are called: `left` is the
/// time of the next run. Other items stay as they are.
pub fn readable_times(item: Json) -> Json {
    let is_timer = ["next", "left", "last", "passed", "activates"]
        .iter()
        .all(|key| item.get(key).is_some());
    let fields = match item {
        Json::Object(fields) if is_timer => fields,
        other => return other,
    };
    let readable = |(key, value): (String, Json)| match (key.as_str(), &value) {
        ("left" | "passed", _) => None,
        ("next" | "last", Json::Integer(micros)) => {
            let time = u64::try_from(*micros).ok().filter(|micros| *micros > 0);
            Some((key, time.map(rfc3339).into()))
        }
        _ => Some((key, value)),
    };
    Json::Object(fields.into_iter().filter_map(readable).collect())
}

/// The mounts of `findmnt`, each followed by those below it, as it prints them. Every one
/// has its full path, so the tree says nothing more.
fn without_tree(items: Vec<Json>) -> Vec<Json> {
    let mut all = Vec::new();
    for item in items {
        let Json::Object(mut fields) = item else {
            continue;
        };
        let below = fields.iter().position(|(key, _)| key == "children");
        let below = below.map(|at| fields.remove(at).1);
        all.push(Json::Object(fields));
        if let Some(Json::Array(below)) = below {
            all.extend(without_tree(below));
        }
    }
    all
}

/// The items of a JSON document. `None` if the member is not there.
pub fn document_items(document: Json, member: Option<&str>) -> Option<Vec<Json>> {
    let value = match member {
        Some(member) => document.get(member)?.clone(),
        None => document,
    };
    match value {
        Json::Array(items) if member == Some("filesystems") => Some(without_tree(items)),
        Json::Array(items) => Some(items),
        object @ Json::Object(_) => Some(vec![object]),
        _ => None,
    }
}

/// `Key=Value` lines into one object per block.
pub fn properties(lines: &[String]) -> Option<Vec<Json>> {
    let mut items = Vec::new();
    for block in lines.split(|line| line.is_empty()) {
        let pairs: Option<Vec<_>> = block
            .iter()
            .map(|line| line.split_once('=').map(|(k, v)| (k.to_string(), v.into())))
            .collect();
        match pairs {
            Some(pairs) if pairs.is_empty() => {}
            pairs => items.push(Json::Object(pairs?)),
        }
    }
    Some(items)
}

/// One line of `journalctl -o json` as `journal.entry.v1`.
pub fn journal_entry(entry: &Json) -> Option<Json> {
    let text = |key: &str| entry.get(key).and_then(Json::as_str);
    let micros: u64 = text("__REALTIME_TIMESTAMP")?.parse().ok()?;
    let message = match entry.get("MESSAGE") {
        Some(Json::String(message)) => message.clone(),
        // Not valid UTF-8 or with control characters: an array of bytes.
        Some(Json::Array(bytes)) => {
            let byte = |json: &Json| u8::try_from(json.as_i64()?).ok();
            let bytes: Vec<u8> = bytes.iter().filter_map(byte).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => String::new(),
    };
    let number = |key: &str| text(key).and_then(|text| text.parse::<i64>().ok());
    let mut fields = vec![("ts".to_string(), rfc3339(micros).into())];
    let mut add = |key: &str, value: Json| {
        if !value.is_null() {
            fields.push((key.to_string(), value));
        }
    };
    // `UNIT` is set when systemd itself writes about a unit.
    add("unit", text("UNIT").or(text("_SYSTEMD_UNIT")).into());
    add("ident", text("SYSLOG_IDENTIFIER").into());
    add("pid", number("_PID").into());
    add("priority", number("PRIORITY").into());
    add("message", message.into());
    Some(Json::Object(fields))
}

/// Microseconds since 1970 as RFC 3339 with six digits.
pub fn rfc3339(micros: u64) -> String {
    let mut text = Timestamp::from_parts(micros.saturating_mul(1000), 0).to_rfc3339();
    text.replace_range(26..29, "");
    text
}

/// Collects what happens to each package. The result has one row per package: the
/// last thing that happened to it.
#[derive(Debug, Default)]
pub struct Packages {
    rows: Vec<Package>,
    /// What dpkg said last that it does: `remove`, `purge`, `trigproc`.
    doing: String,
}

#[derive(Debug, Clone)]
struct Package {
    name: String,
    action: &'static str,
    version: Option<String>,
    progress: Option<f64>,
    message: Option<String>,
}

impl Packages {
    fn update(&mut self, name: &str, action: &'static str, progress: Option<f64>) -> &mut Package {
        // `socat:amd64` and `socat` are the same package here.
        let name = name.split(':').next().unwrap_or(name).trim();
        let index = self.rows.iter().position(|row| row.name == name);
        let index = index.unwrap_or_else(|| {
            self.rows.push(Package {
                name: name.to_string(),
                action,
                version: None,
                progress: None,
                message: None,
            });
            self.rows.len() - 1
        });
        let row = &mut self.rows[index];
        row.action = action;
        row.progress = progress.or(row.progress);
        row
    }

    /// One line from `APT::Status-Fd`: `pmstatus:<package>:<percent>:<text>`.
    pub fn apt_status(&mut self, line: &str) {
        let mut parts = line.splitn(4, ':');
        let mut next = || parts.next().unwrap_or("");
        let (kind, mut name, mut percent, mut text) = (next(), next(), next(), next());
        // A name with an architecture has a colon more than expected.
        let shifted;
        if percent.parse::<f64>().is_err() {
            if let Some((number, rest)) = text.split_once(':') {
                shifted = format!("{name}:{percent}");
                (name, percent, text) = (&shifted, number, rest);
            }
        }
        let progress = percent.parse().ok();
        match kind {
            "pmerror" => {
                self.update(name, "error", progress).message = Some(text.to_string());
            }
            "pmconffile" => {
                self.update(name, "conffile", progress).message = Some(text.to_string());
            }
            "pmstatus" => {
                let action = match text.split(' ').next() {
                    Some("Installed") => "install",
                    Some("Unpacking" | "Installing") => "unpack",
                    Some("Configuring") => "configure",
                    Some("Removing" | "Removed") => "remove",
                    Some("Completely") => "purge",
                    _ => return,
                };
                self.update(name, action, progress);
            }
            _ => {}
        }
    }

    /// One line from `dpkg --status-fd`: `status: <package>: <state>`.
    pub fn dpkg_status(&mut self, line: &str) {
        if let Some((doing, _)) = line
            .strip_prefix("processing: ")
            .and_then(|rest| rest.split_once(": "))
        {
            self.doing = doing.to_string();
        }
        let Some(rest) = line.strip_prefix("status: ") else {
            return;
        };
        if let Some((name, message)) = rest.split_once(" : error : ") {
            self.update(name, "error", None).message = Some(message.to_string());
            return;
        }
        let Some((name, state)) = rest.rsplit_once(": ") else {
            return;
        };
        let action = match state.trim() {
            // It was installed before. If this run installed it, that is what counts.
            "installed" | "half-configured" if self.doing == "trigproc" => {
                let name = name.split(':').next().unwrap_or(name);
                if self.rows.iter().any(|row| row.name == name) {
                    return;
                }
                "trigger"
            }
            "not-installed" if self.doing == "remove" => "remove",
            "installed" => "install",
            "unpacked" => "unpack",
            "half-configured" => "configure",
            "config-files" => "remove",
            "not-installed" => "purge",
            _ => return,
        };
        self.update(name, action, None);
    }

    /// The versions are only in what apt and dpkg print for people:
    /// `Setting up socat (1.8.0.0-4) ...`.
    pub fn printed(&mut self, line: &str) {
        let words = [
            "Setting up ",
            "Unpacking ",
            "Removing ",
            "Purging configuration files for ",
        ];
        let rest = words.iter().find_map(|word| line.strip_prefix(word));
        let Some((name, rest)) = rest.and_then(|rest| rest.split_once(" (")) else {
            return;
        };
        let name = name.split(':').next().unwrap_or(name);
        let version = rest.split(')').next().map(str::to_string);
        if let Some(row) = self.rows.iter_mut().find(|row| row.name == name) {
            row.version = version;
        } else if let Some(version) = version {
            // Printed before the status line about it.
            self.update(name, "unpack", None).version = Some(version);
        }
    }

    /// The first package that failed, and why.
    pub fn failed(&self) -> Option<(&str, &str)> {
        let row = self.rows.iter().find(|row| row.action == "error")?;
        Some((&row.name, row.message.as_deref().unwrap_or("")))
    }

    /// One `apt.package_action.v1` per package.
    pub fn items(&self) -> Vec<Json> {
        let item = |row: &Package| {
            let Json::Object(mut fields) = json_object([
                ("action", row.action.into()),
                ("package", row.name.as_str().into()),
            ]) else {
                return Json::Null;
            };
            if let Some(version) = &row.version {
                fields.push(("version".to_string(), version.as_str().into()));
            }
            if let Some(progress) = row.progress {
                let rounded = (progress * 10.0).round() / 10.0;
                fields.push(("progress_pct".to_string(), Json::Number(rounded)));
            }
            if let Some(message) = &row.message {
                fields.push(("message".to_string(), message.as_str().into()));
            }
            Json::Object(fields)
        };
        self.rows.iter().map(item).collect()
    }
}
