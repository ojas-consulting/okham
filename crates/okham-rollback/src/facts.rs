//! What runs, which no snapshot has (ST-RLB.7).
//!
//! It is written down together with a snapshot, so that it can be compared later.

use crate::driver::{Change, DriverError};
use crate::runner::Runner;
use crate::{members, number};
use okham_core::ipc::{json_object, Json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::Path;

/// One unit of systemd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// What systemd calls its state: `active`, `inactive`, `failed` and others.
    pub active: String,
    /// Whether it has a process. Only then can it be told to load its files again.
    pub running: bool,
    /// Another one after every start.
    pub invocation: Option<String>,
}

/// What ran at one time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// Every boot has another one.
    pub boot: String,
    /// Microseconds since the boot, as systemd counts them.
    pub mono_us: u64,
    /// The services, sockets, timers and paths.
    pub units: BTreeMap<String, Unit>,
    /// Where somebody waits for connections: `tcp 0.0.0.0:22`.
    pub listening: BTreeSet<String>,
    /// What no file has, from [`crate::settings`].
    pub settings: BTreeMap<String, String>,
    /// Units that start when somebody needs them and stop by themselves, from [`on_demand`].
    pub on_demand: BTreeSet<String>,
    /// Which generation of each Nix profile counts. [`crate::undo::Keeper`] looks at that.
    pub nix: BTreeMap<String, String>,
}

/// What became of one unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitChange {
    /// Its name.
    pub name: String,
    /// Such as `added`, `enabled`, `started`, `reloaded`.
    pub what: Vec<String>,
}

impl fmt::Display for UnitChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.what.join(", "))
    }
}

const KINDS: [&str; 4] = ["service", "socket", "timer", "path"];
pub(crate) const UNIT_DIRS: [&str; 2] = ["/etc/systemd/system", "/usr/lib/systemd/system"];

/// Not those that come and go with somebody who logs in, or with a step of a plan.
fn is_kept(name: &str) -> bool {
    let kind = name.rsplit('.').next().unwrap_or("");
    let own = ["user@", "user-runtime-dir@", "okhamplan-"];
    KINDS.contains(&kind) && !own.iter().any(|own| name.starts_with(own))
}

/// Whether it means something when it loads its files again. A socket is changed together with
/// its service, and udevd does it by itself whenever its files are different.
fn reloads(name: &str) -> bool {
    name.ends_with(".service") && name != "systemd-udevd.service"
}

/// The units of the system at `root` that D-Bus starts when somebody asks for them, and that
/// nobody can enable. To find one stopped says nothing: the next question starts it.
pub fn on_demand(root: &Path) -> BTreeSet<String> {
    let units = root.join("usr/lib/systemd/system");
    let services = fs::read_dir(root.join("usr/share/dbus-1/system-services"));
    let mut found = BTreeSet::new();
    for service in services.into_iter().flatten().flatten() {
        let text = fs::read_to_string(service.path()).unwrap_or_default();
        let unit = text
            .lines()
            .find_map(|line| line.strip_prefix("SystemdService="));
        // It can be another name of it.
        let Some(Ok(file)) = unit.map(|unit| fs::canonicalize(units.join(unit.trim()))) else {
            continue;
        };
        let text = fs::read_to_string(&file).unwrap_or_default();
        if !text.lines().any(|line| line.trim() == "[Install]") {
            found.extend(file.file_name().map(|name| name.to_string_lossy().into()));
        }
    }
    found
}

/// A port that the kernel gave to a client. Without a connection it looks like one where
/// somebody waits.
fn is_clients(facts: &Facts, listening: &str) -> bool {
    let range = facts.settings.get("sysctl net.ipv4.ip_local_port_range");
    let mut range = range
        .into_iter()
        .flat_map(|range| range.split(' '))
        .map(str::parse::<u16>);
    let port = listening.rsplit(':').next().map(str::parse::<u16>);
    match (range.next(), range.next(), port) {
        (Some(Ok(first)), Some(Ok(last)), Some(Ok(port))) => {
            listening.starts_with("udp ") && (first..=last).contains(&port)
        }
        _ => false,
    }
}

fn run(runner: &dyn Runner, program: &str, args: &[&str]) -> Result<String, DriverError> {
    let failed = |why: String| DriverError::Failed(format!("{program}: {why}"));
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let output = runner.run(program, &args);
    let output = output.map_err(|error| failed(error.to_string()))?;
    if !output.ok {
        return Err(failed(output.err));
    }
    Ok(String::from_utf8_lossy(&output.out).into_owned())
}

impl Facts {
    /// Look at this machine.
    ///
    /// # Errors
    ///
    /// Fails when systemd or the kernel does not answer.
    pub fn now(runner: &dyn Runner) -> Result<Self, DriverError> {
        let failed = |error: std::io::Error| DriverError::Failed(format!("what runs: {error}"));
        let (boot, mono_us) = (runner.boot().map_err(failed)?, runner.uptime_us());
        let kinds = format!("--type={}", KINDS.join(","));
        let list = ["list-units", "--all", "--full", "--plain", "--no-legend"];
        let list = [&list[..], &[kinds.as_str()]].concat();
        // None of them needs what another one says.
        let (list, sockets, settings) = std::thread::scope(|scope| {
            let list = scope.spawn(|| run(runner, "systemctl", &list));
            let sockets = scope.spawn(|| run(runner, "ss", &["-Htuln"]));
            let settings = runner.settings();
            (list.join(), sockets.join(), settings)
        });
        let stopped = |_| DriverError::Failed("what runs: a thread stopped".to_string());
        let mut units = BTreeMap::new();
        for line in list.map_err(stopped)??.lines() {
            let mut fields = line.split_whitespace();
            let (Some(name), Some(_), Some(active), Some(sub)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if is_kept(name) {
                let unit = Unit {
                    active: active.to_string(),
                    running: sub == "running",
                    invocation: runner.invocation(name),
                };
                units.insert(name.to_string(), unit);
            }
        }
        let sockets = sockets.map_err(stopped)??;
        let listening = sockets.lines().filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some(format!("{} {}", fields.next()?, fields.nth(3)?))
        });
        Ok(Self {
            boot,
            mono_us,
            units,
            listening: listening.collect(),
            settings,
            on_demand: on_demand(Path::new("/")),
            nix: BTreeMap::new(),
        })
    }

    /// When systemd last changed something about these units, in microseconds since the boot.
    /// To load its files again is such a change.
    ///
    /// # Errors
    ///
    /// Fails when systemd does not answer.
    pub fn times(
        runner: &dyn Runner,
        names: &[&str],
    ) -> Result<BTreeMap<String, u64>, DriverError> {
        if names.is_empty() {
            return Ok(BTreeMap::new());
        }
        let args = ["show", "-p", "Id,StateChangeTimestampMonotonic", "--"];
        let text = run(runner, "systemctl", &[&args[..], names].concat())?;
        let mut times = BTreeMap::new();
        for block in text.split("\n\n") {
            let field = |key: &str| {
                let mut lines = block.lines();
                lines.find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            };
            let time = field("StateChangeTimestampMonotonic").and_then(|time| time.parse().ok());
            if let (Some(name), Some(time)) = (field("Id"), time) {
                times.insert(name.to_string(), time);
            }
        }
        Ok(times)
    }

    /// Compare what ran, and take what `files` says about units. `times` is
    /// [`Facts::times`], and is asked only for those that a change of files does not show.
    pub fn units_changed(
        before: &Self,
        after: &Self,
        files: &[Change],
        times: &dyn Fn(&[&str]) -> BTreeMap<String, u64>,
    ) -> Vec<UnitChange> {
        let mut found: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut say = |name, what: &str| {
            let all = found.entry(name).or_default();
            match all.iter().any(|said| said == what) {
                true => {}
                // First the unit itself, then who wants it.
                false if ["added", "removed"].contains(&what) => all.insert(0, what.to_string()),
                false => all.push(what.to_string()),
            }
        };
        for change in files {
            if let Some((name, what)) = unit_file(change) {
                say(name, what);
            }
        }
        let same_boot = before.boot == after.boot;
        let names: BTreeSet<&String> = before.units.keys().chain(after.units.keys()).collect();
        let mut the_same = Vec::new();
        for name in names.into_iter().filter(|name| is_kept(name)) {
            let (old, new) = (before.units.get(name), after.units.get(name));
            let state = |unit: Option<&Unit>| match unit.map(|unit| unit.active.as_str()) {
                None | Some("inactive") => "stopped".to_string(),
                Some("active" | "reloading" | "refreshing") => "started".to_string(),
                Some(other) => other.to_string(),
            };
            let (was, is) = (state(old), state(new));
            let by_itself = before.on_demand.contains(name)
                && [&was, &is]
                    .iter()
                    .all(|s| ["started", "stopped"].contains(&s.as_str()));
            if was != is && by_itself {
                continue;
            }
            if was != is {
                // A job that was at work is done, or nobody wants to know of a failure.
                if is != "stopped" || was == "started" {
                    say(name.as_str(), &is);
                }
            } else if let (Some(old), Some(new), true) = (old, new, same_boot && is == "started") {
                if old.invocation != new.invocation {
                    say(name.as_str(), "restarted");
                } else if old.running && new.running && reloads(name) {
                    the_same.push(name.as_str());
                }
            }
        }
        if !the_same.is_empty() {
            let times = times(&the_same);
            for name in the_same {
                if times.get(name).is_some_and(|time| *time > before.mono_us) {
                    say(name, "reloaded");
                }
            }
        }
        let found = found.into_iter().map(|(name, what)| UnitChange {
            name: name.to_string(),
            what,
        });
        found.collect()
    }

    /// `-` for those where nobody waits any more, then `+` for the new ones.
    pub fn ports_changed(before: &Self, after: &Self) -> Vec<String> {
        let gone = before.listening.difference(&after.listening);
        let new = after.listening.difference(&before.listening);
        let gone = gone.filter(|port| !is_clients(before, port));
        let new = new.filter(|port| !is_clients(after, port));
        let gone = gone.map(|port| format!("-{port}"));
        gone.chain(new.map(|port| format!("+{port}"))).collect()
    }

    /// To keep it with a snapshot.
    pub fn to_json(&self) -> Json {
        let unit = |(name, unit): (&String, &Unit)| {
            let running = if unit.running { "running" } else { "-" };
            let invocation = unit.invocation.as_deref().unwrap_or("-");
            let text = format!("{} {running} {invocation}", unit.active);
            (name.clone(), text.into())
        };
        let listening = self.listening.iter().map(|port| port.as_str().into());
        let on_demand = self.on_demand.iter().map(|unit| unit.as_str().into());
        let map = |all: &BTreeMap<String, String>| {
            let all = all.iter();
            Json::Object(
                all.map(|(key, value)| (key.clone(), value.as_str().into()))
                    .collect(),
            )
        };
        json_object([
            ("boot", self.boot.as_str().into()),
            ("mono_us", self.mono_us.into()),
            ("units", Json::Object(self.units.iter().map(unit).collect())),
            ("listening", Json::Array(listening.collect())),
            ("settings", map(&self.settings)),
            ("nix", map(&self.nix)),
            ("on_demand", Json::Array(on_demand.collect())),
        ])
    }

    /// Read what [`Facts::to_json`] gave.
    ///
    /// # Errors
    ///
    /// Names what is wrong.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let keys = [
            "boot",
            "mono_us",
            "units",
            "listening",
            "settings",
            "on_demand",
            "nix",
        ];
        members(json, &keys)?;
        let wrong = |key: &str| format!("{key}: is missing or wrong");
        let text = |json: &Json| json.as_str().map(str::to_string);
        let Some(Json::Object(all)) = json.get("units") else {
            return Err(wrong("units"));
        };
        let mut units = BTreeMap::new();
        for (name, unit) in all {
            let fields: Vec<&str> = unit.as_str().unwrap_or("").split(' ').collect();
            let [active, running, invocation] = fields[..] else {
                return Err(wrong(name));
            };
            let unit = Unit {
                active: active.to_string(),
                running: running == "running",
                invocation: (invocation != "-").then(|| invocation.to_string()),
            };
            units.insert(name.clone(), unit);
        }
        let list = |key: &str| match json.get(key) {
            Some(Json::Array(all)) => all.iter().map(text).collect::<Option<BTreeSet<_>>>(),
            _ => None,
        };
        let map = |key: &str| match json.get(key) {
            Some(Json::Object(all)) => {
                let all = all.iter();
                all.map(|(key, value)| Some((key.clone(), text(value)?)))
                    .collect::<Option<BTreeMap<_, _>>>()
            }
            _ => None,
        };
        Ok(Self {
            settings: map("settings").ok_or(wrong("settings"))?,
            nix: map("nix").ok_or(wrong("nix"))?,
            on_demand: list("on_demand").ok_or(wrong("on_demand"))?,
            boot: json.get("boot").and_then(text).ok_or(wrong("boot"))?,
            mono_us: number(json, "mono_us")?,
            units,
            listening: list("listening").ok_or(wrong("listening"))?,
        })
    }
}

/// Which unit a file belongs to, and what the change means for it.
fn unit_file(change: &Change) -> Option<(&str, &'static str)> {
    let (path, words) = match change {
        Change::Added(path) => (path, ["added", "enabled"]),
        Change::Modified(path) => (path, ["modified", "modified"]),
        Change::Deleted(path) => (path, ["removed", "disabled"]),
    };
    let below = UNIT_DIRS
        .iter()
        .find_map(|dir| path.strip_prefix(dir).ok())?;
    let mut parts = below.iter().map(|part| part.to_str());
    let first = parts.next()??;
    let Some(second) = parts.next() else {
        return is_kept(first).then_some((first, words[0]));
    };
    let wants = [".wants", ".requires"]
        .iter()
        .any(|end| first.ends_with(end));
    if wants {
        return second
            .filter(|name| is_kept(name))
            .map(|name| (name, words[1]));
    }
    let name = first.strip_suffix(".d").filter(|name| is_kept(name))?;
    Some((name, "modified"))
}
