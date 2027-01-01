//! Runs one command as a systemd unit of its own (ST-PLN.7).
//!
//! The command runs as the user who submitted the plan, with nothing that this user
//! does not have. systemd enforces its limits. `systemd-run --wait` hears from systemd
//! when the unit has ended, so nobody polls.
//!
//! The units are in `okhamplan.slice` and not in `okham.slice`: whatever runs in
//! there is an agent task to the other daemons, and these are not (`DESIGN.md` ADR-25).

use crate::budget::properties;
use okham_core::ids::Ulid;
use okham_core::ipc::Json;
use okham_core::seams::Limits;
use okham_core::taint::Taint;
use okham_databus::error::End as CommandEnd;
use okham_databus::launch::AGENT_ENV;
use okham_databus::record::Ids;
use okham_databus::wrap::{self, Options, Spill};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Holds the slices of all plans.
pub const SLICE: &str = "okhamplan.slice";

const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The slice of one plan.
pub fn slice(run: &Ulid) -> String {
    format!("okhamplan-{}.slice", run.to_base32())
}

/// The unit of a step. `n` counts from 1.
pub fn step_unit(run: &Ulid, n: usize) -> String {
    format!("okhamplan-{}-s{n:02}.service", run.to_base32())
}

/// The unit of a check.
pub fn check_unit(run: &Ulid, n: usize, check: usize) -> String {
    format!("okhamplan-{}-s{n:02}-c{check:02}.service", run.to_base32())
}

/// Whom a command runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User {
    /// User id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
}

/// One command to run.
#[derive(Debug, Clone, PartialEq)]
pub struct Job {
    /// The name of its unit. Never used twice.
    pub unit: String,
    /// The slice of its plan.
    pub slice: String,
    /// Whom it runs as.
    pub user: User,
    /// Program and arguments.
    pub argv: Vec<String>,
    /// Working directory.
    pub cwd: PathBuf,
    /// Its limits.
    pub limits: Limits,
    /// More variables for its environment.
    pub env: Vec<(&'static str, String)>,
    /// Bytes of output to keep.
    pub keep: usize,
    /// More properties of its unit, `NAME=VALUE`.
    pub properties: &'static [&'static str],
}

/// How a command ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// It exited with this code.
    Exited(i32),
    /// This signal ended it.
    Signaled(i32),
    /// It was stopped because its time was up.
    OutOfTime,
    /// It was stopped because it used too much memory.
    OutOfMemory,
    /// It never ran.
    NotStarted(String),
}

/// What a command printed, as far as it was kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// Standard output and standard error.
    pub text: String,
    /// Only standard output.
    pub stdout: String,
    /// Lines that are left out of both.
    pub omitted: u64,
    /// Where all of it is: `objstore://q/...`.
    pub handle: Option<String>,
}

/// How it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// How it ended.
    pub end: End,
    /// What it printed.
    pub output: Output,
    /// Milliseconds from start to end.
    pub ms: u64,
}

/// Runs commands. Tests put a simple one in place of systemd.
pub trait Runner: Send + Sync {
    /// Run a command and wait for its end.
    fn run(&self, job: &Job) -> Outcome;

    /// End everything in this unit at once. It is fine if there is no such unit.
    fn stop(&self, unit: &str);

    /// How this unit has failed, if it did and is still known. For after a restart.
    fn failed(&self, _unit: &str) -> Option<End> {
        None
    }

    /// Remove what a crash has left of plans that nobody knows any more. Nothing that runs.
    fn sweep(&self) {}

    /// A plan has ended: leave nothing of it behind.
    fn forget(&self, _run: &Ulid) {}
}

/// Runs commands as transient units of systemd.
#[derive(Debug, Clone, Default)]
pub struct SystemdRunner {
    /// Where `objstored` listens. Without it long output is cut and not stored.
    pub objstore: Option<PathBuf>,
}

/// The first systemd with `PrivatePIDs=`.
const HAS_PIDS: u32 = 257;
/// Puts a program and all that it starts where they see no other processes. What it starts
/// ends with it, and it ends as the program does.
const UNSHARE: [&str; 5] = ["/usr/bin/unshare", "--pid", "--fork", "--kill-child", "--"];

/// The version in what `systemctl --version` says.
pub fn version(said: &str) -> Option<u32> {
    let number = said.strip_prefix("systemd ")?;
    let end = number.find(|c: char| !c.is_ascii_digit());
    number[..end.unwrap_or(number.len())].parse().ok()
}

/// The version of the systemd that runs here. Of one that does not say, nothing is assumed
/// to be missing: then it refuses what it does not know, and nothing runs with less.
fn here() -> u32 {
    static HERE: OnceLock<u32> = OnceLock::new();
    *HERE.get_or_init(|| {
        let said = Command::new("systemctl").arg("--version").output();
        let said = said.map(|output| output.stdout).unwrap_or_default();
        version(&String::from_utf8_lossy(&said)).unwrap_or(HAS_PIDS)
    })
}

/// The arguments for `systemd-run`.
pub fn arguments(job: &Job) -> Vec<String> {
    arguments_for(job, here())
}

/// The same for a given version of systemd.
///
/// One without `PrivatePIDs=` starts the program with `unshare`, which needs to be allowed
/// this one kind of namespace. Nothing in a clone can make another with that: it takes
/// `CAP_SYS_ADMIN`, or a user namespace, and there is neither.
pub fn arguments_for(job: &Job, systemd: u32) -> Vec<String> {
    const PIDS: &str = "PrivatePIDs=yes";
    let by_hand = systemd < HAS_PIDS && job.properties.contains(&PIDS);
    let mut args: Vec<String> = [
        "--quiet",
        "--pipe",
        "--wait",
        "--service-type=exec",
        // Otherwise systemd would put its own variables into the command.
        "--expand-environment=no",
        // Otherwise it is the command line, and the journal would keep that.
        "--description=okham plan step",
    ]
    .map(str::to_string)
    .to_vec();
    args.push(format!("--unit={}", job.unit));
    args.push(format!("--slice={}", job.slice));
    args.push(format!("--uid={}", job.user.uid));
    args.push(format!("--gid={}", job.user.gid));
    args.push(format!("--working-directory={}", job.cwd.display()));
    args.push(format!("--setenv=PATH={PATH}"));
    let fixed = AGENT_ENV
        .iter()
        .map(|(key, value)| (*key, (*value).to_string()));
    for (key, value) in fixed.chain(job.env.iter().cloned()) {
        args.push(format!("--setenv={key}={value}"));
    }
    for (key, value) in properties(&job.limits) {
        args.push(format!("--property={key}={value}"));
    }
    for property in job.properties {
        let property = match *property {
            PIDS if by_hand => continue,
            "RestrictNamespaces=yes" if by_hand => "RestrictNamespaces=pid",
            property => property,
        };
        args.push(format!("--property={property}"));
    }
    args.push("--".to_string());
    if by_hand {
        args.extend(UNSHARE.map(str::to_string));
    }
    args.extend_from_slice(&job.argv);
    args
}

/// Ask systemd about a unit that did not end well.
fn show(unit: &str) -> Vec<(String, String)> {
    let output = Command::new("systemctl")
        .args([
            "show",
            "--property=LoadState,ActiveState,Result,ExecMainStatus,ActiveEnterTimestampMonotonic",
            unit,
        ])
        .stdin(Stdio::null())
        .output();
    let text = output.map(|output| output.stdout).unwrap_or_default();
    let text = String::from_utf8_lossy(&text).into_owned();
    let pairs = text.lines().filter_map(|line| line.split_once('='));
    pairs
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

/// How a unit ended, from what systemd says about it. `code` is that of `systemd-run`.
pub fn how_it_ended(code: i32, shown: &[(String, String)]) -> End {
    if code == 0 {
        return End::Exited(0);
    }
    let get = |key: &str| {
        let found = shown.iter().find(|(name, _)| name == key);
        found.map_or("", |(_, value)| value.as_str())
    };
    let status: i32 = get("ExecMainStatus").parse().unwrap_or(0);
    match get("Result") {
        _ if get("LoadState") != "loaded" => {
            End::NotStarted("systemd did not start it".to_string())
        }
        "timeout" => End::OutOfTime,
        "oom-kill" => End::OutOfMemory,
        // systemd uses codes from 200 on when it cannot prepare the unit. Then the unit was never
        // active. If it was, or if the code is a smaller one, it is that of the command: one that
        // ends at once can be gone before systemd says that the unit is active.
        "exit-code" if status >= 200 && get("ActiveEnterTimestampMonotonic") == "0" => {
            End::NotStarted(match status {
                200 => {
                    "its working directory is not there, or this user cannot enter it".to_string()
                }
                203 => "the shell or program is not there or cannot be run".to_string(),
                216 | 217 => "systemd does not know its user or group".to_string(),
                other => format!("systemd could not prepare it (status {other})"),
            })
        }
        "exit-code" => End::Exited(status),
        "signal" | "core-dump" => End::Signaled(status),
        other => End::NotStarted(format!("systemd says {other:?}")),
    }
}

/// Read what [`wrap::run`] kept.
fn output(collected: &wrap::Collected) -> Output {
    let mut kept = Output {
        handle: collected
            .stored
            .as_ref()
            .map(|stored| stored.handle.clone()),
        ..Output::default()
    };
    for record in collected.records(&Ids::default(), &Taint::from_level(wrap::TAINT)) {
        let omitted = record
            .data
            .get("omitted")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        if omitted > 0 {
            kept.omitted += u64::try_from(omitted).unwrap_or(0);
            let gap = format!("[... {omitted} lines left out ...]\n");
            kept.text.push_str(&gap);
            kept.stdout.push_str(&gap);
        }
        let Some(Json::Array(lines)) = record.data.get("lines") else {
            continue;
        };
        let to_stdout = record.data.get("stream").and_then(Json::as_str) == Some("stdout");
        for line in lines.iter().filter_map(Json::as_str) {
            for text in [Some(&mut kept.text), to_stdout.then_some(&mut kept.stdout)] {
                let Some(text) = text else { continue };
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    kept
}

/// Run `argv` and keep `keep` bytes of what it prints. More goes to `objstored`, if there
/// is one. The error means that `argv` itself did not start.
///
/// # Errors
///
/// Says why there was nothing to run.
pub fn capture(
    argv: &[String],
    keep: usize,
    objstore: Option<&Path>,
) -> Result<(CommandEnd, Output, u64), String> {
    let argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
    let open = |source: &str| -> Result<Box<dyn Spill>, String> {
        let socket = objstore.ok_or("there is no place to store it")?;
        okham_databus::spill::open(socket, source)
    };
    let options = Options {
        schema: None,
        max_inline: keep,
        timeout: None,
        input: false,
        taint: Taint::from_level(wrap::TAINT),
        open_spill: &open,
    };
    let report = wrap::run(&argv, &options).map_err(|error| error.message)?;
    Ok((report.end, output(&report.collected), report.duration_ms))
}

impl Runner for SystemdRunner {
    fn run(&self, job: &Job) -> Outcome {
        let mut argv = vec!["systemd-run".to_string()];
        argv.extend(arguments(job));
        // A handle would belong to root, who runs this. Nobody else could read it.
        let objstore = self.objstore.as_deref().filter(|_| job.user.uid == 0);
        let (end, output, ms) = match capture(&argv, job.keep, objstore) {
            Ok(captured) => captured,
            Err(why) => {
                let end = End::NotStarted(why);
                return Outcome {
                    end,
                    output: Output::default(),
                    ms: 0,
                };
            }
        };
        let code = end.exit_code();
        let end = how_it_ended(
            code,
            &if code == 0 {
                Vec::new()
            } else {
                show(&job.unit)
            },
        );
        if code != 0 {
            // A failed unit stays until somebody has seen it.
            systemctl(&["reset-failed", &job.unit]);
        }
        Outcome { end, output, ms }
    }

    fn stop(&self, unit: &str) {
        systemctl(&["stop", unit]);
    }

    fn failed(&self, unit: &str) -> Option<End> {
        let shown = show(unit);
        let failed = shown
            .iter()
            .any(|(key, value)| key == "ActiveState" && value == "failed");
        failed.then(|| how_it_ended(1, &shown))
    }

    fn sweep(&self) {
        let empty = empty_slices(Path::new("/sys/fs/cgroup"));
        if !empty.is_empty() {
            let mut args = vec!["stop"];
            args.extend(empty.iter().map(String::as_str));
            systemctl(&args);
        }
        // What was done for a copy and failed. How is of no use to anybody now.
        systemctl(&["reset-failed", "okhamplan-*-x*.service"]);
    }

    fn forget(&self, run: &Ulid) {
        let slice = slice(run);
        systemctl(&["stop", &slice]);
        // Units that were stopped from outside count as failed and stay.
        let units = format!("okhamplan-{}-*", run.to_base32());
        systemctl(&["reset-failed", &units]);
    }
}

/// The slices of plans below `cgroups` in which nothing runs.
pub fn empty_slices(cgroups: &Path) -> Vec<String> {
    let all = std::fs::read_dir(cgroups.join(SLICE)).into_iter().flatten();
    let empty = |dir: &Path| {
        let events = std::fs::read_to_string(dir.join("cgroup.events"));
        events.is_ok_and(|text| text.lines().any(|line| line == "populated 0"))
    };
    all.flatten()
        .filter(|entry| empty(&entry.path()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with("okhamplan-") && name.ends_with(".slice"))
        .collect()
}

fn systemctl(args: &[&str]) {
    let mut command = Command::new("systemctl");
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _ = command.status();
}
