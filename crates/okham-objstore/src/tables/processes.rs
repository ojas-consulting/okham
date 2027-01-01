//! `processes` (ST-OBJ.4).

use super::{column, now_seconds, task_of_slice, utc};
use crate::access::text_in;
use crate::table::{Column, ForTasks, Op, Request, Rows, Scan, Table, Value};
use okham_core::auth::OKHAM_SLICE;
use okham_databus::error::ErrorEnvelope;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

static COLUMNS: [Column; 16] = [
    column("pid", "INTEGER", "Process id"),
    column("ppid", "INTEGER", "Its parent"),
    column("name", "TEXT", "Name of the program, at most 15 characters"),
    column(
        "cmdline",
        "TEXT",
        "The whole command line; empty for kernel threads",
    ),
    column(
        "unit",
        "TEXT",
        "The systemd unit it belongs to: nginx.service",
    ),
    column("uid", "INTEGER", "The user it runs as"),
    column(
        "state",
        "TEXT",
        "R running, S sleeping, D waiting for a disk, Z zombie, T stopped",
    ),
    column("rss_bytes", "INTEGER", "Memory in use"),
    column("cpu_ns", "INTEGER", "Processor time used so far"),
    column("start_ts", "TEXT", "When it started, UTC"),
    column("age_s", "INTEGER", "Seconds since it started"),
    column(
        "cwd",
        "TEXT",
        "Working directory. Null for processes of other users, and then the answer says so",
    ),
    column("task_id", "TEXT", "The agent task it belongs to"),
    column("plan_id", "TEXT", "Not known yet"),
    column("step_id", "TEXT", "Not known yet"),
    column("taint_level", "TEXT", "Not known yet"),
];

/// The `processes` table.
#[derive(Debug, Clone)]
pub struct Processes {
    proc: PathBuf,
}

impl Default for Processes {
    fn default() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
        }
    }
}

impl Processes {
    /// Read another directory instead of `/proc`.
    pub fn with_proc(dir: &Path) -> Self {
        Self {
            proc: dir.to_path_buf(),
        }
    }
}

const CWD_HINT: &str = "Root sees it with: readlink /proc/PID/cwd";

struct Units {
    ticks: u64,
    page: u64,
    boot: i64,
    now: i64,
}

/// `None` if it ended while it was read. The working directory comes as it was found, so
/// that the caller can tell "none" from "not allowed".
fn read(dir: &Path, pid: u32, units: &Units) -> Option<(Vec<Value>, io::Result<PathBuf>)> {
    let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
    // The name is in brackets and can contain anything, also brackets.
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = &stat[open + 1..close];
    let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    // proc(5) counts from 1 and the first one here is number 3.
    let field = |number: usize| fields.get(number - 3).copied();
    let number = |index: usize| field(index)?.parse::<u64>().ok();
    let ticks = number(14)? + number(15)?;
    let started = units.boot + i64::try_from(number(22)? / units.ticks).ok()?;
    let cmdline = std::fs::read(dir.join("cmdline")).ok()?;
    let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
    let cgroup = std::fs::read_to_string(dir.join("cgroup")).unwrap_or_default();
    let uid = std::fs::metadata(dir).ok()?.uid();
    let cwd = std::fs::read_link(dir.join("cwd"));
    let row = vec![
        pid.into(),
        number(4).into(),
        name.into(),
        cmdline.trim_end().into(),
        unit(cgroup_path(&cgroup).unwrap_or("")).into(),
        uid.into(),
        field(3).into(),
        number(24).map(|pages| pages * units.page).into(),
        (ticks * (1_000_000_000 / units.ticks)).into(),
        utc(started).into(),
        (units.now - started).max(0).into(),
        cwd.as_ref()
            .ok()
            .map(|path| path.to_string_lossy().into_owned())
            .into(),
        task(cgroup_path(&cgroup).unwrap_or("")).into(),
        Value::Null,
        Value::Null,
        Value::Null,
    ];
    Some((row, cwd))
}

/// The path in the unified hierarchy, or in systemd's own on older systems.
pub(super) fn cgroup_path(file: &str) -> Option<&str> {
    let prefixed = |prefix: &str| file.lines().find_map(|line| line.strip_prefix(prefix));
    let named = file
        .lines()
        .find_map(|line| Some(line.split_once(":name=systemd:")?.1));
    prefixed("0::").filter(|path| *path != "/").or(named)
}

/// The unit in the path of a control group.
pub(super) fn unit(group: &str) -> Option<String> {
    let parts = group.rsplit('/');
    let is_unit = |part: &&str| part.ends_with(".service") || part.ends_with(".scope");
    parts.into_iter().find(is_unit).map(str::to_string)
}

/// The agent task in the path of a control group.
pub(super) fn task(group: &str) -> Option<String> {
    // Only at the root: further down, any user can make a slice of this name.
    let mut parts = group.strip_prefix('/')?.split('/');
    let first = parts.next()?;
    (first == OKHAM_SLICE).then(|| task_of_slice(parts.next()?))?
}

impl Table for Processes {
    fn name(&self) -> &'static str {
        "processes"
    }

    fn about(&self) -> &'static str {
        "Every process that is running now."
    }

    fn columns(&self) -> &[Column] {
        &COLUMNS
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        column == "pid" && op == Op::Eq
    }

    fn times(&self) -> &'static [&'static str] {
        &["start_ts"]
    }

    fn magnitude(&self) -> f64 {
        1_000.0
    }

    fn key(&self) -> &'static [&'static str] {
        &["pid"]
    }

    fn for_tasks(&self) -> ForTasks {
        ForTasks::Own {
            is_own: |row, task| text_in(row, &COLUMNS, "task_id") == Some(task),
            needs: &["task_id"],
            called: Some("processes of this task"),
        }
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let stat = std::fs::read_to_string(self.proc.join("stat")).unwrap_or_default();
        let boot = stat.lines().find_map(|line| line.strip_prefix("btime "));
        let units = Units {
            ticks: rustix::param::clock_ticks_per_second().max(1),
            page: rustix::param::page_size() as u64,
            boot: boot.and_then(|text| text.trim().parse().ok()).unwrap_or(0),
            now: now_seconds(),
        };
        let mut pids: Vec<u32> = match request.equal("pid") {
            Some(Value::Int(pid)) => u32::try_from(*pid).into_iter().collect(),
            Some(_) => Vec::new(),
            None => std::fs::read_dir(&self.proc)
                .map_err(|error| {
                    crate::table::unavailable("/proc", &error.to_string(), "Is /proc mounted?")
                })?
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
                .collect(),
        };
        pids.sort_unstable();
        let (proc, scan) = (self.proc.clone(), Arc::clone(scan));
        let with_cwd = request.uses("cwd");
        Ok(Box::new(pids.into_iter().filter_map(move |pid| {
            let Some((row, cwd)) = read(&proc.join(pid.to_string()), pid, &units) else {
                Scan::count(&scan.vanished);
                return None;
            };
            let denied = cwd.is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
            if with_cwd && denied {
                scan.unreadable("processes.cwd", CWD_HINT);
            }
            Some(row)
        })))
    }
}
