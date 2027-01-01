//! `systemd_units` (ST-OBJ.6).
//!
//! Asks `systemctl`, which reads from systemd's D-Bus interface and changes nothing. A list
//! of all units takes as long as the details of one, and has their names, states and
//! descriptions. So the list comes first, and details only of the units that a query is
//! about.

use super::{column, output_of};
use crate::access::text_in;
use crate::table::{unavailable, Column, ForTasks, Op, Request, Rows, Scan, Table, Value};
use okham_core::auth::{OKHAM_SLICE, TASK_SLICE_PREFIX};
use okham_core::ipc::{parse_json, Json};
use okham_databus::adapters::properties;
use okham_databus::error::ErrorEnvelope;
use std::sync::Arc;

static COLUMNS: [Column; 14] = [
    column("unit", "TEXT", "nginx.service"),
    column(
        "active_state",
        "TEXT",
        "active, inactive, failed, activating, ...",
    ),
    column("sub_state", "TEXT", "running, exited, dead, ..."),
    column("load_state", "TEXT", "loaded, not-found, masked"),
    column(
        "enabled",
        "TEXT",
        "enabled, disabled, static: whether it starts at boot",
    ),
    column(
        "result",
        "TEXT",
        "Why it stopped: success, exit-code, signal, oom-kill, ...",
    ),
    column("description", "TEXT", "What it is"),
    column("main_pid", "INTEGER", "Join with processes.pid"),
    column("slice", "TEXT", "Its place in the control groups"),
    column("fragment_path", "TEXT", "The unit file"),
    column("exec_start", "TEXT", "The command it runs"),
    column(
        "memory_current",
        "INTEGER",
        "Bytes in use, if it is measured",
    ),
    column("restarts", "INTEGER", "How often systemd restarted it"),
    column("producer", "TEXT", "Not known yet"),
];

const PROPERTIES: &str = "--property=Id,ActiveState,SubState,LoadState,UnitFileState,Result,\
Description,MainPID,Slice,FragmentPath,ExecStart,MemoryCurrent,NRestarts";

/// The columns that are in the list, and what they are called there.
const LISTED: [(&str, &str); 5] = [
    ("unit", "unit"),
    ("active_state", "active"),
    ("sub_state", "sub"),
    ("load_state", "load"),
    ("description", "description"),
];

/// Where the units come from.
pub trait Systemd: Send + Sync {
    /// The output of `systemctl list-units --output=json`.
    ///
    /// # Errors
    ///
    /// Fails when systemd does not answer.
    fn list(&self) -> Result<String, ErrorEnvelope>;

    /// The output of `systemctl show` for these units.
    ///
    /// # Errors
    ///
    /// Fails when systemd does not answer.
    fn show(&self, units: &[&str]) -> Result<String, ErrorEnvelope>;
}

const NO_SYSTEMD: &str =
    "systemd is not running here, as in most containers. Use `processes` instead.";

/// The real one.
#[derive(Debug, Clone, Copy, Default)]
pub struct Systemctl;

impl Systemd for Systemctl {
    fn list(&self) -> Result<String, ErrorEnvelope> {
        // Without --all the inactive units are silently left out.
        let args = ["list-units", "--all", "--no-pager", "--output=json"];
        output_of("systemctl", &args, NO_SYSTEMD)
    }

    fn show(&self, units: &[&str]) -> Result<String, ErrorEnvelope> {
        let mut args = vec!["show", "--no-pager", PROPERTIES, "--"];
        args.extend(units);
        output_of("systemctl", &args, NO_SYSTEMD)
    }
}

/// The `systemd_units` table.
pub struct SystemdUnits {
    systemd: Box<dyn Systemd>,
}

impl Default for SystemdUnits {
    fn default() -> Self {
        Self::with(Box::new(Systemctl))
    }
}

impl SystemdUnits {
    /// Ask something else than the real systemd.
    pub fn with(systemd: Box<dyn Systemd>) -> Self {
        Self { systemd }
    }
}

/// `{ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g x ; ignore_errors=no ; ... }`
fn command(text: &str) -> &str {
    let rest = text.split_once("argv[]=").map_or("", |(_, rest)| rest);
    rest.split_once(" ; ").map_or(rest, |(command, _)| command)
}

/// `LIKE` as SQLite does it: `%`, `_`, and no difference between a and A.
fn is_like(text: &str, pattern: &str) -> bool {
    let (text, pattern): (Vec<_>, Vec<_>) = (text.chars().collect(), pattern.chars().collect());
    let (mut at, mut next) = (0, 0);
    // Where to go on if it does not fit: the last % then stands for one more.
    let mut again = None;
    while at < text.len() {
        match pattern.get(next) {
            Some('%') => {
                again = Some((at, next));
                next += 1;
            }
            Some(c) if *c == '_' || c.eq_ignore_ascii_case(&text[at]) => {
                at += 1;
                next += 1;
            }
            _ => {
                let Some((from, percent)) = again else {
                    return false;
                };
                again = Some((from + 1, percent));
                (at, next) = (from + 1, percent + 1);
            }
        }
    }
    pattern[next..].iter().all(|c| *c == '%')
}

/// A unit in the list as a row. What is not in the list is null.
fn listed(unit: &Json) -> Vec<Value> {
    let cell = |column: &Column| {
        let key = LISTED.iter().find(|(name, _)| *name == column.name);
        let text = key.and_then(|(_, key)| unit.get(key)?.as_str());
        text.filter(|text| !text.is_empty()).into()
    };
    COLUMNS.iter().map(cell).collect()
}

/// Whether a row from the list can be one that is asked for.
fn is_wanted(row: &[Value], request: &Request) -> bool {
    request.terms.iter().all(|term| {
        let (text, value) = (text_in(row, &COLUMNS, &term.column), term.value.as_str());
        match (term.op, text, value) {
            (Op::Eq, text, value) => text == value,
            (Op::Like, Some(text), Some(value)) => is_like(text, value),
            _ => true,
        }
    })
}

fn row(unit: &Json) -> Option<Vec<Value>> {
    let text = |key: &str| {
        unit.get(key)
            .and_then(Json::as_str)
            .filter(|text| !text.is_empty())
    };
    // systemd writes "[not set]", or the highest number there is.
    let number = |key: &str| text(key)?.parse::<u64>().ok().filter(|n| *n != u64::MAX);
    Some(vec![
        text("Id")?.into(),
        text("ActiveState").into(),
        text("SubState").into(),
        text("LoadState").into(),
        text("UnitFileState").into(),
        text("Result").into(),
        text("Description").into(),
        number("MainPID").filter(|pid| *pid != 0).into(),
        text("Slice").into(),
        text("FragmentPath").into(),
        text("ExecStart").map(command).into(),
        number("MemoryCurrent").into(),
        number("NRestarts").into(),
        Value::Null,
    ])
}

/// The description and command of a unit that was made for a task can hold its secrets.
/// What is in `okham.slice` is about some task, and so is everything below it.
fn not_of_another_task(row: &[Value], task: &str) -> bool {
    let text = |name| text_in(row, &COLUMNS, name).unwrap_or("");
    let (unit, slice) = (text("unit"), text("slice"));
    let own = |name: &str| {
        let rest = name.strip_prefix(TASK_SLICE_PREFIX);
        let rest = rest.and_then(|rest| rest.strip_prefix(task.strip_prefix("t-")?));
        rest.is_some_and(|rest| rest.starts_with(['.', '-']))
    };
    if slice.starts_with("okham-") {
        own(slice)
    } else if slice == OKHAM_SLICE || unit.starts_with(TASK_SLICE_PREFIX) {
        own(unit)
    } else {
        true
    }
}

impl Table for SystemdUnits {
    fn name(&self) -> &'static str {
        "systemd_units"
    }

    fn about(&self) -> &'static str {
        "Units that systemd has loaded. A disabled one that nothing refers to is missing, unless \
         you ask for it with unit = '...'."
    }

    fn columns(&self) -> &[Column] {
        &COLUMNS
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        let states = ["active_state", "sub_state", "load_state"];
        column == "unit" && matches!(op, Op::Eq | Op::Like)
            || states.contains(&column) && op == Op::Eq
    }

    fn magnitude(&self) -> f64 {
        1_000.0
    }

    fn key(&self) -> &'static [&'static str] {
        &["unit"]
    }

    fn for_tasks(&self) -> ForTasks {
        ForTasks::Own {
            is_own: not_of_another_task,
            needs: &["unit", "slice"],
            // All units of the system are there. A word about other tasks in every answer
            // would only raise doubts.
            called: None,
        }
    }

    fn rows(&self, request: &Request, _: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        // One that is not loaded is not in the list.
        let one = request.equal("unit").and_then(Value::as_str);
        let list = match one {
            Some(_) => Vec::new(),
            None => {
                let list = parse_json(&self.systemd.list()?);
                let Ok(Json::Array(list)) = list else {
                    return Err(unavailable("systemctl", "its list is not JSON", NO_SYSTEMD));
                };
                let list = list.iter().map(listed);
                list.filter(|row| is_wanted(row, request)).collect()
            }
        };
        let is_listed = |used: &String| LISTED.iter().any(|(name, _)| name == used);
        if one.is_none() && (list.is_empty() || request.used.iter().all(is_listed)) {
            return Ok(Box::new(list.into_iter()));
        }
        let names = list.iter().filter_map(|row| text_in(row, &COLUMNS, "unit"));
        let names: Vec<_> = one.into_iter().chain(names).collect();
        let shown = self.systemd.show(&names)?;
        let lines: Vec<String> = shown.lines().map(str::to_string).collect();
        let units = properties(&lines).unwrap_or_default();
        let rows: Vec<_> = units.iter().filter_map(row).collect();
        Ok(Box::new(rows.into_iter()))
    }
}
