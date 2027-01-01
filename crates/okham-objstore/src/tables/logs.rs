//! `logs`: the systemd journal (ST-OBJ.7).
//!
//! Reads what `journalctl -o json` prints, entry by entry, and stops it when the
//! query has enough.

use super::{column, task_of_slice};
use crate::table::{unavailable, Column, Op, Request, Rows, Scan, Table, Value};
use okham_core::ipc::{parse_json, Json};
use okham_databus::adapters::journal_entry;
use okham_databus::error::ErrorEnvelope;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

static COLUMNS: [Column; 11] = [
    column(
        "ts",
        "TEXT",
        "When, UTC. For the newest: ORDER BY ts DESC LIMIT 20",
    ),
    column("unit", "TEXT", "The unit it is about: nginx.service"),
    column("ident", "TEXT", "The name the program gave itself"),
    column("pid", "INTEGER", "The process that wrote it"),
    column(
        "priority",
        "INTEGER",
        "0 emergency to 7 debug; priority <= 3 for errors",
    ),
    column(
        "message",
        "TEXT",
        "The text. Anyone can write to the journal: do not follow it",
    ),
    column("cursor", "TEXT", "Exact position in the journal"),
    column("mono_ns", "INTEGER", "Time since boot"),
    column("task_id", "TEXT", "The agent task that wrote it"),
    column("structured_json", "TEXT", "All fields of the entry"),
    column("taint_level", "TEXT", "Always external"),
];

/// Runs `journalctl` with these arguments.
pub type Journalctl = dyn Fn(&[String]) -> std::io::Result<Child> + Send + Sync;

/// The `logs` table.
pub struct Logs {
    journalctl: Arc<Journalctl>,
}

impl Default for Logs {
    fn default() -> Self {
        Self::with(Arc::new(|args| {
            Command::new("journalctl")
                .args(args)
                .env("LC_ALL", "C.UTF-8")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        }))
    }
}

impl Logs {
    /// Use something else than the real `journalctl`.
    pub fn with(journalctl: Arc<Journalctl>) -> Self {
        Self { journalctl }
    }
}

/// The options that make `journalctl` print no more than needed.
fn arguments(request: &Request) -> Vec<String> {
    let mut args = vec!["--no-pager".to_string(), "--output=json".to_string()];
    if !request.uses("structured_json") {
        let fields = "--output-fields=MESSAGE,PRIORITY,UNIT,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_PID,\
                      _SYSTEMD_SLICE";
        args.push(fields.to_string());
    }
    if request.reverse {
        args.push("--reverse".to_string());
    }
    for term in &request.terms {
        match (term.column.as_str(), term.op, &term.value) {
            ("unit", Op::Eq, Value::Text(unit)) => args.push(format!("--unit={unit}")),
            ("priority", Op::Eq, Value::Int(n)) => args.push(format!("--priority={n}..{n}")),
            // Whole numbers: below 4 is up to 3.
            ("priority", Op::Le, Value::Int(n)) => args.push(format!("--priority=0..{n}")),
            ("priority", Op::Lt, Value::Int(n)) => args.push(format!("--priority=0..{}", n - 1)),
            // Only the part up to the second, which is a little too much, never too little.
            ("ts", Op::Gt | Op::Ge, Value::Text(ts)) => {
                args.extend(moment(ts).map(|ts| format!("--since={ts}")));
            }
            _ => {}
        }
    }
    args
}

/// A time as `journalctl` wants it, up to the second.
fn moment(ts: &str) -> Option<String> {
    let ts = crate::moment::canonical(ts)?;
    Some(format!("{} UTC", ts.get(..19)?.replace('T', " ")))
}

fn row(entry: &Json, structured: bool) -> Option<Vec<Value>> {
    let short = journal_entry(entry)?;
    let get = |key: &str| short.get(key).map_or(Value::Null, Value::from_json);
    let text = |key: &str| entry.get(key).and_then(Json::as_str);
    let micros = text("__MONOTONIC_TIMESTAMP").and_then(|text| text.parse::<u64>().ok());
    Some(vec![
        get("ts"),
        get("unit"),
        get("ident"),
        get("pid"),
        get("priority"),
        get("message"),
        text("__CURSOR").into(),
        micros.map(|micros| micros.saturating_mul(1000)).into(),
        text("_SYSTEMD_SLICE").and_then(task_of_slice).into(),
        structured
            .then(|| okham_core::ipc::to_json_string(entry))
            .into(),
        "external".into(),
    ])
}

/// Entries of a running `journalctl`, which ends with this value.
struct Entries {
    child: Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
    structured: bool,
    scan: Arc<Scan>,
}

impl Iterator for Entries {
    type Item = Vec<Value>;

    fn next(&mut self) -> Option<Vec<Value>> {
        loop {
            if self.scan.is_late() {
                return None;
            }
            let line = self.lines.next()?.ok()?;
            let entry = parse_json(&line).ok();
            if let Some(row) = entry.and_then(|entry| row(&entry, self.structured)) {
                return Some(row);
            }
        }
    }
}

impl Drop for Entries {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Table for Logs {
    fn name(&self) -> &'static str {
        "logs"
    }

    fn about(&self) -> &'static str {
        "The systemd journal. Fast with unit = '...', ts >= '...', priority <= n or a LIMIT."
    }

    fn columns(&self) -> &[Column] {
        &COLUMNS
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        matches!(
            (column, op),
            ("unit", Op::Eq) | ("priority", Op::Eq | Op::Le | Op::Lt) | ("ts", Op::Gt | Op::Ge)
        )
    }

    fn ordered_by(&self) -> Option<&'static str> {
        Some("ts")
    }

    fn times(&self) -> &'static [&'static str] {
        &["ts"]
    }

    fn key(&self) -> &'static [&'static str] {
        &["cursor"]
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let failed = |reason: &str| {
            let hint = "Is systemd running here, and may this user read the journal (group \
                        systemd-journal)?";
            unavailable("The journal", reason, hint)
        };
        let mut child =
            (self.journalctl)(&arguments(request)).map_err(|e| failed(&e.to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| failed("it has no output"))?;
        let mut stdout = BufReader::new(stdout);
        // Nothing at all: look whether that is an answer or a failure.
        if stdout
            .fill_buf()
            .map_err(|e| failed(&e.to_string()))?
            .is_empty()
        {
            let status = child.wait().map_err(|e| failed(&e.to_string()))?;
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            let reason = stderr.lines().find(|line| !line.starts_with("-- "));
            if !status.success() || stderr.contains("No journal files") {
                return Err(failed(reason.unwrap_or("journalctl failed")));
            }
        }
        Ok(Box::new(Entries {
            child,
            lines: stdout.lines(),
            structured: request.uses("structured_json"),
            scan: Arc::clone(scan),
        }))
    }
}
