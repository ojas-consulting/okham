//! What can be asked: `files`, `dirs`, `processes`, `packages`, `systemd_units`, `logs`,
//! `metrics` and `sockets` (`DESIGN.md` §3.1.3).
//!
//! Columns that need planes which do not exist yet, such as `plan_id`, are there and
//! are null.

pub mod files;
pub mod logs;
pub mod metrics;
pub mod packages;
pub mod processes;
pub mod sha256;
pub mod sockets;
pub mod systemd_units;

use crate::engine::{Engine, Facts};
use crate::provenance::{Makers, Provenance};
use crate::table::{Column, Scan, Value};
use crate::verbatim::only_from_tables;
use okham_core::schema::Timestamp;
use okham_core::taint::TaintLevel;
use okham_databus::error::ErrorEnvelope;
use std::borrow::Cow;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// A column with data.
const fn column(name: &'static str, kind: &'static str, about: &'static str) -> Column {
    Column {
        name: Cow::Borrowed(name),
        kind,
        about,
        setting: false,
    }
}

/// A column that is a setting for the scan.
const fn setting(name: &'static str, about: &'static str) -> Column {
    Column {
        name: Cow::Borrowed(name),
        kind: "INTEGER",
        about,
        setting: true,
    }
}

/// Every table of the running system.
pub fn system() -> Engine {
    system_with(&Provenance::default())
}

/// Every table of the running system, with `edges` for the columns `producer`.
pub fn system_with(edges: &Provenance) -> Engine {
    let files = files::Files::default().with_provenance(edges);
    Engine::new(vec![
        Arc::new(files.clone()),
        Arc::new(files::Dirs::of(files)),
        Arc::new(processes::Processes::default()),
        Arc::new(packages::Packages::default().with_provenance(edges)),
        Arc::new(systemd_units::SystemdUnits::default()),
        Arc::new(logs::Logs::default()),
        Arc::new(metrics::Metrics::default()),
        Arc::new(sockets::Sockets::default()),
    ])
}

/// How far the answer to a query can be trusted. Command lines and log messages can be
/// chosen by anyone, and so can the text of the query. For files it depends on the files.
pub(crate) fn taint_of(sql: &str, facts: &Facts) -> TaintLevel {
    let (files, others): (Vec<_>, Vec<_>) = facts
        .tables
        .iter()
        .map(String::as_str)
        .partition(|name| ["files", "dirs"].contains(name));
    let system = |name: &&str| ["packages", "systemd_units"].contains(name);
    let rest = if others.iter().all(system) && only_from_tables(sql, &facts.columns) {
        TaintLevel::TrustedSystem
    } else {
        TaintLevel::External
    };
    match facts.files {
        Some(level) => rest.max(level),
        None if files.is_empty() => rest,
        // There was none. Somebody could have seen to that.
        None => TaintLevel::External,
    }
}

/// What `uri` was made by, for the column `producer`. The names can be chosen by anyone, so
/// the answer is then no more trusted than they are.
fn made_by(makers: Option<&Makers>, uri: &str, scan: &Scan) -> Value {
    let maker = makers.map_or(Ok(None), |makers| makers.of(uri));
    let maker = maker.unwrap_or_else(|error| {
        scan.fail(error);
        None
    });
    if maker.is_some() {
        scan.taint(TaintLevel::External.into());
    }
    maker.into()
}

/// Seconds since 1970 as `2026-12-23T13:36:37Z`.
fn utc(seconds: i64) -> Option<String> {
    let nanos = u64::try_from(seconds).ok()?.checked_mul(1_000_000_000)?;
    let text = Timestamp::from_parts(nanos, 0).to_rfc3339();
    Some(format!("{}Z", &text[..19]))
}

fn now_seconds() -> i64 {
    i64::try_from(Timestamp::now().wall_ns() / 1_000_000_000).unwrap_or(i64::MAX)
}

/// Run a program that prints what a table needs.
fn output_of(program: &str, args: &[&str], hint: &str) -> Result<String, ErrorEnvelope> {
    let failed = |reason: &str| crate::table::unavailable(program, reason, hint);
    let output = Command::new(program)
        .args(args)
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| failed(&error.to_string()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(failed(stderr.lines().next().unwrap_or("it failed")));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// `okham-t<ULID>.slice` as a task id.
fn task_of_slice(slice: &str) -> Option<String> {
    use okham_core::auth::{TASK_SLICE_PREFIX, TASK_SLICE_SUFFIX};
    let id = slice
        .strip_prefix(TASK_SLICE_PREFIX)?
        .strip_suffix(TASK_SLICE_SUFFIX)?;
    Some(format!("t-{id}"))
}
