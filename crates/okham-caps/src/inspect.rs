//! What a running task may do and what it uses (ST-CAP.15, `cap task inspect`).
//!
//! `cap task run` leaves a note in the directory of the task, which only root can read. The
//! control group says what is used now.

use crate::broker::{denied, not_found};
use crate::manifest::Manifest;
use crate::sandbox::slice_dir;
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::redact;
use okham_databus::error::ErrorEnvelope;
use std::io::{self, ErrorKind};
use std::path::Path;

/// In the directory of a task.
const ABOUT: &str = "about.json";

/// Write down what the task in `dir` may do.
///
/// # Errors
///
/// Fails when the file cannot be written.
pub fn note(dir: &Path, manifest: &Manifest, command: &[String]) -> io::Result<()> {
    let limits = &manifest.budgets;
    let about = json_object([
        (
            "command",
            redact::command(command.iter().map(String::as_str)).into(),
        ),
        ("capabilities", manifest.capabilities()),
        (
            "budgets",
            json_object([
                ("wall_time_s", limits.wall_time_s.into()),
                ("cpu_s", limits.cpu_s.into()),
                ("mem_mb", limits.mem_mb.into()),
                ("pids", limits.pids.into()),
            ]),
        ),
    ]);
    std::fs::write(dir.join(ABOUT), to_json_string(&about))
}

/// What there is to know about a running task.
///
/// # Errors
///
/// Fails when it does not run, or for users other than root.
pub fn inspect(cgroups: &Path, tasks: &Path, task: &TaskId) -> Result<Json, ErrorEnvelope> {
    let slice = slice_dir(cgroups, task);
    if !slice.is_dir() {
        return Err(not_found(task));
    }
    let about = std::fs::read_to_string(tasks.join(task.as_str()).join(ABOUT));
    let about = about.map_err(|error| match error.kind() {
        ErrorKind::PermissionDenied => denied(
            "CAP_PERMISSION_DENIED",
            "Only root sees what a task may do.",
            "Use `sudo cap task inspect`.",
        ),
        _ => not_found(task),
    })?;
    let Ok(Json::Object(about)) = parse_json(&about) else {
        return Err(not_found(task));
    };
    let read = |file: &str| std::fs::read_to_string(slice.join(file)).ok();
    let number = |file: &str| read(file)?.trim().parse::<u64>().ok();
    let cpu = read("cpu.stat").and_then(|stat| {
        let usage = stat
            .lines()
            .find_map(|line| line.strip_prefix("usage_usec "));
        usage?.parse::<u64>().ok()
    });
    let used = [
        ("pids", number("pids.current")),
        (
            "mem_mb",
            number("memory.current").map(|m| m.div_ceil(1 << 20)),
        ),
        ("cpu_ms", cpu.map(|usec| usec / 1000)),
    ];
    // What this system does not count is left out.
    let used = used.into_iter();
    let used = used.filter_map(|(name, value)| Some((name.to_string(), value?.into())));
    let mut answer = vec![
        ("ok".to_string(), true.into()),
        ("schema".to_string(), crate::cli::ANSWER.into()),
        ("task_id".to_string(), task.as_str().into()),
    ];
    answer.extend(about);
    answer.push(("used".to_string(), Json::Object(used.collect())));
    Ok(Json::Object(answer))
}
