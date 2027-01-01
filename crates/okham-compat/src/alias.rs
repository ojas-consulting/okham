//! One hint per task for a command that has a better replacement (ST-CMP.7).
//!
//! The command itself runs as always. `less` without a terminal prints everything, like
//! `cat`, and nothing can guess what somebody wanted to type into `vi`.

use crate::mode::{captured, is_for_an_agent, Stream};
use okham_core::ids::TaskId;
use okham_core::ipc::json_object;
use okham_core::schema::Timestamp;
use okham_core::taint::Taint;
use okham_databus::record::{Ids, Kind, OutputMode, Record, Writer};
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::Path;

/// The commands with the status `renamed_alias` in the registry, and what to use instead.
/// Reading the registry with every call would take longer than most commands.
pub const RENAMED: [(&str, &str); 4] = [
    ("less", "cat"),
    ("more", "cat"),
    ("vi", "sed"),
    ("nano", "sed"),
];

/// The schema of a hint.
pub const USED: &str = "compat.alias_used.v1";

/// Tell the agent on stderr that there is something better than `name`, if this task was
/// not told before. If nobody can read it or it cannot be remembered, it says nothing.
/// Gives back whether `name` is one of [`RENAMED`].
pub fn hint(name: &str, env: &dyn Fn(&str) -> Option<String>) -> bool {
    let found = RENAMED.iter().find(|(old, _)| *old == name);
    if let Some((_, replaced_by)) = found {
        tell(name, replaced_by, env);
    }
    found.is_some()
}

fn tell(name: &str, replaced_by: &str, env: &dyn Fn(&str) -> Option<String>) {
    let mode = match OutputMode::choose(None, env("OKHAM_OUTPUT").as_deref()) {
        Ok(OutputMode::Text) => return,
        Ok(OutputMode::Full) => OutputMode::Full,
        _ => OutputMode::Jsonl,
    };
    // It becomes part of the name of a file.
    let task = env("OKHAM_TASK_ID").filter(|id| TaskId::parse_canonical(id).is_ok());
    let Some(task) = task.filter(|_| is_for_an_agent(env) && captured(Stream::Stderr)) else {
        return;
    };
    // `/tmp` first, because a task can change `TMPDIR` with every call.
    if !first_time(&[Path::new("/tmp"), &std::env::temp_dir()], &task, name) {
        return;
    }
    let record = Record {
        seq: 0,
        ts: Timestamp::now().to_rfc3339(),
        ids: Ids {
            task_id: Some(task),
            ..Ids::default()
        },
        kind: Kind::Advisory,
        payload_schema: USED.to_string(),
        taint: Taint::trusted_system(),
        data: json_object([
            ("old_name", name.into()),
            ("replaced_by", replaced_by.into()),
        ]),
    };
    let mut writer = Writer::new(std::io::stderr(), mode);
    let written = writer.emit(&record.to_json());
    // The command counts, not the hint.
    let _ = written.and_then(|()| writer.finish());
}

/// Whether this is the first call of `name` in the task. An empty file remembers it, in the
/// first of `dirs` that can be written to. Without any it says no.
///
/// Of calls at the same moment one makes the file. It never follows a link.
pub fn first_time(dirs: &[&Path], task_id: &str, name: &str) -> bool {
    for dir in dirs {
        let mark = dir.join(format!(".okham-alias-{task_id}-{name}"));
        match OpenOptions::new().write(true).create_new(true).open(mark) {
            Ok(_) => return true,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => return false,
            Err(_) => {}
        }
    }
    false
}
