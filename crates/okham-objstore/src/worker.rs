//! Runs each query in a process of its own.
//!
//! SQLite looks at the clock between its steps, but one call of `instr` on long texts is
//! a single step that takes minutes, and nothing in the same process can stop it. It has
//! no useful limit for memory either. A process has both: it can be killed, and the
//! kernel caps its memory. A crash also ends one query and not the daemon.
//!
//! The worker is `objstored --worker`. It gets one request as a line on stdin and prints
//! one JSON array per row, then an object with the [`Facts`] or the error.

use crate::access::TaskAccess;
use crate::engine::{timed_out, Facts, OnRow};
use crate::handles::Store;
use crate::provenance::Provenance;
use crate::service::Stored;
use crate::table::{Unreadable, Value, Values};
use crate::{engine::Engine, tables};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use rustix::process::{prlimit, Pid, Resource, Rlimit};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Memory for one query. The kernel counts what the process writes to, not the files
/// that it maps, such as the journal.
const MEMORY: u64 = 256 * 1024 * 1024;
/// The worker watches the time itself, and explains better what happened. It is only
/// killed when it does not end by itself.
const GRACE: Duration = Duration::from_millis(500);
/// Rows on their way from the worker.
const WAITING: usize = 64;

/// What to ask.
pub(crate) struct Question<'a> {
    pub sql: &'a str,
    /// `params` as they came. [`values`] has looked at them.
    pub params: &'a Json,
    pub timeout: Duration,
    /// A stored result to ask instead of the system: its handle and its owner.
    pub stored: Option<(&'a str, &'a str)>,
    /// The agent task that asks, if it is one, and what it may see.
    pub task: Option<Asker<'a>>,
}

/// An agent task and what it may see.
#[derive(Clone, Copy)]
pub(crate) struct Asker<'a> {
    pub task: &'a str,
    pub access: &'a TaskAccess,
    /// The paths in its token.
    pub paths: &'a [PathBuf],
}

/// Starts workers.
#[derive(Debug, Clone)]
pub struct Workers {
    program: PathBuf,
}

/// Ends the worker when nobody needs it any more, whatever the reason.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn broken(what: &str) -> ErrorEnvelope {
    let hint = "This is a fault in objstored. Try again.";
    let message = format!("The query could not be run: {what}.");
    ErrorEnvelope::new("OBJ_INTERNAL", Category::Internal, &message, hint).exit(1)
}

pub(crate) fn too_large() -> ErrorEnvelope {
    ErrorEnvelope::new(
        "OBJ_QUERY_TOO_LARGE",
        Category::Budget,
        "The query needed too much memory and was stopped.",
        "Ask for fewer or shorter values, or sort fewer rows.",
    )
    .exit(1)
}

impl Workers {
    /// Use `program`, which has to be `objstored`.
    pub fn new(program: &Path) -> Self {
        Self {
            program: program.to_path_buf(),
        }
    }

    pub(crate) fn query(
        &self,
        question: &Question<'_>,
        store: &Store,
        row: &mut OnRow<'_>,
    ) -> Result<Facts, ErrorEnvelope> {
        let end = Instant::now() + question.timeout + GRACE;
        let mut child = Command::new(&self.program)
            .arg("--worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map(Running)
            .map_err(|error| broken(&error.to_string()))?;
        // It has nothing to do before it gets the request, so this is in time.
        let limit = Rlimit {
            current: Some(MEMORY),
            maximum: Some(MEMORY),
        };
        prlimit(Some(Pid::from_child(&child.0)), Resource::Data, limit)
            .map_err(|error| broken(&error.to_string()))?;
        let (Some(mut input), Some(output)) = (child.0.stdin.take(), child.0.stdout.take()) else {
            return Err(broken("it has no input or output"));
        };
        let millis = u64::try_from(question.timeout.as_millis()).unwrap_or(u64::MAX);
        let (handle, owner) = question.stored.unzip();
        let asker = question.task;
        let path = |path: &PathBuf| path.to_string_lossy().into_owned();
        let paths = |asker: Asker<'_>| asker.paths.iter().map(path).collect::<Vec<_>>();
        let request = json_object([
            ("sql", question.sql.into()),
            ("params", question.params.clone()),
            ("timeout_ms", millis.into()),
            ("dir", store.dir().to_string_lossy().into_owned().into()),
            ("handle", handle.into()),
            ("owner", owner.into()),
            ("task", asker.map(|asker| asker.task).into()),
            ("open", asker.map(|asker| asker.access.to_json()).into()),
            ("paths", asker.map(paths).into()),
        ]);
        let request = to_json_string(&request) + "\n";
        let sent = input.write_all(request.as_bytes());
        drop(input);
        sent.map_err(|error| broken(&error.to_string()))?;

        let (lines, inbox) = sync_channel(WAITING);
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                if lines.send(line).is_err() {
                    return; // The query is over.
                }
            }
        });
        let mut columns = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            let line = match inbox.recv_timeout(left) {
                Ok(line) => line.map_err(|error| broken(&error.to_string()))?,
                Err(RecvTimeoutError::Timeout) => return Err(timed_out()),
                // It ended in the middle: that is what running out of memory looks like.
                Err(RecvTimeoutError::Disconnected) => return Err(too_large()),
            };
            let answer = parse_json(&line).map_err(|error| broken(&error.to_string()))?;
            match &answer {
                Json::Array(cells) => row(&columns, cells.iter().map(Value::from_json).collect())?,
                _ => {
                    if let Some(error) = ErrorEnvelope::from_json(&answer) {
                        return Err(error);
                    }
                    if answer.get("elapsed_ms").is_some() {
                        return Ok(facts_from(&answer));
                    }
                    columns = strings(&answer, "columns");
                }
            }
        }
    }
}

fn strings(json: &Json, key: &str) -> Vec<String> {
    let Some(Json::Array(items)) = json.get(key) else {
        return Vec::new();
    };
    let text = |item: &Json| item.as_str().map(str::to_string);
    items.iter().filter_map(text).collect()
}

fn unreadable_to(all: &[Unreadable]) -> Json {
    let one = |gap: &Unreadable| {
        json_object([
            ("column", gap.column.as_str().into()),
            ("rows", gap.rows.into()),
            ("hint", gap.hint.as_str().into()),
        ])
    };
    Json::Array(all.iter().map(one).collect())
}

fn unreadable_from(json: &Json) -> Vec<Unreadable> {
    let Some(Json::Array(all)) = json.get("unreadable") else {
        return Vec::new();
    };
    let one = |gap: &Json| {
        let text = |key: &str| Some(gap.get(key)?.as_str()?.to_string());
        Some(Unreadable {
            column: text("column")?,
            rows: u64::try_from(gap.get("rows")?.as_i64()?).ok()?,
            hint: text("hint")?,
        })
    };
    all.iter().filter_map(one).collect()
}

fn facts_to(facts: &Facts) -> Json {
    json_object([
        ("columns", facts.columns.clone().into()),
        ("tables", facts.tables.clone().into()),
        ("elapsed_ms", facts.elapsed_ms.into()),
        ("vanished", facts.vanished.into()),
        ("denied", facts.denied.into()),
        ("denied_paths", facts.denied_paths.clone().into()),
        ("unreadable", unreadable_to(&facts.unreadable)),
        ("limited_to", facts.limited_to.clone().into()),
        ("files", facts.files.map(TaintLevel::name).into()),
    ])
}

fn facts_from(json: &Json) -> Facts {
    let number = |key: &str| {
        let number = json.get(key).and_then(Json::as_i64);
        number.and_then(|n| u64::try_from(n).ok()).unwrap_or(0)
    };
    Facts {
        columns: strings(json, "columns"),
        tables: strings(json, "tables"),
        elapsed_ms: number("elapsed_ms"),
        vanished: number("vanished"),
        denied: number("denied"),
        denied_paths: strings(json, "denied_paths"),
        unreadable: unreadable_from(json),
        limited_to: strings(json, "limited_to"),
        files: json
            .get("files")
            .and_then(Json::as_str)
            .and_then(TaintLevel::from_name),
    }
}

/// The values for a query.
pub(crate) fn values(params: &Json) -> Result<Values, ErrorEnvelope> {
    let wrong = || {
        let message =
            "`params` has to be a list or an object of text, numbers, true, false or null.";
        let hint = "For example: \"SELECT size FROM files WHERE path = ?\" with [\"/etc/hosts\"].";
        ErrorEnvelope::new("OBJ_QUERY_INVALID", Category::Validation, message, hint).exit(2)
    };
    let value = |json: &Json| match json {
        Json::Array(_) | Json::Object(_) => Err(wrong()),
        plain => Ok(Value::from_json(plain)),
    };
    match params {
        Json::Null => Ok(Values::None),
        Json::Array(list) => {
            let list: Result<_, _> = list.iter().map(value).collect();
            Ok(Values::Listed(list?))
        }
        Json::Object(fields) => {
            let named = |(key, json): &(String, Json)| Ok((key.clone(), value(json)?));
            let fields: Result<_, _> = fields.iter().map(named).collect();
            Ok(Values::Named(fields?))
        }
        _ => Err(wrong()),
    }
}

/// What `objstored --worker` does.
///
/// # Errors
///
/// Fails when the request cannot be read or the answer cannot be written. A query that
/// fails is an answer.
pub fn main() -> std::io::Result<()> {
    let mut request = String::new();
    std::io::stdin().lock().read_line(&mut request)?;
    let mut out = BufWriter::new(std::io::stdout().lock());
    let answer = match answer(&request, &mut out) {
        Ok(facts) => facts_to(&facts),
        Err(error) => error.to_json(),
    };
    writeln!(out, "{}", to_json_string(&answer))?;
    out.flush()
}

fn answer(request: &str, out: &mut dyn Write) -> Result<Facts, ErrorEnvelope> {
    let request = parse_json(request).map_err(|error| broken(&error.to_string()))?;
    let text = |key: &str| request.get(key).and_then(Json::as_str);
    let (Some(sql), Some(dir)) = (text("sql"), text("dir")) else {
        return Err(broken("the request is incomplete"));
    };
    let millis = request.get("timeout_ms").and_then(Json::as_i64);
    let millis = millis.and_then(|n| u64::try_from(n).ok()).unwrap_or(0);
    // Provenance is kept beside the results.
    let edges = Path::new(dir).parent().map(Provenance::new);
    let system = tables::system_with(&edges.unwrap_or_default());
    let engine = match text("handle").zip(text("owner")) {
        None => match text("task") {
            None => system,
            Some(task) => {
                let access = TaskAccess::from_names(strings(&request, "open"));
                let paths = strings(&request, "paths");
                let paths: Vec<_> = paths.into_iter().map(PathBuf::from).collect();
                access.view(&system, task, &paths)
            }
        },
        Some((handle, owner)) => {
            let store = Store::for_reading(Path::new(dir));
            Engine::new(vec![std::sync::Arc::new(Stored::open(
                store, handle, owner,
            )?)])
        }
    };
    let failed = |error: std::io::Error| broken(&error.to_string());
    let mut first = true;
    let values = values(request.get("params").unwrap_or(&Json::Null))?;
    let timeout = Duration::from_millis(millis);
    engine.query_with(sql, &values, timeout, &mut |columns, row| {
        if std::mem::take(&mut first) {
            let columns = json_object([("columns", columns.to_vec().into())]);
            writeln!(out, "{}", to_json_string(&columns)).map_err(failed)?;
        }
        let cells = Json::Array(row.iter().map(Value::to_json).collect());
        writeln!(out, "{}", to_json_string(&cells)).map_err(failed)
    })
}
