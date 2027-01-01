//! What made what (ST-OBJ.13), and how to follow it (ST-OBJ.14).
//!
//! Every edge says that a subject, such as `file:/etc/nginx/nginx.conf`, was made from or by
//! an object, such as `package:nginx` or `step:s-01`. The kernel and dpkg do not remember
//! that, so this is the one thing that `objstored` keeps itself. The daemons that change the
//! system tell it. Edges are only ever added.
//!
//! The database is opened for every use. So a broken one stops what needs it and nothing else.

use crate::moment;
use crate::table::unavailable;
use okham_core::ids::{PlanId, StepId, TaskId};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::redact;
use okham_core::schema::Timestamp;
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use rusqlite::functions::FunctionFlags;
use rusqlite::types::Value as Cell;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How a subject can depend on an object.
pub const RELATIONS: [&str; 4] = ["created_by", "modified_by", "derived_from", "installed_by"];

/// Every column that a caller can set.
const FIELDS: [&str; 13] = [
    "subject_uri",
    "relation",
    "object_uri",
    "cmd",
    "unit",
    "pid",
    "task_id",
    "plan_id",
    "step_id",
    "ts",
    "parent_edge_id",
    "taint_json",
    "nix_ref",
];

const SCHEMA: &str = "
    PRAGMA journal_mode = WAL;
    BEGIN IMMEDIATE;
    CREATE TABLE IF NOT EXISTS provenance_edges (
        edge_id INTEGER PRIMARY KEY AUTOINCREMENT,
        subject_uri TEXT NOT NULL,
        relation TEXT NOT NULL,
        object_uri TEXT NOT NULL,
        cmd TEXT,
        unit TEXT,
        pid INTEGER,
        task_id TEXT,
        plan_id TEXT,
        step_id TEXT,
        ts TEXT NOT NULL,
        parent_edge_id INTEGER REFERENCES provenance_edges (edge_id),
        taint_json TEXT,
        nix_ref TEXT
    ) STRICT;
    CREATE INDEX IF NOT EXISTS edges_by_subject ON provenance_edges (subject_uri);
    CREATE INDEX IF NOT EXISTS edges_by_object ON provenance_edges (object_uri);
    COMMIT;";

/// A path has at most 4096 bytes.
const MAX_TEXT: usize = 4096 + 16;

/// Follow edges at most this far.
const MAX_DEPTH: u32 = 50;
/// Look at this many steps, show this many things and this many edges, and these many bytes
/// of each. An answer is for reading, and a plan can have made a whole system.
const MAX_STEPS: u32 = 20_000;
const MAX_NODES: usize = 100;
const MAX_EDGES: usize = 200;
const MAX_NODE_BYTES: usize = 6 * 1024;
const MAX_EDGE_BYTES: usize = 10 * 1024;
const LONGEST: Duration = Duration::from_secs(10);

/// Where to go from a thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// To what made it.
    Ancestors,
    /// To what it made.
    Descendants,
}

impl Direction {
    /// `ancestors` or `descendants`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ancestors" => Some(Self::Ancestors),
            "descendants" => Some(Self::Descendants),
            _ => None,
        }
    }
}

/// What to follow.
#[derive(Debug, Clone, Copy)]
pub struct Search<'a> {
    /// Where to start: `file:/etc/passwd`.
    pub uri: &'a str,
    /// Which way.
    pub direction: Direction,
    /// How many edges away from the start, from 1 to 50.
    pub max_depth: u32,
    /// Use only edges of this task.
    pub task: Option<&'a str>,
}

/// Everything within reach, with the shortest way to it. A thing is there once for every
/// depth, so a cycle ends with the depth, and many ways to one thing count as one.
/// `?1` start, `?2` depth, `?3` steps, `?4` task.
fn reach(direction: Direction) -> String {
    let (from, to, dpkg) = match direction {
        // dpkg has no edges, but knows which package a file is from.
        Direction::Ancestors => (
            "subject_uri",
            "object_uri",
            "UNION SELECT package_of(uri), depth + 1 FROM reach
             WHERE depth < ?2 AND package_of(uri) IS NOT NULL",
        ),
        Direction::Descendants => ("object_uri", "subject_uri", ""),
    };
    format!(
        "CREATE TEMP TABLE shown AS
         WITH RECURSIVE reach (uri, depth) AS (
             VALUES (?1, 0)
             UNION SELECT {to}, depth + 1 FROM reach JOIN provenance_edges ON {from} = uri
             WHERE depth < ?2 AND (?4 IS NULL OR task_id = ?4)
             {dpkg}
             LIMIT ?3
         )
         SELECT uri, min(depth) AS depth, count(*) AS steps FROM reach GROUP BY uri"
    )
}

/// The newest first, so that the last change is seen when there are too many. The joins are
/// in this order because few edges have the same subject, and a plan can be the object of
/// very many.
const EDGES: &str = "
    SELECT min(a.depth, b.depth), edge_id, subject_uri, relation, object_uri, cmd, unit, pid,
           task_id, plan_id, step_id, ts, parent_edge_id, taint_json, nix_ref
    FROM shown a
    CROSS JOIN provenance_edges ON subject_uri = a.uri
    CROSS JOIN shown b ON object_uri = b.uri
    WHERE ?1 IS NULL OR task_id = ?1
    ORDER BY 1, edge_id DESC";

/// Its depth and what is known about it.
fn edge(row: &Row<'_>) -> rusqlite::Result<(u32, Json)> {
    let mut fields = Vec::new();
    for (index, name) in row.as_ref().column_names().iter().enumerate().skip(1) {
        let value = match row.get(index)? {
            Cell::Integer(number) => number.into(),
            Cell::Text(text) if *name == "taint_json" => {
                parse_json(&text).unwrap_or_else(|_| text.into())
            }
            Cell::Text(text) => text.into(),
            _ => continue,
        };
        let name = name.strip_suffix("_json").unwrap_or(name);
        fields.push((name.to_string(), value));
    }
    Ok((row.get(0)?, Json::Object(fields)))
}

/// The first items that fit, and whether that is all.
fn fitting(items: Vec<Json>, most: usize, bytes: usize) -> (Vec<Json>, bool) {
    let count = items.len();
    let mut size = 0;
    let fits = |(index, item): &(usize, Json)| {
        size += to_json_string(item).len() + 1;
        // The start is always shown.
        *index == 0 || (*index < most && size <= bytes)
    };
    let shown: Vec<_> = items.into_iter().enumerate().take_while(fits).collect();
    let all = shown.len() == count;
    (shown.into_iter().map(|(_, item)| item).collect(), all)
}

fn wrong(message: &str) -> ErrorEnvelope {
    let hint = "DESIGN.md 3.1.2 describes provenance.record. Nothing was recorded.";
    ErrorEnvelope::new("OBJ_REQUEST_INVALID", Category::Validation, message, hint).exit(2)
}

fn broken(error: &rusqlite::Error) -> ErrorEnvelope {
    let hint = "Everything else still works. If provenance.db in the state directory of \
                objstored is damaged, move it away.";
    unavailable("The record of what made what", &error.to_string(), hint)
}

/// `kind:name`, such as `file:/etc/passwd`.
fn is_uri(text: &str) -> bool {
    let kind = |kind: &str| !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_lowercase());
    let parts = text.split_once(':');
    parts.is_some_and(|(before, after)| kind(before) && !after.is_empty())
}

/// The value of one field as it is stored.
fn cell(name: &str, value: &Json) -> Result<Cell, ErrorEnvelope> {
    let not = |what: &str| wrong(&format!("`{name}` is not {what}."));
    match name {
        "pid" | "parent_edge_id" => match value.as_i64().filter(|number| *number > 0) {
            Some(number) => Ok(Cell::Integer(number)),
            None => Err(not("a whole number from 1")),
        },
        "taint_json" => {
            let level = value.get("level").and_then(Json::as_str);
            match level.and_then(TaintLevel::from_name) {
                Some(_) => Ok(Cell::Text(to_json_string(value))),
                None => Err(not("an object with a `level`, such as external")),
            }
        }
        _ => {
            let text = value.as_str().ok_or_else(|| not("a string"))?;
            if text.len() > MAX_TEXT {
                return Err(not("short enough"));
            }
            let id = |id: Option<String>, what: &str| id.ok_or_else(|| not(what));
            let known = |good: bool| good.then(|| text.to_string());
            let text = match name {
                "subject_uri" | "object_uri" => id(known(is_uri(text)), "kind:name")?,
                "relation" => id(known(RELATIONS.contains(&text)), &RELATIONS.join(" or "))?,
                "task_id" => id(
                    TaskId::parse(text).ok().map(|id| id.to_string()),
                    "a task id",
                )?,
                "plan_id" => id(
                    PlanId::parse(text).ok().map(|id| id.to_string()),
                    "a plan id",
                )?,
                "step_id" => id(
                    StepId::parse(text).ok().map(|id| id.to_string()),
                    "a step id",
                )?,
                "ts" => id(known(moment::canonical(text).is_some()), "a time")?,
                "nix_ref" => id(known(text.starts_with("/nix/store/")), "in /nix/store")?,
                "cmd" => redact::text(text),
                _ => text.to_string(),
            };
            Ok(Cell::Text(text))
        }
    }
}

/// The record of what made what.
#[derive(Debug, Clone, Default)]
pub struct Provenance {
    file: Option<PathBuf>,
}

impl Provenance {
    /// Kept in `provenance.db` in this directory. Without one, nothing is known.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            file: Some(state_dir.join("provenance.db")),
        }
    }

    /// Add one edge. Gives back its number.
    ///
    /// # Errors
    ///
    /// Fails when a field is missing, unknown or wrong, and when it cannot be stored.
    pub fn record(&self, params: &Json) -> Result<i64, ErrorEnvelope> {
        let Json::Object(given) = params else {
            return Err(wrong("The parameters are not an object."));
        };
        let known = |name: &str| FIELDS.contains(&name) || name == "cap_token";
        if let Some((name, _)) = given.iter().find(|(name, _)| !known(name)) {
            return Err(wrong(&format!("There is no field {name:?}.")));
        }
        let mut cells = Vec::new();
        for name in FIELDS {
            cells.push(match params.get(name) {
                Some(value) if *value != Json::Null => cell(name, value)?,
                _ if ["subject_uri", "relation", "object_uri"].contains(&name) => {
                    return Err(wrong(&format!("`{name}` is missing.")));
                }
                _ if name == "ts" => Cell::Text(Timestamp::now().to_rfc3339()),
                _ => Cell::Null,
            });
        }
        let db = self.for_writing().map_err(|error| broken(&error))?;
        // Before the new edge is there, or it could be its own parent. Edges never go away.
        if let Some(parent) = params.get("parent_edge_id").and_then(Json::as_i64) {
            let sql = "SELECT 1 FROM provenance_edges WHERE edge_id = ?";
            let found = db.query_row(sql, [parent], |_| Ok(())).optional();
            if found.map_err(|error| broken(&error))?.is_none() {
                return Err(wrong(
                    "There is no edge with the number in `parent_edge_id`.",
                ));
            }
        }
        let places = vec!["?"; FIELDS.len()].join(", ");
        let sql = format!(
            "INSERT INTO provenance_edges ({}) VALUES ({places}) RETURNING edge_id",
            FIELDS.join(", ")
        );
        let edge = db.query_row(&sql, rusqlite::params_from_iter(cells), |row| row.get(0));
        edge.map_err(|error| broken(&error))
    }

    fn for_writing(&self) -> rusqlite::Result<Connection> {
        let Some(file) = &self.file else {
            return Err(rusqlite::Error::InvalidPath(PathBuf::new()));
        };
        // SQLite does not wait when several connections make the same new database, and
        // others could read a half-made one. So one of them makes it under another name.
        // Only one `objstored` uses the directory.
        static MAKING: Mutex<()> = Mutex::new(());
        let making = MAKING.lock().unwrap_or_else(PoisonError::into_inner);
        if !file.exists() {
            let new = file.with_extension("db.new");
            // One that a crash left. Any error comes again below.
            let _ = std::fs::remove_file(&new);
            // SQLite would make a file that others can read.
            let mut options = OpenOptions::new();
            let _ = options.append(true).create(true).mode(0o600).open(&new);
            let db = Connection::open(&new)?;
            db.execute_batch(SCHEMA)?;
            // This also moves everything from the log into the file.
            db.close().map_err(|(_, error)| error)?;
            std::fs::rename(&new, file)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(error.into()))?;
        }
        drop(making);
        let db = Connection::open(file)?;
        db.execute_batch(SCHEMA)?;
        Ok(db)
    }

    /// Follow the edges from one thing. `package` gives the package of a path.
    ///
    /// The answer has `nodes`, nearest first, all `edges` between them, and `truncated` if
    /// there is more.
    ///
    /// # Errors
    ///
    /// Fails for a name without a kind, a depth that is not allowed, and a database that
    /// cannot be read.
    pub fn lineage(
        &self,
        search: &Search<'_>,
        package: impl Fn(&str) -> Option<String> + Send + UnwindSafe + RefUnwindSafe + 'static,
    ) -> Result<Json, ErrorEnvelope> {
        if !is_uri(search.uri) || search.uri.len() > MAX_TEXT {
            let message = "This is not the name of a thing.";
            let hint = "Names look like file:/etc/passwd, package:nginx, plan:p-1 and step:s-01.";
            let code = "OBJ_REQUEST_INVALID";
            return Err(ErrorEnvelope::new(code, Category::Validation, message, hint).exit(2));
        }
        if !(1..=MAX_DEPTH).contains(&search.max_depth) {
            let message = format!("`max_depth` is not a number from 1 to {MAX_DEPTH}.");
            let hint = "The default is 5.";
            let code = "OBJ_REQUEST_INVALID";
            return Err(ErrorEnvelope::new(code, Category::Validation, &message, hint).exit(2));
        }
        self.follow(search, package).map_err(|error| broken(&error))
    }

    fn follow(
        &self,
        search: &Search<'_>,
        package: impl Fn(&str) -> Option<String> + Send + UnwindSafe + RefUnwindSafe + 'static,
    ) -> rusqlite::Result<Json> {
        let db = match self.file.as_ref().filter(|file| file.exists()) {
            Some(file) => Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?,
            None => {
                let empty = Connection::open_in_memory()?;
                empty.execute_batch(SCHEMA)?;
                empty
            }
        };
        let end = Instant::now() + LONGEST;
        db.progress_handler(1000, Some(move || Instant::now() >= end));
        let package_of = move |uri: &str| {
            let package = package(uri.strip_prefix("file:")?)?;
            Some(format!("package:{package}"))
        };
        let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
        db.create_scalar_function("package_of", 1, flags, move |context| {
            Ok(package_of(&context.get::<String>(0)?))
        })?;
        db.execute(
            &reach(search.direction),
            // One further than asked for, to see whether there is more.
            rusqlite::params![search.uri, search.max_depth + 1, MAX_STEPS, search.task],
        )?;
        let steps: u32 = db.query_row("SELECT sum(steps) FROM shown", [], |row| row.get(0))?;
        let beyond = db.execute("DELETE FROM shown WHERE depth > ?", [search.max_depth])?;

        let mut nodes = db.prepare("SELECT uri, depth FROM shown ORDER BY depth, uri")?;
        let nodes = nodes.query_map([], |row| {
            let (uri, depth): (String, u32) = (row.get(0)?, row.get(1)?);
            Ok(json_object([("uri", uri.into()), ("depth", depth.into())]))
        })?;
        let (nodes, all_nodes) =
            fitting(nodes.collect::<Result<_, _>>()?, MAX_NODES, MAX_NODE_BYTES);
        let last = "DELETE FROM shown WHERE uri NOT IN (
                        SELECT uri FROM shown ORDER BY depth, uri LIMIT ?)";
        db.execute(last, [nodes.len()])?;

        let mut edges = db.prepare(&format!("{EDGES} LIMIT {}", MAX_EDGES + 1))?;
        let edges = edges.query_map([search.task], edge)?;
        let mut edges = edges.collect::<Result<Vec<_>, _>>()?;
        if search.direction == Direction::Ancestors {
            let sql = "SELECT a.depth, a.uri, b.uri FROM shown a JOIN shown b
                       ON b.uri = package_of(a.uri)";
            let mut files = db.prepare(sql)?;
            let files = files.query_map([], |row| {
                let (file, package): (String, String) = (row.get(1)?, row.get(2)?);
                let edge = json_object([
                    ("subject_uri", file.into()),
                    ("relation", "installed_by".into()),
                    ("object_uri", package.into()),
                ]);
                Ok((row.get(0)?, edge))
            })?;
            edges.extend(files.collect::<Result<Vec<_>, _>>()?);
            edges.sort_by_key(|(depth, _)| *depth);
        }
        let edges = edges.into_iter().map(|(_, edge)| edge).collect();
        let (edges, all_edges) = fitting(edges, MAX_EDGES, MAX_EDGE_BYTES);
        let complete = beyond == 0 && steps < MAX_STEPS && all_nodes && all_edges;
        Ok(json_object([
            ("ok", true.into()),
            ("nodes", Json::Array(nodes)),
            ("edges", Json::Array(edges)),
            ("truncated", (!complete).into()),
        ]))
    }

    /// Look up many things. Opens the database if there is one.
    pub(crate) fn makers(&self) -> Result<Makers, ErrorEnvelope> {
        let file = self.file.as_ref().filter(|file| file.exists());
        let open =
            |file: &PathBuf| Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY);
        let db = file.map(open).transpose().map_err(|error| broken(&error))?;
        let makers = Makers(db);
        // Reading shows whether it is a database at all.
        makers.of("")?;
        Ok(makers)
    }
}

/// Answers who made something.
pub(crate) struct Makers(Option<Connection>);

impl Makers {
    /// The object that `uri` was last created or installed by.
    pub(crate) fn of(&self, uri: &str) -> Result<Option<String>, ErrorEnvelope> {
        let Some(db) = &self.0 else {
            return Ok(None);
        };
        let sql = "SELECT object_uri FROM provenance_edges
                   WHERE subject_uri = ? AND relation IN ('created_by', 'installed_by')
                   ORDER BY edge_id DESC LIMIT 1";
        let find = || {
            let mut statement = db.prepare_cached(sql)?;
            statement.query_row([uri], |row| row.get(0)).optional()
        };
        find().map_err(|error| broken(&error))
    }
}
