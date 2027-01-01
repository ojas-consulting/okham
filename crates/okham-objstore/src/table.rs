//! What a table has to provide. It knows nothing about SQLite.

use okham_caps::taint::{Judge, Mark};
use okham_core::ipc::Json;
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

/// One cell.
#[derive(Debug, Clone, PartialEq)]
#[allow(missing_docs)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

impl Value {
    /// The text, if it is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// As JSON.
    pub fn to_json(&self) -> Json {
        match self {
            Value::Null => Json::Null,
            Value::Int(number) => (*number).into(),
            Value::Real(number) => Json::Number(*number),
            Value::Text(text) => text.as_str().into(),
        }
    }

    /// From JSON. What SQL has no type for becomes JSON text.
    pub fn from_json(json: &Json) -> Self {
        match json {
            Json::Null => Value::Null,
            Json::Bool(value) => Value::Int((*value).into()),
            Json::Integer(number) => match i64::try_from(*number) {
                Ok(number) => Value::Int(number),
                Err(_) => Value::Real(*number as f64),
            },
            Json::Number(number) => Value::Real(*number),
            Json::String(text) => Value::Text(text.clone()),
            other => Value::Text(okham_core::ipc::to_json_string(other)),
        }
    }
}

/// Values for the `?` or the `:name` of a query.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Values {
    /// There are none.
    #[default]
    None,
    /// In the order of the `?`.
    Listed(Vec<Value>),
    /// By name, without the `:`, `@` or `$`.
    Named(Vec<(String, Value)>),
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Value::Text(text.to_string())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Value::Text(text)
    }
}

impl From<u64> for Value {
    fn from(number: u64) -> Self {
        Value::Int(i64::try_from(number).unwrap_or(i64::MAX))
    }
}

impl From<u32> for Value {
    fn from(number: u32) -> Self {
        Value::Int(number.into())
    }
}

impl From<i64> for Value {
    fn from(number: i64) -> Self {
        Value::Int(number)
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Value::Null, Into::into)
    }
}

/// One column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    /// Its name.
    pub name: Cow<'static, str>,
    /// `TEXT`, `INTEGER` or `REAL`.
    pub kind: &'static str,
    /// What it means, for `obj schema`.
    pub about: &'static str,
    /// Not data but a setting: `WHERE max_depth = 2`.
    pub setting: bool,
}

/// A comparison that a table can use to read less.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Op {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
    Like,
    Glob,
}

/// `column op value`, from the `WHERE` clause.
#[derive(Debug, Clone, PartialEq)]
pub struct Term {
    /// The name of the column.
    pub column: String,
    /// The comparison.
    pub op: Op,
    /// What it is compared with.
    pub value: Value,
}

/// What a query needs from a table. SQLite checks every row again, so a table may
/// ignore all of it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Request {
    /// All of these are true for every row that is needed.
    pub terms: Vec<Term>,
    /// The columns that are looked at.
    pub used: Vec<String>,
    /// Newest first instead of oldest first.
    pub reverse: bool,
    /// Only what is at or below these paths may be read. For [`ForTasks::Paths`].
    pub within: Option<Vec<PathBuf>>,
}

impl Request {
    /// The value that `column` has to have.
    pub fn equal(&self, column: &str) -> Option<&Value> {
        let mut terms = self.terms.iter();
        let term = terms.find(|term| term.column == column && term.op == Op::Eq)?;
        Some(&term.value)
    }

    /// Whether the query looks at `column`.
    pub fn uses(&self, column: &str) -> bool {
        self.used.iter().any(|used| used == column)
    }
}

/// Shared by everything that works on one query.
#[derive(Debug)]
pub struct Scan {
    /// Stop at this time.
    pub deadline: Instant,
    /// Processes and files that disappeared while they were read.
    pub vanished: AtomicU64,
    /// Directories this user may not read.
    denied: Mutex<BTreeSet<PathBuf>>,
    /// What an agent task was not shown everything of, see [`Scan::limit`].
    limits: Mutex<BTreeSet<String>>,
    /// Which package owns which path. The lists are long, so one query reads them once.
    pub(crate) owners: OnceLock<Arc<HashMap<String, String>>>,
    /// How far files can be trusted.
    pub(crate) judge: Mutex<Judge>,
    /// All files together that were looked at.
    files: Mutex<Option<Mark>>,
    /// Columns that are null because this user may not know, see [`Scan::unreadable`].
    unreadable: Mutex<BTreeMap<String, Unreadable>>,
    /// Places that only this daemon sees differently.
    pub(crate) hidden: OnceLock<Vec<PathBuf>>,
    failure: Mutex<Option<ErrorEnvelope>>,
}

/// A column that is null in some rows, because this user may not know what belongs there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// Table and column: `processes.cwd`.
    pub column: String,
    /// In how many of the rows that were looked at.
    pub rows: u64,
    /// How to find out in another way.
    pub hint: String,
}

impl Scan {
    /// Start one.
    pub fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            vanished: AtomicU64::new(0),
            denied: Mutex::default(),
            limits: Mutex::default(),
            owners: OnceLock::new(),
            judge: Mutex::default(),
            files: Mutex::default(),
            unreadable: Mutex::default(),
            hidden: OnceLock::new(),
            failure: Mutex::new(None),
        }
    }

    /// Whether the time is up.
    pub fn is_late(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// Remember a directory that this user may not read.
    pub fn deny(&self, dir: &Path) {
        let mut denied = self.denied.lock().unwrap_or_else(|e| e.into_inner());
        denied.insert(dir.to_path_buf());
    }

    /// How many directories were given to [`Scan::deny`], and the first `most` of them.
    pub fn denied(&self, most: usize) -> (u64, Vec<String>) {
        let denied = self.denied.lock().unwrap_or_else(|e| e.into_inner());
        let names = denied.iter().take(most);
        let names = names.map(|dir| dir.to_string_lossy().into_owned());
        (denied.len() as u64, names.collect())
    }

    /// Count a file for how far the answer can be trusted, before anything is filtered or
    /// summed up.
    pub(crate) fn taint(&self, mark: Mark) {
        let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        *files = Some(files.unwrap_or_default().join(mark));
    }

    /// The least trusted level of all files that were looked at, `None` for no file.
    pub fn files(&self) -> Option<TaintLevel> {
        let files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        files.map(Mark::level)
    }

    /// Remember that an agent task gets only `what`, such as `processes of this task`, and
    /// asked for more. It must not know whether there is more.
    pub fn limit(&self, what: String) {
        let mut limits = self.limits.lock().unwrap_or_else(|e| e.into_inner());
        limits.insert(what);
    }

    /// What was given to [`Scan::limit`].
    pub fn limits(&self) -> Vec<String> {
        let limits = self.limits.lock().unwrap_or_else(|e| e.into_inner());
        limits.iter().cloned().collect()
    }

    /// Count a row in which `column`, written as `table.column`, is null only because this
    /// user may not know. Without a word an agent takes that for an answer.
    pub fn unreadable(&self, column: &str, hint: &str) {
        let mut all = self.unreadable.lock().unwrap_or_else(|e| e.into_inner());
        let entry = all.entry(column.to_string()).or_insert_with(|| Unreadable {
            column: column.to_string(),
            rows: 0,
            hint: hint.to_string(),
        });
        entry.rows += 1;
    }

    /// What was given to [`Scan::unreadable`].
    pub fn all_unreadable(&self) -> Vec<Unreadable> {
        let all = self.unreadable.lock().unwrap_or_else(|e| e.into_inner());
        all.values().cloned().collect()
    }

    /// Count something in [`Scan::vanished`].
    pub fn count(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Remember why the query has to stop. The first reason counts.
    pub fn fail(&self, error: ErrorEnvelope) {
        let mut failure = self.failure.lock().unwrap_or_else(|e| e.into_inner());
        failure.get_or_insert(error);
    }

    /// The reason given to [`Scan::fail`].
    pub fn failure(&self) -> Option<ErrorEnvelope> {
        let failure = self.failure.lock().unwrap_or_else(|e| e.into_inner());
        failure.clone()
    }
}

/// The rows of one scan, with one value for every column.
pub type Rows = Box<dyn Iterator<Item = Vec<Value>> + Send>;

/// What agent tasks may see of a table, see [`crate::access`].
#[derive(Clone, Copy)]
pub enum ForTasks {
    /// It is public anyway.
    Everything,
    /// Only the rows for which `is_own` is true. It gets all columns and the task id.
    Own {
        /// Whether to show a row.
        is_own: fn(&[Value], &str) -> bool,
        /// The columns that this looks at. The table has to fill them in, also if the query
        /// does not use them.
        needs: &'static [&'static str],
        /// What these rows are, for [`Scan::limit`]. `None` if a task misses nothing that it
        /// could expect.
        called: Option<&'static str>,
    },
    /// What is at or below the paths in the token of the task. The table has to obey
    /// [`Request::within`].
    Paths,
    /// No row.
    Nothing,
}

/// Something that can be asked for rows.
pub trait Table: Send + Sync {
    /// The name in SQL.
    fn name(&self) -> &'static str;

    /// One sentence for `obj schema`.
    fn about(&self) -> &'static str;

    /// Every column in order.
    fn columns(&self) -> &[Column];

    /// Whether a comparison lets this table read less.
    fn narrows(&self, _column: &str, _op: Op) -> bool {
        false
    }

    /// The columns that tell two rows apart. For `a OR b` SQLite reads a table twice
    /// and uses this to notice a row that it already has. A table that ignores its
    /// request can leave it empty: then the position of a row identifies it.
    fn key(&self) -> &'static [&'static str] {
        &[]
    }

    /// A column in whose order the rows come, and can also come reversed.
    fn ordered_by(&self) -> Option<&'static str> {
        None
    }

    /// The columns that hold a time. They are compared as times, not as text.
    fn times(&self) -> &'static [&'static str] {
        &[]
    }

    /// About how many rows it has. Only the magnitude matters: SQLite uses it to decide
    /// which table of a join to read first.
    fn magnitude(&self) -> f64 {
        1_000_000.0
    }

    /// What agent tasks may see. Somebody has to decide that for every table, so without
    /// a decision it is nothing.
    fn for_tasks(&self) -> ForTasks {
        ForTasks::Nothing
    }

    /// Read the rows. Use `scan` to see when the time is up.
    ///
    /// # Errors
    ///
    /// Fails when the source is not there, or when the request asks for too much.
    fn rows(&self, request: &Request, scan: &std::sync::Arc<Scan>) -> Result<Rows, ErrorEnvelope>;
}

/// A source such as systemd or the journal does not answer.
pub fn unavailable(what: &str, reason: &str, hint: &str) -> ErrorEnvelope {
    let message = format!("{what} cannot be read: {reason}.");
    ErrorEnvelope::new("OBJ_BACKEND_UNAVAILABLE", Category::Backend, &message, hint)
        .exit(1)
        .retryable()
}
