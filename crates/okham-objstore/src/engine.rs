//! Read-only SQL over [`Table`]s (ST-OBJ.1, ST-OBJ.2).
//!
//! Every query gets an empty in-memory database of its own. An authorizer allows
//! reading and nothing else, and a deadline ends what takes too long.

use crate::table::{Scan, Table, Unreadable, Value, Values};
use crate::tables::files::UNBOUNDED;
use crate::vtab::{register, Source};
use crate::whole::asked_for;
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::{Null, ValueRef};
use rusqlite::{Batch, Connection, ErrorCode, Statement};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a query may take if nothing else is said.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Name at most this many directories that could not be read.
const MOST_DENIED: usize = 10;

/// SQLite looks at the clock after this many of its steps.
const STEPS_BETWEEN_CHECKS: i32 = 1000;

/// Gets the names of the columns and one row. An error stops the query.
pub type OnRow<'a> = dyn FnMut(&[String], Vec<Value>) -> Result<(), ErrorEnvelope> + 'a;

/// A set of tables that can be queried.
#[derive(Clone)]
pub struct Engine {
    tables: Vec<Arc<dyn Table>>,
}

/// What is known about a query apart from its rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// The names of the result columns.
    pub columns: Vec<String>,
    /// The tables that were read.
    pub tables: Vec<String>,
    /// How long it took.
    pub elapsed_ms: u64,
    /// Processes or files that disappeared meanwhile.
    pub vanished: u64,
    /// Directories that could not be read. The result may miss something.
    pub denied: u64,
    /// The first of them.
    pub denied_paths: Vec<String>,
    /// Columns that are null where this user may not know.
    pub unreadable: Vec<Unreadable>,
    /// What an agent task saw instead of everything that it asked for.
    pub limited_to: Vec<String>,
    /// The least trusted of the files that were looked at, if any.
    pub files: Option<TaintLevel>,
}

impl Engine {
    /// An engine for these tables.
    pub fn new(tables: Vec<Arc<dyn Table>>) -> Self {
        Self { tables }
    }

    /// The tables.
    pub fn tables(&self) -> &[Arc<dyn Table>] {
        &self.tables
    }

    /// Run one `SELECT`. `row` gets every row and can stop the query with an error.
    ///
    /// # Errors
    ///
    /// Fails when the query is not a single reading statement, is wrong, takes longer
    /// than `timeout`, or when a table or `row` fails.
    pub fn query(
        &self,
        sql: &str,
        timeout: Duration,
        row: &mut OnRow<'_>,
    ) -> Result<Facts, ErrorEnvelope> {
        self.query_with(sql, &Values::None, timeout, row)
    }

    /// The same with values that are not part of the text.
    ///
    /// # Errors
    ///
    /// Fails like [`Engine::query`], and when there are more or fewer values than places.
    pub fn query_with(
        &self,
        sql: &str,
        values: &Values,
        timeout: Duration,
        row: &mut OnRow<'_>,
    ) -> Result<Facts, ErrorEnvelope> {
        let start = Instant::now();
        let session = Session::open(&self.tables, start + timeout)?;
        let mut facts = Facts::default();
        let result = session.run(sql, values, &mut facts, row);
        facts.tables = session.tables_read();
        facts.elapsed_ms = start.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
        facts.vanished = session.scan.vanished.load(Ordering::Relaxed);
        (facts.denied, facts.denied_paths) = session.scan.denied(MOST_DENIED);
        facts.unreadable = session.scan.all_unreadable();
        facts.limited_to = session.scan.limits();
        facts.files = session.scan.files();
        result.map(|()| facts).map_err(|mut error| {
            let runs = (error.code == UNBOUNDED).then(|| asked_for(sql)).flatten();
            if let Some(runs) = runs {
                error.hint = format!(
                    "Name a place, such as path LIKE '/etc/%' or dir = '/etc'. Or read all of it, \
                     as `find /` does: {runs}"
                );
            }
            error
        })
    }

    /// How SQLite would run `sql`, one line per step, and the tables it would read.
    /// Reads no rows.
    ///
    /// # Errors
    ///
    /// Fails like [`Engine::query`].
    pub fn explain(&self, sql: &str) -> Result<(Vec<String>, Vec<String>), ErrorEnvelope> {
        explain_with(sql, &mut |sql, row| self.query(sql, DEFAULT_TIMEOUT, row))
    }
}

/// Something that runs a query.
type Run<'a> = dyn FnMut(&str, &mut OnRow<'_>) -> Result<Facts, ErrorEnvelope> + 'a;

/// [`Engine::explain`], with `run` in place of [`Engine::query`].
pub(crate) fn explain_with(
    sql: &str,
    run: &mut Run<'_>,
) -> Result<(Vec<String>, Vec<String>), ErrorEnvelope> {
    let mut plan = Vec::new();
    let facts = run(&format!("EXPLAIN QUERY PLAN {sql}"), &mut |_, row| {
        plan.extend(row.last().and_then(Value::as_str).map(str::to_string));
        Ok(())
    })?;
    Ok((plan, facts.tables))
}

/// What the authorizer saw.
#[derive(Debug, Default)]
struct Seen {
    denied: Option<String>,
    tables: Vec<String>,
}

struct Session {
    connection: Connection,
    scan: Arc<Scan>,
    seen: Arc<Mutex<Seen>>,
}

impl Session {
    fn open(tables: &[Arc<dyn Table>], deadline: Instant) -> Result<Self, ErrorEnvelope> {
        let scan = Arc::new(Scan::new(deadline));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let prepare = || -> rusqlite::Result<Connection> {
            let connection = Connection::open_in_memory()?;
            connection.pragma_update(None, "temp_store", "MEMORY")?;
            connection.create_collation(crate::moment::COLLATION, crate::moment::compare)?;
            for table in tables {
                let source = Source {
                    table: Arc::clone(table),
                    scan: Arc::clone(&scan),
                };
                register(&connection, source)?;
            }
            connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
            connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024);
            connection.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 256 * 1024);
            connection.progress_handler(
                STEPS_BETWEEN_CHECKS,
                Some(move || Instant::now() >= deadline),
            );
            let seen = Arc::clone(&seen);
            connection.authorizer(Some(move |context: AuthContext<'_>| {
                let mut seen = seen.lock().unwrap_or_else(|error| error.into_inner());
                authorize(&context.action, &mut seen)
            }));
            Ok(connection)
        };
        let connection = prepare().map_err(|error| {
            let message = format!("SQLite did not start: {error}.");
            let hint = "This is a fault in objstored. Try again.";
            ErrorEnvelope::new("OBJ_INTERNAL", Category::Internal, &message, hint).exit(1)
        })?;
        Ok(Self {
            connection,
            scan,
            seen,
        })
    }

    fn tables_read(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap_or_else(|error| error.into_inner());
        seen.tables.clone()
    }

    fn run(
        &self,
        sql: &str,
        values: &Values,
        facts: &mut Facts,
        row: &mut OnRow<'_>,
    ) -> Result<(), ErrorEnvelope> {
        let explain = |error: rusqlite::Error| self.explain(&error);
        let mut batch = Batch::new(&self.connection, sql);
        let mut statement = batch.next().map_err(explain)?.ok_or_else(|| {
            let hint = "For example: SELECT name, version FROM packages LIMIT 5";
            ErrorEnvelope::new(
                "OBJ_QUERY_INVALID",
                Category::Validation,
                "The query is empty.",
                hint,
            )
            .exit(2)
        })?;
        if batch.next().map_err(explain)?.is_some() {
            return Err(forbidden("more than one statement"));
        }
        if !statement.readonly() {
            return Err(forbidden("a statement that writes"));
        }
        facts.columns = statement
            .column_names()
            .into_iter()
            .map(str::to_string)
            .collect();
        let width = facts.columns.len();
        for (place, value) in places(&statement, values)? {
            let bound = match value {
                Value::Null => statement.raw_bind_parameter(place, Null),
                Value::Int(number) => statement.raw_bind_parameter(place, number),
                Value::Real(number) => statement.raw_bind_parameter(place, number),
                Value::Text(text) => statement.raw_bind_parameter(place, text),
            };
            bound.map_err(explain)?;
        }
        let mut rows = statement.raw_query();
        while let Some(found) = rows.next().map_err(explain)? {
            let cell = |index| {
                found.get_ref(index).map(|value| match value {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(number) => Value::Int(number),
                    ValueRef::Real(number) => Value::Real(number),
                    ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
                        Value::Text(String::from_utf8_lossy(bytes).into_owned())
                    }
                })
            };
            let cells: rusqlite::Result<Vec<_>> = (0..width).map(cell).collect();
            row(&facts.columns, cells.map_err(explain)?)?;
        }
        Ok(())
    }

    /// Find out what an error of SQLite means for the caller.
    fn explain(&self, error: &rusqlite::Error) -> ErrorEnvelope {
        if let Some(failure) = self.scan.failure() {
            return failure;
        }
        let seen = self.seen.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(denied) = &seen.denied {
            return forbidden(denied);
        }
        if self.scan.is_late() || error.sqlite_error_code() == Some(ErrorCode::OperationInterrupted)
        {
            return timed_out();
        }
        if error.sqlite_error_code() == Some(ErrorCode::OutOfMemory) {
            return crate::worker::too_large();
        }
        let reason = match error {
            rusqlite::Error::SqliteFailure(_, Some(message)) => message.clone(),
            other => other.to_string(),
        };
        if reason.contains("may not be modified") {
            return forbidden("a statement that writes");
        }
        let hint = if reason.contains("no such table") {
            "`obj schema` lists the tables."
        } else if reason.contains("no such column") {
            "`obj schema TABLE` lists its columns."
        } else {
            "The language is that of SQLite: https://sqlite.org/lang_select.html"
        };
        let message = format!("The query is wrong: {reason}.");
        ErrorEnvelope::new("OBJ_QUERY_INVALID", Category::Validation, &message, hint).exit(2)
    }
}

/// Which value belongs to which place of the query. SQLite would take a missing one for NULL.
fn places<'a>(
    statement: &Statement<'_>,
    values: &'a Values,
) -> Result<Vec<(usize, &'a Value)>, ErrorEnvelope> {
    let count = statement.parameter_count();
    let wrong = |message: &str| {
        let hint = "`params` is a list with one value for each ?, or an object for :name.";
        ErrorEnvelope::new("OBJ_QUERY_INVALID", Category::Validation, message, hint).exit(2)
    };
    let Values::Named(named) = values else {
        let listed: &[Value] = match values {
            Values::Listed(listed) => listed,
            _ => &[],
        };
        if listed.len() != count {
            let plural = if count == 1 { "" } else { "s" };
            let given = listed.len();
            return Err(wrong(&format!(
                "The query needs {count} value{plural}, and got {given}."
            )));
        }
        return Ok((1..).zip(listed).collect());
    };
    let mut used = Vec::new();
    let mut all = Vec::new();
    for place in 1..=count {
        let name = statement.parameter_name(place).unwrap_or("?");
        let value = named.iter().find(|(key, _)| name.get(1..) == Some(key));
        let (key, value) = value.ok_or_else(|| wrong(&format!("There is no value for {name}.")))?;
        used.push(key);
        all.push((place, value));
    }
    match named.iter().find(|(key, _)| !used.contains(&key)) {
        Some((key, _)) => Err(wrong(&format!("The query has no place for {key:?}."))),
        None => Ok(all),
    }
}

/// The query did not end in time.
pub(crate) fn timed_out() -> ErrorEnvelope {
    ErrorEnvelope::new(
        "OBJ_QUERY_TIMEOUT",
        Category::Timeout,
        "The query took too long and was stopped.",
        "Narrow it, for example WHERE path LIKE '/etc/%' or WHERE unit = '...', or allow more \
         time with --timeout.",
    )
    .exit(124)
    .retryable()
}

fn forbidden(what: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        "OBJ_QUERY_FORBIDDEN",
        Category::Security,
        &format!("Only reading is allowed, and this is {what}."),
        "Use a single SELECT. To change the system, run the command for it.",
    )
    .exit(126)
}

fn authorize(action: &AuthAction<'_>, seen: &mut Seen) -> Authorization {
    let denied = match action {
        AuthAction::Select | AuthAction::Recursive => return Authorization::Allow,
        AuthAction::Read { table_name, .. } => {
            if !table_name.is_empty() && !seen.tables.iter().any(|name| name == table_name) {
                seen.tables.push((*table_name).to_string());
            }
            return Authorization::Allow;
        }
        AuthAction::Function { function_name } => match *function_name {
            "load_extension" => "a call of load_extension".to_string(),
            _ => return Authorization::Allow,
        },
        other => {
            // `Pragma { pragma_name: "...", ... }` and so on: the first word says it.
            let name = format!("{other:?}");
            let name = name.split([' ', '{', '(']).next().unwrap_or("");
            format!("a statement of another kind ({name})")
        }
    };
    seen.denied.get_or_insert(denied);
    Authorization::Deny
}
