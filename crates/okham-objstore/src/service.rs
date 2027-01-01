//! What `objstored` answers (ST-OBJ.15, `DESIGN.md` §3.1.2).
//!
//! | Method | Does |
//! |---|---|
//! | `query`, `explain` | SQL over the system |
//! | `schema.list`, `schema.describe` | which tables and columns there are |
//! | `handle.inspect`, `.read`, `.query`, `.drop` | use a stored result |
//! | `handle.list` | the stored results of the caller |
//! | `handle.pin`, `.unpin` | keep one until it is dropped, not for agent tasks |
//! | `handle.create`, `.append`, `.commit` | store one, for `databus` |
//! | `provenance.record` | say what made what, for the daemons that change the system |
//! | `provenance.lineage` | what made a thing, or what it made |
//! | `changes.since` | which files and packages have changed, not for agent tasks |
//! | `health` | for `okhamctl doctor` and systemd |
//!
//! An agent task adds its token as `cap_token` to every call but `schema.*` and `health`.
//!
//! A failure is an answer too: a `databus.error.v1` object in `result`. JSON-RPC
//! errors are left for calls that are not understood at all.

use crate::access::{TaskAccess, DOOR};
use crate::changes::{is_plain, Ask as Since, Cursor, Feed};
use crate::engine::{explain_with, Engine, Facts, OnRow, DEFAULT_TIMEOUT};
use crate::handles::{Draft, Meta, Store, FORMAT};
use crate::mounts::{hidden, OWN, SYSTEM};
use crate::provenance::{Direction, Provenance, Search};
use crate::table::{Column, Op, Request, Scan, Table, Value};
use crate::tables::{self, files::Files};
use crate::worker::{values, Asker, Question, Workers};
use okham_caps::client::Permit;
use okham_caps::peer::{foreign, owner, permission_denied, Ask, Peer};
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::Caller;
use okham_core::health::{HealthReporter, HealthStatus};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, to_json_string, Json, Router};
use okham_core::redact;
use okham_core::seams::AuditEvent;
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Show at most this many bytes of rows if nothing else is said.
pub const MAX_INLINE_BYTES: usize = 16 * 1024;
/// Show at most this many rows if nothing else is said.
pub const MAX_INLINE_ROWS: usize = 100;

/// An answer has to fit into one frame of 1 MiB, whatever the caller asks for.
const INLINE_CEILING: usize = 512 * 1024;
const LONGEST_TIMEOUT: Duration = Duration::from_secs(300);
const PAGE_ROWS: u64 = 50;
const SAMPLE_ROWS: usize = 3;
const SAMPLE_BYTES: usize = 1024;
/// Results that are being written at the same time.
const MAX_DRAFTS: usize = 32;
/// How many of them can belong to one caller, so that there is room for others.
const MAX_DRAFTS_PER_OWNER: usize = 8;
/// Queries that run at the same time, for one caller and for all.
const MAX_QUERIES_PER_OWNER: usize = 8;
const MAX_QUERIES: usize = 32;
/// Changes in one answer.
const MAX_CHANGES: u64 = 1000;
/// How many characters of a query are written to the audit log.
const MAX_NOTED_SQL: usize = 2000;
/// How many characters of where a result came from are in the list of handles.
const MAX_LISTED_SOURCE: usize = 120;
/// How far to follow what made what.
const DEFAULT_DEPTH: u64 = 5;
/// A draft without news for this long was given up.
const DRAFT_PATIENCE: Duration = Duration::from_secs(600);

type Answer = Result<Json, ErrorEnvelope>;
type Observe = dyn Fn(&TaskId, TaintLevel) -> Result<(), ErrorEnvelope> + Send + Sync;

/// The state behind the methods.
pub struct Service {
    engine: Engine,
    store: Store,
    provenance: Provenance,
    feed: Feed,
    drafts: Mutex<HashMap<String, Writing>>,
    /// The users of the daemons that store for others.
    planes: Vec<u32>,
    workers: Option<Workers>,
    /// What agent tasks may see.
    access: TaskAccess,
    /// Whether a token is good, and for what.
    permits: Box<Ask>,
    /// Remembers the most tainted data that a task was given.
    observer: Box<Observe>,
    /// How many queries each owner has running.
    running: Mutex<HashMap<String, usize>>,
    audit: Option<Arc<AuditTrail>>,
}

/// One running query. Dropping it makes room for another.
struct Turn<'a> {
    running: &'a Mutex<HashMap<String, usize>>,
    owner: String,
}

impl<'a> Turn<'a> {
    fn take(
        running: &'a Mutex<HashMap<String, usize>>,
        owner: &str,
    ) -> Result<Self, ErrorEnvelope> {
        let mut counts = running.lock().unwrap_or_else(PoisonError::into_inner);
        let own = counts.get(owner).copied().unwrap_or(0);
        if own >= MAX_QUERIES_PER_OWNER || counts.values().sum::<usize>() >= MAX_QUERIES {
            return Err(busy("Too many queries are running at the same time."));
        }
        counts.insert(owner.to_string(), own + 1);
        Ok(Self {
            running,
            owner: owner.to_string(),
        })
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut counts = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        match counts.get_mut(&self.owner) {
            Some(count) if *count > 1 => *count -= 1,
            _ => {
                counts.remove(&self.owner);
            }
        }
    }
}

fn busy(message: &str) -> ErrorEnvelope {
    let hint = "Try again when some of them are done.";
    ErrorEnvelope::new("OBJ_BUSY", Category::Conflict, message, hint)
        .exit(1)
        .retryable()
}

fn no_capsd() -> ErrorEnvelope {
    let message = "There is no capsd that could say what this task may do.";
    let hint = "objstored needs --caps-socket.";
    ErrorEnvelope::new("CAP_CAPSD_UNREACHABLE", Category::Backend, message, hint).exit(1)
}

fn wrong_request(message: &str) -> ErrorEnvelope {
    let hint = "See the methods of objstore in DESIGN.md, or use the `obj` command.";
    ErrorEnvelope::new("OBJ_REQUEST_INVALID", Category::Validation, message, hint).exit(2)
}

fn text<'a>(params: &'a Json, key: &str) -> Result<&'a str, ErrorEnvelope> {
    let value = params.get(key).and_then(Json::as_str);
    value.ok_or_else(|| wrong_request(&format!("`{key}` is missing or not a string.")))
}

fn number(params: &Json, key: &str) -> Result<Option<u64>, ErrorEnvelope> {
    match params.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(value) => match value.as_i64().and_then(|n| u64::try_from(n).ok()) {
            Some(number) => Ok(Some(number)),
            None => Err(wrong_request(&format!(
                "`{key}` is not a whole number from 0."
            ))),
        },
    }
}

/// A list of texts, or nothing if it was not given.
fn texts(params: &Json, key: &str) -> Result<Option<Vec<String>>, ErrorEnvelope> {
    let wrong = || wrong_request(&format!("`{key}` is not a list of texts."));
    match params.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Array(list)) => {
            let texts = list.iter().map(|one| one.as_str().map(ToString::to_string));
            texts.collect::<Option<_>>().map(Some).ok_or_else(wrong)
        }
        Some(_) => Err(wrong()),
    }
}

struct Limits {
    bytes: usize,
    rows: usize,
    timeout: Duration,
}

impl Limits {
    fn of(params: &Json) -> Result<Self, ErrorEnvelope> {
        let size = |key, default: usize| {
            let number = number(params, key)?;
            Ok(number.map_or(default, |n| usize::try_from(n).unwrap_or(usize::MAX)))
        };
        let timeout = number(params, "timeout_ms")?.map_or(DEFAULT_TIMEOUT, Duration::from_millis);
        Ok(Self {
            bytes: size("max_inline_bytes", MAX_INLINE_BYTES)?.min(INLINE_CEILING),
            rows: size("max_inline_rows", MAX_INLINE_ROWS)?,
            timeout: timeout.min(LONGEST_TIMEOUT),
        })
    }
}

fn cells(row: &[Value]) -> Json {
    Json::Array(row.iter().map(Value::to_json).collect())
}

/// Names for the columns of a stored result, all different.
fn unique(columns: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for column in columns {
        let mut name = column.clone();
        let mut count = 1;
        while names.contains(&name) {
            count += 1;
            name = format!("{column}_{count}");
        }
        names.push(name);
    }
    names
}

/// Whether this system has a user with this number. `getent` also knows those that are not in
/// the file.
fn is_user(uid: u32) -> bool {
    let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let number = uid.to_string();
    let local = |line: &str| line.split(':').nth(2) == Some(&number);
    users.lines().any(local)
        || std::process::Command::new("getent")
            .args(["passwd", &number])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
}

/// A result that is not finished.
struct Writing {
    draft: Draft,
    /// Who writes it. It can be for somebody else.
    writer: String,
    last: Instant,
}

impl Writing {
    fn new(draft: Draft, writer: String) -> Self {
        let last = Instant::now();
        Self {
            draft,
            writer,
            last,
        }
    }
}

impl Service {
    /// Answer with `engine` and keep long results in `store`.
    pub fn new(engine: Engine, store: Store) -> Self {
        let state_dir = store.dir().parent();
        Self {
            engine,
            provenance: state_dir.map(Provenance::new).unwrap_or_default(),
            feed: Feed::new(Path::new("/var/lib/dpkg")),
            store,
            drafts: Mutex::new(HashMap::new()),
            planes: Vec::new(),
            workers: None,
            access: TaskAccess::default(),
            permits: Box::new(|_, _| Err(no_capsd())),
            observer: Box::new(|_, _| Err(no_capsd())),
            running: Mutex::default(),
            audit: None,
        }
    }

    /// Take the changes from this.
    pub fn with_feed(mut self, feed: Feed) -> Self {
        self.feed = feed;
        self
    }

    /// Ask this about the token of a task, with the process id of the caller. Without it no
    /// task gets in.
    pub fn with_permits(
        mut self,
        ask: impl Fn(u32, &str) -> Result<Permit, ErrorEnvelope> + Send + Sync + 'static,
    ) -> Self {
        self.permits = Box::new(ask);
        self
    }

    /// Tell this about data that is more tainted than all that a task was given before. When
    /// it fails, the task does not get the data.
    pub fn with_observer(
        mut self,
        observe: impl Fn(&TaskId, TaintLevel) -> Result<(), ErrorEnvelope> + Send + Sync + 'static,
    ) -> Self {
        self.observer = Box::new(observe);
        self
    }

    /// The daemons that run as these users may store results for others.
    pub fn with_planes(mut self, uids: Vec<u32>) -> Self {
        self.planes = uids;
        self
    }

    /// Whether this is a daemon that may store for others: by the user that the kernel names,
    /// and never a task.
    fn is_plane(&self, caller: &Peer<'_>) -> bool {
        caller.task_id().is_none() && self.planes.contains(&caller.credentials().uid)
    }

    /// Write down who asked what.
    pub fn with_audit(mut self, audit: Arc<AuditTrail>) -> Self {
        self.audit = Some(audit);
        self
    }

    fn note(&self, caller: &Caller, method: &str, params: &Json, answer: &Answer) {
        let Some(audit) = &self.audit else {
            return;
        };
        let refused = [Category::Permission, Category::Security];
        let kind = match answer {
            Err(error) if refused.contains(&error.category) => "query.refused",
            _ => "query.asked",
        };
        let sql = params.get("sql").and_then(Json::as_str);
        if sql.is_none() && kind == "query.asked" {
            return;
        }
        let sql = sql.map(|sql| redact::text(sql).chars().take(MAX_NOTED_SQL).collect());
        let sql: Option<String> = sql;
        let detail = json_object([
            ("uid", i64::from(caller.credentials().uid).into()),
            ("method", method.into()),
            ("sql", sql.into()),
            (
                "error",
                answer.as_ref().err().map(|e| e.code.clone()).into(),
            ),
        ]);
        let event = match caller.task_id() {
            Some(task) => AuditEvent::new(task, kind, detail),
            None => AuditEvent::on_host(kind, detail),
        };
        // Nothing was changed, so the answer does not have to be held back.
        if let Err(error) = audit.record(&owner(caller), &event) {
            eprintln!("objstored: the audit log does not work: {error}");
        }
    }

    /// Run every query in a process of its own, as the daemon has to. Without this, one
    /// query can take all time and memory. The engine then only says which tables exist.
    pub fn with_workers(mut self, workers: Workers) -> Self {
        self.workers = Some(workers);
        self
    }

    /// Open these tables to agent tasks, see [`TaskAccess::parse`].
    ///
    /// # Errors
    ///
    /// Fails for a name that is no table.
    pub fn allow_tasks(mut self, names: &str) -> Result<Self, String> {
        self.access = TaskAccess::parse(names, &self.engine)?;
        Ok(self)
    }

    fn run(
        &self,
        caller: &Peer<'_>,
        engine: &Engine,
        question: &Question<'_>,
        row: &mut OnRow<'_>,
    ) -> Result<Facts, ErrorEnvelope> {
        // A mistake in them needs no worker.
        let values = values(question.params)?;
        let _turn = Turn::take(&self.running, &owner(caller))?;
        // A stored result belongs to the caller, and the tables of the system may not.
        let task = caller.task_id().filter(|_| question.stored.is_none());
        let task = task.map(ToString::to_string);
        let question = Question {
            task: task.as_deref().map(|task| Asker {
                task,
                access: &self.access,
                paths: caller.paths(),
            }),
            ..*question
        };
        match (&self.workers, question.task) {
            (Some(workers), _) => workers.query(&question, &self.store, row),
            (None, None) => engine.query_with(question.sql, &values, question.timeout, row),
            (None, Some(asker)) => {
                let engine = asker.access.view(engine, asker.task, asker.paths);
                engine.query_with(question.sql, &values, question.timeout, row)
            }
        }
    }

    /// Every method, ready to be served.
    pub fn router(self) -> Router {
        type Method = fn(&Service, &Peer<'_>, &Json) -> Answer;
        const METHODS: [(&str, Method); 17] = [
            ("query", Service::query),
            ("explain", Service::explain),
            ("schema.list", Service::schema_list),
            ("schema.describe", Service::schema_describe),
            ("handle.inspect", Service::handle_inspect),
            ("handle.read", Service::handle_read),
            ("handle.query", Service::handle_query),
            ("handle.drop", Service::handle_drop),
            ("handle.list", Service::handle_list),
            ("handle.pin", |service, caller, params| {
                service.handle_pin(caller, params, true)
            }),
            ("handle.unpin", |service, caller, params| {
                service.handle_pin(caller, params, false)
            }),
            ("handle.create", Service::handle_create),
            ("provenance.record", Service::provenance_record),
            ("provenance.lineage", Service::provenance_lineage),
            ("changes.since", Service::changes_since),
            ("handle.append", Service::handle_append),
            ("handle.commit", Service::handle_commit),
        ];
        let service = Arc::new(self);
        let mut router = Router::new();
        for (name, method) in METHODS {
            let service = Arc::clone(&service);
            router.register(name, move |caller, params| {
                // They say nothing about this system.
                let answer = if name.starts_with("schema.") {
                    method(&service, &Peer::unchecked(caller), params)
                } else {
                    Peer::admit(caller, params, &DOOR, &*service.permits)
                        .and_then(|peer| method(&service, &peer, params))
                };
                service.note(caller, name, params, &answer);
                Ok(answer.unwrap_or_else(|error| error.to_json()))
            });
        }
        HealthReporter::new("objstored").register(&mut router, HealthStatus::default);
        router
    }

    fn query(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let source = text(params, "sql")?;
        let taint = |facts: &Facts| tables::taint_of(source, facts);
        self.answer(&self.engine, source, source, None, caller, params, &taint)
    }

    /// Run a query and show its rows, or store them if there are too many. `stored` is the
    /// handle that it is about, if any.
    #[allow(clippy::too_many_arguments)]
    fn answer(
        &self,
        engine: &Engine,
        sql: &str,
        source: &str,
        stored: Option<&str>,
        caller: &Peer<'_>,
        params: &Json,
        taint: &dyn Fn(&Facts) -> TaintLevel,
    ) -> Answer {
        let limits = Limits::of(params)?;
        let mut shown: Vec<Vec<Value>> = Vec::new();
        let mut size = 0;
        let mut names: Vec<String> = Vec::new();
        let mut draft: Option<Draft> = None;
        let store_row = |draft: &mut Draft, names: &[String], row: &[Value]| {
            let pairs = names.iter().cloned().zip(row.iter().map(Value::to_json));
            draft.add(&Json::Object(pairs.collect()))
        };
        let owner = owner(caller);
        let question = Question {
            sql,
            params: params.get("params").unwrap_or(&Json::Null),
            timeout: limits.timeout,
            stored: stored.map(|handle| (handle, owner.as_str())),
            task: None, // `run` fills it in.
        };
        let facts = self.run(caller, engine, &question, &mut |columns, row| {
            if names.is_empty() {
                names = unique(columns);
            }
            if draft.is_none() {
                size += to_json_string(&cells(&row)).len() + 1;
                if size <= limits.bytes && shown.len() < limits.rows {
                    shown.push(row);
                    return Ok(());
                }
                // The level is not certain before the end, so assume the worst.
                let level = TaintLevel::External.name();
                let mut new = self.store.create(&owner, source, level)?;
                for row in &shown {
                    store_row(&mut new, &names, row)?;
                }
                draft = Some(new);
            }
            match &mut draft {
                Some(draft) => store_row(draft, &names, &row),
                None => Ok(()),
            }
        })?;
        let taint = taint(&facts);
        if let Some(task) = caller.task_id().filter(|_| taint > caller.max_taint_read()) {
            (self.observer)(task, taint)?;
        }
        let stored = match draft {
            None => None,
            Some(mut draft) => {
                draft.set_taint(taint.name());
                Some(draft.commit()?)
            }
        };
        Ok(match stored {
            Some(meta) => stored_result(&meta, &shown, &facts, taint),
            None => inline_result(&shown, &facts, taint),
        })
    }

    fn explain(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let (plan, tables) = explain_with(text(params, "sql")?, &mut |sql, row| {
            let question = Question {
                sql,
                params: params.get("params").unwrap_or(&Json::Null),
                timeout: DEFAULT_TIMEOUT,
                stored: None,
                task: None,
            };
            self.run(caller, &self.engine, &question, row)
        })?;
        Ok(json_object([
            ("ok", true.into()),
            ("plan", plan.into()),
            ("tables_accessed", tables.into()),
        ]))
    }

    fn schema_list(&self, _: &Peer<'_>, _: &Json) -> Answer {
        let describe = |table: &Arc<dyn Table>| {
            json_object([
                ("name", table.name().into()),
                ("about", table.about().into()),
            ])
        };
        let tables = self.engine.tables().iter().map(describe).collect();
        Ok(json_object([
            ("ok", true.into()),
            ("tables", Json::Array(tables)),
        ]))
    }

    fn schema_describe(&self, _: &Peer<'_>, params: &Json) -> Answer {
        let name = text(params, "table")?;
        let table = self
            .engine
            .tables()
            .iter()
            .find(|table| table.name() == name);
        let table = table.ok_or_else(|| {
            let message = format!("There is no table {name:?}.");
            let hint = "`obj schema` lists the tables.";
            ErrorEnvelope::new("OBJ_NOT_FOUND", Category::NotFound, &message, hint).exit(1)
        })?;
        let describe = |column: &Column| {
            json_object([
                ("name", column.name.as_ref().into()),
                ("type", column.kind.into()),
                ("about", column.about.into()),
            ])
        };
        let columns = table.columns().iter().map(describe).collect();
        Ok(json_object([
            ("ok", true.into()),
            ("table", name.into()),
            ("about", table.about().into()),
            ("columns", Json::Array(columns)),
        ]))
    }

    fn handle_inspect(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let meta = self.store.meta(text(params, "handle")?, &owner(caller))?;
        Ok(json_object([
            ("ok", true.into()),
            ("handle", meta.handle.as_str().into()),
            ("source", meta.source.as_str().into()),
            ("matches", meta.rows.into()),
            ("bytes", meta.bytes.into()),
            ("bytes_stored", meta.bytes_stored.into()),
            ("format", FORMAT.into()),
            ("columns", meta.columns.clone().into()),
            ("expires_at", meta.expires_at().into()),
            ("pinned", meta.pinned.into()),
            ("taint", meta.taint.as_str().into()),
        ]))
    }

    fn handle_read(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let limits = Limits::of(params)?;
        let offset = number(params, "offset")?.unwrap_or(0);
        let limit = number(params, "limit")?.unwrap_or(PAGE_ROWS);
        let (meta, mut rows) = self.store.rows(text(params, "handle")?, &owner(caller))?;
        rows.skip_rows(offset);
        let mut page: Vec<Json> = Vec::new();
        let mut size = 0;
        for row in rows {
            let cell = |column: &String| row.get(column).cloned().unwrap_or(Json::Null);
            let row = Json::Array(meta.columns.iter().map(cell).collect());
            size += to_json_string(&row).len() + 1;
            // At least one, or a long row could never be read.
            if page.len() as u64 >= limit || (size > limits.bytes && !page.is_empty()) {
                break;
            }
            page.push(row);
        }
        let next = offset + page.len() as u64;
        let more = !page.is_empty() && next < meta.rows;
        Ok(json_object([
            ("ok", true.into()),
            ("columns", meta.columns.clone().into()),
            ("rows", Json::Array(page)),
            ("next_offset", more.then_some(next).into()),
            ("total_matches", meta.rows.into()),
            ("taint", meta.taint.as_str().into()),
        ]))
    }

    fn handle_query(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let (handle, sql) = (text(params, "handle")?, text(params, "sql")?);
        let meta = self.store.meta(handle, &owner(caller))?;
        let level = TaintLevel::from_name(&meta.taint).unwrap_or(TaintLevel::External);
        // SQLite does not take more columns than this.
        if meta.columns.len() > 2000 {
            return Err(wrong_request(
                "This result has too many columns for SQL. Use handle.read.",
            ));
        }
        let table = Stored::open(self.store.clone(), handle, &owner(caller))?;
        let engine = Engine::new(vec![Arc::new(table)]);
        let source = format!("{handle}: {sql}");
        self.answer(&engine, sql, &source, Some(handle), caller, params, &|_| {
            level
        })
    }

    fn handle_drop(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        self.store
            .drop_handle(text(params, "handle")?, &owner(caller))?;
        Ok(json_object([("ok", true.into()), ("dropped", true.into())]))
    }

    fn handle_list(&self, caller: &Peer<'_>, _: &Json) -> Answer {
        let all = self.store.list(&owner(caller));
        let rows = all.iter().take(MAX_INLINE_ROWS).map(|meta| {
            let source: String = meta.source.chars().take(MAX_LISTED_SOURCE).collect();
            Json::Array(vec![
                meta.handle.as_str().into(),
                source.into(),
                meta.rows.into(),
                meta.bytes_stored.into(),
                meta.expires_at().into(),
                meta.pinned.into(),
            ])
        });
        let columns = [
            "handle",
            "source",
            "matches",
            "bytes_stored",
            "expires_at",
            "pinned",
        ];
        Ok(json_object([
            ("ok", true.into()),
            ("columns", columns.map(String::from).to_vec().into()),
            ("rows", Json::Array(rows.collect())),
            ("count", all.len().into()),
            ("truncated", (all.len() > MAX_INLINE_ROWS).into()),
        ]))
    }

    fn handle_pin(&self, caller: &Peer<'_>, params: &Json, pinned: bool) -> Answer {
        if caller.task_id().is_some() {
            return Err(permission_denied(
                "A task cannot pin a handle, because nobody could remove it after the task.",
                "Using a handle keeps it from being removed for newer results.",
            ));
        }
        let handle = text(params, "handle")?;
        let meta = self.store.pin(handle, &owner(caller), pinned)?;
        Ok(json_object([
            ("ok", true.into()),
            ("pinned", meta.pinned.into()),
            ("expires_at", meta.expires_at().into()),
        ]))
    }

    fn provenance_record(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        // The planes run as root. The user of this daemon could write the file anyway.
        let trusted = [0, rustix::process::geteuid().as_raw()];
        if caller.task_id().is_some() || !trusted.contains(&caller.credentials().uid) {
            return Err(permission_denied(
                "Only the daemons that change the system may record what made what.",
                "Nothing opens it to others, so asking again gives the same.",
            ));
        }
        let edge = self.provenance.record(params)?;
        self.feed.told(text(params, "subject_uri")?);
        Ok(json_object([("ok", true.into()), ("edge_id", edge.into())]))
    }

    fn changes_since(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        if caller.task_id().is_some() {
            return Err(permission_denied(
                "Only daemons and the administrator may follow what changes on the system.",
                "A query on `files` with `mtime` says what has changed.",
            ));
        }
        let known = ["cursor", "path_prefixes", "tables", "limit"];
        if let Json::Object(fields) = params {
            if let Some((name, _)) = fields.iter().find(|(name, _)| !known.contains(&&**name)) {
                return Err(wrong_request(&format!("`{name}` is not known here.")));
            }
        }
        let cursor = match params.get("cursor") {
            None | Some(Json::Null) => None,
            Some(cursor) => {
                let cursor = cursor.as_str().and_then(Cursor::parse);
                let wrong = || wrong_request("`cursor` is not from an answer of changes.since.");
                Some(cursor.ok_or_else(wrong)?)
            }
        };
        let prefixes = texts(params, "path_prefixes")?.unwrap_or_default();
        if let Some(wrong) = prefixes.iter().find(|path| !is_plain(path)) {
            let message = format!("`path_prefixes`: {wrong} is not a full path without `..`.");
            return Err(wrong_request(&message));
        }
        let tables = texts(params, "tables")?;
        let has = |name: &str| {
            tables
                .as_ref()
                .map_or(true, |all| all.iter().any(|one| one == name))
        };
        let feeds = ["files", "packages"];
        let other = tables
            .iter()
            .flatten()
            .find(|name| !feeds.contains(&&***name));
        if let Some(other) = other {
            let message = format!("`tables`: only files and packages are followed, not {other}.");
            return Err(wrong_request(&message));
        }
        let limit = number(params, "limit")?
            .unwrap_or(MAX_CHANGES)
            .min(MAX_CHANGES);
        if limit == 0 {
            return Err(wrong_request("`limit` is at least 1."));
        }
        self.feed.since(&Since {
            cursor,
            prefixes: prefixes.into_iter().map(PathBuf::from).collect(),
            no_files: !has("files"),
            no_packages: !has("packages"),
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
        })
    }

    fn provenance_lineage(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let start = Instant::now();
        let direction = match params.get("direction") {
            None | Some(Json::Null) => Some(Direction::Ancestors),
            Some(name) => name.as_str().and_then(Direction::from_name),
        };
        let direction = direction
            .ok_or_else(|| wrong_request("`direction` is not ancestors or descendants."))?;
        let depth = number(params, "max_depth")?.unwrap_or(DEFAULT_DEPTH);
        let task = caller.task_id().map(ToString::to_string);
        let search = Search {
            uri: text(params, "uri")?,
            direction,
            max_depth: u32::try_from(depth).unwrap_or(u32::MAX),
            task: task.as_deref(),
        };
        let mut answer = self
            .provenance
            .lineage(&search, Files::default().package_of())?;
        // Commands and names in it can come from anyone.
        let taint = TaintLevel::External;
        let mut facts = Facts {
            elapsed_ms: start.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
            ..Facts::default()
        };
        if let Some(task) = caller.task_id() {
            if taint > caller.max_taint_read() {
                (self.observer)(task, taint)?;
            }
            facts.limited_to = vec!["what was recorded for this task".to_string()];
        }
        let mut meta = Vec::new();
        facts_into(&mut meta, &facts, taint);
        if let Json::Object(fields) = &mut answer {
            fields.push(("meta".to_string(), Json::Object(meta)));
        }
        Ok(answer)
    }

    fn drafts(&self) -> std::sync::MutexGuard<'_, HashMap<String, Writing>> {
        let mut drafts = self.drafts.lock().unwrap_or_else(PoisonError::into_inner);
        drafts.retain(|_, writing| writing.last.elapsed() < DRAFT_PATIENCE);
        drafts
    }

    fn handle_create(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let taint = params.get("taint").and_then(Json::as_str);
        // A caller may ask for more care, but nobody can vouch for what they store.
        let taint = taint
            .and_then(TaintLevel::from_name)
            .map_or(TaintLevel::External, |level| {
                level.max(TaintLevel::External)
            })
            .max(caller.max_taint_read());
        let (writer, owner) = (owner(caller), self.owner_of_new(caller, params)?);
        let source = text(params, "source")?;
        // Held until the draft is in it, or two calls could both take the last place.
        let mut drafts = self.drafts();
        let own = drafts.values().filter(|writing| writing.writer == writer);
        if own.count() >= MAX_DRAFTS_PER_OWNER || drafts.len() >= MAX_DRAFTS {
            return Err(busy("Too many results are being stored at the same time."));
        }
        let draft = self.store.create(&owner, source, taint.name())?;
        let handle = draft.handle().to_string();
        drafts.insert(handle.clone(), Writing::new(draft, writer));
        Ok(json_object([
            ("ok", true.into()),
            ("handle", handle.into()),
        ]))
    }

    /// Whose a new result is going to be: the caller's, or that of whom a daemon does it for.
    fn owner_of_new(&self, caller: &Peer<'_>, params: &Json) -> Result<String, ErrorEnvelope> {
        if params.get("owner").is_none() {
            return Ok(owner(caller));
        }
        if !self.is_plane(caller) {
            return Err(permission_denied(
                "Only the daemons of the system may store a result for somebody else.",
                "Leave `owner` out, then the result is yours.",
            ));
        }
        let owner = text(params, "owner")?;
        let known = match owner.split_once(':') {
            Some(("uid", uid)) => uid.parse().is_ok_and(is_user),
            Some(("task", task)) => TaskId::parse_canonical(task).is_ok(),
            _ => false,
        };
        let wrong = || wrong_request("`owner` is neither uid:<number> of a user nor task:<id>.");
        known.then(|| owner.to_string()).ok_or_else(wrong)
    }

    /// Take a draft out, so that only one call at a time works on it.
    fn take_draft(&self, caller: &Peer<'_>, params: &Json) -> Result<Draft, ErrorEnvelope> {
        let handle = text(params, "handle")?;
        let mut drafts = self.drafts();
        let own = |writing: &Writing| writing.writer == owner(caller);
        if !drafts.get(handle).map_or(true, own) {
            return Err(foreign("handle"));
        }
        let draft = drafts.remove(handle);
        draft.map(|writing| writing.draft).ok_or_else(|| {
            let message = "This result is not being written.";
            let hint = "Start with handle.create. A failed handle.append ends it.";
            ErrorEnvelope::new("OBJ_NOT_FOUND", Category::NotFound, message, hint).exit(1)
        })
    }

    fn handle_append(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let Some(Json::Array(rows)) = params.get("rows") else {
            return Err(wrong_request("`rows` is missing or not an array."));
        };
        if !rows.iter().all(|row| matches!(row, Json::Object(_))) {
            return Err(wrong_request("Every row has to be an object."));
        }
        let mut draft = self.take_draft(caller, params)?;
        for row in rows {
            draft.add(row)?;
        }
        let handle = draft.handle().to_string();
        let writing = Writing::new(draft, owner(caller));
        self.drafts().insert(handle, writing);
        Ok(json_object([("ok", true.into())]))
    }

    fn handle_commit(&self, caller: &Peer<'_>, params: &Json) -> Answer {
        let meta = self.take_draft(caller, params)?.commit()?;
        Ok(json_object([
            ("ok", true.into()),
            ("handle", meta.handle.as_str().into()),
            ("matches", meta.rows.into()),
        ]))
    }
}

fn facts_into(meta: &mut Vec<(String, Json)>, facts: &Facts, taint: TaintLevel) {
    let summary = json_object([("max_level", taint.name().into())]);
    meta.push(("taint_summary".to_string(), summary));
    meta.push(("elapsed_ms".to_string(), facts.elapsed_ms.into()));
    if facts.vanished > 0 {
        meta.push(("skipped_ephemeral".to_string(), facts.vanished.into()));
    }
    let mut notes = Vec::new();
    if facts.denied > 0 {
        meta.push(("denied_dirs".to_string(), facts.denied.into()));
        let paths = facts.denied_paths.clone();
        meta.push(("denied_paths".to_string(), paths.into()));
        let some = if facts.denied_paths.len() as u64 == facts.denied {
            "denied_paths"
        } else {
            "denied_paths has the first of them"
        };
        notes.push(format!(
            "Directories that objstored may not read: {} ({some}). Only what is inside them is \
             missing. Everything else was read.",
            facts.denied
        ));
        let hidden = hidden(OWN.as_ref(), SYSTEM.as_ref());
        let hidden = hidden.iter().map(|path| path.to_string_lossy());
        let hidden: Vec<_> = hidden
            .filter(|path| facts.denied_paths.iter().any(|denied| denied == path))
            .collect();
        if !hidden.is_empty() {
            notes.push(format!(
                "Of {} objstored sees another version than everybody else, so also its own row \
                 is missing. Look there with ls.",
                hidden.join(", ")
            ));
        }
    }
    if !facts.unreadable.is_empty() {
        let gaps = facts.unreadable.iter();
        let gaps = gaps.map(|gap| {
            let column = gap.column.as_str().into();
            json_object([("column", column), ("rows", gap.rows.into())])
        });
        meta.push((
            "unreadable_columns".to_string(),
            Json::Array(gaps.collect()),
        ));
        for gap in &facts.unreadable {
            notes.push(format!(
                "{} is null in {} of the rows that were looked at, because objstored may not \
                 read it there. A condition on it misses those rows. {}",
                gap.column, gap.rows, gap.hint
            ));
        }
    }
    if !facts.limited_to.is_empty() {
        meta.push(("limited_to".to_string(), facts.limited_to.clone().into()));
        let mut note = "This task sees only what limited_to names, and the answer is complete for \
                        that. Asking again gives the same."
            .to_string();
        for (what, more) in [
            (
                "files",
                " More files need an entry in `fs` of its manifest.",
            ),
            (
                "processes",
                " More processes need objstored --task-tables=processes.",
            ),
        ] {
            if facts.limited_to.iter().any(|name| name.starts_with(what)) {
                note.push_str(more);
            }
        }
        notes.push(note);
    }
    if !notes.is_empty() {
        meta.push(("note".to_string(), notes.join(" ").into()));
    }
}

const RESULT_SCHEMA: &str = "objstore.query_result.v1";

fn inline_result(rows: &[Vec<Value>], facts: &Facts, taint: TaintLevel) -> Json {
    let mut meta = Vec::new();
    facts_into(&mut meta, facts, taint);
    json_object([
        ("ok", true.into()),
        ("schema", RESULT_SCHEMA.into()),
        ("columns", facts.columns.clone().into()),
        (
            "rows",
            Json::Array(rows.iter().map(|row| cells(row)).collect()),
        ),
        ("count", rows.len().into()),
        ("truncated", false.into()),
        ("meta", Json::Object(meta)),
    ])
}

fn stored_result(stored: &Meta, shown: &[Vec<Value>], facts: &Facts, taint: TaintLevel) -> Json {
    let mut size = 0;
    let sample = shown.iter().take(SAMPLE_ROWS).map(|row| cells(row));
    let sample = sample.take_while(|row| {
        size += to_json_string(row).len();
        size <= SAMPLE_BYTES
    });
    let mut meta = vec![
        ("matches".to_string(), stored.rows.into()),
        ("bytes".to_string(), stored.bytes.into()),
        ("bytes_stored".to_string(), stored.bytes_stored.into()),
        ("format".to_string(), FORMAT.into()),
        ("expires_at".to_string(), stored.expires_at().into()),
        ("columns".to_string(), stored.columns.clone().into()),
        ("sample".to_string(), Json::Array(sample.collect())),
    ];
    facts_into(&mut meta, facts, taint);
    json_object([
        ("ok", true.into()),
        ("schema", RESULT_SCHEMA.into()),
        ("rows", 0.into()),
        ("handle", stored.handle.as_str().into()),
        ("meta", Json::Object(meta)),
    ])
}

/// A stored result as the table `_handle`.
pub(crate) struct Stored {
    columns: Vec<Column>,
    owner: String,
    handle: String,
    store: Arc<Store>,
}

impl Stored {
    pub(crate) fn open(store: Store, handle: &str, owner: &str) -> Result<Self, ErrorEnvelope> {
        let meta = store.meta(handle, owner)?;
        let columns = meta.columns.iter().map(|name| stored_column(name));
        Ok(Self {
            columns: columns.collect(),
            owner: owner.to_string(),
            handle: meta.handle,
            store: Arc::new(store),
        })
    }
}

fn stored_column(name: &str) -> Column {
    Column {
        name: Cow::Owned(name.to_string()),
        // No type: SQLite then compares the values as they are.
        kind: "",
        about: "",
        setting: false,
    }
}

impl Table for Stored {
    fn name(&self) -> &'static str {
        "_handle"
    }

    fn about(&self) -> &'static str {
        "The rows of the handle."
    }

    fn columns(&self) -> &[Column] {
        &self.columns
    }

    fn narrows(&self, _: &str, _: Op) -> bool {
        false
    }

    fn rows(&self, _: &Request, scan: &Arc<Scan>) -> Result<crate::table::Rows, ErrorEnvelope> {
        let (_, rows) = self.store.rows(&self.handle, &self.owner)?;
        let names: Vec<_> = self
            .columns
            .iter()
            .map(|column| column.name.clone())
            .collect();
        let scan = Arc::clone(scan);
        let rows = rows.take_while(move |_| !scan.is_late());
        Ok(Box::new(rows.map(move |row| {
            let cell =
                |name: &Cow<'static, str>| row.get(name).map_or(Value::Null, Value::from_json);
            names.iter().map(cell).collect()
        })))
    }
}
