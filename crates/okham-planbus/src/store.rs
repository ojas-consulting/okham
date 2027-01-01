//! Plans and their steps, kept in SQLite so that a restart does not forget them
//! (ST-PLN.4).
//!
//! A plan belongs to its owner, `uid:1000` for example. Two owners can use the same
//! `plan_id` and never see each other's plans.

use crate::events::{brief, Event, Kind, Recent};
use crate::hide;
use crate::outside;
use crate::plan::Plan;
use crate::report;
use crate::reserve::Reserve;
use okham_core::ids::{EventId, PlanId, StepId, Ulid};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_core::redact;
use okham_core::schema::Timestamp;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Finished plans that are kept for each owner.
pub const KEPT: usize = 50;

/// Events that are in memory for each owner.
const EVENTS_RECENT: usize = 256;

/// Events that are kept for each owner. More are there while its plans run.
const EVENTS_KEPT: u64 = 10_000;

/// Events that are read at a time.
const EVENTS_READ: u64 = 256;

macro_rules! states {
    ($(#[$about:meta])* $name:ident { $($state:ident = $text:literal => [$($next:ident),*];)* }) => {
        $(#[$about])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[allow(missing_docs)] // the names are the documentation
        pub enum $name { $($state,)* }

        impl $name {
            /// All of them.
            pub const ALL: &'static [$name] = &[$($name::$state),*];

            /// The name in the database and in reports.
            pub const fn name(self) -> &'static str {
                match self { $($name::$state => $text,)* }
            }

            /// What can come after this.
            pub const fn next(self) -> &'static [$name] {
                match self { $($name::$state => &[$($name::$next),*],)* }
            }

            /// Whether nothing comes after this.
            pub const fn is_final(self) -> bool {
                self.next().is_empty()
            }

            fn read(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|state| state.name() == text)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

states! {
    /// The states of a plan, from `DESIGN.md` §3.3.3.
    ///
    /// `RUNNING` and `CHECKING` can also fail directly: without `rollbackd` there is
    /// nothing to roll back, and the state must not say otherwise. Everything that has not
    /// ended can be cancelled.
    PlanState {
        Submitted = "submitted" => [Validating, Cancelled];
        Validating = "validating" => [Rejected, DryRunning, Running, Cancelled];
        DryRunning = "dry_running" => [AwaitingConfirm, Failed, Cancelled];
        AwaitingConfirm = "awaiting_confirm" => [Running, Cancelled];
        Running = "running" => [WaitingGrant, Checking, RollingBack, Failed, Cancelled];
        WaitingGrant = "waiting_grant" => [Running, Cancelled];
        Checking = "checking" => [StepDone, RollingBack, Failed, Cancelled];
        StepDone = "step_done" => [Running, Succeeded, Failed, Cancelled];
        RollingBack = "rolling_back" => [Failed, RollbackError];
        Succeeded = "succeeded" => [];
        Failed = "failed" => [];
        Cancelled = "cancelled" => [];
        Rejected = "rejected" => [];
        RollbackError = "rollback_error" => [];
    }
}

states! {
    /// The states of one step.
    StepState {
        Pending = "pending" => [Running, WaitingGrant, Failed, Skipped];
        Running = "running" => [Checking, WaitingGrant, RollingBack, Failed, Cancelled];
        WaitingGrant = "waiting_grant" => [Running, Cancelled];
        Checking = "checking" => [Done, RollingBack, Failed, Cancelled];
        RollingBack = "rolling_back" => [Failed];
        Done = "done" => [];
        Failed = "failed" => [];
        Cancelled = "cancelled" => [];
        Skipped = "skipped" => [];
    }
}

/// Why the store did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// This owner has a plan of this name.
    Exists,
    /// There is no such plan or step.
    NotFound,
    /// One state cannot follow the other.
    InvalidTransition {
        /// The state that it is in.
        from: &'static str,
        /// The state that was asked for.
        to: &'static str,
    },
    /// This step cannot be undone, so nobody can say that it was.
    Irreversible,
    /// The database does not work or makes no sense.
    Broken(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Exists => f.write_str("there is a plan of this name already"),
            StoreError::NotFound => f.write_str("there is no such plan"),
            StoreError::InvalidTransition { from, to } => {
                write!(f, "what is {from} cannot become {to}")
            }
            StoreError::Irreversible => f.write_str("what this step did cannot be undone"),
            StoreError::Broken(why) => write!(f, "the plan store does not work: {why}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        StoreError::Broken(error.to_string())
    }
}

type Result<T> = std::result::Result<T, StoreError>;

/// Which plan, and whose.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    /// `uid:<number>`.
    pub owner: String,
    /// The name of the plan.
    pub plan_id: PlanId,
}

/// A stored plan.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanRow {
    /// Which one.
    pub key: Key,
    /// Its units are named after this. Unlike `plan_id` it is never used twice.
    pub run: Ulid,
    /// Where it is.
    pub state: PlanState,
    /// The plan as it was submitted.
    pub plan: Json,
    /// What the owner should know about it.
    pub warnings: Vec<String>,
    /// What a trial in a copy of the system showed. `Null` without one.
    pub trial: Json,
    /// What `planbusd` needs to know about it after a crash.
    pub recovery: Json,
    /// All steps, as listed in the plan.
    pub steps: Vec<StepRow>,
}

/// A stored step.
#[derive(Debug, Clone, PartialEq)]
pub struct StepRow {
    /// Its name.
    pub step_id: StepId,
    /// Where it is.
    pub state: StepState,
    /// What came out of it. `Null` until it has ended.
    pub result: Json,
    /// The state from before it, if one was kept. Steps that ran ahead together share one.
    pub snapshot: Option<String>,
    /// The state from after it. Not there while it runs, or if `planbusd` was stopped then.
    pub after: Option<String>,
    /// Why it cannot be undone, if that is known.
    pub no_undo: Option<String>,
}

impl StepRow {
    /// Whether all that it changed was taken back.
    pub fn is_undone(&self) -> bool {
        self.result.get("rolled_back") == Some(&true.into())
    }

    /// Whether some of it was, and something is left.
    pub fn is_undone_in_part(&self) -> bool {
        self.result.get("undo").is_some() && !self.is_undone()
    }
}

/// What to write down about the states around a step. `None` stays as it is.
#[derive(Debug, Clone, Default)]
pub struct States {
    /// Which step.
    pub step: Option<StepId>,
    /// See [`StepRow::snapshot`].
    pub before: Option<String>,
    /// See [`StepRow::after`].
    pub after: Option<String>,
    /// See [`StepRow::no_undo`].
    pub no_undo: Option<String>,
}

/// The database.
#[derive(Debug)]
pub struct Store {
    connection: Connection,
    /// Dropped after the connection.
    reserve: Reserve,
    recent: Arc<Recent>,
    /// Events that are kept for each owner.
    events: u64,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS plans (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    run TEXT NOT NULL,
    state TEXT NOT NULL,
    plan TEXT NOT NULL,
    warnings TEXT NOT NULL,
    trial TEXT NOT NULL DEFAULT 'null',
    recovery TEXT NOT NULL DEFAULT 'null',
    UNIQUE (owner, plan_id)
);
CREATE TABLE IF NOT EXISTS steps (
    plan INTEGER NOT NULL REFERENCES plans (seq) ON DELETE CASCADE,
    n INTEGER NOT NULL,
    step_id TEXT NOT NULL,
    state TEXT NOT NULL,
    result TEXT NOT NULL,
    snapshot TEXT,
    after TEXT,
    no_undo TEXT,
    marked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (plan, n)
);
CREATE TABLE IF NOT EXISTS transitions (
    plan INTEGER NOT NULL REFERENCES plans (seq) ON DELETE CASCADE,
    step_id TEXT,
    state TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    owner TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    type TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    step_id TEXT,
    summary TEXT NOT NULL,
    error_ref TEXT,
    rolled_back INTEGER,
    PRIMARY KEY (owner, seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS transitions_plan ON transitions (plan);
CREATE INDEX IF NOT EXISTS steps_state ON steps (state);
";

/// The version of a database in which nothing that has ended has a password.
const HIDES: i64 = 1;

/// The states in which a plan can never run again, for SQL.
fn ended() -> String {
    let ended = PlanState::ALL.iter().filter(|state| state.is_final());
    let ended: Vec<_> = ended.map(|state| format!("'{state}'")).collect();
    ended.join(", ")
}

/// Stored JSON without passwords, if there was one in it.
fn hidden(text: &str) -> Result<Option<String>> {
    let json = parse_json(text).map_err(|_| broken("stored JSON"))?;
    let hidden = hide::json(&json);
    Ok((hidden != json).then(|| to_json_string(&hidden)))
}

fn broken(what: &str) -> StoreError {
    StoreError::Broken(format!("{what} makes no sense"))
}

fn note(t: &Transaction<'_>, plan: i64, step: Option<&StepId>, state: &str) -> Result<()> {
    let ts = Timestamp::now().to_rfc3339();
    let step = step.map(StepId::as_str);
    t.execute(
        "INSERT INTO transitions VALUES (?, ?, ?, ?)",
        params![plan, step, state, ts],
    )?;
    Ok(())
}

fn find(connection: &Connection, key: &Key) -> Result<(i64, PlanState)> {
    let sql = "SELECT seq, state FROM plans WHERE owner = ? AND plan_id = ?";
    let row = |row: &Row<'_>| Ok((row.get(0)?, row.get::<_, String>(1)?));
    let found = connection.query_row(sql, params![key.owner, key.plan_id.as_str()], row);
    let (seq, state) = found.optional()?.ok_or(StoreError::NotFound)?;
    Ok((
        seq,
        PlanState::read(&state).ok_or_else(|| broken("a state"))?,
    ))
}

/// Write an event down. It gets the next number of its owner.
fn write(
    t: &Transaction<'_>,
    key: &Key,
    kind: Kind,
    step: Option<&StepId>,
    summary: &str,
    result: Option<&Json>,
) -> Result<Event> {
    let next = "SELECT coalesce(max(seq), 0) + 1 FROM events WHERE owner = ?";
    let event = Event {
        id: EventId::generate(),
        seq: t.query_row(next, [&key.owner], |row| row.get(0))?,
        ts: Timestamp::now().to_rfc3339(),
        kind,
        plan_id: key.plan_id.clone(),
        step_id: step.cloned(),
        summary: brief(&redact::text(summary)),
        error_ref: result
            .and_then(|result| result.get("handle")?.as_str())
            .map(str::to_string),
        rolled_back: result.and_then(|result| match result.get("rolled_back")? {
            Json::Bool(rolled_back) => Some(*rolled_back),
            _ => None,
        }),
    };
    t.execute(
        "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            key.owner,
            event.seq,
            event.id.to_string(),
            event.ts,
            kind.name(),
            key.plan_id.as_str(),
            step.map(StepId::as_str),
            event.summary,
            event.error_ref,
            event.rolled_back,
        ],
    )?;
    Ok(event)
}

/// The plan of a step as it was submitted, and the place of the step in it.
fn submitted(t: &Transaction<'_>, plan: i64, step: &StepId) -> Result<(Json, usize)> {
    let sql = "SELECT plans.plan, n FROM plans JOIN steps ON seq = steps.plan \
               WHERE seq = ? AND step_id = ?";
    let row = |row: &Row<'_>| Ok((row.get::<_, String>(0)?, row.get::<_, usize>(1)?));
    let (plan, n) = t.query_row(sql, params![plan, step.as_str()], row)?;
    Ok((parse_json(&plan).map_err(|_| broken("a plan"))?, n))
}

/// Why nothing can undo a step, if that is so.
fn irreversible(t: &Transaction<'_>, plan: i64, step: &StepId) -> Result<Option<String>> {
    let (plan, n) = submitted(t, plan, step)?;
    let plan = Plan::read(&plan).ok();
    Ok(plan.and_then(|plan| outside::reason(plan.steps.get(n)?)))
}

/// What a step runs, without passwords.
fn command(t: &Transaction<'_>, plan: i64, step: &StepId) -> Result<String> {
    let (plan, n) = submitted(t, plan, step)?;
    let step = plan.get("steps").and_then(|steps| match steps {
        Json::Array(steps) => steps.get(n),
        _ => None,
    });
    Ok(
        match step.and_then(|step| step.get("argv").or(step.get("cmd"))) {
            Some(Json::String(cmd)) => cmd.clone(),
            // As one text the option and the word after it would not be seen as two.
            Some(Json::Array(argv)) => to_json_string(&hide::arguments(argv)),
            Some(other) => to_json_string(other),
            None => String::new(),
        },
    )
}

/// How long a step took.
fn took(result: Option<&Json>) -> String {
    let ms = result.and_then(|result| result.get("ms")?.as_i64());
    format!("It took {} ms.", ms.unwrap_or(0))
}

/// The result of a step that nothing can undo, whatever else it says about that.
fn stays(result: Option<&Json>, why: &str) -> Json {
    let mut fields = match result {
        Some(Json::Object(fields)) => fields.clone(),
        _ => Vec::new(),
    };
    fields.retain(|(key, _)| key != "rolled_back" && key != "warning");
    fields.push(("rolled_back".to_string(), false.into()));
    fields.push(("warning".to_string(), outside::warning(why).into()));
    Json::Object(fields)
}

fn rolled_back(all: bool) -> Json {
    Json::Object(vec![("rolled_back".to_string(), all.into())])
}

/// Why a step failed, with the first thing to look at.
fn reason(result: Option<&Json>) -> String {
    let Some(result) = result else {
        return String::new();
    };
    let text = |json: &Json, key: &str| Some(json.get(key)?.as_str()?.to_string());
    let failed = match result.get("checks") {
        Some(Json::Array(checks)) => checks.iter().find(|check| check.get("why").is_some()),
        _ => None,
    };
    let first = match failed {
        Some(check) => text(check, "check")
            .zip(text(check, "why"))
            .map(|(check, why)| format!("{check}: {why}")),
        None => text(result, "output").and_then(|output| {
            let last = output.lines().rev().find(|line| !line.trim().is_empty());
            last.map(str::to_string)
        }),
    };
    // What is last may be cut off.
    [text(result, "why"), text(result, "warning"), first]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
}

fn read(connection: &Connection, key: &Key) -> Result<PlanRow> {
    let (seq, state) = find(connection, key)?;
    let sql = "SELECT run, plan, warnings, trial, recovery FROM plans WHERE seq = ?";
    let texts = |row: &Row<'_>| {
        let all: rusqlite::Result<Vec<String>> = (0..5).map(|n| row.get(n)).collect();
        all
    };
    let texts = connection.query_row(sql, [seq], texts)?;
    let [run, plan, warnings, trial, recovery] = &texts[..] else {
        return Err(broken("a plan"));
    };
    let sql = "SELECT step_id, state, result, snapshot, after, no_undo FROM steps WHERE plan = ? \
               ORDER BY n";
    let mut statement = connection.prepare(sql)?;
    let rows = statement.query_map([seq], |row| {
        let texts: rusqlite::Result<Vec<Option<String>>> = (3..6).map(|n| row.get(n)).collect();
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, texts?))
    })?;
    let mut steps = Vec::new();
    for row in rows {
        let (id, state, result, texts): (String, String, String, _) = row?;
        let mut texts = texts.into_iter();
        steps.push(StepRow {
            step_id: StepId::parse_canonical(&id).map_err(|_| broken("a step"))?,
            state: StepState::read(&state).ok_or_else(|| broken("a state"))?,
            result: parse_json(&result).map_err(|_| broken("a result"))?,
            snapshot: texts.next().flatten(),
            after: texts.next().flatten(),
            no_undo: texts.next().flatten(),
        });
    }
    let warnings = match parse_json(warnings) {
        Ok(Json::Array(all)) => all
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect(),
        _ => return Err(broken("a warning")),
    };
    Ok(PlanRow {
        key: key.clone(),
        run: Ulid::parse(run).map_err(|_| broken("a run"))?,
        state,
        plan: parse_json(plan).map_err(|_| broken("a plan"))?,
        warnings,
        trial: parse_json(trial).map_err(|_| broken("a trial"))?,
        recovery: parse_json(recovery).map_err(|_| broken("a note"))?,
        steps,
    })
}

impl Store {
    /// Open or create the database.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be used.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_as(path, "NORMAL")
    }

    /// Open or create the database for a daemon, which is the only one to use it.
    ///
    /// SQLite then keeps its index of the write-ahead file in ordinary memory. It would map a file
    /// otherwise, and btrfs kills a program that writes to such a file on a full disk.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be used, or when somebody else has it open.
    pub fn open_alone(path: &Path) -> Result<Self> {
        Self::open_as(path, "EXCLUSIVE")
    }

    fn open_as(path: &Path, locking: &str) -> Result<Self> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        // Before the first look at the file.
        connection.execute_batch(&format!("PRAGMA locking_mode = {locking}"))?;
        // This pragma answers with the mode it is in now.
        let wal = "PRAGMA journal_mode = WAL";
        let mode: String = connection.query_row(wal, [], |row| row.get(0))?;
        if mode != "wal" {
            return Err(StoreError::Broken(format!(
                "the journal mode is {mode}, not wal"
            )));
        }
        // FULL: a step that is about to run has to be on the disk before it does.
        // What is deleted or hidden is not left in a free part of the file.
        connection.execute_batch(
            "PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;",
        )?;
        connection.execute_batch(SCHEMA)?;
        // Databases from before there were these.
        for column in ["trial", "recovery"] {
            let columns = "SELECT count(*) FROM pragma_table_info('plans') WHERE name = ?";
            if connection.query_row(columns, [column], |row| row.get::<_, i64>(0))? == 0 {
                let add =
                    format!("ALTER TABLE plans ADD COLUMN {column} TEXT NOT NULL DEFAULT 'null'");
                connection.execute_batch(&add)?;
            }
        }
        let columns = "SELECT count(*) FROM pragma_table_info('events') WHERE name = 'rolled_back'";
        if connection.query_row(columns, [], |row| row.get::<_, i64>(0))? == 0 {
            connection.execute_batch("ALTER TABLE events ADD COLUMN rolled_back INTEGER")?;
        }
        let columns = "SELECT count(*) FROM pragma_table_info('steps') WHERE name = 'after'";
        if connection.query_row(columns, [], |row| row.get::<_, i64>(0))? == 0 {
            connection.execute_batch(
                "BEGIN; ALTER TABLE steps ADD COLUMN after TEXT; \
                 ALTER TABLE steps ADD COLUMN no_undo TEXT; \
                 ALTER TABLE steps ADD COLUMN marked INTEGER NOT NULL DEFAULT 0; COMMIT;",
            )?;
        }
        let mut store = Self {
            connection,
            reserve: Reserve::of(path),
            recent: Arc::new(Recent::new(EVENTS_RECENT)),
            events: EVENTS_KEPT,
        };
        store.hide_old()?;
        Ok(store)
    }

    /// Databases from before passwords were hidden. Once is enough.
    fn hide_old(&mut self) -> Result<()> {
        let version = "SELECT user_version FROM pragma_user_version";
        if self
            .connection
            .query_row(version, [], |row| row.get::<_, i64>(0))?
            >= HIDES
        {
            return Ok(());
        }
        let t = self.connection.transaction()?;
        for (table, column) in [
            ("plans", "plan"),
            ("plans", "warnings"),
            ("plans", "trial"),
            ("steps", "result"),
        ] {
            let sql = format!("SELECT rowid, {column} FROM {table}");
            let sql = match column {
                "plan" => format!("{sql} WHERE state IN ({})", ended()),
                _ => sql,
            };
            let mut statement = t.prepare(&sql)?;
            let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let rows: rusqlite::Result<Vec<(i64, String)>> = rows.collect();
            for (rowid, text) in rows? {
                if let Some(hidden) = hidden(&text)? {
                    let sql = format!("UPDATE {table} SET {column} = ? WHERE rowid = ?");
                    t.execute(&sql, params![hidden, rowid])?;
                }
            }
        }
        // These had everything hidden but the words of a list.
        let sql = "SELECT owner, seq, summary FROM events WHERE summary LIKE '[\"%'";
        let mut statement = t.prepare(sql)?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        let rows: rusqlite::Result<Vec<(String, i64, String)>> = rows.collect();
        for (owner, seq, summary) in rows? {
            let summary = match parse_json(&summary) {
                Ok(Json::Array(words)) => to_json_string(&hide::arguments(&words)),
                // It was too long and is cut off.
                _ => redact::HIDDEN.to_string(),
            };
            let sql = "UPDATE events SET summary = ? WHERE owner = ? AND seq = ?";
            t.execute(sql, params![summary, owner, seq])?;
        }
        drop(statement);
        t.commit()?;
        // Older versions left what they deleted in the file. This writes a new one, and needs as
        // much room again. If that fails, the next start tries it once more.
        let vacuum = format!("VACUUM; PRAGMA user_version = {HIDES};");
        if let Err(error) = self.connection.execute_batch(&vacuum) {
            eprintln!("planbusd: old passwords may still be in the file of plans: {error}");
        }
        self.wipe();
        Ok(())
    }

    /// Empty the write-ahead file, which has what was there before the last changes.
    fn wipe(&self) {
        let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
        let busy = self
            .connection
            .query_row(sql, [], |row| row.get::<_, i64>(0));
        // Nothing is wrong with the plan. The next one that is wiped takes this along.
        match busy {
            Ok(0) => {}
            Ok(_) => eprintln!("planbusd: somebody reads the file of plans, so it was not wiped"),
            Err(error) => eprintln!("planbusd: the file of plans was not wiped: {error}"),
        }
    }

    /// Have `recent` events of each owner in memory and keep `all` in the database.
    pub fn keep_events(mut self, recent: usize, all: u64) -> Self {
        self.recent = Arc::new(Recent::new(recent));
        self.events = all;
        self
    }

    /// The newest events. Waiting for one there does not need the store.
    pub fn recent(&self) -> Arc<Recent> {
        Arc::clone(&self.recent)
    }

    /// Store a new plan with all its steps pending, and forget old ones of this owner.
    ///
    /// # Errors
    ///
    /// [`StoreError::Exists`] if the owner has a plan of this name.
    pub fn create(
        &mut self,
        key: &Key,
        run: &Ulid,
        plan: &Json,
        steps: &[&StepId],
        warnings: &[String],
    ) -> Result<()> {
        self.reserve.top_up();
        let t = self.connection.transaction()?;
        match find(&t, key) {
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(StoreError::Exists),
        }
        let state = PlanState::Submitted.name();
        let warnings = to_json_string(&hide::json(&warnings.to_vec().into()));
        t.execute(
            "INSERT INTO plans (owner, plan_id, run, state, plan, warnings) VALUES (?, ?, ?, ?, ?, ?)",
            params![key.owner, key.plan_id.as_str(), run.to_base32(), state, to_json_string(plan), warnings],
        )?;
        let seq = t.last_insert_rowid();
        note(&t, seq, None, state)?;
        for (n, step) in steps.iter().enumerate() {
            t.execute(
                "INSERT INTO steps (plan, n, step_id, state, result) VALUES (?, ?, ?, ?, 'null')",
                params![seq, n as i64, step.as_str(), StepState::Pending.name()],
            )?;
        }
        // One that waits for a word of its owner may wait forever.
        let ended: Vec<_> = PlanState::ALL
            .iter()
            .filter(|state| state.is_final() || **state == PlanState::AwaitingConfirm)
            .collect();
        let ended: Vec<_> = ended.iter().map(|state| format!("'{state}'")).collect();
        let old = format!(
            "DELETE FROM plans WHERE seq IN (SELECT seq FROM plans WHERE owner = ? \
             AND state IN ({}) ORDER BY seq DESC LIMIT -1 OFFSET {KEPT})",
            ended.join(", ")
        );
        // One that waited for a word still has what it was submitted with.
        let waiting = "SELECT count(*) FROM plans WHERE owner = ? AND state = ?";
        let waits = params![key.owner, PlanState::AwaitingConfirm.name()];
        let count = |t: &Transaction<'_>| t.query_row(waiting, waits, |row| row.get::<_, i64>(0));
        let before = count(&t)?;
        t.execute(&old, [&key.owner])?;
        let forgot = count(&t)? < before;
        let steps = match steps.len() {
            1 => "1 step.".to_string(),
            n => format!("{n} steps."),
        };
        let event = write(&t, key, Kind::PlanAccepted, None, &steps, None)?;
        t.execute(
            "DELETE FROM events WHERE owner = ? AND seq <= ?",
            params![key.owner, event.seq.saturating_sub(self.events)],
        )?;
        t.commit()?;
        self.recent.push(key, event);
        if forgot {
            self.wipe();
        }
        Ok(())
    }

    /// Move a plan on. When it ends, the passwords in it are gone: nothing needs them now.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidTransition`] if it cannot go there from where it is.
    pub fn set_plan(&mut self, key: &Key, to: PlanState) -> Result<()> {
        let t = self.connection.transaction()?;
        let (seq, from) = find(&t, key)?;
        if !from.next().contains(&to) {
            return Err(StoreError::InvalidTransition {
                from: from.name(),
                to: to.name(),
            });
        }
        t.execute(
            "UPDATE plans SET state = ? WHERE seq = ?",
            params![to.name(), seq],
        )?;
        note(&t, seq, None, to.name())?;
        let mut hid = false;
        if to.is_final() {
            let sql = "SELECT plan FROM plans WHERE seq = ?";
            let plan: String = t.query_row(sql, [seq], |row| row.get(0))?;
            if let Some(hidden) = hidden(&plan)? {
                let sql = "UPDATE plans SET plan = ? WHERE seq = ?";
                t.execute(sql, params![hidden, seq])?;
                hid = true;
            }
        }
        let kind = match to {
            PlanState::AwaitingConfirm => Some(Kind::PlanDryRunReady),
            PlanState::Cancelled => Some(Kind::PlanAborted),
            state if state.is_final() => Some(Kind::PlanDone),
            _ => None,
        };
        let event = match kind {
            Some(kind) => {
                let summary = report::headline(&read(&t, key)?);
                Some(write(&t, key, kind, None, &summary, None)?)
            }
            None => None,
        };
        t.commit()?;
        if let Some(event) = event {
            self.recent.push(key, event);
        }
        if hid {
            self.wipe();
        }
        Ok(())
    }

    /// Keep what a trial showed.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if this owner has none of this name.
    pub fn set_trial(&mut self, key: &Key, trial: &Json) -> Result<()> {
        let (seq, _) = find(&self.connection, key)?;
        self.connection.execute(
            "UPDATE plans SET trial = ? WHERE seq = ?",
            params![to_json_string(&hide::json(trial)), seq],
        )?;
        Ok(())
    }

    /// Keep what is needed after a crash.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if this owner has none of this name.
    pub fn set_recovery(&mut self, key: &Key, recovery: &Json) -> Result<()> {
        let (seq, _) = find(&self.connection, key)?;
        self.connection.execute(
            "UPDATE plans SET recovery = ? WHERE seq = ?",
            params![to_json_string(recovery), seq],
        )?;
        Ok(())
    }

    /// Move a step on. `result` replaces what is there, if it is given.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidTransition`] if it cannot go there from where it is.
    pub fn set_step(
        &mut self,
        key: &Key,
        step: &StepId,
        to: StepState,
        result: Option<&Json>,
    ) -> Result<()> {
        let result = result.map(hide::json);
        let result = result.as_ref();
        let t = self.connection.transaction()?;
        let (seq, _) = find(&t, key)?;
        let sql = "SELECT state FROM steps WHERE plan = ? AND step_id = ?";
        let from = t.query_row(sql, params![seq, step.as_str()], |row| {
            row.get::<_, String>(0)
        });
        let from = from.optional()?.ok_or(StoreError::NotFound)?;
        let from = StepState::read(&from).ok_or_else(|| broken("a state"))?;
        if !from.next().contains(&to) {
            return Err(StoreError::InvalidTransition {
                from: from.name(),
                to: to.name(),
            });
        }
        // Here, so that no way to end a step can forget it.
        let ended = matches!(to, StepState::Failed | StepState::Cancelled);
        let ran = !matches!(from, StepState::Pending | StepState::WaitingGrant);
        let why = match ended && ran {
            true => irreversible(&t, seq, step)?,
            false => None,
        };
        let marked = why.map(|why| stays(result, &why));
        let result = marked.as_ref().or(result);
        t.execute(
            "UPDATE steps SET state = ?, result = coalesce(?, result) WHERE plan = ? AND step_id = ?",
            params![to.name(), result.map(to_json_string), seq, step.as_str()],
        )?;
        note(&t, seq, Some(step), to.name())?;
        let (kind, summary) = match to {
            StepState::Running => (Some(Kind::StepStarted), command(&t, seq, step)?),
            StepState::Done => (Some(Kind::StepSucceeded), took(result)),
            StepState::Failed => (Some(Kind::StepFailed), reason(result)),
            _ => (None, String::new()),
        };
        let event = kind.map(|kind| write(&t, key, kind, Some(step), &summary, result));
        let event = event.transpose()?;
        t.commit()?;
        if let Some(event) = event {
            self.recent.push(key, event);
        }
        Ok(())
    }

    /// One plan with its steps.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if this owner has none of this name.
    pub fn get(&self, key: &Key) -> Result<PlanRow> {
        read(&self.connection, key)
    }

    /// The state of a plan.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if this owner has none of this name.
    pub fn state(&self, key: &Key) -> Result<PlanState> {
        Ok(find(&self.connection, key)?.1)
    }

    /// Write down and tell something that is no change of a state.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn tell(
        &mut self,
        key: &Key,
        kind: Kind,
        step: Option<&StepId>,
        summary: &str,
    ) -> Result<()> {
        let t = self.connection.transaction()?;
        if let (Kind::StepRolledBack, Some(step)) = (kind, step) {
            if irreversible(&t, find(&t, key)?.0, step)?.is_some() {
                return Err(StoreError::Irreversible);
            }
        }
        let undone = (kind == Kind::StepRolledBack).then(|| rolled_back(true));
        let event = write(&t, key, kind, step, summary, undone.as_ref())?;
        t.commit()?;
        self.recent.push(key, event);
        Ok(())
    }

    /// Write down the states around some steps, all or none of them.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn set_states(&mut self, key: &Key, all: &[States]) -> Result<()> {
        let t = self.connection.transaction()?;
        let (seq, _) = find(&t, key)?;
        for one in all {
            let step = one.step.as_ref().map(StepId::as_str);
            t.execute(
                "UPDATE steps SET snapshot = coalesce(?, snapshot), after = coalesce(?, after), \
                 no_undo = coalesce(?, no_undo) WHERE plan = ? AND step_id = ?",
                params![one.before, one.after, one.no_undo, seq, step],
            )?;
        }
        t.commit()?;
        Ok(())
    }

    /// Add to what the owner should know about a plan. Nothing is said twice.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn warn(&mut self, key: &Key, warning: &str) -> Result<()> {
        let t = self.connection.transaction()?;
        let mut row = read(&t, key)?;
        let warning = &redact::text(warning);
        if row.warnings.iter().any(|known| known == warning) {
            return Ok(());
        }
        row.warnings.push(warning.to_string());
        t.execute(
            "UPDATE plans SET warnings = ? WHERE owner = ? AND plan_id = ?",
            params![
                to_json_string(&row.warnings.into()),
                key.owner,
                key.plan_id.as_str()
            ],
        )?;
        t.commit()?;
        Ok(())
    }

    /// Write down what the undo of a step that has ended did. The step stays what it was.
    ///
    /// # Errors
    ///
    /// Fails when there is no such step.
    pub fn set_undone(&mut self, key: &Key, step: &StepId, result: &Json) -> Result<()> {
        let result = &hide::json(result);
        let t = self.connection.transaction()?;
        let (seq, _) = find(&t, key)?;
        let marked = irreversible(&t, seq, step)?.map(|why| stays(Some(result), &why));
        let result = marked.as_ref().unwrap_or(result);
        let changed = t.execute(
            "UPDATE steps SET result = ? WHERE plan = ? AND step_id = ?",
            params![to_json_string(result), seq, step.as_str()],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        let undone = result.get("rolled_back") == Some(&true.into());
        let event = undone.then(|| {
            let kind = Kind::StepRolledBack;
            write(&t, key, kind, Some(step), "It was undone.", Some(result))
        });
        let event = event.transpose()?;
        t.commit()?;
        if let Some(event) = event {
            self.recent.push(key, event);
        }
        Ok(())
    }

    /// States of plans that have ended, with whether their steps went well, as long as
    /// nobody was told ([`Store::set_marked`]). One between two steps belongs to both.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn unmarked(&self) -> Result<Vec<(String, bool)>> {
        let ended = PlanState::ALL.iter().filter(|state| state.is_final());
        let ended: Vec<_> = ended.map(|state| format!("'{state}'")).collect();
        let sql = format!(
            "SELECT id, min(good) FROM (\
               SELECT snapshot AS id, state = 'done' AS good, plan AS of, marked FROM steps \
               UNION ALL SELECT after, state = 'done', plan, marked FROM steps) \
             JOIN plans ON seq = of WHERE id IS NOT NULL AND marked = 0 \
             AND plans.state IN ({}) GROUP BY id",
            ended.join(", ")
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Somebody was told about these. The state after a step goes with the one before it.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn set_marked(&mut self, ids: &[String]) -> Result<()> {
        let t = self.connection.transaction()?;
        for id in ids {
            t.execute("UPDATE steps SET marked = 1 WHERE snapshot = ?", [id])?;
        }
        t.commit()?;
        Ok(())
    }

    /// The numbers of the oldest and the newest event of an owner. Zeros without any.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn events_range(&self, owner: &str) -> Result<(u64, u64)> {
        let sql = "SELECT coalesce(min(seq), 0), coalesce(max(seq), 0) FROM events WHERE owner = ?";
        let row = |row: &Row<'_>| Ok((row.get(0)?, row.get(1)?));
        Ok(self.connection.query_row(sql, [owner], row)?)
    }

    /// The number of the event with which a plan came in, if it is still there. Another plan
    /// may have had its name before.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn accepted(&self, key: &Key) -> Result<Option<u64>> {
        let sql = "SELECT max(seq) FROM events WHERE owner = ? AND plan_id = ? AND type = ?";
        let kind = Kind::PlanAccepted.name();
        let which = params![key.owner, key.plan_id.as_str(), kind];
        Ok(self.connection.query_row(sql, which, |row| row.get(0))?)
    }

    /// How the last `most` attempts of an owner to run something ahead went: how many there
    /// were, how many were hits, and how many seconds ago the last one ended.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn tries(&self, owner: &str, most: usize) -> Result<(usize, usize, u64)> {
        let sql = "SELECT count(*), coalesce(sum(type = ?1), 0), \
                   coalesce(max(0, unixepoch() - unixepoch(max(ts))), 0) FROM \
                   (SELECT type, ts FROM events WHERE owner = ?3 AND type IN (?1, ?2) \
                   ORDER BY seq DESC LIMIT ?4)";
        let (hit, miss) = (Kind::SpeculativeHit.name(), Kind::SpeculativeMiss.name());
        let row = |row: &Row<'_>| Ok((row.get(0)?, row.get(1)?, row.get(2)?));
        let which = params![hit, miss, owner, most as i64];
        Ok(self.connection.query_row(sql, which, row)?)
    }

    /// The next events of an owner after `seq`, oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn events_after(&self, owner: &str, seq: u64) -> Result<Vec<Event>> {
        let sql = "SELECT event_id, seq, ts, type, plan_id, step_id, summary, error_ref, \
                   rolled_back FROM events WHERE owner = ? AND seq > ? ORDER BY seq LIMIT ?";
        let mut statement = self.connection.prepare_cached(sql)?;
        let mut rows = statement.query(params![owner, seq, EVENTS_READ])?;
        let mut events = Vec::new();
        while let Some(row) = rows.next()? {
            let text = |n: usize| row.get::<_, String>(n);
            let step: Option<String> = row.get(5)?;
            let step = step.map(|step| StepId::parse_canonical(&step)).transpose();
            events.push(Event {
                id: EventId::parse(&text(0)?).map_err(|_| broken("an event"))?,
                seq: row.get(1)?,
                ts: text(2)?,
                kind: Kind::read(&text(3)?).ok_or_else(|| broken("an event"))?,
                plan_id: PlanId::parse_canonical(&text(4)?).map_err(|_| broken("a plan"))?,
                step_id: step.map_err(|_| broken("a step"))?,
                summary: text(6)?,
                error_ref: row.get(7)?,
                rolled_back: row.get(8)?,
            });
        }
        Ok(events)
    }

    /// The newest plan of an owner.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn latest(&self, owner: &str) -> Result<Option<PlanId>> {
        let sql = "SELECT plan_id FROM plans WHERE owner = ? ORDER BY seq DESC LIMIT 1";
        let id = self
            .connection
            .query_row(sql, [owner], |row| row.get::<_, String>(0));
        let id = id.optional()?;
        id.map(|id| PlanId::parse_canonical(&id).map_err(|_| broken("a plan")))
            .transpose()
    }

    /// Plans that have not ended, oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn in_flight(&self) -> Result<Vec<Key>> {
        let mut statement = self
            .connection
            .prepare("SELECT owner, plan_id, state FROM plans ORDER BY seq")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        let mut found = Vec::new();
        for row in rows {
            let (owner, id, state): (String, String, String) = row?;
            let state = PlanState::read(&state).ok_or_else(|| broken("a state"))?;
            if !state.is_final() {
                let plan_id = PlanId::parse_canonical(&id).map_err(|_| broken("a plan"))?;
                found.push(Key { owner, plan_id });
            }
        }
        Ok(found)
    }

    /// Every step that is in one of these states, with its plan. After a restart these are
    /// the ones to look after.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn steps_in(&self, states: &[StepState]) -> Result<Vec<(Key, StepId, StepState)>> {
        let mut statement = self.connection.prepare(
            "SELECT owner, plan_id, step_id FROM steps JOIN plans ON seq = steps.plan \
             WHERE steps.state = ? ORDER BY seq, n",
        )?;
        let mut found = Vec::new();
        for state in states {
            let rows = statement.query_map([state.name()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
            for row in rows {
                let (owner, plan, step): (String, String, String) = row?;
                let plan_id = PlanId::parse_canonical(&plan).map_err(|_| broken("a plan"))?;
                let step = StepId::parse_canonical(&step).map_err(|_| broken("a step"))?;
                found.push((Key { owner, plan_id }, step, *state));
            }
        }
        Ok(found)
    }

    /// The states that a plan and its steps went through, with the time of each.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] if this owner has none of this name.
    pub fn history(&self, key: &Key) -> Result<Vec<(Option<String>, String, String)>> {
        let (seq, _) = find(&self.connection, key)?;
        let sql = "SELECT step_id, state, ts FROM transitions WHERE plan = ? ORDER BY rowid";
        let mut statement = self.connection.prepare(sql)?;
        let rows = statement.query_map([seq], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
