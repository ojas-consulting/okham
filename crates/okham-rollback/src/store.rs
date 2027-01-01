//! The list of snapshots and the journal, in SQLite (ST-RLB.6).
//!
//! What the driver does and what is written here cannot happen in one stroke. So an entry
//! in the journal says beforehand what is going to happen. An entry that is not committed
//! after a start is something that a crash or a power loss interrupted.

use crate::policy::GcPolicy;
use crate::snapshot::{CheckOutcome, Snapshot};
use okham_core::ids::{PlanId, SnapshotId, TaskId};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_core::schema::Timestamp;
use okham_planbus::reserve::Reserve;
use rusqlite::{params, Connection, ErrorCode, OptionalExtension, Row, Transaction};
use std::fmt;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

/// Finished entries that stay in the journal.
pub const COMMITTED_KEPT: usize = 100;

/// Why the store did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// There is a snapshot of this name.
    Exists,
    /// There is no such snapshot or entry.
    NotFound,
    /// It would be wrong. The text says why.
    Refused(String),
    /// The database does not work or makes no sense.
    Broken(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Exists => f.write_str("there is a snapshot of this name already"),
            StoreError::NotFound => f.write_str("there is no such snapshot"),
            StoreError::Refused(why) => f.write_str(why),
            StoreError::Broken(why) => write!(f, "the list of snapshots does not work: {why}"),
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

/// How far something has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// The system is as it was.
    Preparing,
    /// A clone is becoming the system.
    Promoting,
    /// Something in the system is being replaced.
    Swapping,
    /// It is done.
    Committed,
}

impl State {
    const ALL: [State; 4] = [
        State::Preparing,
        State::Promoting,
        State::Swapping,
        State::Committed,
    ];

    /// The name in the journal.
    pub const fn name(self) -> &'static str {
        match self {
            State::Preparing => "PREPARING",
            State::Promoting => "PROMOTING",
            State::Swapping => "SWAPPING",
            State::Committed => "COMMITTED",
        }
    }
}

/// One entry of the journal.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Its number.
    pub seq: i64,
    /// What is being done, `snapshot.restore` for example.
    pub operation: String,
    /// The snapshot that it is about.
    pub snapshot_id: SnapshotId,
    /// How far it got.
    pub state: State,
    /// What has to be known to finish it or to take it back.
    pub detail: Json,
}

/// Which snapshots. `None` is any.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// `uid:<number>`.
    pub owner: Option<String>,
    /// Of this task.
    pub task_id: Option<TaskId>,
    /// Of this plan. Other owners can have one of the same name.
    pub plan_id: Option<PlanId>,
}

/// The database.
#[derive(Debug)]
pub struct Store {
    connection: Connection,
    /// Dropped after the connection.
    reserve: Reserve,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS snapshots (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL,
    task_id TEXT,
    plan_id TEXT,
    record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS snapshots_plan ON snapshots (owner, plan_id);
CREATE INDEX IF NOT EXISTS snapshots_task ON snapshots (task_id);
CREATE TABLE IF NOT EXISTS journal (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    operation TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS facts (
    snapshot_id TEXT PRIMARY KEY,
    facts TEXT NOT NULL
);
";

fn read(record: &str) -> Result<Snapshot> {
    let record = parse_json(record).map_err(|error| error.to_string());
    let record = record.and_then(|record| Snapshot::from_json(&record));
    record.map_err(|error| StoreError::Broken(format!("a record: {error}")))
}

fn find(connection: &Connection, id: &SnapshotId) -> Result<Snapshot> {
    let sql = "SELECT record FROM snapshots WHERE snapshot_id = ?";
    let record = connection.query_row(sql, [id.as_str()], |row| row.get::<_, String>(0));
    read(&record.optional()?.ok_or(StoreError::NotFound)?)
}

fn write(t: &Transaction<'_>, snapshot: &Snapshot) -> Result<()> {
    let record = to_json_string(&snapshot.to_json());
    let sql = "UPDATE snapshots SET record = ? WHERE snapshot_id = ?";
    t.execute(sql, params![record, snapshot.snapshot_id.as_str()])?;
    Ok(())
}

fn take_out(t: &Transaction<'_>, id: &SnapshotId) -> Result<()> {
    let snapshot = find(t, id)?;
    if snapshot.pinned {
        return Err(StoreError::Refused(format!("{id} is pinned")));
    }
    // An undo needs the snapshot that it goes back to and the one that it comes from.
    let sql = "SELECT operation FROM journal WHERE (snapshot_id = ?1 OR instr(detail, ?1)) \
               AND state <> ?2 LIMIT 1";
    let open = params![id.as_str(), State::Committed.name()];
    let open = t.query_row(sql, open, |row| row.get::<_, String>(0));
    if let Some(operation) = open.optional()? {
        let why = format!("{id} is needed: {operation} is not finished");
        return Err(StoreError::Refused(why));
    }
    let children: Vec<String> = {
        let sql = "SELECT record FROM snapshots WHERE instr(record, ?) AND snapshot_id <> ?";
        let mut query = t.prepare(sql)?;
        let children = query.query_map([id.as_str(), id.as_str()], |row| row.get(0))?;
        children.collect::<std::result::Result<_, _>>()?
    };
    for child in children {
        let mut child = read(&child)?;
        if child.parent_id.as_ref() == Some(id) {
            child.parent_id.clone_from(&snapshot.parent_id);
            write(t, &child)?;
        }
    }
    t.execute("DELETE FROM snapshots WHERE snapshot_id = ?", [id.as_str()])?;
    t.execute("DELETE FROM facts WHERE snapshot_id = ?", [id.as_str()])?;
    Ok(())
}

fn write_entry(
    connection: &Connection,
    operation: &str,
    id: &SnapshotId,
    detail: &Json,
) -> Result<i64> {
    connection.execute(
        "INSERT INTO journal (operation, snapshot_id, state, detail, ts) \
             VALUES (?, ?, ?, ?, ?)",
        params![
            operation,
            id.as_str(),
            State::Preparing.name(),
            to_json_string(detail),
            Timestamp::now().to_rfc3339(),
        ],
    )?;
    Ok(connection.last_insert_rowid())
}

fn state_of(t: &Transaction<'_>, seq: i64) -> Result<State> {
    let sql = "SELECT state FROM journal WHERE seq = ?";
    let state = t.query_row(sql, [seq], |row| row.get::<_, String>(0));
    state_named(&state.optional()?.ok_or(StoreError::NotFound)?)
}

fn state_named(name: &str) -> Result<State> {
    let state = State::ALL.into_iter().find(|state| state.name() == name);
    state.ok_or_else(|| StoreError::Broken(format!("the state {name:?} is unknown")))
}

impl Store {
    /// Open the database, or make it. Only its owner can read it.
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
        // SQLite gives its other files the mode of this one.
        let mut file = OpenOptions::new();
        let file = file.append(true).create(true).mode(0o600).open(path);
        file.map_err(|error| StoreError::Broken(format!("{}: {error}", path.display())))?;
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        // Before the first look at the file.
        connection.execute_batch(&format!("PRAGMA locking_mode = {locking}"))?;
        // This pragma answers with the mode it is in now.
        let wal = "PRAGMA journal_mode = WAL";
        let mode: String = connection.query_row(wal, [], |row| row.get(0))?;
        if mode != "wal" {
            let why = format!("the journal mode is {mode}, not wal");
            return Err(StoreError::Broken(why));
        }
        // FULL: what is about to happen has to be on the disk before it does.
        connection.execute_batch("PRAGMA synchronous = FULL")?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self {
            connection,
            reserve: Reserve::of(path),
        })
    }

    /// Write a new snapshot down. Without a parent it gets the newest one of its plan.
    ///
    /// # Errors
    ///
    /// Fails when there is one of this name, or when there is no such parent.
    pub fn add(&mut self, owner: &str, mut snapshot: Snapshot) -> Result<Snapshot> {
        self.reserve.top_up();
        let t = self.connection.transaction()?;
        match &snapshot.parent_id {
            Some(parent) => {
                find(&t, parent)?;
            }
            None => {
                let sql = "SELECT record FROM snapshots WHERE owner = ? AND plan_id = ? \
                           ORDER BY seq DESC LIMIT 1";
                let plan = snapshot.plan_id.as_ref().map(PlanId::as_str);
                let newest = t.query_row(sql, params![owner, plan], |row| row.get::<_, String>(0));
                if let Some(newest) = newest.optional()? {
                    snapshot.parent_id = Some(read(&newest)?.snapshot_id);
                }
            }
        }
        let added = t.execute(
            "INSERT INTO snapshots (snapshot_id, owner, task_id, plan_id, record) \
             VALUES (?, ?, ?, ?, ?)",
            params![
                snapshot.snapshot_id.as_str(),
                owner,
                snapshot.task_id.as_ref().map(TaskId::as_str),
                snapshot.plan_id.as_ref().map(PlanId::as_str),
                to_json_string(&snapshot.to_json()),
            ],
        );
        match added {
            Err(error) if error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) => {
                return Err(StoreError::Exists)
            }
            added => added?,
        };
        t.commit()?;
        Ok(snapshot)
    }

    /// One snapshot.
    ///
    /// # Errors
    ///
    /// Fails when it is not there.
    pub fn get(&self, id: &SnapshotId) -> Result<Snapshot> {
        find(&self.connection, id)
    }

    /// Whose it is.
    ///
    /// # Errors
    ///
    /// Fails when it is not there.
    pub fn owner(&self, id: &SnapshotId) -> Result<String> {
        let sql = "SELECT owner FROM snapshots WHERE snapshot_id = ?";
        let owner = self
            .connection
            .query_row(sql, [id.as_str()], |row| row.get(0));
        owner.optional()?.ok_or(StoreError::NotFound)
    }

    /// Keep what ran when a snapshot was made.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn set_facts(&mut self, id: &SnapshotId, facts: &Json) -> Result<()> {
        let sql = "INSERT OR REPLACE INTO facts (snapshot_id, facts) VALUES (?, ?)";
        let facts = to_json_string(facts);
        self.connection.execute(sql, [id.as_str(), &facts])?;
        Ok(())
    }

    /// What [`Store::set_facts`] kept.
    ///
    /// # Errors
    ///
    /// Fails when there is nothing.
    pub fn facts(&self, id: &SnapshotId) -> Result<Json> {
        let sql = "SELECT facts FROM facts WHERE snapshot_id = ?";
        let facts = self
            .connection
            .query_row(sql, [id.as_str()], |row| row.get::<_, String>(0));
        let facts = facts.optional()?.ok_or(StoreError::NotFound)?;
        parse_json(&facts).map_err(|error| StoreError::Broken(error.to_string()))
    }

    /// The snapshots that a filter lets through, the oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn list(&self, filter: &Filter) -> Result<Vec<Snapshot>> {
        let mut query = self.connection.prepare(
            "SELECT record FROM snapshots WHERE (?1 IS NULL OR owner = ?1) \
             AND (?2 IS NULL OR task_id = ?2) AND (?3 IS NULL OR plan_id = ?3) ORDER BY seq",
        )?;
        let wanted = params![
            filter.owner,
            filter.task_id.as_ref().map(TaskId::as_str),
            filter.plan_id.as_ref().map(PlanId::as_str),
        ];
        let records = query.query_map(wanted, |row| row.get::<_, String>(0))?;
        records.map(|record| read(&record?)).collect()
    }

    fn change(&mut self, id: &SnapshotId, change: impl FnOnce(&mut Snapshot)) -> Result<Snapshot> {
        let t = self.connection.transaction()?;
        let mut snapshot = find(&t, id)?;
        change(&mut snapshot);
        write(&t, &snapshot)?;
        t.commit()?;
        Ok(snapshot)
    }

    /// Write down what became of the step. From `now` on the snapshot stays as long as the
    /// policy says for that.
    ///
    /// # Errors
    ///
    /// Fails when there is no such snapshot, and for `Pending`: what is known stays known.
    pub fn mark(
        &mut self,
        id: &SnapshotId,
        outcome: CheckOutcome,
        policy: &GcPolicy,
        now: Timestamp,
    ) -> Result<Snapshot> {
        let ttl_s = match outcome {
            CheckOutcome::Pending => {
                let why = "a snapshot cannot be made pending again";
                return Err(StoreError::Refused(why.to_string()));
            }
            CheckOutcome::Passed | CheckOutcome::Promoted => policy.passed_ttl_s,
            CheckOutcome::Failed => policy.failed_ttl_s,
            CheckOutcome::Discarded => policy.speculative_ttl_s,
        };
        let expires = ttl_s.saturating_mul(1_000_000_000);
        let expires = Timestamp::from_parts(now.wall_ns().saturating_add(expires), 0);
        self.change(id, |snapshot| {
            snapshot.check_outcome = outcome;
            snapshot.expires_at = Some(expires.to_rfc3339());
        })
    }

    /// Keep a snapshot whatever happens, or no longer.
    ///
    /// # Errors
    ///
    /// Fails when there is no such snapshot.
    pub fn pin(&mut self, id: &SnapshotId, pinned: bool) -> Result<Snapshot> {
        self.change(id, |snapshot| snapshot.pinned = pinned)
    }

    /// Give it a name for humans.
    ///
    /// # Errors
    ///
    /// Fails when there is no such snapshot.
    pub fn label(&mut self, id: &SnapshotId, label: &str) -> Result<Snapshot> {
        self.change(id, |snapshot| snapshot.label = Some(label.to_string()))
    }

    /// Write down how big it is. That changes while the system does.
    ///
    /// # Errors
    ///
    /// Fails when there is no such snapshot.
    pub fn set_bytes(
        &mut self,
        id: &SnapshotId,
        exclusive: Option<u64>,
        shared: Option<u64>,
    ) -> Result<Snapshot> {
        self.change(id, |snapshot| {
            snapshot.exclusive_bytes = exclusive;
            snapshot.shared_bytes = shared;
        })
    }

    /// Forget a snapshot. Those that named it as their parent name its parent then.
    ///
    /// # Errors
    ///
    /// Refuses one that is pinned or that an unfinished entry of the journal is about.
    pub fn remove(&mut self, id: &SnapshotId) -> Result<()> {
        let t = self.connection.transaction()?;
        take_out(&t, id)?;
        t.commit()?;
        Ok(())
    }

    /// Forget a snapshot, and write down in the same stroke that its files still have to go.
    /// Gives back the number of that entry.
    ///
    /// # Errors
    ///
    /// As [`Store::remove`].
    pub fn let_go(&mut self, operation: &str, id: &SnapshotId) -> Result<i64> {
        let t = self.connection.transaction()?;
        take_out(&t, id)?;
        let seq = write_entry(&t, operation, id, &Json::Object(Vec::new()))?;
        t.commit()?;
        Ok(seq)
    }
    /// Write down what is going to happen. It is on the disk when this returns.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work. Then it must not happen.
    pub fn begin(&mut self, operation: &str, id: &SnapshotId, detail: &Json) -> Result<i64> {
        write_entry(&self.connection, operation, id, detail)
    }

    /// Write down that an entry got further. It is on the disk when this returns.
    ///
    /// # Errors
    ///
    /// Refuses to go back, or on from what is committed.
    pub fn advance(&mut self, seq: i64, state: State) -> Result<()> {
        let t = self.connection.transaction()?;
        let from = state_of(&t, seq)?;
        if from >= state {
            let (from, to) = (from.name(), state.name());
            return Err(StoreError::Refused(format!("{from} cannot become {to}")));
        }
        let sql = "UPDATE journal SET state = ?, ts = ? WHERE seq = ?";
        t.execute(
            sql,
            params![state.name(), Timestamp::now().to_rfc3339(), seq],
        )?;
        if state == State::Committed {
            t.execute(
                "DELETE FROM journal WHERE state = ?1 AND seq NOT IN \
                 (SELECT seq FROM journal WHERE state = ?1 ORDER BY seq DESC LIMIT ?2)",
                params![state.name(), COMMITTED_KEPT],
            )?;
        }
        t.commit()?;
        Ok(())
    }

    /// Forget an entry, because the system is again as it was before.
    ///
    /// # Errors
    ///
    /// Refuses that for one that is committed.
    pub fn abandon(&mut self, seq: i64) -> Result<()> {
        let t = self.connection.transaction()?;
        if state_of(&t, seq)? == State::Committed {
            return Err(StoreError::Refused("it is committed".to_string()));
        }
        t.execute("DELETE FROM journal WHERE seq = ?", [seq])?;
        t.commit()?;
        Ok(())
    }

    /// What was begun and is not finished, the oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn unfinished(&self) -> Result<Vec<Entry>> {
        let mut entries = self.journal()?;
        entries.retain(|entry| entry.state != State::Committed);
        Ok(entries)
    }

    /// The whole journal, the oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn journal(&self) -> Result<Vec<Entry>> {
        let sql = "SELECT seq, operation, snapshot_id, state, detail FROM journal ORDER BY seq";
        let mut query = self.connection.prepare(sql)?;
        let mut rows = query.query([])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            entries.push(entry(row)?);
        }
        Ok(entries)
    }
}

fn entry(row: &Row<'_>) -> Result<Entry> {
    let broken = |error: String| StoreError::Broken(format!("the journal: {error}"));
    let id = SnapshotId::parse(&row.get::<_, String>(2)?);
    let detail = parse_json(&row.get::<_, String>(4)?);
    Ok(Entry {
        seq: row.get(0)?,
        operation: row.get(1)?,
        snapshot_id: id.map_err(|error| broken(error.to_string()))?,
        state: state_named(&row.get::<_, String>(3)?)?,
        detail: detail.map_err(|error| broken(error.to_string()))?,
    })
}
