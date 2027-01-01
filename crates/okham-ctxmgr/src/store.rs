//! Notes that stay, in SQLite (ST-CTX.2).
//!
//! What gets in here comes back to a model later, perhaps many times. So it is looked at
//! once, on the way in: a secret is taken out, and what outside text says can only be a
//! fact, never something to follow. Every note belongs to somebody, and nobody else can tell
//! that it is there.

use crate::assemble::Need;
use crate::item::{is_reference, read_taint, taint_json, Item, Kind, Tier};
use crate::outdated::Follow;
use crate::search::{self, Ask, Vectors};
use crate::shelf::Shelf;
use crate::tokens::{self, Counter};
use okham_core::ids::{MemoryId, PlanId, SnapshotId, StepId, TaskId};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_core::redact;
use okham_core::schema::Timestamp;
use okham_core::taint::{Taint, TaintLabel, TaintLevel};
use okham_databus::error::{Category, ErrorEnvelope};
use rusqlite::{named_params, params, Connection, ErrorCode, OptionalExtension, Row};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The name of the database.
pub const FILE: &str = "ctx.db";
/// The most text of one note, in bytes. It is a note and no copy.
pub const MAX_TEXT: usize = 8 * 1024;
/// The most references of one note.
pub const MAX_REFS: usize = 32;
/// So many notes that hold one owner can have. All of them share one disk.
const MOST_NOTES: u64 = 20_000;
const MAX_REF: usize = 4 * 1024;
/// Ten years, in seconds.
const MAX_TTL: u64 = 10 * 366 * 24 * 60 * 60;

type Result<T> = std::result::Result<T, ErrorEnvelope>;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS about (id TEXT NOT NULL);
INSERT INTO about SELECT lower(hex(randomblob(16))) WHERE NOT EXISTS (SELECT 1 FROM about);
CREATE TABLE IF NOT EXISTS items (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    mem_id TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL,
    tier TEXT NOT NULL,
    kind TEXT NOT NULL,
    task_id TEXT,
    content TEXT NOT NULL,
    summary TEXT,
    token_count INTEGER NOT NULL,
    source_refs TEXT NOT NULL,
    snapshot_epoch TEXT,
    level INTEGER NOT NULL,
    taint TEXT NOT NULL,
    stale_why TEXT,
    superseded_by TEXT,
    created_at TEXT NOT NULL,
    valid_until TEXT,
    -- Where its original is, if it is in an archive.
    archive INTEGER,
    place INTEGER
);
CREATE INDEX IF NOT EXISTS items_ended ON items (seq)
    WHERE tier <> 'raw' AND (stale_why IS NOT NULL OR valid_until IS NOT NULL);
CREATE INDEX IF NOT EXISTS items_archived ON items (archive) WHERE archive IS NOT NULL;
CREATE TABLE IF NOT EXISTS archives (
    id INTEGER PRIMARY KEY, handle TEXT NOT NULL, pinned INTEGER NOT NULL
);
-- How far the list of changes of `objstored` has been read.
CREATE TABLE IF NOT EXISTS followed (cursor TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS items_same ON items (owner, stale_why, token_count);
";

const COLUMNS: &str = "mem_id, tier, kind, task_id, content, summary, token_count, source_refs, \
     snapshot_epoch, taint, stale_why, superseded_by, created_at, valid_until";

/// What somebody wants to remember.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewNote {
    /// What it is.
    pub kind: Kind,
    /// The text.
    pub text: String,
    /// The same in fewer words.
    pub summary: Option<String>,
    /// Whose it is.
    pub task_id: Option<TaskId>,
    /// What it is about and what says so.
    pub source_refs: Vec<String>,
    /// The state of the system that it is about.
    pub snapshot_epoch: Option<SnapshotId>,
    /// It does not hold longer than this.
    pub ttl_s: Option<u64>,
    /// How far it can be trusted, by what is known so far.
    pub taint: Taint,
    /// The note that it replaces.
    pub supersedes: Option<MemoryId>,
}

/// What became of a new note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    /// Its name, or that of the same note that was there.
    pub mem_id: MemoryId,
    /// With the taint of everything that it refers to.
    pub taint: Taint,
    /// The state of the system for which it holds.
    pub fresh_epoch: Option<SnapshotId>,
    /// Whether something that looks like a secret was taken out.
    pub redacted: bool,
}

/// Something that was found.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    /// A short name that its owner can use instead of `mem_id`: one token and not twenty.
    pub id: i64,
    /// The better, the higher. Only good for comparing with others of the same answer.
    pub score: f64,
    /// The item.
    pub item: Item,
}

/// The database.
#[derive(Debug)]
pub struct Store {
    pub(crate) connection: Connection,
    pub(crate) dir: PathBuf,
    pub(crate) quota: u64,
    most: u64,
    pub(crate) shelf: Option<Box<dyn Shelf>>,
    rebuilt: Option<String>,
    vectors: Option<Box<dyn Vectors>>,
    pub(crate) counter: Box<dyn Counter>,
    pub(crate) follow: Option<Follow>,
    /// The last item that the vectors know.
    vectors_done: i64,
}

fn invalid(message: &str) -> ErrorEnvelope {
    let hint = "A note is one or two sentences and says in source_refs what it is about. \
                Longer things belong into objstore, with the handle as a reference.";
    ErrorEnvelope::new("CTX_NOTE_INVALID", Category::Validation, message, hint).exit(2)
}

fn outside(message: &str, hint: &str) -> ErrorEnvelope {
    ErrorEnvelope::new("CTX_OUTSIDE_TEXT", Category::Permission, message, hint).exit(2)
}

pub(crate) fn not_found(id: &dyn std::fmt::Display) -> ErrorEnvelope {
    let message = format!("There is no note {id}.");
    let hint = "`ctx search` finds the notes that there are.";
    ErrorEnvelope::new("CTX_NOT_FOUND", Category::NotFound, &message, hint)
}

fn too_many(most: u64) -> ErrorEnvelope {
    let message = format!("There are {most} notes that hold, and nobody can have more.");
    let hint = "`ctx compact` makes one note of many, `ctx note invalidate` takes one out.";
    ErrorEnvelope::new("CTX_TOO_MANY", Category::Conflict, &message, hint)
}

pub(crate) fn broken(error: &dyn std::fmt::Display) -> ErrorEnvelope {
    let message = format!("The notes cannot be used: {error}.");
    let hint = "Look at ctx.db in the state directory of ctxmgr, and at the space on its disk.";
    ErrorEnvelope::new("CTX_STORE_BROKEN", Category::Internal, &message, hint)
}

pub(crate) fn sql(error: rusqlite::Error) -> ErrorEnvelope {
    broken(&error)
}

/// Make a file that only its owner can read. SQLite gives its other files the same mode.
pub(crate) fn private(path: &Path) -> rusqlite::Result<()> {
    let mut file = OpenOptions::new();
    let file = file.append(true).create(true).mode(0o600).open(path);
    let error = |error: std::io::Error| rusqlite::Error::ToSqlConversionFailure(error.into());
    file.map(drop).map_err(error)
}

/// Which items somebody may see and wants to.
const WANTED: &str = "owner = :owner AND (:task IS NULL OR task_id = :task) \
     AND (:stale OR (stale_why IS NULL AND (valid_until IS NULL OR valid_until > :now))) \
     AND (:tiers = '' OR instr(:tiers, tier)) AND level <= :level \
     AND (:outside OR NOT instr(taint, 'untrusted_text'))";

fn is_damaged(error: &rusqlite::Error) -> bool {
    let code = error.sqlite_error_code();
    code == Some(ErrorCode::DatabaseCorrupt) || code == Some(ErrorCode::NotADatabase)
}

fn now() -> String {
    Timestamp::now().to_rfc3339()
}

fn after(seconds: u64) -> String {
    let nanos = Timestamp::now().wall_ns() + seconds * 1_000_000_000;
    Timestamp::from_parts(nanos, 0).to_rfc3339()
}

/// An item as the table has it, read at `now`.
fn read(row: &Row<'_>, now: &str) -> rusqlite::Result<Item> {
    let wrong = |index: usize, why: String| {
        let kind = rusqlite::types::Type::Text;
        rusqlite::Error::FromSqlConversionFailure(index, kind, why.into())
    };
    let text = |index: usize| row.get::<_, String>(index);
    let optional = |index: usize| row.get::<_, Option<String>>(index);
    let json = |index: usize| parse_json(&text(index)?).map_err(|e| wrong(index, e.to_string()));
    let Json::Array(sources) = json(7)? else {
        return Err(wrong(7, "no list".to_string()));
    };
    let sources = sources.iter().filter_map(Json::as_str).map(str::to_string);
    let valid_until = optional(13)?;
    let mut stale_why = optional(10)?;
    if stale_why.is_none() && valid_until.as_deref().is_some_and(|until| until <= now) {
        stale_why = Some("it is past its valid_until".to_string());
    }
    fn id<T, E: std::fmt::Display>(
        index: usize,
        text: Option<String>,
        parse: impl Fn(&str) -> std::result::Result<T, E>,
        wrong: impl Fn(usize, String) -> rusqlite::Error,
    ) -> rusqlite::Result<Option<T>> {
        let id = text.map(|text| parse(&text).map_err(|error| wrong(index, error.to_string())));
        id.transpose()
    }
    let mem_id = MemoryId::parse(&text(0)?).map_err(|error| wrong(0, error.to_string()))?;
    let tier = Tier::from_name(&text(1)?).ok_or_else(|| wrong(1, "no tier".to_string()))?;
    let kind = Kind::from_name(&text(2)?).ok_or_else(|| wrong(2, "no kind".to_string()))?;
    Ok(Item {
        mem_id,
        tier,
        kind,
        task_id: id(3, optional(3)?, TaskId::parse, wrong)?,
        content: text(4)?,
        summary: optional(5)?,
        token_count: row.get(6)?,
        source_refs: sources.collect(),
        snapshot_epoch: id(8, optional(8)?, SnapshotId::parse, wrong)?,
        taint: read_taint(&json(9)?).map_err(|error| wrong(9, error))?,
        fresh: stale_why.is_none(),
        stale_why,
        superseded_by: id(11, optional(11)?, MemoryId::parse, wrong)?,
        created_at: text(12)?,
        valid_until,
    })
}

fn hit(row: &Row<'_>, now: &str) -> rusqlite::Result<Hit> {
    Ok(Hit {
        id: row.get("seq")?,
        score: row.get("score")?,
        item: read(row, now)?,
    })
}

pub(crate) fn find(connection: &Connection, owner: &str, id: &MemoryId) -> Result<Item> {
    let query = format!("SELECT {COLUMNS} FROM items WHERE mem_id = ? AND owner = ?");
    let row = |row: &Row<'_>| read(row, &now());
    let found = connection.query_row(&query, params![id.as_str(), owner], row);
    found.optional().map_err(sql)?.ok_or_else(|| not_found(id))
}

fn check(note: &NewNote) -> Result<()> {
    if note.text.trim().is_empty() {
        return Err(invalid("The note is empty."));
    }
    let long = |text: &String| text.len() > MAX_TEXT;
    if long(&note.text) || note.summary.as_ref().is_some_and(long) {
        return Err(invalid(&format!(
            "The note is longer than {MAX_TEXT} bytes."
        )));
    }
    if note.source_refs.len() > MAX_REFS {
        return Err(invalid(&format!(
            "There are more than {MAX_REFS} source_refs."
        )));
    }
    let known = |source: &&String| source.len() <= MAX_REF && is_reference(source);
    if let Some(source) = note.source_refs.iter().find(|source| !known(source)) {
        let source: String = source.chars().take(80).collect();
        return Err(invalid(&format!(
            "{source:?} is no reference. It is something like file:/etc/hosts, package:nginx, \
             unit:nginx.service, objstore://q/…, mem-… or https://…."
        )));
    }
    let up = |source: &&String| {
        let path = source.strip_prefix("file:");
        path.is_some_and(|path| path.split('/').any(|part| part == ".."))
    };
    if let Some(source) = note.source_refs.iter().find(up) {
        return Err(invalid(&format!("{source:?} has a `..` in it.")));
    }
    if note.ttl_s.is_some_and(|ttl| !(1..=MAX_TTL).contains(&ttl)) {
        return Err(invalid("ttl_s is not between a second and ten years."));
    }
    Ok(())
}

/// A file has one name here: `file:///etc/hosts` and `file:/etc//hosts` are `file:/etc/hosts`.
/// With another name nobody would see that it changes.
pub(crate) fn one_name(source: &str) -> String {
    let Some(path) = source.strip_prefix("file:") else {
        return source.to_string();
    };
    let parts = path.split('/').filter(|part| !matches!(*part, "" | "."));
    format!("file:/{}", parts.collect::<Vec<_>>().join("/"))
}

/// Write a note, or find the same one. `until`: it does not hold longer.
pub(crate) fn insert(
    t: &Connection,
    owner: &str,
    note: &NewNote,
    until: Option<String>,
) -> Result<Put> {
    check(note)?;
    let text = redact::text(&note.text);
    let summary = note.summary.as_deref().map(redact::text);
    let sources = note.source_refs.iter().map(|source| redact::text(source));
    let sources: Vec<String> = sources.collect();
    let redacted = text != note.text || summary != note.summary || sources != note.source_refs;
    let sources: Vec<String> = sources.iter().map(|one| one_name(one)).collect();

    let mut taint = note.taint.clone();
    for source in &sources {
        if source.starts_with("http") {
            taint = taint.join(&Taint::from_level(TaintLevel::External).with_source(source));
        } else if let Ok(id) = MemoryId::parse(source) {
            taint = taint.join(&find(t, owner, &id)?.taint);
        }
    }
    let secret = taint.labels().contains(TaintLabel::Secret);
    if secret || taint.is_at_least(TaintLevel::RestrictedSecret) {
        let hint = "Note where the secret is kept, and not what it is.";
        let message = "A secret is not remembered.";
        let error = ErrorEnvelope::new("CTX_SECRET", Category::Permission, message, hint);
        return Err(error.exit(2));
    }
    if from_outside(&taint) {
        taint = taint.with_label(TaintLabel::UntrustedText);
        if note.kind != Kind::Fact {
            let message = format!("Outside text cannot make a {}.", note.kind.name());
            let hint = "Note it as a fact that names who says it: \"the page says that …\".";
            return Err(outside(&message, hint));
        }
    }
    let now = now();
    let valid_until = until;
    let task = note.task_id.as_ref().map(TaskId::as_str);
    let epoch = note.snapshot_epoch.as_ref().map(SnapshotId::as_str);
    let sources = Json::Array(sources.into_iter().map(Json::from).collect());
    let (sources, taint_text) = (
        to_json_string(&sources),
        to_json_string(&taint_json(&taint)),
    );
    let tokens = tokens::estimate(&text);
    // The number of tokens is only there to find it fast.
    let same = "UPDATE items SET created_at = ?1, valid_until = ?2, snapshot_epoch = ?3 \
             WHERE owner = ?4 AND stale_why IS NULL AND (valid_until IS NULL OR valid_until > ?1) \
             AND token_count = ?11 AND content = ?5 AND kind = ?6 AND task_id IS ?7 AND source_refs = ?8 \
             AND taint = ?9 AND summary IS ?10 AND tier = 'notes' RETURNING mem_id";
    let values = params![
        now,
        valid_until,
        epoch,
        owner,
        text,
        note.kind.name(),
        task,
        sources,
        taint_text,
        summary,
        tokens,
    ];
    let same = t.query_row(same, values, |row| row.get::<_, String>(0));
    let mem_id = match same.optional().map_err(sql)? {
        Some(id) => MemoryId::parse(&id).map_err(|error| broken(&error))?,
        None => {
            let id = MemoryId::generate();
            t.execute(
                "INSERT INTO items (mem_id, owner, tier, kind, task_id, content, summary, \
                     token_count, source_refs, snapshot_epoch, level, taint, created_at, \
                     valid_until) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    id.as_str(),
                    owner,
                    Tier::Notes.name(),
                    note.kind.name(),
                    task,
                    text,
                    summary,
                    tokens,
                    sources,
                    epoch,
                    taint.level().as_u8(),
                    taint_text,
                    now,
                    valid_until,
                ],
            )
            .map_err(sql)?;
            id
        }
    };
    Ok(Put {
        mem_id,
        taint,
        fresh_epoch: note.snapshot_epoch.clone(),
        redacted,
    })
}

/// Whether nobody may follow this as if the operator had said it.
pub(crate) fn from_outside(taint: &Taint) -> bool {
    taint.is_at_least(TaintLevel::External) || taint.labels().contains(TaintLabel::UntrustedText)
}

impl Store {
    /// Open the database in `state_dir`, or make it. Only its owner can read it.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be used. It is not replaced: the notes are nowhere else.
    pub fn open(state_dir: &Path) -> Result<Self> {
        Self::open_as(state_dir, "NORMAL")
    }

    /// Open or create the database for a daemon, which is the only one to use it.
    ///
    /// SQLite then keeps its index of the write-ahead file in ordinary memory. It would map a file
    /// otherwise, and btrfs kills a program that writes to such a file on a full disk.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be used, or when somebody else has it open.
    pub fn open_alone(state_dir: &Path) -> Result<Self> {
        Self::open_as(state_dir, "EXCLUSIVE")
    }

    fn open_as(state_dir: &Path, locking: &str) -> Result<Self> {
        let path = state_dir.join(FILE);
        private(&path).map_err(|error| broken(&format!("{}: {error}", path.display())))?;
        let connection = Connection::open(&path).map_err(sql)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(sql)?;
        // Before the first look at the file. It is also for the index that is attached later.
        let locking = format!("PRAGMA locking_mode = {locking}");
        connection.execute_batch(&locking).map_err(sql)?;
        // Only a new file takes this.
        let vacuum = "PRAGMA auto_vacuum = INCREMENTAL";
        connection.execute_batch(vacuum).map_err(sql)?;
        // This pragma answers with the mode it is in now.
        let wal = "PRAGMA journal_mode = WAL";
        let mode: String = connection
            .query_row(wal, [], |row| row.get(0))
            .map_err(sql)?;
        if mode != "wal" {
            return Err(broken(&format!("the journal mode is {mode}, not wal")));
        }
        // FULL: what somebody was told is kept has to be on the disk.
        connection
            .execute_batch("PRAGMA synchronous = FULL; PRAGMA temp_store = MEMORY")
            .map_err(sql)?;
        connection.execute_batch(SCHEMA).map_err(sql)?;
        let rebuilt = search::attach(&connection, state_dir).map_err(sql)?;
        Ok(Self {
            connection,
            dir: state_dir.to_path_buf(),
            quota: u64::MAX,
            most: MOST_NOTES,
            shelf: None,
            rebuilt,
            vectors: None,
            counter: Box::new(tokens::Estimate),
            follow: None,
            vectors_done: 0,
        })
    }

    /// Remember something. The same note again is the note that is there, seen again.
    ///
    /// # Errors
    ///
    /// Fails for a note that is wrong, that is secret, that would make an instruction out of
    /// outside text, or that refers to a note that `owner` does not have.
    pub fn put(&mut self, owner: &str, note: &NewNote) -> Result<Put> {
        check(note)?;
        self.make_room()?;
        // What has changed until now is known then, and this note is about what is there now.
        self.sync_with(&note.source_refs)?;
        let t = self.connection.transaction().map_err(sql)?;
        let put = insert(&t, owner, note, note.ttl_s.map(after))?;
        if let Some(old) = &note.supersedes {
            if from_outside(&put.taint) && !from_outside(&find(&t, owner, old)?.taint) {
                let message =
                    format!("Outside text cannot replace {old}, which is not from there.");
                let hint = "Leave `supersedes` out: then both stay, each with where it is from.";
                return Err(outside(&message, hint));
            }
        }
        if let Some(old) = note.supersedes.as_ref().filter(|old| **old != put.mem_id) {
            let replaced = t.execute(
                "UPDATE items SET superseded_by = ?1, \
                 stale_why = coalesce(stale_why, 'there is a better note') \
                 WHERE mem_id = ?2 AND owner = ?3",
                params![put.mem_id.as_str(), old.as_str(), owner],
            );
            if replaced.map_err(sql)? == 0 {
                return Err(not_found(old));
            }
        }
        let query = "SELECT count(*) FROM items WHERE owner = ? AND stale_why IS NULL";
        let count: u64 = t.query_row(query, [owner], |row| row.get(0)).map_err(sql)?;
        if count > self.most {
            return Err(too_many(self.most));
        }
        t.commit().map_err(sql)?;
        Ok(put)
    }

    /// One note, also when it is stale.
    ///
    /// # Errors
    ///
    /// Fails when `owner` has no such note.
    pub fn get(&self, owner: &str, id: &MemoryId) -> Result<Item> {
        find(&self.connection, owner, id)
    }

    /// The note that has this short name in an answer.
    ///
    /// # Errors
    ///
    /// Fails when `owner` has no such note.
    pub fn named(&self, owner: &str, id: i64) -> Result<MemoryId> {
        let query = "SELECT mem_id FROM items WHERE seq = ? AND owner = ?";
        let found: Option<String> = self
            .connection
            .query_row(query, (id, owner), |row| row.get(0))
            .optional()
            .map_err(sql)?;
        let found = found.ok_or_else(|| not_found(&id))?;
        MemoryId::parse(&found).map_err(|error| broken(&error))
    }

    /// Whether somebody else has a note of this name. The name is random, so whoever asks about
    /// one was told it.
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read.
    pub fn is_foreign(&self, owner: &str, id: &MemoryId) -> Result<bool> {
        let query = "SELECT EXISTS(SELECT 1 FROM items WHERE mem_id = ? AND owner <> ?)";
        let mut query = self.connection.prepare_cached(query).map_err(sql)?;
        query
            .query_row([id.as_str(), owner], |row| row.get(0))
            .map_err(sql)
    }

    /// The short name of a note.
    pub(crate) fn short(&self, owner: &str, id: &MemoryId) -> Result<i64> {
        let query = "SELECT seq FROM items WHERE mem_id = ? AND owner = ?";
        let short = self
            .connection
            .query_row(query, [id.as_str(), owner], |row| row.get(0));
        short.optional().map_err(sql)?.ok_or_else(|| not_found(id))
    }

    /// How many notes of everybody hold, and how many do not.
    pub(crate) fn counts(&self) -> Result<(u64, u64)> {
        let query = "SELECT count(*), \
             count(*) FILTER (WHERE stale_why IS NOT NULL OR valid_until <= ?) FROM items";
        let counts = self.connection.query_row(query, [now()], |row| {
            Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?))
        });
        let (all, stale) = counts.map_err(sql)?;
        Ok((all - stale, stale))
    }

    /// Say that a note does not hold any more. `false`: that was known.
    ///
    /// # Errors
    ///
    /// Fails when `owner` has no such note.
    pub fn invalidate(&mut self, owner: &str, id: &MemoryId, why: &str) -> Result<bool> {
        let why = redact::text(why);
        let query = "UPDATE items SET stale_why = ? \
                     WHERE mem_id = ? AND owner = ? AND stale_why IS NULL";
        let changed = self
            .connection
            .execute(query, params![why, id.as_str(), owner]);
        match changed.map_err(sql)? {
            0 => find(&self.connection, owner, id).map(|_| false),
            _ => Ok(true),
        }
    }

    /// The notes of `owner`, the newest first: those that hold, or all of them.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn list(&self, owner: &str, task: Option<&TaskId>, stale: bool) -> Result<Vec<Item>> {
        let query = format!(
            "SELECT {COLUMNS} FROM items WHERE owner = ?1 AND (?2 IS NULL OR task_id = ?2) \
             AND (?3 OR (stale_why IS NULL AND (valid_until IS NULL OR valid_until > ?4))) \
             ORDER BY seq DESC"
        );
        let now = now();
        let mut query = self.connection.prepare(&query).map_err(sql)?;
        let values = params![owner, task.map(TaskId::as_str), stale, now];
        let items = query
            .query_map(values, |row| read(row, &now))
            .map_err(sql)?;
        items.collect::<rusqlite::Result<_>>().map_err(sql)
    }

    /// Put an item on another level.
    ///
    /// # Errors
    ///
    /// Fails for a move that is not possible, and when `owner` has no such item.
    pub fn move_to(&mut self, owner: &str, id: &MemoryId, tier: Tier) -> Result<Item> {
        let item = find(&self.connection, owner, id)?.moved_to(tier)?;
        if tier == Tier::Window {
            let hint = "`ctx assemble` fills the window for one step.";
            let message = "What is in the window is not kept.";
            let error = ErrorEnvelope::new("CTX_TIER_INVALID", Category::Validation, message, hint);
            return Err(error.exit(2));
        }
        let query = "UPDATE items SET tier = ? WHERE mem_id = ?";
        let moved = self.connection.execute(query, [tier.name(), id.as_str()]);
        moved.map_err(sql)?;
        Ok(item)
    }

    /// Keep the originals of old notes there, and everything here within `quota` bytes.
    pub fn use_shelf(&mut self, shelf: Box<dyn Shelf>, quota: u64) {
        (self.shelf, self.quota) = (Some(shelf), quota);
    }

    /// Let everybody have at most so many notes that hold.
    pub fn use_limit(&mut self, most: u64) {
        self.most = most;
    }

    /// The oldest items that no longer hold and are still here, with their owners.
    pub(crate) fn oldest_stale(&self, limit: usize) -> rusqlite::Result<Vec<(i64, String, Item)>> {
        let query = format!(
            "SELECT {COLUMNS}, seq, owner FROM items INDEXED BY items_ended WHERE tier <> 'raw' \
             AND (stale_why IS NOT NULL OR valid_until IS NOT NULL) \
             AND (stale_why IS NOT NULL OR valid_until <= ?1) ORDER BY seq LIMIT ?2"
        );
        let now = now();
        let mut query = self.connection.prepare(&query)?;
        let items = query.query_map(params![now, limit], |row| {
            Ok((row.get("seq")?, row.get("owner")?, read(row, &now)?))
        })?;
        items.collect()
    }

    /// Count tokens with this from now on.
    pub fn use_counter(&mut self, counter: Box<dyn Counter>) {
        self.counter = counter;
    }

    /// What was wrong with the index at the start, if it had to be made again.
    pub fn rebuilt(&self) -> Option<&str> {
        self.rebuilt.as_deref()
    }

    /// Also ask these from now on.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn use_vectors(&mut self, vectors: Box<dyn Vectors>) -> Result<()> {
        (self.vectors, self.vectors_done) = (Some(vectors), 0);
        self.feed_vectors().map_err(sql)
    }

    fn feed_vectors(&mut self) -> rusqlite::Result<()> {
        let Some(vectors) = &mut self.vectors else {
            return Ok(());
        };
        let query = "SELECT seq, mem_id, content FROM items WHERE seq > ? ORDER BY seq";
        let mut query = self.connection.prepare_cached(query)?;
        let mut rows = query.query([self.vectors_done])?;
        while let Some(row) = rows.next()? {
            let id = MemoryId::parse(&row.get::<_, String>(1)?);
            if id.is_ok_and(|id| {
                vectors
                    .add(&id, &row.get::<_, String>(2).unwrap_or_default())
                    .is_err()
            }) {
                break;
            }
            self.vectors_done = row.get(0)?;
        }
        Ok(())
    }

    /// The items that match best, the best first.
    ///
    /// # Errors
    ///
    /// Fails for a question without a word, and when the database does not work.
    pub fn search(&mut self, owner: &str, ask: &Ask<'_>) -> Result<Vec<Item>> {
        self.sync()?;
        let hits = self.hits(owner, ask)?.into_iter();
        Ok(hits.map(|hit| hit.item).collect())
    }

    /// The same with their short names.
    ///
    /// # Errors
    ///
    /// Fails for a question without a word, and when the database does not work.
    pub fn hits(&mut self, owner: &str, ask: &Ask<'_>) -> Result<Vec<Hit>> {
        let words = search::expression(ask.query)?;
        let found = match self.look_up(owner, ask, &words) {
            Err(error) if is_damaged(&error) => {
                self.rebuilt = Some(error.to_string());
                search::make(&self.connection, &self.dir).map_err(sql)?;
                self.look_up(owner, ask, &words)
            }
            found => found,
        };
        found.map_err(sql)
    }

    fn look_up(&mut self, owner: &str, ask: &Ask<'_>, words: &str) -> rusqlite::Result<Vec<Hit>> {
        search::catch_up(&self.connection)?;
        self.feed_vectors()?;
        let now = now();
        let tiers: Vec<_> = ask.tiers.iter().map(|tier| tier.name()).collect();
        let level = ask.max_taint.unwrap_or(TaintLevel::RestrictedSecret);
        let run = |query: &str, key: &str, limit: usize| -> rusqlite::Result<Vec<Hit>> {
            let mut query = self.connection.prepare_cached(query)?;
            let values = named_params! {
                ":owner": owner, ":task": ask.task.map(TaskId::as_str), ":stale": ask.stale,
                ":now": now, ":tiers": tiers.join(","), ":level": level.as_u8(),
                ":outside": level >= TaintLevel::External, ":key": key, ":limit": limit,
            };
            let items = query.query_map(values, |row| hit(row, &now))?;
            items.collect()
        };
        // FTS5 gives the best one the lowest number.
        let by_words = format!(
            "SELECT {COLUMNS}, seq, -bm25(words) AS score \
             FROM idx.words JOIN items ON items.seq = idx.words.rowid \
             WHERE words MATCH :key AND {WANTED} \
             ORDER BY score DESC, seq DESC LIMIT :limit"
        );
        let Some(vectors) = &self.vectors else {
            return run(&by_words, words, ask.limit);
        };
        // Both lists have to be longer than the answer, or what is good in both is missed.
        let deep = ask.limit.saturating_mul(4).max(50);
        let by_words = run(&by_words, words, deep)?;
        let by_id = format!(
            "SELECT {COLUMNS}, seq, 0.0 AS score FROM items \
             WHERE mem_id = :key AND {WANTED} LIMIT :limit"
        );
        let mut near = Vec::new();
        for id in vectors.nearest(ask.query, deep).unwrap_or_default() {
            near.extend(run(&by_id, id.as_str(), 1)?);
        }
        // The two kinds of scores cannot be compared, but the places in the lists can.
        let mut found: HashMap<i64, Hit> = HashMap::new();
        for list in [by_words, near] {
            for (place, hit) in list.into_iter().enumerate() {
                let entry = found.entry(hit.id).or_insert(Hit { score: 0.0, ..hit });
                entry.score += 1.0 / (60.0 + place as f64);
            }
        }
        let mut hits: Vec<_> = found.into_values().collect();
        hits.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        hits.truncate(ask.limit);
        Ok(hits)
    }

    /// How many notes there are that hold.
    pub(crate) fn count(&self, owner: &str) -> rusqlite::Result<u64> {
        let query = "SELECT count(*) FROM items WHERE owner = ? AND stale_why IS NULL";
        self.connection.query_row(query, [owner], |row| row.get(0))
    }

    /// What matters for a step whatever its question is: the rules, and what the same task,
    /// plan or step noted. The newest first.
    pub(crate) fn at_hand(
        &self,
        owner: &str,
        need: &Need,
        limit: usize,
    ) -> rusqlite::Result<Vec<Hit>> {
        let now = now();
        let level = need.max_taint.unwrap_or(TaintLevel::RestrictedSecret);
        // As it is in the list of references, with quotes, so that p-1 is not p-12.
        let quoted = |kind: &str, id: Option<&str>| id.map(|id| format!("\"{kind}:{id}\""));
        let query = format!(
            "SELECT {COLUMNS}, seq, 0.0 AS score FROM items WHERE {WANTED} \
             AND ((kind = 'constraint' AND NOT instr(taint, 'untrusted_text') \
                   AND (task_id IS NULL OR task_id = :mine)) \
                  OR task_id = :mine OR instr(source_refs, :plan) OR instr(source_refs, :step)) \
             ORDER BY seq DESC LIMIT :limit"
        );
        let mut query = self.connection.prepare_cached(&query)?;
        let values = named_params! {
            ":owner": owner, ":task": None::<&str>, ":stale": false, ":now": now, ":tiers": "",
            ":level": level.as_u8(), ":outside": level >= TaintLevel::External,
            ":mine": need.task_id.as_ref().map(TaskId::as_str), ":limit": limit,
            ":plan": quoted("plan", need.plan_id.as_ref().map(PlanId::as_str)),
            ":step": quoted("step", need.step_id.as_ref().map(StepId::as_str)),
        };
        let hits = query.query_map(values, |row| hit(row, &now))?;
        hits.collect()
    }
}
