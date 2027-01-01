//! The methods of `ctxmgrd` (ST-CTX.10).
//!
//! | Method | Parameters | Answer |
//! |---|---|---|
//! | `ctx.assemble` | `budget_tokens`, `query`, `task_id`, `plan_id`, `step_id`, `max_taint` | the notes that matter for a step, `ctxmgr.bundle.v1` |
//! | `ctx.note.put` | `text`, `kind`, `summary`, `source_refs`, `task_id`, `snapshot_id`, `ttl_s`, `taint`, `supersedes` | `id`, `mem_id`, `taint`, `fresh_epoch`, `redacted` |
//! | `ctx.note.get` | `mem_id` | the whole note, `ctxmgr.item.v1` |
//! | `ctx.note.invalidate` | `mem_id`, `reason` | `invalidated` |
//! | `ctx.search` | `query`, `tiers`, `max_taint`, `include_stale`, `task_id`, `limit` | the notes that match best, `ctxmgr.hits.v1` |
//! | `ctx.compact` | `target_tokens`, `task_id`, `item_ids`, `summary` | `id`, `mem_id`, `raw_handle`, `taint`, `saved_tokens`, `compacted`, `left` |
//! | `ctx.invalidate_events` | `undone` | `invalidated_count`. Only for root, which `rollbackd` is |
//! | `ctx.kv.pin` | `messages`, `tools`, `model`, `priority`, `ttl_s`, `task_id`, `plan_id` | the engine reads this beginning of a prompt. A lease, `ctxmgr.kv_lease.v1` |
//! | `ctx.kv.find` | `messages`, `tools`, `model` | the longest lease that this prompt begins with, ready to be used, or no `lease_id` |
//! | `ctx.kv.touch` | `lease_id`, `prompt_tokens`, `cached_tokens`, `prompt_ms` | the lease, after a request that began with it |
//! | `ctx.kv.unpin` | `lease_id` | the lease |
//! | `ctx.kv.status` | | which engine there is, what it can do, and what the leases of the caller saved |
//! | `health` | | for `okhamctl doctor` |
//!
//! `mem_id` can be the short number that a note has in an answer. An agent task adds its token
//! as `cap_token` to every call but `health`. Everybody has notes of their own and cannot find
//! out about those of others.
//!
//! What is no note is a `ctxmgr.answer.v1`. A failure is a `databus.error.v1` object in `result`, as with the other daemons.

use crate::archive;
use crate::assemble::{self, Need, Row, WARNING};
use crate::compact::Compact;
use crate::engine::Prompt;
use crate::item::{taint_json, Kind, Tier};
use crate::kv::{Pool, Use, Wish};
use crate::outdated::{Synced, Undone};
use crate::read::Fields;
use crate::search::{Ask as Question, LIMIT};
use crate::store::{Hit, NewNote, Store};
use okham_caps::client::Permit;
use okham_caps::peer::{foreign, permission_denied, Ask, Door, Peer};
use okham_core::auth::Caller;
use okham_core::health::{HealthReporter, HealthStatus};
use okham_core::ids::{KvLeaseId, MemoryId, PlanId, SnapshotId, StepId, TaskId};
use okham_core::ipc::{Json, Router};
use okham_core::taint::{Taint, TaintLevel};
use okham_databus::error::{Category, ErrorEnvelope};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// The schema of what was found.
pub const HITS: &str = "ctxmgr.hits.v1";
/// The schema of an answer that is no note.
pub const ANSWER: &str = "ctxmgr.answer.v1";
/// What a task needs in `ipc_scopes` of its manifest.
pub const DOOR: Door = Door {
    daemon: "ctxmgrd",
    scopes: &["ctxmgr:notes"],
};

/// The most hits in one answer.
const MOST_HITS: u64 = 100;
/// The most tokens of one bundle. It has to fit into a frame of 1 MiB.
const LARGEST_BUDGET: u64 = 200_000;
/// So many characters of a note are in a list of hits.
const SHOWN: usize = 300;
/// Leases without these words are for a few steps, and matter as much as others.
const PRIORITY: u64 = 50;
const TTL_S: u64 = 300;

/// Hears what a task is about to get.
type Observe = dyn Fn(&TaskId, TaintLevel) -> Result<(), ErrorEnvelope> + Send + Sync;
type Answer = Result<Json, ErrorEnvelope>;
type Method = fn(&Service, &Peer<'_>, &Params<'_>) -> Answer;

const METHODS: [(&str, Method, &[&str]); 12] = [
    (
        "ctx.assemble",
        Service::assemble,
        &[
            "task_id",
            "plan_id",
            "step_id",
            "query",
            "budget_tokens",
            "max_taint",
        ],
    ),
    (
        "ctx.note.put",
        Service::put,
        &[
            "task_id",
            "kind",
            "text",
            "summary",
            "source_refs",
            "snapshot_id",
            "ttl_s",
            "taint",
            "supersedes",
        ],
    ),
    ("ctx.note.get", Service::get, &["mem_id"]),
    (
        "ctx.note.invalidate",
        Service::invalidate,
        &["mem_id", "reason"],
    ),
    (
        "ctx.search",
        Service::search,
        &[
            "query",
            "tiers",
            "max_taint",
            "include_stale",
            "task_id",
            "limit",
        ],
    ),
    (
        "ctx.compact",
        Service::compact,
        &["task_id", "item_ids", "target_tokens", "summary"],
    ),
    ("ctx.invalidate_events", Service::undone, &["undone"]),
    (
        "ctx.kv.pin",
        Service::pin,
        &[
            "task_id", "plan_id", "messages", "tools", "model", "priority", "ttl_s",
        ],
    ),
    (
        "ctx.kv.find",
        Service::find,
        &["messages", "tools", "model"],
    ),
    (
        "ctx.kv.touch",
        Service::touch,
        &["lease_id", "prompt_tokens", "cached_tokens", "prompt_ms"],
    ),
    ("ctx.kv.unpin", Service::unpin, &["lease_id"]),
    ("ctx.kv.status", Service::status, &[]),
];

fn wrong(message: &str) -> ErrorEnvelope {
    let hint = "`ctx --help` shows how it is used, and DESIGN.md has the methods of ctxmgrd.";
    ErrorEnvelope::new("CTX_REQUEST_INVALID", Category::Validation, message, hint).exit(2)
}

fn no_capsd() -> ErrorEnvelope {
    let message = "There is no capsd that could say what this task may do.";
    let hint = "ctxmgrd needs --caps-socket.";
    ErrorEnvelope::new("CAP_CAPSD_UNREACHABLE", Category::Backend, message, hint).exit(1)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a caller sent. Null is the same as nothing.
struct Params<'a>(&'a Json);

impl<'a> Params<'a> {
    fn get(&self, key: &str) -> Option<&'a Json> {
        self.0.get(key).filter(|value| !value.is_null())
    }

    fn text(&self, key: &str) -> Result<Option<&'a str>, ErrorEnvelope> {
        let text = |value: &'a Json| {
            let text = value.as_str();
            text.ok_or_else(|| wrong(&format!("`{key}` is not a text.")))
        };
        self.get(key).map(text).transpose()
    }

    fn needed<T>(&self, key: &str, value: Option<T>) -> Result<T, ErrorEnvelope> {
        value.ok_or_else(|| wrong(&format!("`{key}` is missing.")))
    }

    fn number(&self, key: &str, from: u64, to: u64) -> Result<Option<u64>, ErrorEnvelope> {
        let number = |value: &Json| {
            let number = value.as_i64().and_then(|it| u64::try_from(it).ok());
            let number = number.filter(|it| (from..=to).contains(it));
            let to = match to {
                u64::MAX => String::new(),
                _ => format!(" to {to}"),
            };
            number.ok_or_else(|| wrong(&format!("`{key}` is not a whole number from {from}{to}.")))
        };
        self.get(key).map(number).transpose()
    }

    /// One of the names that `read` knows.
    fn one<T, E>(
        &self,
        key: &str,
        read: impl Fn(&str) -> Result<T, E>,
    ) -> Result<Option<T>, ErrorEnvelope> {
        let read = |text: &str| {
            read(text).map_err(|_| wrong(&format!("`{key}` cannot be {:?}.", short(text, 60))))
        };
        self.text(key)?.map(read).transpose()
    }

    fn list(&self, key: &str) -> Result<&'a [Json], ErrorEnvelope> {
        match self.get(key) {
            None => Ok(&[]),
            Some(Json::Array(list)) => Ok(list),
            Some(_) => Err(wrong(&format!("`{key}` is not a list."))),
        }
    }

    fn texts(&self, key: &str) -> Result<Vec<&'a str>, ErrorEnvelope> {
        let texts = self.list(key)?.iter().map(Json::as_str);
        let texts: Option<_> = texts.collect();
        texts.ok_or_else(|| wrong(&format!("`{key}` is not a list of texts.")))
    }
}

/// The prompt of a chat, or its beginning.
fn prompt(params: &Params<'_>) -> Result<Prompt, ErrorEnvelope> {
    Ok(Prompt {
        model: params.text("model")?.map(str::to_string),
        messages: params.list("messages")?.to_vec(),
        tools: params.get("tools").cloned(),
    })
}

/// What was done.
fn done<const N: usize>(fields: [(&str, Json); N]) -> Json {
    let all = [("ok", true.into()), ("schema", ANSWER.into())];
    let owned = |(name, value): (&str, Json)| (name.to_string(), value);
    Json::Object(all.into_iter().chain(fields).map(owned).collect())
}

/// The start of a text, with a sign if there is more.
fn short(text: &str, most: usize) -> String {
    match text.char_indices().nth(most) {
        None => text.to_string(),
        Some((end, _)) => format!("{}…", &text[..end]),
    }
}

fn level(name: &str) -> Result<TaintLevel, ()> {
    TaintLevel::from_name(name).ok_or(())
}

/// What the daemon does. A clone is the same daemon.
#[derive(Clone)]
pub struct Service {
    store: Arc<Mutex<Store>>,
    pool: Arc<Pool>,
    permits: Arc<Ask>,
    observer: Arc<Observe>,
    errors: Arc<AtomicU64>,
    /// The last look at what has changed.
    last: Arc<Mutex<Synced>>,
}

impl Service {
    /// Keep the notes in `store`, and ask a model engine through `pool`.
    #[must_use]
    pub fn new(store: Store, pool: Pool) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
            pool: Arc::new(pool),
            permits: Arc::new(|_, _| Err(no_capsd())),
            observer: Arc::new(|_, _| Err(no_capsd())),
            errors: Arc::default(),
            last: Arc::default(),
        }
    }

    /// Ask this about the token of a task, with the process id of the caller. Without it no
    /// task gets in.
    #[must_use]
    pub fn with_permits(
        mut self,
        ask: impl Fn(u32, &str) -> Result<Permit, ErrorEnvelope> + Send + Sync + 'static,
    ) -> Self {
        self.permits = Arc::new(ask);
        self
    }

    /// Tell this about notes that are more tainted than all that a task was given before. When
    /// it fails, the task does not get them.
    #[must_use]
    pub fn with_observer(
        mut self,
        observe: impl Fn(&TaskId, TaintLevel) -> Result<(), ErrorEnvelope> + Send + Sync + 'static,
    ) -> Self {
        self.observer = Arc::new(observe);
        self
    }

    /// The methods for an `IpcServer`.
    #[must_use]
    pub fn router(&self) -> Router {
        let mut router = Router::new();
        for (name, method, known) in METHODS {
            let service = self.clone();
            router.register(name, move |caller, params| {
                let answer = service.answer(caller, params, method, known);
                Ok(answer.unwrap_or_else(|error| {
                    if error.category == Category::Internal {
                        service.errors.fetch_add(1, Ordering::Relaxed);
                    }
                    error.to_json()
                }))
            });
        }
        let service = self.clone();
        let reporter = HealthReporter::new("ctxmgrd");
        router.register("health", move |_, _| Ok(service.health(&reporter)));
        router
    }

    fn answer(&self, caller: &Caller, params: &Json, method: Method, known: &[&str]) -> Answer {
        let peer = Peer::admit(caller, params, &DOOR, &*self.permits)?;
        let empty = Json::Object(Vec::new());
        let params = if params.is_null() { &empty } else { params };
        // `task_id` of a task is its own: the socket has seen to that.
        let all: Vec<&str> = known
            .iter()
            .copied()
            .chain(["cap_token", "task_id"])
            .collect();
        Fields::of(params, &all).map_err(|error| wrong(&format!("{error}.")))?;
        method(self, &peer, &Params(params))
    }

    /// See what has changed, and let go of what is no longer needed. This has to be called
    /// every few seconds.
    pub fn tick(&self) {
        match lock(&self.store).sync() {
            Ok(synced) => *lock(&self.last) = synced,
            Err(error) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("ctxmgrd: {}", error.message);
            }
        }
    }

    /// End the leases that nobody uses, and let some go if the engine gets full. This has to be
    /// called every second.
    pub fn relieve(&self) {
        self.pool.tidy(Instant::now());
    }

    /// Keep the archives, and get room if there is little. Every few minutes is enough.
    pub fn tidy(&self) {
        let tidied = lock(&self.store).tidy();
        let trouble = match tidied {
            Ok(tidied) => tidied.trouble,
            Err(error) => Some(error.message),
        };
        if let Some(trouble) = trouble {
            eprintln!("ctxmgrd: {trouble}");
        }
    }

    fn health(&self, reporter: &HealthReporter) -> Json {
        let store = lock(&self.store);
        let (disk, quota) = (archive::on_disk(&store.dir), store.quota);
        let counts = store.counts();
        drop(store);
        let last = lock(&self.last).clone();
        let percent = disk as f64 * 100.0 / quota.max(1) as f64;
        let mut health = reporter.snapshot(&HealthStatus {
            errors: self.errors.load(Ordering::Relaxed) + u64::from(counts.is_err()),
            degraded: last.trouble.is_some() || counts.is_err(),
            quotas: [("disk_pct".to_string(), percent)].into(),
            ..HealthStatus::default()
        });
        if let Json::Object(fields) = &mut health {
            let mut add = |name: &str, value: Json| fields.push((name.to_string(), value));
            let (notes, stale) = counts.unwrap_or_default();
            add("notes", notes.into());
            add("stale", stale.into());
            add("index_bytes", disk.into());
            add("kv_backend", self.pool.backend().into());
            if let Some(trouble) = last.trouble {
                add("trouble", trouble.into());
            }
        }
        health
    }

    /// `peer` is about to read something of this level.
    fn gives(&self, peer: &Peer<'_>, level: TaintLevel) -> Result<(), ErrorEnvelope> {
        match peer.task_id() {
            Some(task) if level > peer.max_taint_read() => (self.observer)(task, level),
            _ => Ok(()),
        }
    }

    // --- Notes ---------------------------------------------------------------------------

    fn assemble(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let budget = params.number("budget_tokens", 1, LARGEST_BUDGET)?;
        let need = Need {
            query: params.text("query")?.map(str::to_string),
            task_id: task(peer, params)?,
            plan_id: params.one("plan_id", PlanId::parse)?,
            step_id: params.one("step_id", StepId::parse)?,
            budget_tokens: params.needed("budget_tokens", budget)?,
            max_taint: params.one("max_taint", level)?,
        };
        let bundle = lock(&self.store).assemble(&peer.owner(), &need)?;
        let worst = bundle.get("max_taint").and_then(Json::as_str);
        if let Some(worst) = worst.and_then(TaintLevel::from_name) {
            self.gives(peer, worst)?;
        }
        Ok(bundle)
    }

    fn put(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let owner = peer.owner();
        let taint = said(peer, params.one("taint", level)?)?;
        let kind = params.one("kind", |name| Kind::from_name(name).ok_or(()))?;
        let mut store = lock(&self.store);
        let supersedes = match params.get("supersedes") {
            None => None,
            Some(id) => Some(name(&store, &owner, "supersedes", id)?),
        };
        let sources = params.texts("source_refs")?.into_iter();
        let note = NewNote {
            kind: kind.unwrap_or(Kind::Fact),
            text: params.needed("text", params.text("text")?)?.to_string(),
            summary: params.text("summary")?.map(str::to_string),
            task_id: task(peer, params)?,
            source_refs: sources.map(str::to_string).collect(),
            snapshot_epoch: params.one("snapshot_id", SnapshotId::parse)?,
            ttl_s: params.number("ttl_s", 0, u64::MAX)?,
            taint,
            supersedes,
        };
        let put = store.put(&owner, &note)?;
        let id = store.short(&owner, &put.mem_id)?;
        Ok(done([
            ("id", id.into()),
            ("mem_id", put.mem_id.as_str().into()),
            ("taint", taint_json(&put.taint)),
            (
                "fresh_epoch",
                put.fresh_epoch.as_ref().map(SnapshotId::as_str).into(),
            ),
            ("redacted", put.redacted.into()),
        ]))
    }

    fn get(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let owner = peer.owner();
        let mut store = lock(&self.store);
        let id = params.needed("mem_id", params.get("mem_id"))?;
        let id = name(&store, &owner, "mem_id", id)?;
        // Whoever reads it wants to know whether it holds.
        store.sync()?;
        // All of it, also when only its first words are still here.
        let item = store.original(&owner, &id)?;
        self.gives(peer, item.taint.level())?;
        Ok(item.to_json())
    }

    fn invalidate(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let owner = peer.owner();
        let mut store = lock(&self.store);
        let id = params.needed("mem_id", params.get("mem_id"))?;
        let id = name(&store, &owner, "mem_id", id)?;
        let reason = params.text("reason")?.unwrap_or("its owner said so");
        let reason = short(reason, SHOWN);
        let changed = store.invalidate(&owner, &id, &reason)?;
        Ok(done([("invalidated", changed.into())]))
    }

    fn search(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let limit = params.number("limit", 1, MOST_HITS)?;
        let limit = limit.map_or(LIMIT, |limit| usize::try_from(limit).unwrap_or(LIMIT));
        let stale = match params.get("include_stale") {
            None => false,
            Some(Json::Bool(stale)) => *stale,
            Some(_) => return Err(wrong("`include_stale` is neither true nor false.")),
        };
        let tiers = params.texts("tiers")?.into_iter().map(Tier::from_name);
        let tiers: Option<Vec<Tier>> = tiers.collect();
        let tiers = tiers.ok_or_else(|| wrong("`tiers` has a name that is none."))?;
        let task: Option<TaskId> = params.one("task_id", TaskId::parse)?;
        let question = Question {
            tiers,
            max_taint: params.one("max_taint", level)?,
            stale,
            task: task.as_ref(),
            limit: limit + 1,
            ..Question::new(params.needed("query", params.text("query")?)?)
        };
        let mut store = lock(&self.store);
        store.sync()?;
        let mut hits = store.hits(&peer.owner(), &question)?;
        let more = hits.len() > limit;
        hits.truncate(limit);
        if let Some(worst) = hits.iter().map(|hit| hit.item.taint.level()).max() {
            self.gives(peer, worst)?;
        }
        Ok(found(&hits, stale, more))
    }

    fn compact(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let owner = peer.owner();
        let target = params.number("target_tokens", 1, LARGEST_BUDGET)?;
        let mut store = lock(&self.store);
        let mut what = Compact {
            ids: Vec::new(),
            task_id: task(peer, params)?,
            target_tokens: params.needed("target_tokens", target)?,
            summary: params.text("summary")?.map(str::to_string),
            author: Some(peer.max_taint_read()),
        };
        for id in params.list("item_ids")? {
            what.ids.push(name(&store, &owner, "item_ids", id)?);
        }
        let new = store.compact(&owner, &what)?;
        let id = store.short(&owner, &new.mem_id)?;
        let compacted = new.compacted.iter().map(|id| id.as_str().into());
        Ok(done([
            ("id", id.into()),
            ("mem_id", new.mem_id.as_str().into()),
            ("raw_handle", new.raw_handle.into()),
            ("taint", taint_json(&new.taint)),
            ("saved_tokens", new.saved_tokens.into()),
            ("compacted", Json::Array(compacted.collect())),
            ("left", new.left.into()),
        ]))
    }

    /// From `rollbackd`. Whoever else could say this could take away the notes of everybody.
    fn undone(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        if peer.task_id().is_some() || peer.credentials().uid != 0 {
            return Err(permission_denied(
                "Only rollbackd says what was undone.",
                "`ctx note invalidate` takes out a note of your own.",
            ));
        }
        let undone = params.needed("undone", params.get("undone"))?;
        let undone =
            Undone::from_json(undone).map_err(|error| wrong(&format!("`undone`: {error}.")))?;
        let count = lock(&self.store).undone(&undone)?;
        Ok(done([("invalidated_count", count.into())]))
    }

    // --- What a model engine keeps -------------------------------------------------------

    fn pin(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let wish = Wish {
            task_id: task(peer, params)?,
            plan_id: params.one("plan_id", PlanId::parse)?,
            prompt: prompt(params)?,
            priority: params.number("priority", 0, u64::MAX)?.unwrap_or(PRIORITY),
            ttl_s: params.number("ttl_s", 0, u64::MAX)?.unwrap_or(TTL_S),
        };
        let lease = self.pool.pin(&peer.owner(), &wish, Instant::now())?;
        Ok(lease.to_json())
    }

    fn find(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let prompt = prompt(params)?;
        let lease = self.pool.find(&peer.owner(), &prompt, Instant::now())?;
        Ok(lease.map_or_else(|| done([]), |lease| lease.to_json()))
    }

    fn touch(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let id = params.needed("lease_id", params.one("lease_id", KvLeaseId::parse)?)?;
        let number = |key: &str| params.number(key, 0, u64::from(u32::MAX));
        let what = Use {
            prompt_tokens: number("prompt_tokens")?,
            cached_tokens: number("cached_tokens")?,
            prompt_ms: number("prompt_ms")?,
        };
        let lease = self.pool.touch(&peer.owner(), &id, what, Instant::now())?;
        Ok(lease.to_json())
    }

    fn unpin(&self, peer: &Peer<'_>, params: &Params<'_>) -> Answer {
        let id = params.needed("lease_id", params.one("lease_id", KvLeaseId::parse)?)?;
        let lease = self.pool.unpin(&peer.owner(), &id, Instant::now())?;
        Ok(lease.to_json())
    }

    fn status(&self, peer: &Peer<'_>, _: &Params<'_>) -> Answer {
        let mut status = done([]);
        let more = self.pool.status(&peer.owner(), Instant::now());
        if let (Json::Object(fields), Json::Object(more)) = (&mut status, more) {
            fields.extend(more);
        }
        Ok(status)
    }
}

/// The task that something is for. For a task that is always itself.
fn task(peer: &Peer<'_>, params: &Params<'_>) -> Result<Option<TaskId>, ErrorEnvelope> {
    match peer.task_id() {
        Some(task) => Ok(Some(task.clone())),
        None => params.one("task_id", TaskId::parse),
    }
}

/// The long name of a note, from either name.
fn name(store: &Store, owner: &str, key: &str, id: &Json) -> Result<MemoryId, ErrorEnvelope> {
    if let Some(number) = id.as_i64() {
        return store.named(owner, number);
    }
    let id = id.as_str().and_then(|id| MemoryId::parse(id).ok());
    let id = id.ok_or_else(|| {
        wrong(&format!(
            "`{key}` is neither the number of a note nor its name, which begins with mem-."
        ))
    })?;
    match store.is_foreign(owner, &id)? {
        true => Err(foreign("note")),
        false => Ok(id),
    }
}

/// How far a note can be trusted. Only root knows better than a program that it is good, and
/// a task that has read outside text cannot write anything better than that.
fn said(peer: &Peer<'_>, claim: Option<TaintLevel>) -> Result<Taint, ErrorEnvelope> {
    let is_root = peer.task_id().is_none() && peer.credentials().uid == 0;
    let claim = claim.unwrap_or(TaintLevel::AgentInternal);
    if !is_root && !claim.is_at_least(TaintLevel::AgentInternal) {
        let message = format!("Only root can say that a note is {}.", claim.name());
        let hint = "Leave `taint` out. For text from outside it is external.";
        return Err(
            ErrorEnvelope::new("CTX_TAINT_CLAIM", Category::Permission, &message, hint).exit(126),
        );
    }
    Ok(Taint::from_level(claim).join(&Taint::from_level(peer.max_taint_read())))
}

/// What was found, the best first, and what is from outside apart from the rest.
fn found(hits: &[Hit], stale: bool, more: bool) -> Json {
    let row = |hit: &Hit| {
        let item = &hit.item;
        let text = match &item.summary {
            Some(summary) if item.content.chars().count() > SHOWN => summary.clone(),
            _ => short(&item.content, SHOWN),
        };
        let mut row = assemble::row(hit, &text);
        if let (Json::Array(cells), true) = (&mut row.json, stale) {
            cells.push(item.stale_why.as_deref().into());
        }
        row
    };
    let (outside, own): (Vec<Row>, Vec<Row>) = hits.iter().map(row).partition(|row| row.outside);
    let list = |rows: Vec<Row>| Json::Array(rows.into_iter().map(|row| row.json).collect());
    let mut columns = vec!["id", "kind", "text", "about"];
    if stale {
        columns.push("stale");
    }
    let columns = columns.into_iter().map(Json::from).collect();
    let mut fields = vec![
        ("schema", HITS.into()),
        ("columns", Json::Array(columns)),
        ("notes", list(own)),
    ];
    if !outside.is_empty() {
        fields.push(("untrusted_note", WARNING.into()));
        fields.push(("untrusted", list(outside)));
    }
    if more {
        fields.push(("more", true.into()));
    }
    let owned = |(name, value): (&str, Json)| (name.to_string(), value);
    Json::Object(fields.into_iter().map(owned).collect())
}
