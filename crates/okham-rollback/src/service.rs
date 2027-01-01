//! The methods of `rollbackd` (ST-RLB.15, `DESIGN.md` ADR-65).
//!
//! | Method | Parameters | Answer |
//! |---|---|---|
//! | `snapshot.create` | `owner`, `task_id`, `plan_id`, `step_id`, `kind`, `pin`, `label` | keeps the state of now |
//! | `snapshot.mark` | `snapshot_ids`, `check_outcome` | what became of the step. It expires from then on |
//! | `snapshot.pin` | `snapshot_id`, `pinned` | keeps one for good, or no longer |
//! | `snapshot.list` | `owner`, `task_id`, `plan_id`, `limit` | the newest records, the oldest of them first |
//! | `snapshot.diff` | `base_id`, `target_id`, `max_inline_entries` | what is different |
//! | `snapshot.restore` | `snapshot_id`, `after_id`, `keep_changed`, `only_uid` | takes back what changed between two states |
//! | `clone.create`, `clone.exec`, `clone.diff`, `clone.destroy` | see [`okham_planbus::rollback::wire`] | copies to try something in |
//! | `clone.promote`, `clone.promotable`, `clone.promoted` | `clone_id`, `target_scope`, `strict` | makes one the system |
//! | `gc.run` | `dry_run` | removes what nobody needs |
//! | `gc.policy.get`, `gc.policy.set` | the policy | how long snapshots stay |
//! | `health` | | for `okhamctl doctor` |
//!
//! Whoever can go back to an older state can change every file. So only root may call, and
//! `owner` is only whom a snapshot is listed for. `planbusd` looks after its own callers.
//!
//! A failure is a `databus.error.v1` object in `result`, as with the other daemons.

use crate::clones::{Clones, Shelf};
use crate::diff::Diff;
use crate::driver::{DriverError, StorageDriver};
use crate::facts::Facts;
use crate::gc::Collected;
use crate::herald::{self, Herald};
use crate::members;
use crate::policy::GcPolicy;
use crate::promote::Promoted;
use crate::snapshot::{CheckOutcome, Kind, Snapshot};
use crate::store::{Filter, StoreError};
use crate::undo::{Conflicts, Keeper, UndoError, Undone, Wanted};
use okham_caps::peer::{permission_denied, NO_USE};
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::Caller;
use okham_core::health::{HealthReporter, HealthStatus};
use okham_core::ids::{CloneId, PlanId, SnapshotId, StepId, TaskId};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_core::schema::Timestamp;
use okham_core::seams::{AuditEvent, CloneBackend, SeamError};
use okham_databus::error::{Category, ErrorEnvelope};
use okham_planbus::rollback::wire;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Names of each kind in an answer, if nobody says how many.
const NAMED: usize = 50;
/// Letters in the name that somebody gives to a snapshot.
const LABEL: usize = 100;
/// Records in a list, if nobody says how many, and at most: more do not fit into a frame.
const LISTED: usize = 50;
const MOST_LISTED: usize = 500;
/// Bytes of a part of a difference. A frame has 1 MiB.
const PART: usize = 512 * 1024;
/// How often snapshots are looked through that nobody may need any more, if there is room.
const BETWEEN: Duration = Duration::from_secs(600);
/// In the state directory.
const POLICY: &str = "gc-policy.json";

type Answer = Result<Json, ErrorEnvelope>;
type Method = fn(&Service, &Json) -> Answer;

const METHODS: [(&str, Method, &[&str]); 16] = [
    (
        "snapshot.create",
        Service::create,
        &[
            "owner", "task_id", "plan_id", "step_id", "kind", "pin", "label",
        ],
    ),
    (
        "snapshot.mark",
        Service::mark,
        &["snapshot_ids", "check_outcome"],
    ),
    ("snapshot.pin", Service::pin, &["snapshot_id", "pinned"]),
    (
        "snapshot.list",
        Service::list,
        &["owner", "task_id", "plan_id", "limit"],
    ),
    (
        "snapshot.diff",
        Service::diff,
        &["base_id", "target_id", "max_inline_entries"],
    ),
    (
        "snapshot.restore",
        Service::restore,
        &["snapshot_id", "after_id", "keep_changed", "only_uid"],
    ),
    (
        "clone.create",
        Service::clone_create,
        &["base_snapshot_id", "count", "net_mode", "ttl_s", "task_id"],
    ),
    (
        "clone.exec",
        Service::clone_exec,
        &[
            "clone_id", "argv", "env", "budget", "uid", "gid", "cwd", "net_mode",
        ],
    ),
    (
        "clone.diff",
        Service::clone_diff,
        &["clone_id", "from", "max_inline_entries"],
    ),
    (
        "clone.promote",
        Service::clone_promote,
        &["clone_id", "target_scope", "strict"],
    ),
    ("clone.promotable", Service::clone_promotable, &["clone_id"]),
    ("clone.promoted", Service::clone_promoted, &["clone_id"]),
    ("clone.destroy", Service::clone_destroy, &["clone_id"]),
    ("gc.run", Service::gc, &["dry_run"]),
    ("gc.policy.get", Service::get_policy, &[]),
    (
        "gc.policy.set",
        Service::set_policy,
        &[
            "keep_last_n_per_task",
            "passed_ttl_s",
            "failed_ttl_s",
            "speculative_ttl_s",
            "high_watermark_pct",
            "low_watermark_pct",
            "protect_pinned",
            "protect_pending_merge",
        ],
    ),
];

/// Everything that `rollbackd` has.
pub struct Service {
    driver: Arc<dyn StorageDriver>,
    /// There is none on a file system without snapshots.
    keeper: Option<Mutex<Keeper>>,
    clones: Arc<Clones>,
    shelf: Shelf,
    policy: PathBuf,
    /// Calls that are not answered yet.
    open: AtomicU64,
    errors: AtomicU64,
    audit: Option<Arc<AuditTrail>>,
    herald: Option<Herald>,
    /// When snapshots were last looked through.
    collected: Mutex<Option<Instant>>,
    /// Whether a snapshot found the disk nearly full. See [`Service::rest`].
    full: Mutex<bool>,
    wake: Condvar,
}

fn went_back(undone: &Undone) -> Json {
    let id = undone.snapshot_id.as_ref().map(SnapshotId::as_str);
    json_object([
        ("snapshot_id", id.into()),
        ("complete", undone.complete().into()),
    ])
}

fn note(audit: Option<&AuditTrail>, who: &str, event: &AuditEvent) {
    let what = &event.event_type;
    if let Some(Err(error)) = audit.map(|audit| audit.record(who, event)) {
        eprintln!("rollbackd: {what} is not in the audit log: {error}");
    }
}

/// The door does not let tasks in. This is for the day on which somebody opens it.
fn allowed(caller: &Caller) -> Result<(), ErrorEnvelope> {
    if caller.task_id().is_none() {
        return Ok(());
    }
    Err(permission_denied(
        "Agent tasks may not use rollbackd.",
        &format!("An older state would change every file of the system. {NO_USE}"),
    ))
}

fn usage(why: &str) -> ErrorEnvelope {
    let hint = "DESIGN.md §3.4.2 has the methods and their parameters.";
    ErrorEnvelope::new("RLB_USAGE", Category::Validation, why, hint).exit(2)
}

fn seam(error: &SeamError) -> ErrorEnvelope {
    wire::failure(error)
}

/// An error of the undo as an answer.
fn undo(error: &UndoError) -> ErrorEnvelope {
    let status = "`rb status` shows how rollbackd is.";
    let (code, category, hint) = match error {
        UndoError::Changed(_) => (
            "RLB_CHANGED",
            Category::Conflict,
            "Nothing was changed. With \"keep_changed\" (--keep-changed) those files stay as they \
             are and the rest is taken back.",
        ),
        UndoError::Busy(_) | UndoError::Driver(DriverError::Busy(_)) => {
            ("RLB_BUSY", Category::Conflict, "Try it again later.")
        }
        UndoError::Full(_) | UndoError::Driver(DriverError::Full(_)) => (
            "RLB_POOL_FULL",
            Category::Io,
            "Free some room on the disk, or have snapshots removed: `rb gc run`.",
        ),
        UndoError::Store(StoreError::NotFound) | UndoError::Driver(DriverError::NotFound(_)) => (
            "RLB_NOT_FOUND",
            Category::NotFound,
            "`rb snap list` has those that are there. Old ones are removed after a while.",
        ),
        UndoError::Driver(DriverError::Unsupported(_)) => {
            ("RLB_UNSUPPORTED", Category::Backend, status)
        }
        UndoError::Refused(_) | UndoError::Store(StoreError::Refused(_)) => {
            ("RLB_REFUSED", Category::Conflict, status)
        }
        UndoError::Mismatch(_) => ("ROLLBACK_ERROR", Category::Conflict, status),
        _ => ("RLB_FAILED", Category::Backend, status),
    };
    let envelope = ErrorEnvelope::new(code, category, &error.to_string(), hint).exit(1);
    match error {
        UndoError::Busy(_) => envelope.retryable(),
        _ => envelope,
    }
}

/// Why a clone did not become the system. Only what may have changed something is
/// [`SeamError::Unavailable`].
fn not_promoted(error: UndoError) -> SeamError {
    let why = error.to_string();
    match error {
        UndoError::Changed(_) => SeamError::Stale(why),
        UndoError::Busy(_) | UndoError::Refused(_) | UndoError::Full(_) => {
            SeamError::Unsupported(why)
        }
        _ => SeamError::Unavailable(why),
    }
}

fn good<const N: usize>(fields: [(&str, Json); N]) -> Json {
    let mut all = vec![("ok".to_string(), true.into())];
    all.extend(fields.map(|(key, value)| (key.to_string(), value)));
    Json::Object(all)
}

/// What is there and not `null`.
fn given<'a>(params: &'a Json, key: &str) -> Option<&'a Json> {
    params.get(key).filter(|value| !value.is_null())
}

fn named<T, E: std::fmt::Display>(
    params: &Json,
    key: &str,
    parse: impl Fn(&str) -> Result<T, E>,
) -> Result<Option<T>, ErrorEnvelope> {
    let Some(value) = given(params, key) else {
        return Ok(None);
    };
    let text = value.as_str();
    let text = text.ok_or_else(|| usage(&format!("\"{key}\" is no text.")))?;
    let id = parse(text).map_err(|error| usage(&format!("\"{key}\": {error}.")))?;
    Ok(Some(id))
}

fn needed<T>(value: Option<T>, key: &str) -> Result<T, ErrorEnvelope> {
    value.ok_or_else(|| usage(&format!("\"{key}\" is missing.")))
}

fn snapshot(params: &Json, key: &str) -> Result<SnapshotId, ErrorEnvelope> {
    needed(named(params, key, SnapshotId::parse)?, key)
}

fn clone(params: &Json) -> Result<CloneId, ErrorEnvelope> {
    needed(named(params, "clone_id", CloneId::parse)?, "clone_id")
}

fn flag(params: &Json, key: &str) -> Result<bool, ErrorEnvelope> {
    match given(params, key) {
        None => Ok(false),
        Some(Json::Bool(flag)) => Ok(*flag),
        Some(_) => Err(usage(&format!("\"{key}\" is neither true nor false."))),
    }
}

fn count(params: &Json, key: &str) -> Result<Option<usize>, ErrorEnvelope> {
    let Some(value) = given(params, key) else {
        return Ok(None);
    };
    let value = value.as_i64().and_then(|value| usize::try_from(value).ok());
    let wrong = || usage(&format!("\"{key}\" is not a number from 0."));
    value.ok_or_else(wrong).map(Some)
}

fn owner(params: &Json) -> Result<Option<String>, ErrorEnvelope> {
    named(params, "owner", |text| {
        let uid = text.strip_prefix("uid:").map(str::parse::<u32>);
        match uid {
            Some(Ok(_)) => Ok(text.to_string()),
            _ => Err("it looks like uid:1000"),
        }
    })
}

fn filter(params: &Json) -> Result<Filter, ErrorEnvelope> {
    Ok(Filter {
        owner: owner(params)?,
        task_id: named(params, "task_id", TaskId::parse)?,
        plan_id: named(params, "plan_id", PlanId::parse)?,
    })
}

/// No step says what became of a snapshot that somebody made by hand, so its time begins now.
/// Otherwise it would stay until the disk is full.
fn expiring(keeper: &mut Keeper, id: &SnapshotId) -> Result<Snapshot, ErrorEnvelope> {
    let (policy, now) = (keeper.policy, Timestamp::now());
    let marked = keeper.store().mark(id, CheckOutcome::Passed, &policy, now);
    marked.map_err(|error| undo(&error.into()))
}

/// Counts a call until it is answered.
struct Open<'a>(&'a AtomicU64);

impl<'a> Open<'a> {
    fn new(open: &'a AtomicU64) -> Self {
        open.fetch_add(1, Ordering::Relaxed);
        Self(open)
    }
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Service {
    /// With everything that it needs. `state` is the directory for its own files.
    ///
    /// # Errors
    ///
    /// Fails when the policy in there makes no sense.
    pub fn new(
        driver: Arc<dyn StorageDriver>,
        keeper: Option<Keeper>,
        clones: impl Into<Arc<Clones>>,
        shelf: Shelf,
        state: &Path,
    ) -> Result<Self, String> {
        let policy = state.join(POLICY);
        let named = |error: String| format!("{}: {error}", policy.display());
        let known = match fs::read_to_string(&policy) {
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            text => {
                let text = text.map_err(|error| named(error.to_string()))?;
                let json = parse_json(&text).map_err(|error| named(error.to_string()))?;
                Some(GcPolicy::from_json(&json).map_err(named)?)
            }
        };
        let keeper = keeper.map(|mut keeper| {
            if let Some(known) = known {
                keeper.set_policy(known);
            }
            Mutex::new(keeper)
        });
        Ok(Self {
            driver,
            keeper,
            clones: clones.into(),
            shelf,
            policy,
            open: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            audit: None,
            herald: None,
            collected: Mutex::new(None),
            full: Mutex::new(false),
            wake: Condvar::new(),
        })
    }

    /// Write down who changed the system.
    pub fn with_audit(mut self, audit: Arc<AuditTrail>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Tell the memory of agents what was undone.
    pub fn with_herald(mut self, herald: Herald) -> Self {
        self.herald = Some(herald);
        self
    }

    /// Write down what became of an undo that a crash had interrupted.
    pub fn recovered(audit: Option<&AuditTrail>, done: &Result<Undone, UndoError>) {
        let detail = match done {
            Ok(undone) => went_back(undone),
            Err(error) => json_object([("error", error.to_string().into())]),
        };
        note(
            audit,
            "rollbackd",
            &AuditEvent::on_host("rollback.recovered", detail),
        );
    }

    /// The methods for an `IpcServer`.
    pub fn router(self: &Arc<Self>) -> Router {
        let mut router = Router::new();
        for (name, method, known) in METHODS {
            let service = Arc::clone(self);
            router.register(name, move |caller, params| {
                let _open = Open::new(&service.open);
                let empty = Json::Object(Vec::new());
                let params = if params.is_null() { &empty } else { params };
                // A word that is not understood could be the one that limits an undo.
                let known = allowed(caller)
                    .and_then(|()| members(params, known).map_err(|why| usage(&why)));
                let answer = known.and_then(|_| method(&service, params));
                service.write_down(caller, name, params, &answer);
                Ok(answer.unwrap_or_else(|error| {
                    if matches!(error.category, Category::Backend | Category::Io) {
                        service.errors.fetch_add(1, Ordering::Relaxed);
                    }
                    error.to_json()
                }))
            });
        }
        let service = Arc::clone(self);
        let reporter = HealthReporter::new("rollbackd");
        router.register("health", move |_, _| Ok(service.health(&reporter)));
        router
    }

    /// An undo is not refused because this does not work: on a full disk it is what helps.
    fn write_down(&self, caller: &Caller, name: &str, params: &Json, answer: &Answer) {
        let what = match name {
            "snapshot.restore" => "rollback.restored",
            "clone.promote" => "rollback.promoted",
            "gc.policy.set" => "rollback.policy",
            _ => return,
        };
        let outcome = match answer {
            // What became of the files is in the answer, and could be long.
            Ok(answer) => match answer.get("undo") {
                Some(undo) => undo.get("complete").cloned().unwrap_or(Json::Null),
                None => true.into(),
            },
            Err(error) => error.code.as_str().into(),
        };
        let who = format!("uid:{}", caller.credentials().uid);
        let detail = json_object([
            ("owner", who.as_str().into()),
            ("asked", params.clone()),
            ("complete", outcome),
        ]);
        let mut event = AuditEvent::on_host(what, detail);
        if let (Ok(id), Ok(mut keeper)) = (snapshot(params, "snapshot_id"), self.keeper()) {
            let taken = keeper.store().get(&id).ok();
            event.plan_id = taken.as_ref().and_then(|taken| taken.plan_id.clone());
            event.step_id = taken.and_then(|taken| taken.step_id);
        }
        note(self.audit.as_deref(), &who, &event);
    }

    /// This never waits for anything that takes long.
    fn health(&self, reporter: &HealthReporter) -> Json {
        let free = self.driver.usage().map(|usage| 100 - usage.used_pct());
        let mut status = HealthStatus {
            queue_depth: self.open.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            degraded: self.driver.is_degraded(),
            ..HealthStatus::default()
        };
        if let Ok(free) = free {
            let free = f64::from(free);
            status.quotas.insert("pool_free_pct".to_string(), free);
        }
        let clones = u32::try_from(self.clones.count()).unwrap_or(u32::MAX);
        let clones = f64::from(clones);
        status.quotas.insert("clones_active".to_string(), clones);
        let mut health = reporter.snapshot(&status);
        if let Json::Object(fields) = &mut health {
            let backend = self.driver.backend().name();
            fields.push(("backend".to_string(), backend.into()));
        }
        health
    }

    /// Remove clones whose time is over, and snapshots now and then or when the disk is nearly
    /// full. Call this every few seconds, see [`Service::rest`].
    pub fn tend(&self) {
        if let Some(herald) = &self.herald {
            herald.tell();
        }
        self.clones.reap();
        let mut last = self
            .collected
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let is_due = last.map_or(true, |last| last.elapsed() >= BETWEEN);
        if is_due {
            *last = Some(Instant::now());
        }
        drop(last);
        if let Ok(mut keeper) = self.keeper() {
            if !is_due && !keeper.is_nearly_full() {
                return;
            }
            match keeper.tidy(Timestamp::now()) {
                Ok(done) => {
                    for why in done.left {
                        eprintln!("rollbackd: not removed: {why}");
                    }
                }
                Err(error) => eprintln!("rollbackd: clean-up: {error}"),
            }
        }
    }

    /// Wait so long, or until a snapshot finds the disk nearly full.
    pub fn rest(&self, most: Duration) {
        let full = self.full.lock().unwrap_or_else(PoisonError::into_inner);
        let woken = self.wake.wait_timeout_while(full, most, |full| !*full);
        *woken.unwrap_or_else(PoisonError::into_inner).0 = false;
    }

    /// How long snapshots stay. There are none without undo.
    pub fn policy(&self) -> Option<GcPolicy> {
        self.keeper().ok().map(|keeper| keeper.policy)
    }

    fn keeper(&self) -> Result<MutexGuard<'_, Keeper>, ErrorEnvelope> {
        let keeper = self.keeper.as_ref();
        let keeper = keeper.ok_or_else(|| undo(&crate::overlay::no_undo().into()))?;
        Ok(keeper.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn create(&self, params: &Json) -> Answer {
        let kind = named(params, "kind", |name| {
            let kind = Kind::ALL.into_iter().find(|kind| kind.name() == name);
            kind.ok_or("there is no such kind")
        })?;
        let wanted = Wanted {
            kind: kind.unwrap_or(Kind::Manual),
            task_id: named(params, "task_id", TaskId::parse)?,
            plan_id: named(params, "plan_id", PlanId::parse)?,
            step_id: named(params, "step_id", StepId::parse)?,
        };
        let owner = owner(params)?.unwrap_or_else(|| "uid:0".to_string());
        let pin = flag(params, "pin")?;
        let label = named(params, "label", |label| {
            match (1..=LABEL).contains(&label.chars().count()) {
                true => Ok(label.to_string()),
                false => Err(format!("it has to have 1 to {LABEL} letters")),
            }
        })?;
        let mut keeper = self.keeper()?;
        let made = keeper.snapshot(&owner, wanted);
        let mut made = made.map_err(|error| undo(&error))?;
        if let Some(label) = label {
            let named = keeper.store().label(&made.snapshot_id, &label);
            made = named.map_err(|error| undo(&error.into()))?;
        }
        if pin {
            let pinned = keeper.store().pin(&made.snapshot_id, true);
            made = pinned.map_err(|error| undo(&error.into()))?;
        } else if made.kind == Kind::Manual {
            made = expiring(&mut keeper, &made.snapshot_id)?;
        }
        if keeper.is_nearly_full() {
            *self.full.lock().unwrap_or_else(PoisonError::into_inner) = true;
            self.wake.notify_all();
        }
        Ok(good([
            ("snapshot", made.to_json()),
            ("snapshot_id", made.snapshot_id.as_str().into()),
            ("backend", made.backend.name().into()),
            ("created_at", made.created_at.as_str().into()),
        ]))
    }

    fn mark(&self, params: &Json) -> Answer {
        let outcome = named(params, "check_outcome", |name| {
            let mut all = CheckOutcome::ALL.into_iter();
            let outcome = all.find(|outcome| outcome.name() == name);
            outcome.ok_or("there is no such outcome")
        })?;
        let outcome = needed(outcome, "check_outcome")?;
        let Some(Json::Array(ids)) = params.get("snapshot_ids") else {
            return Err(usage("\"snapshot_ids\" is no list."));
        };
        let id = |id: &Json| id.as_str().and_then(|id| SnapshotId::parse(id).ok());
        let ids: Option<Vec<SnapshotId>> = ids.iter().map(id).collect();
        let ids = ids.ok_or_else(|| usage("\"snapshot_ids\" has something that is no name."))?;
        let mut keeper = self.keeper()?;
        let (policy, now) = (keeper.policy, Timestamp::now());
        let mut expires = None;
        for id in ids {
            match keeper.store().mark(&id, outcome, &policy, now) {
                Ok(marked) => expires = marked.expires_at,
                // Clean-up was faster.
                Err(StoreError::NotFound) => {}
                Err(error) => return Err(undo(&error.into())),
            }
        }
        Ok(good([("expires_at", expires.into())]))
    }

    fn pin(&self, params: &Json) -> Answer {
        let id = snapshot(params, "snapshot_id")?;
        let pinned = flag(params, "pinned")?;
        let mut keeper = self.keeper()?;
        let done = keeper.store().pin(&id, pinned);
        let mut done = done.map_err(|error| undo(&error.into()))?;
        if !pinned && done.kind == Kind::Manual {
            done = expiring(&mut keeper, &id)?;
        }
        Ok(good([
            ("snapshot", done.to_json()),
            ("snapshot_id", id.as_str().into()),
            ("pinned", pinned.into()),
        ]))
    }

    fn list(&self, params: &Json) -> Answer {
        let limit = count(params, "limit")?.unwrap_or(LISTED).min(MOST_LISTED);
        let found = self.keeper()?.store().list(&filter(params)?);
        let mut found = found.map_err(|error| undo(&error.into()))?;
        let total = found.len();
        let newest = found.split_off(total.saturating_sub(limit));
        let newest = newest.iter().map(Snapshot::to_json);
        Ok(good([
            ("snapshots", Json::Array(newest.collect())),
            ("total", total.into()),
        ]))
    }

    fn diff(&self, params: &Json) -> Answer {
        let base = snapshot(params, "base_id")?;
        let target = match given(params, "target_id").and_then(Json::as_str) {
            Some("live") => None,
            _ => named(params, "target_id", SnapshotId::parse)?,
        };
        let max = count(params, "max_inline_entries")?.unwrap_or(NAMED);
        let diff = self.keeper()?.diff(&base, target.as_ref());
        let diff = diff.map_err(|error| undo(&error))?;
        let to = target.as_ref().map_or("live", SnapshotId::as_str);
        let diff = diff.answer(base.as_str(), to, max, &|name| (self.shelf)(name));
        Ok(good([("diff", diff)]))
    }

    fn restore(&self, params: &Json) -> Answer {
        let id = snapshot(params, "snapshot_id")?;
        let after = named(params, "after_id", SnapshotId::parse)?;
        let conflicts = match flag(params, "keep_changed")? {
            true => Conflicts::Keep,
            false => Conflicts::Refuse,
        };
        let only = count(params, "only_uid")?.map(u32::try_from).transpose();
        let only = only.map_err(|_| usage("\"only_uid\" is no number of a user."))?;
        let mut keeper = self.keeper()?;
        let about = herald::about(keeper.store(), &id);
        let done = keeper.undo_of(&id, after.as_ref(), conflicts, only);
        drop(keeper);
        let done = done.map_err(|error| undo(&error))?;
        // Before the answer: whoever asked for the undo asks for notes next.
        if let (Some(herald), Some(about)) = (&self.herald, &about) {
            herald.undone(&done, about);
            herald.tell();
        }
        let answer = done.answer(NAMED, &|name| (self.shelf)(name));
        Ok(good([("undo", answer)]))
    }

    fn clone_create(&self, params: &Json) -> Answer {
        let request = wire::read_request(params).map_err(|why| usage(&why))?;
        let made = self.clones.create(&request);
        let made = made.map_err(|error| seam(&error))?;
        Ok(good([("clones", wire::clones(&made))]))
    }

    fn clone_exec(&self, params: &Json) -> Answer {
        let clone = clone(params)?;
        let command = wire::read_command(params).map_err(|why| usage(&why))?;
        let done = self.clones.exec(&clone, &command);
        let done = done.map_err(|error| seam(&error))?;
        Ok(good(wire::outcome(&done)))
    }

    fn clone_diff(&self, params: &Json) -> Answer {
        let clone = clone(params)?;
        if let Some(max) = count(params, "max_inline_entries")? {
            let compared = self.clones.compared(&clone, &*self.driver);
            let (base, diff) = compared.map_err(|error| seam(&error))?;
            let from = base.as_ref().map_or("live", SnapshotId::as_str);
            let diff = diff.answer(from, clone.as_str(), max, &|name| (self.shelf)(name));
            return Ok(good([("diff", diff)]));
        }
        let from = count(params, "from")?.unwrap_or(0);
        let diff = self.clones.diff(&clone).map_err(|error| seam(&error))?;
        let mut part = wire::diff(&diff, from, PART);
        if let Json::Object(fields) = &mut part {
            fields.insert(0, ("ok".to_string(), true.into()));
        }
        Ok(part)
    }

    fn clone_promote(&self, params: &Json) -> Answer {
        let clone = clone(params)?;
        let scope = given(params, "target_scope").map(wire::read_path);
        let scope = scope.transpose().map_err(|why| usage(&why))?;
        let scope = scope.unwrap_or_else(|| "/".into());
        let strict = flag(params, "strict")?;
        let done = self.make_real(&clone, &scope, strict);
        let done = done.map_err(|error| seam(&error))?;
        let safety = done.as_ref().and_then(|done| done.safety_id.as_ref());
        let mut answer = good([
            ("promoted", true.into()),
            (
                "pre_promote_snapshot_id",
                safety.map(SnapshotId::as_str).into(),
            ),
            // Nobody can take it back then.
            ("degraded", self.keeper.is_none().then_some(true).into()),
        ]);
        let more = done.map(|done| done.answer(NAMED, &|name| (self.shelf)(name)));
        if let (Json::Object(fields), Some(Json::Object(more))) = (&mut answer, more) {
            fields.extend(more.into_iter().filter(|(key, _)| key != "safety_id"));
        }
        Ok(answer)
    }

    /// Gives nothing back if it had happened already, or if there were only layers.
    fn make_real(
        &self,
        clone: &CloneId,
        scope: &Path,
        strict: bool,
    ) -> Result<Option<Promoted>, SeamError> {
        let Some(keeper) = &self.keeper else {
            return self.clones.promote(clone, scope).map(|_| None);
        };
        if scope != Path::new("/") {
            let why = "only all of a clone can become real";
            return Err(SeamError::Unsupported(why.to_string()));
        }
        // Whoever asks again did not hear the answer.
        if self.clones.promoted(clone)? {
            return Ok(None);
        }
        if strict {
            self.clones.examine(clone)?;
        }
        let wanted = Wanted {
            kind: Kind::PrePromote,
            task_id: None,
            plan_id: None,
            step_id: None,
        };
        let done = self.clones.hold(clone, |held| {
            let mut keeper = keeper.lock().unwrap_or_else(PoisonError::into_inner);
            if strict && keeper.exactly(held)? {
                return Ok(None);
            }
            keeper.promote("uid:0", wanted, held).map(Some)
        })?;
        match done.map_err(not_promoted)? {
            Some(promoted) => Ok(Some(promoted)),
            None => self.clones.promote_layers(clone).map(|()| None),
        }
    }

    fn clone_promotable(&self, params: &Json) -> Answer {
        let clone = clone(params)?;
        let looked = match &self.keeper {
            None => self.clones.promotable(&clone),
            Some(keeper) => self.clones.examine(&clone).and_then(|()| {
                let looked = self.clones.hold(&clone, |held| {
                    let keeper = keeper.lock().unwrap_or_else(PoisonError::into_inner);
                    keeper.exactly(held)
                })?;
                looked.map(drop).map_err(not_promoted)
            }),
        };
        looked.map_err(|error| seam(&error))?;
        Ok(good([("promotable", true.into())]))
    }

    fn clone_promoted(&self, params: &Json) -> Answer {
        let promoted = self.clones.promoted(&clone(params)?);
        let promoted = promoted.map_err(|error| seam(&error))?;
        Ok(good([("promoted", promoted.into())]))
    }

    fn clone_destroy(&self, params: &Json) -> Answer {
        let freed = self.clones.destroy(&clone(params)?);
        let freed = freed.map_err(|error| seam(&error))?;
        Ok(good([
            ("destroyed", true.into()),
            ("bytes_reclaimed", freed.into()),
        ]))
    }

    fn gc(&self, params: &Json) -> Answer {
        let dry_run = flag(params, "dry_run")?;
        let done = match dry_run {
            true => self.preview()?,
            false => {
                let done = self.keeper()?.gc(false, Timestamp::now());
                done.map_err(|error| undo(&error))?
            }
        };
        Ok(good([("gc", done.answer(NAMED))]))
    }

    /// To find out what it would free can take long, and steps go on meanwhile. If something of
    /// it went away by then, it is done again while they wait.
    fn preview(&self) -> Result<Collected, ErrorEnvelope> {
        let preview = self.keeper()?.preview(Timestamp::now());
        let preview = preview.map_err(|error| undo(&error))?;
        let done = preview.foresee(&*self.driver);
        let mut keeper = self.keeper()?;
        match done {
            Ok(done) if keeper.has(&done.gone) => Ok(done),
            _ => keeper
                .gc(true, Timestamp::now())
                .map_err(|error| undo(&error)),
        }
    }

    fn get_policy(&self, _: &Json) -> Answer {
        Ok(good([("policy", self.keeper()?.policy.to_json())]))
    }

    fn set_policy(&self, params: &Json) -> Answer {
        let policy = GcPolicy::from_json(params).map_err(|why| usage(&why))?;
        let mut keeper = self.keeper()?;
        let new = self.policy.with_extension("new");
        let write = || {
            fs::write(&new, to_json_string(&policy.to_json()))?;
            fs::File::open(&new)?.sync_all()?;
            fs::rename(&new, &self.policy)
        };
        write().map_err(|error| {
            let why = format!("{}: {error}", self.policy.display());
            undo(&UndoError::Failed(why))
        })?;
        keeper.set_policy(policy);
        Ok(good([("policy", policy.to_json())]))
    }
}

impl Keeper {
    /// What is different between a snapshot and a later one, or now.
    ///
    /// # Errors
    ///
    /// Fails when there is no such snapshot, or when something cannot be read.
    pub fn diff(&mut self, from: &SnapshotId, to: Option<&SnapshotId>) -> Result<Diff, UndoError> {
        let diff = self.between(from, to);
        self.driver.put_away();
        diff
    }

    fn between(&self, from: &SnapshotId, to: Option<&SnapshotId>) -> Result<Diff, UndoError> {
        let before = self.store.get(from)?;
        let after = to.map(|to| self.store.get(to)).transpose()?;
        let reference = after.as_ref().map(|after| after.backend_ref.as_str());
        let scopes = crate::scope::Scopes::new(before.scopes.clone());
        let scopes = scopes.map_err(UndoError::Failed)?;
        let mut diff = Diff::between(&*self.driver, &scopes, &before.backend_ref, reference)?;
        let then = self.facts(from)?;
        let (now, times) = match to {
            Some(to) => (self.facts(to)?, false),
            None => (self.now()?, true),
        };
        // Only systemd knows when something was reloaded, and only about now.
        let runner = Arc::clone(&self.runner);
        let times = |names: &[&str]| match times {
            true => Facts::times(&*runner, names).unwrap_or_default(),
            false => Default::default(),
        };
        diff.units = Facts::units_changed(&then, &now, &diff.files, &times);
        diff.listening = Facts::ports_changed(&then, &now);
        Ok(diff)
    }
}
