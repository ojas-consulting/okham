//! Backend interfaces that let `planbusd` ship before the planes behind them.
//!
//! Story: **ST-CORE.9** (`TRD.md`: `FR-CORE-004`; `DESIGN.md`: ADR-05).
//!
//! | Trait | Interim backend | Final backend |
//! |---|---|---|
//! | [`CloneBackend`] | ST-PLN.5 | `rollbackd` (ST-RLB.15) |
//! | [`BudgetEnforcer`] | ST-PLN.6 | `capsd` (ST-CAP.7) |
//! | [`AuditSink`] | [`crate::audit_sink`] | `audit-ingestd` |
//!
//! The traits are object safe and take `&self`, so a daemon can hold each one as a
//! trait object and share it between threads. Nothing here names a file system or a
//! kernel feature: a type that did would have to change when the backend does.
//!
//! [`mock`] has in-memory versions for the tests of the planes that use these.

use crate::ids::{CloneId, EventId, ObjectHandleId, PlanId, SnapshotId, StepId, TaskId};
use crate::ipc::Json;
use crate::schema::Timestamp;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Why a backend did not do what was asked.
///
/// Callers treat every variant as a refusal: nothing was approved, run or stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeamError {
    /// There is no such clone, or it was destroyed.
    UnknownClone(CloneId),
    /// There is no such reservation, or it was already settled.
    UnknownReservation(ReservationId),
    /// The request makes no sense, whatever the backend.
    InvalidRequest(String),
    /// This backend cannot do that. An interim one may not support promotion.
    Unsupported(String),
    /// The system has changed since, so what was prepared for it is not right any more.
    Stale(String),
    /// The backend could not be reached or failed.
    Unavailable(String),
}

impl fmt::Display for SeamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeamError::UnknownClone(id) => write!(f, "unknown clone `{id}`"),
            SeamError::UnknownReservation(id) => write!(f, "unknown reservation `{}`", id.0),
            SeamError::InvalidRequest(reason) => write!(f, "invalid request: {reason}"),
            SeamError::Unsupported(reason) => write!(f, "not supported here: {reason}"),
            SeamError::Stale(reason) => write!(f, "out of date: {reason}"),
            SeamError::Unavailable(reason) => write!(f, "backend unavailable: {reason}"),
        }
    }
}

impl std::error::Error for SeamError {}

// ---------------------------------------------------------------------------
// Clones
// ---------------------------------------------------------------------------

/// Disposable writable copies of the system (`DESIGN.md` §3.4.2, `clone.*`).
pub trait CloneBackend: Send + Sync {
    /// Create `request.count` clones of the same base.
    ///
    /// # Errors
    ///
    /// Fails without leaving any clone behind.
    fn create(&self, request: &CloneRequest) -> Result<Vec<CloneInfo>, SeamError>;

    /// Run a command inside a clone and wait for it.
    ///
    /// A command that runs and fails is an `Ok` with a non-zero exit code.
    ///
    /// # Errors
    ///
    /// Fails when the command could not be run at all.
    fn exec(&self, clone: &CloneId, command: &CloneCommand) -> Result<ExecOutcome, SeamError>;

    /// List what changed in a clone since it was created.
    ///
    /// # Errors
    ///
    /// Fails for an unknown clone.
    fn diff(&self, clone: &CloneId) -> Result<CloneDiff, SeamError>;

    /// Make a clone's version of `scope` live, all or nothing.
    ///
    /// Returns the snapshot taken just before, which undoes the promotion. An interim backend
    /// has none.
    ///
    /// # Errors
    ///
    /// Fails with the host unchanged, unless it is [`SeamError::Unavailable`]: then the
    /// reason says how far it came.
    fn promote(&self, clone: &CloneId, scope: &Path) -> Result<Option<SnapshotId>, SeamError>;

    /// Whether [`CloneBackend::promote`] would work for all of a clone now. Changes nothing.
    ///
    /// # Errors
    ///
    /// Says why not.
    fn promotable(&self, _clone: &CloneId) -> Result<(), SeamError> {
        Ok(())
    }

    /// Whether a clone has become real. One of which that is true stays known after a
    /// restart, until it is destroyed.
    ///
    /// # Errors
    ///
    /// Fails when only a part of it is in place.
    fn promoted(&self, _clone: &CloneId) -> Result<bool, SeamError> {
        Ok(false)
    }

    /// Remove a clone and return the bytes that freed.
    ///
    /// # Errors
    ///
    /// Fails for an unknown clone.
    fn destroy(&self, clone: &CloneId) -> Result<u64, SeamError>;
}

/// What to clone, how often, and for whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneRequest {
    /// The snapshot to start from, or `None` for the live system.
    pub base: Option<SnapshotId>,
    /// Number of clones; at least one.
    pub count: u32,
    /// Network access inside the clones.
    pub net: NetMode,
    /// How long the clones may live before the backend may reap them.
    pub ttl: Duration,
    /// The task they belong to.
    pub task_id: TaskId,
}

/// Network access inside a clone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetMode {
    /// No network. The default, so that a speculative step has no outside effect.
    #[default]
    None,
    /// Routed through the host, under the task's egress rules.
    Routed,
}

/// One created clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneInfo {
    /// Identifies the clone in every later call.
    pub clone_id: CloneId,
    /// Where the clone's root directory is on the host.
    pub root: PathBuf,
    /// Whether an interim backend made it, with weaker guarantees.
    pub degraded: bool,
}

/// A command to run inside a clone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloneCommand {
    /// Program and arguments. Never passed through a shell.
    pub argv: Vec<String>,
    /// The environment, besides `PATH` and what belongs to the user. Nothing is inherited.
    pub env: BTreeMap<String, String>,
    /// Hard limits for this command.
    pub limits: Limits,
    /// User and group id. `None` is root, which can change nothing outside of the clone.
    pub user: Option<(u32, u32)>,
    /// Working directory, as the clone sees it. `None` is `/`.
    pub cwd: Option<PathBuf>,
    /// Network for this command alone, in a clone that has none. Only for commands that are
    /// known to do nothing but read from it.
    pub net: NetMode,
}

/// How a command inside a clone ended.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecOutcome {
    /// The exit status.
    pub exit_code: i32,
    /// The `databus.summary.v1` object for its output.
    pub summary: Json,
    /// What it printed, as far as that was kept.
    pub output: String,
    /// The full diff, when it was too large to return inline.
    pub diff: Option<ObjectHandleId>,
}

/// Files that differ between a clone and its base.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloneDiff {
    /// Paths that exist only in the clone.
    pub added: Vec<PathBuf>,
    /// Paths whose content or metadata changed.
    pub modified: Vec<PathBuf>,
    /// Paths that exist only in the base.
    pub removed: Vec<PathBuf>,
    /// Another number whenever a file changes, for those that are in the lists above. So two
    /// differences of one clone can be compared. Directories and files that are gone have
    /// none.
    pub versions: BTreeMap<PathBuf, i64>,
    /// The full diff, when the lists above were cut short.
    pub handle: Option<ObjectHandleId>,
}

// ---------------------------------------------------------------------------
// Budgets
// ---------------------------------------------------------------------------

/// Per-task spending and hard limits (`DESIGN.md` §3.6.2, `budget.*`).
pub trait BudgetEnforcer: Send + Sync {
    /// Set `amount` aside before doing the work, if the task can afford all of it.
    ///
    /// Checking and reserving happen in one step, so parallel callers cannot spend the
    /// same budget twice.
    ///
    /// # Errors
    ///
    /// Fails when no decision could be made. Do not start the work.
    fn reserve(&self, task: &TaskId, amount: &Spend) -> Result<ReserveOutcome, SeamError>;

    /// Settle a reservation with what was actually used, even if that is more.
    ///
    /// # Errors
    ///
    /// Fails for a reservation that is unknown or already settled.
    fn commit(&self, id: &ReservationId, used: &Spend) -> Result<BudgetState, SeamError>;

    /// Give a whole reservation back, for work that never started.
    ///
    /// # Errors
    ///
    /// Fails for a reservation that is unknown or already settled.
    fn release(&self, id: &ReservationId) -> Result<BudgetState, SeamError>;

    /// Put hard limits on everything the task runs. Breaching one kills the task.
    ///
    /// # Errors
    ///
    /// Fails when the limits are not in force. Do not start the work.
    fn enforce_limits(&self, task: &TaskId, limits: &Limits) -> Result<(), SeamError>;
}

/// Amounts that add up over the life of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Spend {
    /// Wall-clock seconds.
    pub time_s: u64,
    /// Model tokens.
    pub tokens: u64,
    /// Millionths of a US dollar: `cost_usd` as an integer, so sums stay exact.
    pub cost_microusd: u64,
}

impl Spend {
    /// Combine two amounts field by field.
    fn zip(self, other: Self, combine: fn(u64, u64) -> u64) -> Self {
        Self {
            time_s: combine(self.time_s, other.time_s),
            tokens: combine(self.tokens, other.tokens),
            cost_microusd: combine(self.cost_microusd, other.cost_microusd),
        }
    }

    /// Whether every field is at most the one in `cap`.
    fn fits(self, cap: Self) -> bool {
        self.time_s <= cap.time_s
            && self.tokens <= cap.tokens
            && self.cost_microusd <= cap.cost_microusd
    }
}

/// Ceilings that hold at every moment. `None` leaves a ceiling to the task's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limits {
    /// Wall-clock seconds before the work is killed.
    pub time_s: Option<u64>,
    /// Memory in MiB.
    pub mem_mb: Option<u64>,
    /// CPU in percent of one core, so `200` is two cores.
    pub cpu_quota_pct: Option<u32>,
    /// Number of processes and threads.
    pub pids: Option<u32>,
}

/// Names one reservation. The backend chooses the text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReservationId(pub String);

/// The answer to [`BudgetEnforcer::reserve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveOutcome {
    /// The amount is set aside.
    Approved {
        /// Settle this with `commit` or `release`.
        id: ReservationId,
        /// What is left after this reservation.
        remaining: Spend,
    },
    /// The amount does not fit. Nothing was set aside.
    Denied {
        /// What is left.
        remaining: Spend,
    },
}

/// A task's budget after settling a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetState {
    /// What is left, after open reservations.
    pub remaining: Spend,
    /// Whether the task has used more than its cap and must be stopped.
    pub exhausted: bool,
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// Where planes send audit events (`DESIGN.md` §3.8.2, `audit.append`).
///
/// Append only. There is no way to read, change or remove an event through this trait.
pub trait AuditSink: Send + Sync {
    /// Store one event durably before returning.
    ///
    /// # Errors
    ///
    /// Fails when the event may not have been stored. A caller about to change the
    /// system or grant something must then stop (`DESIGN.md` §3.8.5, fail closed).
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError>;
}

/// Schema tag of [`AuditEvent`].
///
/// This is the unsigned event a plane sends. The signed `audit.record.v1` that the
/// audit plane makes from it is a different schema.
pub const AUDIT_EVENT_SCHEMA: &str = "audit.event.v1";

/// Something that happened, as a plane reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    /// Unique id of this event.
    pub event_id: EventId,
    /// When it happened.
    pub ts: Timestamp,
    /// The task it happened in. `None` for what a user of the host did.
    pub task_id: Option<TaskId>,
    /// What happened, such as `step.succeeded`.
    pub event_type: String,
    /// The plan, if there is one.
    pub plan_id: Option<PlanId>,
    /// The step within the plan, if there is one.
    pub step_id: Option<StepId>,
    /// Correlates events across planes.
    pub trace_id: Option<String>,
    /// Details that depend on the event type. Not redacted: keep secrets out.
    pub detail: Json,
}

impl AuditEvent {
    /// Describe something that is happening now.
    pub fn new(task_id: &TaskId, event_type: &str, detail: Json) -> Self {
        Self {
            event_id: EventId::generate(),
            ts: Timestamp::now(),
            task_id: Some(task_id.clone()),
            event_type: event_type.to_string(),
            plan_id: None,
            step_id: None,
            trace_id: None,
            detail,
        }
    }

    /// Describe something that is happening now outside of all tasks.
    pub fn on_host(event_type: &str, detail: Json) -> Self {
        Self {
            event_id: EventId::generate(),
            ts: Timestamp::now(),
            task_id: None,
            event_type: event_type.to_string(),
            plan_id: None,
            step_id: None,
            trace_id: None,
            detail,
        }
    }

    /// Render the `audit.event.v1` object. Absent ids are left out.
    pub fn to_json(&self) -> Json {
        let text = |value: &str| Json::String(value.to_string());
        let mut fields = vec![
            ("schema".to_string(), text(AUDIT_EVENT_SCHEMA)),
            ("event_id".to_string(), text(self.event_id.as_str())),
            ("ts".to_string(), text(&self.ts.to_rfc3339())),
            (
                "mono_ns".to_string(),
                Json::Integer(self.ts.mono_ns().into()),
            ),
            ("event_type".to_string(), text(&self.event_type)),
        ];
        for (key, value) in [
            ("task_id", self.task_id.as_ref().map(TaskId::as_str)),
            ("plan_id", self.plan_id.as_ref().map(PlanId::as_str)),
            ("step_id", self.step_id.as_ref().map(StepId::as_str)),
            ("trace_id", self.trace_id.as_deref()),
        ] {
            if let Some(value) = value {
                fields.push((key.to_string(), text(value)));
            }
        }
        fields.push(("detail".to_string(), self.detail.clone()));
        Json::Object(fields)
    }
}

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

/// In-memory backends for the tests of planes that use the seams.
///
/// They follow the trait contracts, error cases included, and touch nothing outside
/// their own memory. They are not for production: nothing survives a restart, and no
/// limit is really enforced.
pub mod mock {
    use super::*;
    use std::collections::{BTreeSet, HashMap};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// Lock, carrying on after a test thread panicked while holding the lock.
    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A [`CloneBackend`] that knows three commands.
    ///
    /// `true` exits 0, `false` exits 1, and `touch PATH...` exits 0 and adds the paths
    /// to the clone's diff. Anything else exits 127, as a shell does for a command it
    /// cannot find.
    #[derive(Debug, Default)]
    pub struct InMemoryCloneBackend {
        clones: Mutex<HashMap<CloneId, MockClone>>,
    }

    #[derive(Debug, Default)]
    struct MockClone {
        added: BTreeSet<PathBuf>,
        promoted: bool,
    }

    impl InMemoryCloneBackend {
        fn with_clone<T>(
            &self,
            id: &CloneId,
            action: impl FnOnce(&mut MockClone) -> Result<T, SeamError>,
        ) -> Result<T, SeamError> {
            match lock(&self.clones).get_mut(id) {
                Some(clone) => action(clone),
                None => Err(SeamError::UnknownClone(id.clone())),
            }
        }
    }

    impl CloneBackend for InMemoryCloneBackend {
        fn create(&self, request: &CloneRequest) -> Result<Vec<CloneInfo>, SeamError> {
            if request.count == 0 {
                return Err(SeamError::InvalidRequest("count is zero".to_string()));
            }
            let mut clones = lock(&self.clones);
            Ok((0..request.count)
                .map(|_| {
                    let clone_id = CloneId::generate();
                    clones.insert(clone_id.clone(), MockClone::default());
                    CloneInfo {
                        root: Path::new("/mock").join(clone_id.as_str()),
                        clone_id,
                        degraded: true,
                    }
                })
                .collect())
        }

        fn exec(&self, clone: &CloneId, command: &CloneCommand) -> Result<ExecOutcome, SeamError> {
            self.with_clone(clone, |clone| {
                if clone.promoted {
                    return Err(SeamError::InvalidRequest(
                        "the clone was promoted".to_string(),
                    ));
                }
                let argv = match command.argv.as_slice() {
                    // How `planbus` starts programs.
                    [env, end, argv @ ..] if env == "/usr/bin/env" && end == "--" => argv,
                    argv => argv,
                };
                let Some((program, arguments)) = argv.split_first() else {
                    return Err(SeamError::InvalidRequest("argv is empty".to_string()));
                };
                let exit_code = match program.as_str() {
                    "true" => 0,
                    "false" => 1,
                    "touch" => {
                        clone.added.extend(arguments.iter().map(PathBuf::from));
                        0
                    }
                    _ => 127,
                };
                Ok(ExecOutcome {
                    exit_code,
                    summary: Json::Object(Vec::new()),
                    output: String::new(),
                    diff: None,
                })
            })
        }

        fn diff(&self, clone: &CloneId) -> Result<CloneDiff, SeamError> {
            self.with_clone(clone, |clone| {
                Ok(CloneDiff {
                    added: clone.added.iter().cloned().collect(),
                    ..CloneDiff::default()
                })
            })
        }

        fn promote(&self, clone: &CloneId, _scope: &Path) -> Result<Option<SnapshotId>, SeamError> {
            self.with_clone(clone, |clone| {
                if clone.promoted {
                    return Err(SeamError::InvalidRequest(
                        "the clone was already promoted".to_string(),
                    ));
                }
                clone.promoted = true;
                Ok(Some(SnapshotId::generate()))
            })
        }

        fn destroy(&self, clone: &CloneId) -> Result<u64, SeamError> {
            match lock(&self.clones).remove(clone) {
                Some(_) => Ok(0),
                None => Err(SeamError::UnknownClone(clone.clone())),
            }
        }
    }

    /// A [`BudgetEnforcer`] that gives every task the same cap.
    #[derive(Debug)]
    pub struct InMemoryBudgetEnforcer {
        cap: Spend,
        ledger: Mutex<Ledger>,
    }

    #[derive(Debug, Default)]
    struct Ledger {
        spent: HashMap<TaskId, Spend>,
        open: HashMap<ReservationId, (TaskId, Spend)>,
        limits: HashMap<TaskId, Limits>,
        issued: u64,
    }

    impl Ledger {
        fn spent(&self, task: &TaskId) -> Spend {
            self.spent.get(task).copied().unwrap_or_default()
        }

        /// Everything spent or set aside for `task`.
        fn charged(&self, task: &TaskId) -> Spend {
            self.open
                .values()
                .filter(|(owner, _)| owner == task)
                .fold(self.spent(task), |sum, (_, amount)| {
                    sum.zip(*amount, u64::saturating_add)
                })
        }

        fn state(&self, task: &TaskId, cap: Spend) -> BudgetState {
            BudgetState {
                remaining: cap.zip(self.charged(task), u64::saturating_sub),
                exhausted: !self.spent(task).fits(cap),
            }
        }

        fn settle(
            &mut self,
            id: &ReservationId,
            used: Spend,
            cap: Spend,
        ) -> Result<BudgetState, SeamError> {
            let Some((task, _)) = self.open.remove(id) else {
                return Err(SeamError::UnknownReservation(id.clone()));
            };
            let spent = self.spent(&task).zip(used, u64::saturating_add);
            self.spent.insert(task.clone(), spent);
            Ok(self.state(&task, cap))
        }
    }

    impl InMemoryBudgetEnforcer {
        /// Allow every task to spend up to `cap`.
        pub fn new(cap: Spend) -> Self {
            Self {
                cap,
                ledger: Mutex::default(),
            }
        }

        /// The limits last set for `task`.
        pub fn limits(&self, task: &TaskId) -> Option<Limits> {
            lock(&self.ledger).limits.get(task).copied()
        }
    }

    impl BudgetEnforcer for InMemoryBudgetEnforcer {
        fn reserve(&self, task: &TaskId, amount: &Spend) -> Result<ReserveOutcome, SeamError> {
            let mut ledger = lock(&self.ledger);
            let wanted = ledger.charged(task).zip(*amount, u64::saturating_add);
            if !wanted.fits(self.cap) {
                return Ok(ReserveOutcome::Denied {
                    remaining: ledger.state(task, self.cap).remaining,
                });
            }
            ledger.issued += 1;
            let id = ReservationId(format!("mock-{}", ledger.issued));
            ledger.open.insert(id.clone(), (task.clone(), *amount));
            Ok(ReserveOutcome::Approved {
                id,
                remaining: ledger.state(task, self.cap).remaining,
            })
        }

        fn commit(&self, id: &ReservationId, used: &Spend) -> Result<BudgetState, SeamError> {
            lock(&self.ledger).settle(id, *used, self.cap)
        }

        fn release(&self, id: &ReservationId) -> Result<BudgetState, SeamError> {
            lock(&self.ledger).settle(id, Spend::default(), self.cap)
        }

        fn enforce_limits(&self, task: &TaskId, limits: &Limits) -> Result<(), SeamError> {
            lock(&self.ledger).limits.insert(task.clone(), *limits);
            Ok(())
        }
    }

    /// An [`AuditSink`] that keeps events for a test to look at.
    #[derive(Debug, Default)]
    pub struct InMemoryAuditSink {
        events: Mutex<Vec<AuditEvent>>,
    }

    impl InMemoryAuditSink {
        /// Every event so far, oldest first.
        pub fn events(&self) -> Vec<AuditEvent> {
            lock(&self.events).clone()
        }
    }

    impl AuditSink for InMemoryAuditSink {
        fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
            lock(&self.events).push(event.clone());
            Ok(())
        }
    }
}
