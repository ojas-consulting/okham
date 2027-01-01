//! Runs plans: one step after the other, each with its checks, until all are done or one
//! fails (`DESIGN.md` §3.3.4 flow A).
//!
//! A step is written to the store before it starts and is never started twice. When
//! `planbusd` was killed in the middle of one, nobody knows how far it came. So the plan
//! fails and says so, and the agent decides ([`Engine::reconcile`]).

mod ahead;
mod plans;
mod recover;
mod undo;
mod waiting;

use crate::budget::limits;
use crate::check;
use crate::events::{gap, Kind, Recent};
use crate::grant::{Gate, Whose};
use crate::lineage::{self, Lineage};
use crate::packages::{changes_packages, Busy, Packages};
use crate::plan::{Candidate, Check, Mode, Plan, Step};
use crate::rollback::Undo;
use crate::runner::{check_unit, slice, step_unit, End, Job, Outcome, Runner, User};
use crate::store::{Key, PlanRow, PlanState, StepState, Store, StoreError};
use crate::trial::{self, Trier};
use crate::{lint, order, outside};
use okham_core::audit_trail::AuditTrail;
use okham_core::ids::{CloneId, PlanId, StepId, Ulid};
use okham_core::ipc::{json_object, Json, Stream};
use okham_core::redact;
use okham_core::seams::{AuditEvent, CloneBackend, Limits, SeamError};
use okham_databus::error::{Category, ErrorEnvelope};
use plans::Plans;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Plans that one owner can have running at a time.
const MAX_OF_ONE: usize = 8;
/// Listeners of one owner. Fewer than its connections, so that it can always submit and cancel.
pub const LISTENERS: usize = 16;
/// Plans that run at a time.
const MAX_RUNNING: usize = 32;
/// Bytes of the output of a step that are kept.
const KEEP_STEP: usize = 64 * 1024;
/// The same for a check. JSON has to fit in there.
const KEEP_CHECK: usize = 256 * 1024;
/// Characters of the output of a failed check that are shown.
pub(crate) const CHECK_WORDS: usize = 600;

type Answer<T> = Result<T, ErrorEnvelope>;

/// What a subscriber wants to hear.
#[derive(Debug, Clone)]
pub struct Wanted {
    /// Whose events.
    pub owner: String,
    /// Only those of this plan. The stream ends with it.
    pub plan: Option<PlanId>,
    /// Only these. Nothing in here: what the plan says in `notify`, or all.
    pub kinds: Vec<Kind>,
    /// Those after this one. Without it all of the plan, or all that come from now on.
    pub since: Option<u64>,
    /// Then the stream ends.
    pub wait: Option<Duration>,
}

/// What [`Engine::cancel`] needs to stop a plan.
#[derive(Debug, Default)]
struct Running {
    cancelled: AtomicBool,
    unit: Mutex<Option<String>>,
    /// The copy that it is tried in.
    clone: Mutex<Option<CloneId>>,
    /// The step that waits for a permission.
    waits: Mutex<Option<waiting::Waits>>,
    /// Tells it to look again. Used with `waits`.
    woken: Condvar,
}

/// Runs plans in the background and tells who waits.
pub struct Engine {
    store: Mutex<Store>,
    /// Tells everyone who waits that a plan has changed. Used with `store`.
    changed: Condvar,
    runner: Box<dyn Runner>,
    audit: Option<AuditTrail>,
    running: Mutex<Plans>,
    strict: bool,
    packages: Packages,
    clones: Option<Arc<dyn CloneBackend>>,
    undo: Option<Arc<dyn Undo>>,
    changing: undo::Changing,
    /// Only one undo at a time.
    undoing: Mutex<()>,
    gate: Option<Arc<dyn Gate>>,
    lineage: Option<Arc<dyn Lineage>>,
    /// What steps get as `APT_CONFIG`.
    apt: Option<PathBuf>,
    /// Whether a plan that was tried first waits until somebody confirms it.
    confirm: bool,
    /// The program for `http` checks.
    program: PathBuf,
    /// The newest events.
    recent: Arc<Recent>,
    /// What runs ahead of the next plan of each owner.
    ahead: Mutex<HashMap<String, Arc<ahead::Ahead>>>,
    /// How many listen, for each owner.
    listeners: Mutex<HashMap<String, usize>>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The error of the store as an answer.
fn stored(error: &StoreError, id: &PlanId) -> ErrorEnvelope {
    match error {
        StoreError::Exists => ErrorEnvelope::new(
            "PLAN_EXISTS",
            Category::Conflict,
            &format!("You have a plan {id} already. Nothing was run now."),
            &format!("`plan status {id}` shows it. Leave \"plan_id\" out to get a new name."),
        ),
        StoreError::NotFound => ErrorEnvelope::new(
            "PLAN_NOT_FOUND",
            Category::NotFound,
            &format!("You have no plan {id}."),
            "`plan status` without a name shows your newest plan.",
        ),
        StoreError::InvalidTransition { .. } | StoreError::Irreversible | StoreError::Broken(_) => {
            ErrorEnvelope::new(
                "PLAN_STORE_FAILED",
                Category::Io,
                &format!("In planbusd {error}."),
                "Look at `journalctl -u planbusd` and at the free space in /var/lib/okham.",
            )
        }
    }
    .exit(1)
}

/// Features that a plan asks for and that do not exist. Running it without them would be
/// something else than what was asked.
fn refuse(plan: &Plan, can_try: bool, can_ask: bool) -> Answer<()> {
    let mut missing = Vec::new();
    if (plan.mode == Mode::DryRun || plan.dry_run_first) && !can_try {
        missing.push("dry runs (\"mode\": \"dry_run\", \"dry_run_first\")");
    }
    if !can_ask && plan.steps.iter().any(|step| !step.taint_inputs.is_empty()) {
        missing.push("commands made from untrusted input (\"taint_inputs\")");
    }
    if missing.is_empty() {
        return Ok(());
    }
    let message = format!(
        "The plan was not run. planbusd cannot do this yet: {}.",
        missing.join("; ")
    );
    let hint = "Leave it out to run the plan for real. `plan check` looks for mistakes in a plan \
                and runs nothing.";
    Err(ErrorEnvelope::new("PLAN_UNSUPPORTED", Category::Validation, &message, hint).exit(2))
}

/// Features that a plan asks for and can do without.
fn ignored(plan: &Plan) -> Vec<String> {
    let mut all = Vec::new();
    if plan.clone_count > 1 {
        all.push("\"clone_count\" does nothing: candidates run one after another.".to_string());
    }
    if plan
        .steps
        .iter()
        .any(|step| step.budget.tokens > 0 || step.budget.cost_microusd > 0)
    {
        all.push("\"tokens\" and \"cost_usd\" do nothing here. Leave them out.".to_string());
    }
    all
}

/// One listener. Dropping it makes room for another.
struct Listener<'a> {
    all: &'a Mutex<HashMap<String, usize>>,
    owner: String,
}

impl<'a> Listener<'a> {
    fn enter(all: &'a Mutex<HashMap<String, usize>>, owner: &str) -> Answer<Self> {
        let mut open = lock(all);
        let mine = open.entry(owner.to_string()).or_default();
        if *mine >= LISTENERS {
            let message = format!("You have {LISTENERS} listeners already.");
            let hint = "End one of them. One listener can hear of all plans: `plan events`.";
            let busy = ErrorEnvelope::new("PLAN_BUSY", Category::Conflict, &message, hint);
            return Err(busy.exit(1).retryable());
        }
        *mine += 1;
        let owner = owner.to_string();
        Ok(Self { all, owner })
    }
}

impl Drop for Listener<'_> {
    fn drop(&mut self) {
        let mut open = lock(self.all);
        if let Some(mine) = open.get_mut(&self.owner) {
            *mine -= 1;
            if *mine == 0 {
                open.remove(&self.owner);
            }
        }
    }
}

/// Everything about a plan that its thread needs.
struct Work {
    key: Key,
    run: Ulid,
    user: User,
    plan: Plan,
    order: Vec<usize>,
    control: Arc<Running>,
    /// What comes first, and what after it.
    way: Way,
    /// A copy in which the first steps have run already, and the plan before this one.
    ahead: Mutex<Option<(Key, ahead::Ready)>>,
    /// What came out of those that are not over yet.
    prepared: Mutex<VecDeque<(Outcome, Vec<String>)>>,
    /// The step that changes something now, with the state from before it.
    window: Mutex<Option<undo::Window>>,
}

impl Work {
    fn whose(&self) -> Whose<'_> {
        Whose {
            owner: &self.key.owner,
            plan: &self.key.plan_id,
            run: Some(&self.run),
        }
    }
}

/// What to do with a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// Run it.
    Run,
    /// Try it and wait.
    Try,
    /// Try it, and run it if that went well.
    TryAndRun,
    /// Run it, it was tried before.
    Confirmed,
    /// Make a copy real in which it has run, and run nothing.
    Promote,
}

/// Why a step or a plan did not succeed.
struct Failure {
    code: Option<&'static str>,
    why: String,
    hint: Option<String>,
}

impl Failure {
    fn new(why: impl Into<String>) -> Self {
        Self {
            code: None,
            why: why.into(),
            hint: None,
        }
    }

    fn code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }

    fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

impl Engine {
    /// With everything that it needs. `program` is `planbusd` itself.
    pub fn new(store: Store, runner: Box<dyn Runner>, program: PathBuf) -> Self {
        Self {
            recent: store.recent(),
            ahead: Mutex::default(),
            listeners: Mutex::default(),
            store: Mutex::new(store),
            changed: Condvar::new(),
            runner,
            audit: None,
            running: Mutex::default(),
            strict: false,
            packages: Packages::default(),
            clones: None,
            undo: None,
            changing: Default::default(),
            undoing: Mutex::default(),
            gate: None,
            lineage: None,
            apt: None,
            confirm: false,
            program,
        }
    }

    /// Write down what runs. What cannot be written down does not run.
    pub fn with_audit(mut self, audit: AuditTrail) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Have this file as long as a plan runs. Call this before [`Engine::reconcile`].
    pub fn with_busy(mut self, file: PathBuf) -> Self {
        self.running = Mutex::new(Plans::with_file(file));
        self
    }

    /// How steps that change packages wait for each other.
    pub fn with_packages(mut self, packages: Packages) -> Self {
        self.packages = packages;
        self
    }

    /// Where plans can be tried. Without it nobody can ask for that.
    pub fn with_clones(mut self, clones: Arc<dyn CloneBackend>) -> Self {
        self.clones = Some(clones);
        self
    }

    /// Who keeps the states between steps. Without it nothing can be undone.
    pub fn with_undo(mut self, undo: Arc<dyn Undo>) -> Self {
        self.undo = Some(undo);
        self
    }

    /// Who decides about steps made from untrusted input. Without it they are refused.
    pub fn with_gate(mut self, gate: Arc<dyn Gate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Who wants to know what the steps make.
    pub fn with_lineage(mut self, lineage: Arc<dyn Lineage>) -> Self {
        self.lineage = Some(lineage);
        self
    }

    /// Settings of `apt` for all steps.
    pub fn with_apt(mut self, file: PathBuf) -> Self {
        self.apt = Some(file);
        self
    }

    /// Have every plan with `dry_run_first` wait for [`Engine::confirm_plan`].
    pub fn confirm(mut self, confirm: bool) -> Self {
        self.confirm = confirm;
        self
    }

    /// Refuse steps that change the system and have no check that can fail.
    pub fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Look for everything that is wrong with a plan. The result are the order of its steps
    /// and the warnings.
    ///
    /// # Errors
    ///
    /// Says why the plan cannot run.
    pub fn examine(&self, plan: &Plan) -> Answer<(Vec<usize>, Vec<String>)> {
        let order = order::layers(&plan.steps)?.concat();
        refuse(plan, self.clones.is_some(), self.gate.is_some())?;
        let mut warnings = lint::plan(plan, self.strict)?;
        warnings.extend(self.no_way_back(plan));
        warnings.extend(ignored(plan));
        Ok((order, warnings))
    }

    /// Plans that run now.
    pub fn load(&self) -> usize {
        lock(&self.running).len()
    }

    /// Start a plan. It goes on by itself.
    ///
    /// # Errors
    ///
    /// Fails when the plan cannot run. Then nothing of it was run.
    pub fn submit(self: &Arc<Self>, owner: &str, user: User, json: &Json) -> Answer<Key> {
        self.submit_as(owner, user, json, None)
    }

    /// With `promote` only what has run in that copy.
    fn submit_as(
        self: &Arc<Self>,
        owner: &str,
        user: User,
        json: &Json,
        promote: Option<&CloneId>,
    ) -> Answer<Key> {
        let plan = Plan::read(json)?;
        let (order, mut warnings) = self.examine(&plan)?;
        if !plan.candidates.is_empty() {
            let paused = self.paused(owner);
            warnings.extend(paused.map_err(|error| stored(&error, &plan.plan_id))?);
        }
        let key = Key {
            owner: owner.to_string(),
            plan_id: plan.plan_id.clone(),
        };
        let mut work = Work {
            ahead: Mutex::default(),
            prepared: Mutex::default(),
            window: Mutex::default(),
            key: key.clone(),
            run: Ulid::generate(),
            user,
            order,
            control: Arc::default(),
            way: match (plan.mode, plan.dry_run_first) {
                _ if promote.is_some() => Way::Promote,
                (Mode::DryRun, _) => Way::Try,
                (Mode::Execute, true) if self.confirm => Way::Try,
                (Mode::Execute, true) => Way::TryAndRun,
                (Mode::Execute, false) => Way::Run,
            },
            plan,
        };
        let ids: Vec<_> = work.plan.steps.iter().map(|step| &step.step_id).collect();
        let created = |store: &mut Store| {
            store.create(&key, &work.run, json, &ids, &warnings)?;
            store.set_recovery(&key, &recover::recovery(user, Json::Null))
        };
        self.start(&key, created)?;
        let hit = self.arrived(&key, &work.plan, &work.order, work.way, promote);
        work.ahead = Mutex::new(hit);
        self.spawn(work)?;
        Ok(key)
    }

    /// Run a plan that was tried and waits.
    ///
    /// # Errors
    ///
    /// Fails when there is no such plan, or when it does not wait.
    pub fn confirm_plan(self: &Arc<Self>, key: &Key, user: User) -> Answer<()> {
        let row = self.get(key, Duration::ZERO)?;
        // It was good when it was submitted.
        let plan = Plan::read(&row.plan)?;
        let order = order::layers(&plan.steps)?.concat();
        let waits = |store: &mut Store| store.set_plan(key, PlanState::Running);
        let started = match row.state {
            PlanState::AwaitingConfirm => self.start(key, waits),
            _ => Err(stored(&StoreError::NotFound, &key.plan_id)),
        };
        started.map_err(|error| match error.code.as_str() {
            "PLAN_BUSY" => error,
            _ => {
                let message = format!("{} does not wait. It was not run now.", key.plan_id);
                let hint = format!("`plan status {}` shows what happened to it.", key.plan_id);
                let code = "PLAN_NOT_WAITING";
                ErrorEnvelope::new(code, Category::Conflict, &message, &hint).exit(1)
            }
        })?;
        self.spawn(Work {
            ahead: Mutex::default(),
            prepared: Mutex::default(),
            window: Mutex::default(),
            key: key.clone(),
            run: row.run,
            user,
            plan,
            order,
            control: Arc::default(),
            way: Way::Confirmed,
        })
    }

    /// Take a place among the running plans, if there is one and if the store says yes.
    fn start(
        &self,
        key: &Key,
        store: impl FnOnce(&mut Store) -> Result<(), StoreError>,
    ) -> Answer<()> {
        if let Some(gate) = &self.gate {
            gate.there()?;
        }
        let mut running = lock(&self.running);
        let mine = running.keys().filter(|other| other.owner == key.owner);
        if mine.count() >= MAX_OF_ONE || running.len() >= MAX_RUNNING {
            let message = "Too many plans are running. This one was not run.";
            let hint = "Wait until one has ended: `plan status --wait=60`.";
            let busy = ErrorEnvelope::new("PLAN_BUSY", Category::Conflict, message, hint);
            return Err(busy.exit(1).retryable());
        }
        store(&mut lock(&self.store)).map_err(|error| stored(&error, &key.plan_id))?;
        running.insert(key.clone(), Arc::default());
        Ok(())
    }

    fn spawn(self: &Arc<Self>, mut work: Work) -> Answer<()> {
        let key = work.key.clone();
        if let Some(control) = lock(&self.running).get(&key) {
            work.control = Arc::clone(control);
        }
        let engine = Arc::clone(self);
        let thread = std::thread::Builder::new().spawn(move || engine.execute(&work));
        if thread.is_err() {
            lock(&self.running).remove(&key);
            let _ = self.to(&key, PlanState::Cancelled);
            let message = "There is no thread for this plan. It was not run.";
            let hint = "Try again when the system has less to do.";
            let busy = ErrorEnvelope::new("PLAN_BUSY", Category::Conflict, message, hint);
            return Err(busy.exit(1).retryable());
        }
        Ok(())
    }

    /// A plan, as soon as it has ended or `wait` is over.
    ///
    /// # Errors
    ///
    /// Fails when this owner has no such plan.
    pub fn get(&self, key: &Key, wait: Duration) -> Answer<PlanRow> {
        self.wait_for(key, wait, |state| state == PlanState::AwaitingConfirm)
    }

    /// The same for whoever has just started it: also as soon as it needs a permission.
    ///
    /// # Errors
    ///
    /// Fails when this owner has no such plan.
    pub fn first(&self, key: &Key, wait: Duration) -> Answer<PlanRow> {
        self.wait_for(key, wait, |state| {
            matches!(state, PlanState::AwaitingConfirm | PlanState::WaitingGrant)
        })
    }

    fn wait_for(
        &self,
        key: &Key,
        wait: Duration,
        waits: impl Fn(PlanState) -> bool,
    ) -> Answer<PlanRow> {
        let start = Instant::now();
        let mut store = lock(&self.store);
        loop {
            let row = store
                .get(key)
                .map_err(|error| stored(&error, &key.plan_id))?;
            let left = wait.saturating_sub(start.elapsed());
            if row.state.is_final() || waits(row.state) || left.is_zero() {
                return Ok(row);
            }
            let woken = self.changed.wait_timeout(store, left);
            store = woken.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Send events as they happen, until the plan has ended or waits for a word, or until
    /// nobody listens any more.
    ///
    /// # Errors
    ///
    /// Fails when this owner has no such plan.
    pub fn events(&self, wanted: Wanted, stream: &mut dyn Stream) -> Answer<Json> {
        /// How long it takes to notice that a subscriber is gone.
        const LOOK: Duration = Duration::from_secs(1);
        let start = Instant::now();
        let Wanted {
            owner, mut kinds, ..
        } = wanted;
        let _place = Listener::enter(&self.listeners, &owner)?;
        let key = wanted.plan.map(|plan_id| Key {
            owner: owner.clone(),
            plan_id,
        });
        let broken = |error: StoreError| match &key {
            Some(key) => stored(&error, &key.plan_id),
            None => stored(&StoreError::Broken(error.to_string()), &PlanId::generate()),
        };
        if let (Some(key), true) = (&key, kinds.is_empty()) {
            let row = lock(&self.store).get(key).map_err(broken)?;
            if let Some(Json::Array(names)) = row.plan.get("notify") {
                let names = names.iter().filter_map(Json::as_str);
                kinds = names.filter_map(Kind::read).collect();
            }
        }
        let (oldest, newest) = lock(&self.store).events_range(&owner).map_err(broken)?;
        let before = oldest.saturating_sub(1);
        let (mut at, mut lost) = match (wanted.since, &key) {
            // More than there ever were: it comes from another database.
            (Some(since), _) if since > newest => (before, true),
            (Some(since), _) => (since, false),
            (None, None) => (newest, false),
            (None, Some(key)) => match lock(&self.store).accepted(key).map_err(broken)? {
                Some(seq) => (seq - 1, false),
                None => (before, true),
            },
        };
        let state = loop {
            // First the state: what it is about is in the events that are read then.
            let state = match &key {
                Some(key) => Some(lock(&self.store).state(key).map_err(broken)?),
                None => None,
            };
            let events = match self.recent.after(&owner, at) {
                Some(events) => events,
                None => {
                    let events = lock(&self.store).events_after(&owner, at);
                    events.map_err(broken)?.into_iter().map(Arc::new).collect()
                }
            };
            let first = events.first().map(|event| event.seq);
            if let Some(first) = first.filter(|first| *first > at + 1) {
                (lost, at) = (true, first - 1);
            }
            if std::mem::take(&mut lost) && stream.send(&gap(at)).is_err() {
                break state;
            }
            for event in &events {
                at = event.seq;
                let mine = key
                    .as_ref()
                    .map_or(true, |key| key.plan_id == event.plan_id);
                let wanted = kinds.is_empty() || kinds.contains(&event.kind);
                if mine && wanted && stream.send(&event.to_json()).is_err() {
                    return Ok(Json::Null);
                }
            }
            if !events.is_empty() {
                continue;
            }
            let settled =
                |state: PlanState| state.is_final() || state == PlanState::AwaitingConfirm;
            let left = wanted.wait.map(|wait| wait.saturating_sub(start.elapsed()));
            if state.is_some_and(settled) || left == Some(Duration::ZERO) || !stream.is_open() {
                break state;
            }
            self.recent.wait(&owner, at, left.unwrap_or(LOOK).min(LOOK));
        };
        let held = match &key {
            Some(key) if state == Some(PlanState::AwaitingConfirm) => {
                let row = lock(&self.store).get(key).map_err(broken)?;
                row.trial.get("held").is_some()
            }
            _ => false,
        };
        Ok(json_object([
            ("ok", (!held).into()),
            ("state", state.map(PlanState::name).into()),
            ("seq", at.into()),
        ]))
    }

    /// The name of the newest plan of an owner.
    ///
    /// # Errors
    ///
    /// Fails when there is none.
    pub fn latest(&self, owner: &str) -> Answer<PlanId> {
        let latest = lock(&self.store).latest(owner);
        let latest = latest.unwrap_or_else(|error| {
            eprintln!("planbusd: {error}");
            None
        });
        latest.ok_or_else(|| {
            let hint = "`plan --help` shows how to submit one.";
            let message = "You have no plans.";
            ErrorEnvelope::new("PLAN_NOT_FOUND", Category::NotFound, message, hint).exit(1)
        })
    }

    /// Stop a plan and everything that it runs. One that has ended stays as it is.
    ///
    /// # Errors
    ///
    /// Fails when there is no such plan, or when it does not stop.
    pub fn cancel(self: &Arc<Self>, key: &Key) -> Answer<PlanRow> {
        const PATIENCE: Duration = Duration::from_secs(10);
        const AGAIN: Duration = Duration::from_millis(100);
        let start = Instant::now();
        let ahead = self.forget_ahead(key);
        // The unit may be named already and not be there yet, so once is not enough.
        loop {
            let running = lock(&self.running);
            let control = running.get(key).cloned();
            if control.is_none()
                && self.get(key, Duration::ZERO)?.state == PlanState::AwaitingConfirm
            {
                // Nobody can confirm it now, because `running` is held.
                self.skip_rest(key);
                let done = self.to(key, PlanState::Cancelled);
                done.map_err(|error| stored(&error, &key.plan_id))?;
            }
            drop(running);
            if let Some(control) = &control {
                control.cancelled.store(true, Ordering::SeqCst);
                // Whoever waits holds this between its look and its sleep.
                drop(lock(&control.waits));
                control.woken.notify_all();
                let clone = lock(&control.clone).clone();
                if let (Some(clone), Some(clones)) = (clone, &self.clones) {
                    // It may be gone by now, and that is what is wanted.
                    let _ = clones.destroy(&clone);
                }
                let unit = lock(&control.unit).clone();
                if let Some(unit) = unit {
                    self.runner.stop(&unit);
                }
            }
            let row = self.get(key, AGAIN)?;
            if row.state.is_final() {
                if let Some(ahead) = ahead {
                    Self::until_gone(&ahead);
                }
                return Ok(row);
            }
            if start.elapsed() >= PATIENCE {
                let message = format!("{} does not stop.", key.plan_id);
                let hint = format!("As root: systemctl kill --signal=KILL {}", slice(&row.run));
                let error =
                    ErrorEnvelope::new("PLAN_NOT_STOPPED", Category::Backend, &message, &hint);
                return Err(error.exit(1).retryable());
            }
        }
    }

    /// Move a plan on and wake up who waits for it.
    fn to(&self, key: &Key, state: PlanState) -> Result<(), StoreError> {
        let result = lock(&self.store).set_plan(key, state);
        self.changed.notify_all();
        result
    }

    fn skip_rest(&self, key: &Key) {
        let mut store = lock(&self.store);
        let Ok(row) = store.get(key) else { return };
        for step in row
            .steps
            .iter()
            .filter(|step| step.state == StepState::Pending)
        {
            let _ = store.set_step(key, &step.step_id, StepState::Skipped, None);
        }
    }

    /// Tell what is no change of a state. A plan does not fail because of it.
    fn tell(&self, work: &Work, step: &Step, kind: Kind, summary: &str) {
        let told = lock(&self.store).tell(&work.key, kind, Some(&step.step_id), summary);
        if let Err(error) = told {
            eprintln!("planbusd: {}: {error}", work.key.plan_id);
        }
    }

    fn note(
        &self,
        work: &Work,
        step: Option<&StepId>,
        kind: &str,
        detail: Json,
    ) -> Result<(), String> {
        self.note_of(&work.key, Some(&work.run), step, kind, detail)
    }

    /// Every event says whose plan it is, and all of one run have the same trace: a name of a
    /// plan can be used again, and by several users.
    fn note_of(
        &self,
        key: &Key,
        run: Option<&Ulid>,
        step: Option<&StepId>,
        kind: &str,
        mut detail: Json,
    ) -> Result<(), String> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        let has_owner = detail.get("owner").is_some();
        if let (false, Json::Object(fields)) = (has_owner, &mut detail) {
            fields.insert(0, ("owner".to_string(), key.owner.as_str().into()));
        }
        let mut event = AuditEvent::on_host(kind, detail);
        event.trace_id = run.map(|run| format!("tr-{run}"));
        event.plan_id = Some(key.plan_id.clone());
        event.step_id = step.cloned();
        let written = audit.record(&key.owner, &event);
        written.map_err(|error| format!("the audit log cannot be written: {error}"))
    }

    /// Run a whole plan, on a thread of its own.
    fn execute(self: &Arc<Self>, work: &Work) {
        let end = match self.before(work) {
            Ok(None) => self.steps(work),
            Ok(Some(PlanState::AwaitingConfirm)) => {
                lock(&self.running).remove(&work.key);
                if let Err(error) = self.to(&work.key, PlanState::AwaitingConfirm) {
                    eprintln!("planbusd: {}: {error}", work.key.plan_id);
                }
                return;
            }
            Ok(Some(end)) => Ok(end),
            Err(error) => Err(error),
        };
        self.end_window(work);
        self.unused(work);
        self.skip_rest(&work.key);
        let end = end.unwrap_or_else(|error| {
            eprintln!("planbusd: {}: {error}", work.key.plan_id);
            PlanState::Failed
        });
        let detail = json_object([
            ("owner", work.key.owner.as_str().into()),
            ("state", end.name().into()),
        ]);
        if let Err(error) = self.note(work, None, "plan.done", detail) {
            eprintln!("planbusd: {error}");
        }
        self.runner.forget(&work.run);
        // Before the plan has ended, so that its owner can submit the next one at once.
        lock(&self.running).remove(&work.key);
        if let Err(error) = self.to(&work.key, end) {
            eprintln!("planbusd: {}: {error}", work.key.plan_id);
        }
        // Nobody has to wait for this.
        self.mark();
        if end == PlanState::Succeeded && !work.plan.candidates.is_empty() {
            let candidates: Vec<Candidate> = work.plan.candidates.clone();
            if let Err(error) = self.speculate(&work.key, work.user, candidates) {
                eprintln!("planbusd: {}: {}", work.key.plan_id, error.message);
            }
        }
    }

    /// Everything before the first step. Gives back the state if there will be none now.
    fn before(&self, work: &Work) -> Result<Option<PlanState>, StoreError> {
        let key = &work.key;
        if work.way == Way::Confirmed {
            return Ok(None);
        }
        self.to(key, PlanState::Validating)?;
        // Nothing can undo such a step, so somebody has to say yes when it was named.
        let holds = !outside::steps(&work.plan.steps).is_empty();
        let (Way::Try | Way::TryAndRun, Some(clones)) = (work.way, &self.clones) else {
            if work.way != Way::Run || !holds {
                return Ok(None);
            }
            self.to(key, PlanState::DryRunning)?;
            lock(&self.store).set_trial(key, &json_object([("held", true.into())]))?;
            return Ok(Some(PlanState::AwaitingConfirm));
        };
        self.to(key, PlanState::DryRunning)?;
        if let Some((step, why)) = self.not_free(work.whose(), &work.plan.steps) {
            let why = format!("{} was not tried in a copy: {why}.", step.step_id);
            let result = json_object([("why", why.into()), ("needs_permission", true.into())]);
            lock(&self.store).set_trial(key, &result)?;
            return Ok(Some(PlanState::Failed));
        }
        let cancelled = || work.control.cancelled.load(Ordering::SeqCst);
        let tried = self.attempt(work, clones.as_ref(), &cancelled);
        if cancelled() {
            return Ok(Some(PlanState::Cancelled));
        }
        let mut trial = match tried {
            Ok(trial) => trial,
            Err(error) => {
                eprintln!("planbusd: {}: {error}", key.plan_id);
                let why = format!("There is no copy of the system to try it in: {error}.");
                let result = json_object([("why", why.into())]);
                lock(&self.store).set_trial(key, &result)?;
                return Ok(Some(PlanState::Failed));
            }
        };
        let holds = holds && work.way == Way::TryAndRun;
        if let (true, Json::Object(fields)) = (holds, &mut trial.result) {
            fields.push(("held".to_string(), true.into()));
        }
        let mut store = lock(&self.store);
        store.set_trial(key, &trial.result)?;
        Ok(match (trial.failed, work.way) {
            (Some(_), _) => Some(PlanState::Failed),
            (None, Way::Try) => Some(PlanState::AwaitingConfirm),
            (None, _) if holds => Some(PlanState::AwaitingConfirm),
            (None, _) => {
                // Nobody sees this one: the store stays locked, and `steps` goes on.
                store.set_plan(key, PlanState::AwaitingConfirm)?;
                store.set_plan(key, PlanState::Running)?;
                None
            }
        })
    }

    /// Try a plan in a copy of the system, which is gone afterwards.
    fn attempt(
        &self,
        work: &Work,
        clones: &dyn CloneBackend,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<trial::Trial, SeamError> {
        let clone = clones.create(&trial::request())?.remove(0).clone_id;
        *lock(&work.control.clone) = Some(clone.clone());
        let trier = Trier {
            clones,
            clone: &clone,
            user: work.user,
            cancelled,
            program: &self.program,
            pretend: true,
        };
        let trial = trier.run(&work.plan.steps, &work.order);
        *lock(&work.control.clone) = None;
        match clones.destroy(&clone) {
            // `cancel` did it.
            Ok(_) | Err(SeamError::UnknownClone(_)) => {}
            Err(error) => eprintln!("planbusd: {clone}: {error}"),
        }
        trial
    }

    fn steps(&self, work: &Work) -> Result<PlanState, StoreError> {
        let key = &work.key;
        // A plan that was tried is running already.
        let mut running = matches!(work.way, Way::TryAndRun | Way::Confirmed);
        for index in &work.order {
            if work.control.cancelled.load(Ordering::SeqCst) {
                return Ok(PlanState::Cancelled);
            }
            if !std::mem::take(&mut running) {
                self.to(key, PlanState::Running)?;
            }
            let step = &work.plan.steps[*index];
            let (state, result) = self.step(work, *index, step)?;
            lock(&self.store).set_step(key, &step.step_id, state, Some(&result))?;
            match state {
                StepState::Done => self.to(key, PlanState::StepDone)?,
                StepState::Cancelled => return Ok(PlanState::Cancelled),
                _ if result.get("code").and_then(Json::as_str) == Some(undo::BROKE) => {
                    return Ok(PlanState::RollbackError)
                }
                _ => return Ok(PlanState::Failed),
            }
        }
        Ok(PlanState::Succeeded)
    }

    /// Whether a step may run at all, apart from what [`Engine::allowed`] says.
    fn gate(&self, work: &Work, step: &Step) -> Result<(), Failure> {
        let detail = json_object([
            ("owner", work.key.owner.as_str().into()),
            ("command", step.run.shown().into()),
            ("cwd", step.cwd.to_string_lossy().into_owned().into()),
        ]);
        let detail = marked(detail, step);
        self.note(work, Some(&step.step_id), "step.started", detail)
            .map_err(|why| Failure::new(format!("It was not run: {why}.")))
    }

    fn step(
        &self,
        work: &Work,
        index: usize,
        step: &Step,
    ) -> Result<(StepState, Json), StoreError> {
        let refused = |failure: Failure| (StepState::Failed, result(None, &[], Some(&failure)));
        // First, because nobody should wait for the package turn of one who waits for a human.
        if let Some(ended) = self.allowed(work, step)? {
            return Ok(ended);
        }
        let cancelled = || work.control.cancelled.load(Ordering::SeqCst);
        // The first step brings the changes of all that ran ahead.
        let brings = lock(&work.ahead)
            .as_ref()
            .is_some_and(|(_, ready)| ready.steps().any(changes_packages));
        let turn = match changes_packages(step) || brings {
            true => match self.packages.enter(work.key.plan_id.as_str(), &cancelled) {
                Ok(turn) => Some(turn),
                Err(Busy { who, waited }) => {
                    let why = format!(
                        "It was not run: {who} was still changing packages after {} s.",
                        waited.as_secs()
                    );
                    let failure = Failure::new(why).code("PLAN_RESOURCE_BUSY");
                    return Ok(refused(failure.hint("Submit it again later.")));
                }
            },
            false => None,
        };
        if let Err(failure) = self.gate(work, step) {
            return Ok(refused(failure));
        }
        if let Err(failure) = self.open(work, step) {
            return Ok(refused(failure));
        }
        // On the disk before it starts, so that it can never be started again.
        lock(&self.store).set_step(&work.key, &step.step_id, StepState::Running, None)?;
        let run = &work.run;
        let mut env = vec![
            ("OKHAM_PLAN_ID", work.key.plan_id.as_str().to_string()),
            ("OKHAM_STEP_ID", step.step_id.as_str().to_string()),
        ];
        if let Some(file) = &self.apt {
            env.push(("APT_CONFIG", file.display().to_string()));
        }
        let job = Job {
            unit: step_unit(run, index + 1),
            slice: slice(run),
            user: work.user,
            argv: step.run.argv(),
            cwd: step.cwd.clone(),
            limits: limits(&step.budget),
            env,
            keep: KEEP_STEP,
            properties: &[],
        };
        let prepared = match cancelled() {
            true => None,
            false => self.prepared(work),
        };
        let ran = |(one, _): &(Outcome, _)| !matches!(one.end, End::NotStarted(_));
        let was_ahead = prepared.as_ref().is_some_and(ran);
        let (outcome, packages) = prepared.unwrap_or_else(|| match (work.way, &turn) {
            (Way::Promote, _) => (not_started("the copy is gone"), Vec::new()),
            (_, Some(_)) if self.lineage.is_some() => {
                let before = packages_now();
                let outcome = self.job(work, &job);
                (outcome, before.changes(&packages_now()))
            }
            _ => (self.job(work, &job), Vec::new()),
        });
        // An undo of packages needs it, too.
        let turn = turn.filter(|_| self.takes_back(work, step));
        if !matches!(outcome.end, End::NotStarted(_)) {
            self.record(work, index, step, &packages);
        }
        let (state, mut result) = self.settle(work, index, step, &outcome, was_ahead)?;
        if state == StepState::Failed && self.takes_back(work, step) {
            result = self.take_back_failed(work, index, step, &result)?;
        } else if state != StepState::Done {
            self.end_window(work);
        } else {
            self.end_window_unless_next(work, index);
        }
        drop(turn);
        Ok((state, result))
    }

    /// Tell who wants to know what a step has made.
    fn record(&self, work: &Work, index: usize, step: &Step, packages: &[String]) {
        if let Some(lineage) = &self.lineage {
            let unit = step_unit(&work.run, index + 1);
            let edge = lineage::step(&work.key, &step.step_id, &step.run.shown(), &unit);
            let mut edges = lineage::changed(packages, &edge);
            edges.insert(0, edge);
            lineage.record(edges);
        }
    }

    /// What became of a step whose command has ended, after its checks.
    fn settle(
        &self,
        work: &Work,
        index: usize,
        step: &Step,
        outcome: &Outcome,
        was_ahead: bool,
    ) -> Result<(StepState, Json), StoreError> {
        let cancelled = || work.control.cancelled.load(Ordering::SeqCst);
        let mut failure = why(outcome, step);
        let limit = step.budget.mem_mb.is_some();
        if let (End::OutOfTime, _) | (End::OutOfMemory, true) = (&outcome.end, limit) {
            let why = failure.as_ref().map_or("", |failure| &failure.why);
            self.tell(work, step, Kind::BudgetExhausted, why);
        }
        let mut checks = Vec::new();
        if failure.is_none() && !cancelled() {
            self.checking(work, index, step, &result(Some(outcome), &[], None))?;
            checks = self.checks(work, index, step, |_| true);
            let failed = checks
                .iter()
                .filter(|check| check.get("why").is_some())
                .count();
            if failed > 0 {
                let why = format!(
                    "The command exited with 0, but {failed} of {} checks did not pass.",
                    checks.len()
                );
                failure = Some(Failure::new(why));
            }
        }
        // `systemctl start` fails without saying why. The unit itself knows.
        if matches!(outcome.end, End::Exited(code) if code != 0) && !cancelled() {
            checks = self.checks(work, index, step, |check| {
                matches!(check, Check::SystemdActive { .. })
            });
        }
        // Also without checks: every step goes through this state.
        let state = match &failure {
            _ if cancelled() => {
                failure = Some(Failure::new("It was cancelled."));
                StepState::Cancelled
            }
            Some(_) => StepState::Failed,
            None => StepState::Done,
        };
        let why = failure.as_ref().map(|failure| failure.why.as_str());
        self.ended(work, step, state, why);
        let mut result = result(Some(outcome), &checks, failure.as_ref());
        if let (true, Json::Object(fields)) = (was_ahead, &mut result) {
            fields.push(("ran_ahead".to_string(), true.into()));
        }
        Ok((state, result))
    }

    /// Write into the audit log how a step has ended.
    fn ended(&self, work: &Work, step: &Step, state: StepState, why: Option<&str>) {
        let why = why.map(redact::text);
        let mut detail = json_object([("state", state.name().into()), ("why", why.into())]);
        let kind = match state {
            StepState::Done => "step.succeeded",
            _ => "step.failed",
        };
        if state != StepState::Done && outside::reason(step).is_some() {
            if let Json::Object(fields) = &mut detail {
                fields.push(("rolled_back".to_string(), false.into()));
            }
        }
        let detail = marked(detail, step);
        if let Err(error) = self.note(work, Some(&step.step_id), kind, detail) {
            eprintln!("planbusd: {error}");
        }
    }

    /// The command of a step has ended well. After a restart that may be written down already.
    fn checking(
        &self,
        work: &Work,
        index: usize,
        step: &Step,
        so_far: &Json,
    ) -> Result<(), StoreError> {
        let mut store = lock(&self.store);
        let row = store.get(&work.key)?;
        if row.steps[index].state != StepState::Checking {
            let so_far = Some(so_far);
            store.set_step(&work.key, &step.step_id, StepState::Checking, so_far)?;
        }
        drop(store);
        match row.state {
            PlanState::Checking => Ok(()),
            _ => self.to(&work.key, PlanState::Checking),
        }
    }

    /// Run a command so that [`Engine::cancel`] can find it.
    fn job(&self, work: &Work, job: &Job) -> Outcome {
        *lock(&work.control.unit) = Some(job.unit.clone());
        let outcome = if work.control.cancelled.load(Ordering::SeqCst) {
            not_started("it was cancelled")
        } else {
            self.runner.run(job)
        };
        *lock(&work.control.unit) = None;
        outcome
    }

    /// Run every check that is `wanted`, also after one has failed: the agent wants to know
    /// all of them.
    fn checks(
        &self,
        work: &Work,
        index: usize,
        step: &Step,
        wanted: impl Fn(&Check) -> bool,
    ) -> Vec<Json> {
        let mut all = Vec::new();
        let checks = step.checks.iter().enumerate();
        for (n, one) in checks.filter(|(_, check)| wanted(check)) {
            if work.control.cancelled.load(Ordering::SeqCst) {
                break;
            }
            let job = Job {
                unit: check_unit(&work.run, index + 1, n + 1),
                slice: slice(&work.run),
                user: work.user,
                argv: check::argv(one, &self.program),
                cwd: step.cwd.clone(),
                limits: Limits {
                    time_s: Some(step.check_timeout_s),
                    mem_mb: None,
                    cpu_quota_pct: None,
                    pids: None,
                },
                env: Vec::new(),
                keep: KEEP_CHECK,
                properties: &[],
            };
            let outcome = self.job(work, &job);
            let mut fields = vec![("check".to_string(), one.text().into())];
            let verdict = check::verdict(one, &outcome, step.check_timeout_s);
            match &verdict {
                _ if work.control.cancelled.load(Ordering::SeqCst) => {}
                Ok(_) => self.tell(work, step, Kind::StepCheckPassed, &one.text()),
                Err(why) => {
                    let what = format!("{}: {why}", one.text());
                    self.tell(work, step, Kind::StepCheckFailed, &what);
                }
            }
            if let Err(why) = verdict {
                fields.push(("why".to_string(), why.into()));
                let words = outcome.output.text.trim_end();
                if !words.is_empty() {
                    fields.push((
                        "output".to_string(),
                        crate::report::shorten(words, CHECK_WORDS).0.into(),
                    ));
                }
            }
            all.push(Json::Object(fields));
        }
        all
    }
}

fn not_started(why: &str) -> Outcome {
    Outcome {
        end: End::NotStarted(why.to_string()),
        output: Default::default(),
        ms: 0,
    }
}

fn packages_now() -> lineage::Installed {
    let status = std::fs::read(lineage::STATUS).unwrap_or_default();
    lineage::installed(&String::from_utf8_lossy(&status))
}

/// What the audit log says about a step, and whether nothing can undo it.
fn marked(detail: Json, step: &Step) -> Json {
    match (detail, outside::reason(step)) {
        (Json::Object(mut fields), Some(why)) => {
            fields.push(("non_reversible".to_string(), true.into()));
            fields.push(("warning".to_string(), outside::warning(&why).into()));
            Json::Object(fields)
        }
        (detail, _) => detail,
    }
}

/// Why a command counts as failed, if it does.
fn why(outcome: &Outcome, step: &Step) -> Option<Failure> {
    let budget = &step.budget;
    Some(match &outcome.end {
        End::Exited(0) => return None,
        End::Exited(code) => {
            let failure = Failure::new(format!("Exit code {code}."));
            match code {
                127 => failure
                    .hint("A program was not found. Install its package or correct its name."),
                126 => failure.hint("This user may not run it."),
                _ => failure,
            }
        }
        End::Signaled(signal) => Failure::new(format!("Signal {signal} ended it.")),
        End::OutOfTime => Failure::new(format!(
            "It was stopped because it still ran after {} s.",
            budget.time_s
        ))
        .hint(
            "If it needs longer, give the step a \"budget\" with more \"time_s\". What it had \
             started was stopped, too.",
        ),
        End::OutOfMemory => match budget.mem_mb {
            Some(most) => {
                let why = format!("It was stopped at the {most} MiB that the plan allows.");
                Failure::new(why).hint("Leave \"mem_mb\" out, or give it more.")
            }
            None => Failure::new("It was stopped because the machine ran out of memory."),
        },
        End::NotStarted(why) => Failure::new(format!("It did not start: {why}.")),
    })
}

/// What is stored about a step that has ended.
fn result(outcome: Option<&Outcome>, checks: &[Json], failure: Option<&Failure>) -> Json {
    let mut fields: Vec<(String, Json)> = Vec::new();
    let mut add = |key: &str, value: Json| fields.push((key.to_string(), value));
    if let Some(outcome) = outcome {
        if let End::Exited(code) = outcome.end {
            add("exit_code", code.into());
        }
        add("ms", outcome.ms.into());
        add("output", outcome.output.text.as_str().into());
        if outcome.output.omitted > 0 {
            add("omitted_lines", outcome.output.omitted.into());
        }
        if let Some(handle) = &outcome.output.handle {
            add("handle", handle.as_str().into());
        }
    }
    if !checks.is_empty() {
        add("checks", Json::Array(checks.to_vec()));
    }
    if let Some(failure) = failure {
        if let Some(code) = failure.code {
            add("code", code.into());
        }
        add("why", failure.why.as_str().into());
        if let Some(hint) = &failure.hint {
            add("hint", hint.as_str().into());
        }
    }
    Json::Object(fields)
}
