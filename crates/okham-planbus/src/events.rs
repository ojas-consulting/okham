//! What happens to plans, as `planbus.event.v1` (ST-PLN.11).
//!
//! The store writes an event in the same transaction as the change that it is about, so
//! neither is ever there without the other. The newest ones are in memory, too, and a
//! subscriber that keeps up never touches the database. One that is slow or was away reads
//! there what it missed, and nobody waits for it.
//!
//! Every owner has numbers of its own, without holes. So a subscriber can tell that events
//! are gone, and cannot tell that others have plans.

use crate::store::Key;
use okham_core::ids::{EventId, PlanId, StepId};
use okham_core::ipc::{json_object, Json};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The schema tag of an event.
pub const EVENT_SCHEMA: &str = "planbus.event.v1";

/// The type of the line that says that events are missing.
pub const GAP: &str = "EVENTS_GAP";

/// Characters of a summary.
const SUMMARY: usize = 300;

macro_rules! kinds {
    ($($kind:ident = $name:literal,)*) => {
        /// The types of events, from `DESIGN.md` §3.3.3.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[allow(missing_docs)] // the names are the documentation
        pub enum Kind { $($kind,)* }

        impl Kind {
            /// All of them.
            pub const ALL: &'static [Kind] = &[$(Kind::$kind),*];

            /// The name in `type`.
            pub const fn name(self) -> &'static str {
                match self { $(Kind::$kind => $name,)* }
            }
        }
    };
}

kinds! {
    PlanAccepted = "plan.accepted",
    PlanDryRunReady = "plan.dry_run.ready",
    PlanDone = "plan.done",
    PlanAborted = "plan.aborted",
    StepStarted = "step.started",
    StepSucceeded = "step.succeeded",
    StepCheckPassed = "step.check.passed",
    StepCheckFailed = "step.check.failed",
    StepRolledBack = "step.rolled_back",
    StepFailed = "step.failed",
    BudgetWarning = "budget.warning",
    BudgetExhausted = "budget.exhausted",
    SpeculativeReady = "speculative.ready",
    SpeculativeHit = "speculative.hit",
    SpeculativeMiss = "speculative.miss",
    GrantRequired = "grant.required",
    GrantResolved = "grant.resolved",
    RollbackError = "rollback.error",
}

impl Kind {
    /// The type of this name.
    pub fn read(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.name() == name)
    }

    /// All names, for whoever used another one.
    pub fn names() -> String {
        let names: Vec<_> = Self::ALL.iter().map(|kind| kind.name()).collect();
        names.join(", ")
    }
}

/// Something that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Its name.
    pub id: EventId,
    /// Its place among the events of its owner.
    pub seq: u64,
    /// When.
    pub ts: String,
    /// What.
    pub kind: Kind,
    /// To which plan.
    pub plan_id: PlanId,
    /// To which step, if it was one.
    pub step_id: Option<StepId>,
    /// In words.
    pub summary: String,
    /// Where all the output is, if there was too much.
    pub error_ref: Option<String>,
    /// `false` if nothing can undo what a step did. `None` if there is nothing to say.
    pub rolled_back: Option<bool>,
}

impl Event {
    /// As a subscriber gets it.
    pub fn to_json(&self) -> Json {
        let Json::Object(mut fields) = json_object([
            ("schema", EVENT_SCHEMA.into()),
            ("event_id", self.id.to_string().into()),
            ("seq", self.seq.into()),
            ("ts", self.ts.as_str().into()),
            ("type", self.kind.name().into()),
            ("plan_id", self.plan_id.as_str().into()),
        ]) else {
            return Json::Null;
        };
        let mut add = |key: &str, value: &str| fields.push((key.to_string(), value.into()));
        if let Some(step) = &self.step_id {
            add("step_id", step.as_str());
        }
        add("summary", &self.summary);
        if let Some(handle) = &self.error_ref {
            add("error_ref", handle);
        }
        if let Some(rolled_back) = self.rolled_back {
            fields.push(("rolled_back".to_string(), rolled_back.into()));
        }
        Json::Object(fields)
    }
}

/// The line that says that everything up to `seq` is gone. Going on from there works.
pub fn gap(seq: u64) -> Json {
    json_object([
        ("schema", EVENT_SCHEMA.into()),
        ("seq", seq.into()),
        ("type", GAP.into()),
        (
            "summary",
            "Events are missing here. `plan status PLAN` shows how a plan is now.".into(),
        ),
    ])
}

/// One line that is short enough for a summary.
pub fn brief(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(SUMMARY) {
        Some((end, _)) => format!("{}...", &line[..end]),
        None => line,
    }
}

type Rings = HashMap<String, VecDeque<Arc<Event>>>;

/// The newest events of each owner, in memory.
#[derive(Debug)]
pub struct Recent {
    rings: Mutex<Rings>,
    changed: Condvar,
    /// How many of each owner.
    most: usize,
}

impl Recent {
    /// Room for `most` events of each owner.
    pub fn new(most: usize) -> Self {
        Self {
            rings: Mutex::default(),
            changed: Condvar::new(),
            most,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Rings> {
        self.rings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Only the store does this, in the order of the numbers.
    pub(crate) fn push(&self, key: &Key, event: Event) {
        let mut rings = self.lock();
        let ring = rings.entry(key.owner.clone()).or_default();
        if ring.len() == self.most {
            ring.pop_front();
        }
        ring.push_back(Arc::new(event));
        drop(rings);
        self.changed.notify_all();
    }

    /// The events after `seq`, or `None` if they are not all here.
    pub fn after(&self, owner: &str, seq: u64) -> Option<Vec<Arc<Event>>> {
        let rings = self.lock();
        let ring = rings.get(owner)?;
        let last = ring.back()?.seq;
        if ring.front()?.seq > seq + 1 || last < seq {
            return None;
        }
        // Without holes, so the place is known.
        let new = usize::try_from(last - seq).unwrap_or(usize::MAX);
        Some(ring.iter().skip(ring.len() - new).cloned().collect())
    }

    /// Wait until there is one after `seq`, but not longer than `most`.
    pub fn wait(&self, owner: &str, seq: u64, most: Duration) {
        let last = |rings: &Rings| rings.get(owner)?.back().map(|event| event.seq);
        let nothing = |rings: &mut Rings| last(rings).map_or(true, |last| last <= seq);
        let _ = self.changed.wait_timeout_while(self.lock(), most, nothing);
    }
}
