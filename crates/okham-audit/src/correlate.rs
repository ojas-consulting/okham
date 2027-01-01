//! What belongs together gets the same trace (ST-AUD.7).
//!
//! Not every daemon knows what an event of its own is part of. What one of them says once, about
//! a plan, a task, a grant, a snapshot or a clone, is filled in where the others leave it out.
//! What an event says itself is never changed. Nothing here is proof, it only helps to find
//! things.
//!
//! Every connection of a daemon counts its events, also those that it could not send. So a number
//! that was skipped is an event that is missing.

use crate::event::Event;
use crate::humanize::at;
use crate::redact::Redacted;
use crate::segments::SELF;
use okham_core::ids::{PlanId, StepId};
use okham_core::ipc::{json_object, Json};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// So long an event of the kernel waits for somebody to say what its task is for.
pub const WINDOW: Duration = Duration::from_secs(2);
/// So many of them wait at most. Then the oldest one goes on as it is.
pub const HELD: usize = 1_000;
/// So much is known at most. Then what was not used for the longest time is forgotten.
const KNOWN: usize = 10_000;

/// Where an event is in the row of its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Which row. A source starts a new one when it connects again.
    pub run: String,
    /// The first one is 1. If it is higher, the ones before could not be sent.
    pub number: u64,
    /// The number of the last one that got here. The row can have begun before this daemon.
    pub after: u64,
}

/// What something is part of.
#[derive(Debug, Clone, Default)]
struct Link {
    trace: Option<String>,
    plan: Option<PlanId>,
    step: Option<StepId>,
    used: u64,
}

struct Held {
    since: Instant,
    source: String,
    event: Event,
}

/// An event and who reported it.
pub type Reported = (String, Event);

/// Knows what belongs together, for a while.
#[derive(Default)]
pub struct Correlator {
    links: HashMap<String, Link>,
    held: VecDeque<Held>,
    /// The next number of a row, and when it was used.
    rows: HashMap<(String, String), (u64, u64)>,
    clock: u64,
}

impl std::fmt::Debug for Correlator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Correlator")
            .field("known", &self.links.len())
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl Correlator {
    /// Start with nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many events of the kernel wait.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// About how many things something is known.
    pub fn known(&self) -> usize {
        self.links.len()
    }

    /// Take an event of `source`. Gives back what can be written now, in this order.
    pub fn take(
        &mut self,
        source: &str,
        place: Option<Place>,
        event: Event,
        now: Instant,
    ) -> Vec<Reported> {
        self.clock += 1;
        let mut out = Vec::new();
        if let Some(missing) = place.and_then(|place| self.skipped(source, place)) {
            out.push((SELF.to_string(), gap(source, missing)));
        }
        let task = event.task_id.as_ref().map(|task| format!("task:{task}"));
        let is_known = |task: &String| self.links.contains_key(task);
        let waits = event.event_type.starts_with("kernel.") && !task.iter().any(is_known);
        if waits && task.is_some() {
            if self.held.len() >= HELD {
                let oldest = self.held.pop_front();
                out.extend(oldest.map(|held| (held.source, self.fill(held.event))));
            }
            let source = source.to_string();
            self.held.push_back(Held {
                since: now,
                source,
                event,
            });
            return out;
        }
        let task_id = event.task_id.clone();
        out.push((source.to_string(), self.fill(event)));
        // Now what waited for this one goes on.
        if task_id.is_some() && self.held.iter().any(|held| held.event.task_id == task_id) {
            let all = std::mem::take(&mut self.held);
            let (ready, held) = all
                .into_iter()
                .partition::<VecDeque<_>, _>(|held| held.event.task_id == task_id);
            self.held = held;
            for held in ready {
                out.push((held.source, self.fill(held.event)));
            }
        }
        out
    }

    /// What has waited long enough.
    pub fn expire(&mut self, now: Instant) -> Vec<Reported> {
        let mut out = Vec::new();
        while let Some(held) = self.held.front() {
            if now.saturating_duration_since(held.since) < WINDOW {
                break;
            }
            if let Some(held) = self.held.pop_front() {
                out.push((held.source, self.fill(held.event)));
            }
        }
        out
    }

    /// How many numbers were skipped before this one.
    fn skipped(&mut self, source: &str, place: Place) -> Option<u64> {
        let row = (source.to_string(), place.run);
        let entry = self
            .rows
            .entry(row)
            .or_insert((place.after.saturating_add(1), 0));
        let missing = place.number.saturating_sub(entry.0);
        entry.0 = entry.0.max(place.number.saturating_add(1));
        entry.1 = self.clock;
        forget(&mut self.rows, |(_, used)| *used);
        (missing > 0).then_some(missing)
    }

    fn fill(&mut self, mut event: Event) -> Event {
        let detail = &event.detail;
        let text = |name: &str| at(detail, name).and_then(Json::as_str);
        // Only in a grant for a step. Who asks for it cannot say another owner than itself.
        if event.plan_id.is_none() {
            let plan = text("action.what.plan_id").and_then(|plan| PlanId::parse(plan).ok());
            let step = text("action.what.step_id").and_then(|step| StepId::parse(step).ok());
            if plan.is_some() {
                event.step_id = event.step_id.or(step);
            }
            event.plan_id = plan;
        }
        let owner = text("owner").or_else(|| text("action.owner"));
        let plan = event.plan_id.as_ref().zip(owner);
        let plan = plan.map(|(plan, owner)| format!("plan:{plan}/{owner}"));
        let mut keys: Vec<String> = [
            "grant_id",
            "snapshot_id",
            "asked.snapshot_id",
            "clone_id",
            "asked.clone_id",
        ]
        .into_iter()
        .filter_map(text)
        .map(str::to_string)
        .collect();
        let task = event.task_id.as_ref().map(ToString::to_string);
        let task = task.or_else(|| text("task_id").map(str::to_string));
        keys.extend(task.map(|task| format!("task:{task}")));

        for key in plan.iter().chain(&keys) {
            let Some(link) = self.links.get_mut(key) else {
                continue;
            };
            link.used = self.clock;
            if event.plan_id.is_some() && event.plan_id != link.plan {
                continue;
            }
            event.trace_id = event.trace_id.or_else(|| link.trace.clone());
            if event.plan_id.is_none() {
                event.plan_id.clone_from(&link.plan);
            }
            if event.step_id.is_none() {
                event.step_id.clone_from(&link.step);
            }
        }
        if let (None, Some(task)) = (&event.trace_id, &event.task_id) {
            event.trace_id = Some(format!("tr-{}", task.body()));
        }

        let link = Link {
            trace: event.trace_id.clone(),
            plan: event.plan_id.clone(),
            step: event.step_id.clone(),
            used: self.clock,
        };
        if let (Some(plan), Some(_)) = (plan, &link.trace) {
            let link = Link {
                step: None,
                ..link.clone()
            };
            self.links.insert(plan, link);
        }
        if link.trace.is_some() || link.plan.is_some() {
            for key in keys {
                self.links.insert(key, link.clone());
            }
        }
        forget(&mut self.links, |link| link.used);
        event
    }
}

/// Keep the newer half if there is too much.
fn forget<K: std::hash::Hash + Eq, V>(all: &mut HashMap<K, V>, used: impl Fn(&V) -> u64) {
    if all.len() <= KNOWN {
        return;
    }
    let mut times: Vec<u64> = all.values().map(&used).collect();
    let middle = times.len() / 2;
    let (_, middle, _) = times.select_nth_unstable(middle);
    let middle = *middle;
    all.retain(|_, value| used(value) >= middle);
}

fn gap(from: &str, missing: u64) -> Event {
    let missing = Json::Integer(missing.into());
    let detail = json_object([("from", from.into()), ("missing", missing)]);
    Redacted::own("audit.gap_detected", detail).event
}
