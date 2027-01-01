//! Runs steps that will probably come next, while the agent still thinks (ST-PLN.12).
//!
//! A candidate runs in a copy of the system as soon as its plan has succeeded. If the next
//! plan of the same owner begins with the same steps, the copy becomes real and they do not
//! run again: a hit. Anything else is a miss, and the copy is gone.
//!
//! A copy is used only if that gives the same as running the steps now. So steps that are
//! about what is running are not tried, and `CloneBackend::promote` refuses a copy as soon
//! as any file of the system has changed. Then they run as always. A script that hides that
//! something in it did not work is the one case that nobody can see.
//!
//! What this may cost has two limits: a share of the time that the plan allows, and a pause
//! when hardly anything was a hit.

use super::recover::recovery;
use super::{lock, not_started, stored, Answer, Engine, Way, Work};
use crate::events::Kind;
use crate::grant::Whose;
use crate::order;
use crate::outside;
use crate::plan::{Candidate, Plan, Step};
use crate::runner::{End, Outcome, Output, User};
use crate::store::{Key, PlanState, StoreError};
use crate::trial::{self, Trier};
use okham_core::ids::CloneId;
use okham_core::ipc::{json_object, Json};
use okham_core::seams::{CloneBackend, SeamError};
use okham_databus::error::{Category, ErrorEnvelope};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long a copy waits for the plan that it was made for.
const WAITS: Duration = Duration::from_secs(600);
/// Hits and misses that count.
const TRIES: usize = 10;
/// Hits among them that are enough.
const ENOUGH: usize = 2;
/// After that long candidates get a new chance. The next miss starts another pause.
const PAUSE_S: u64 = 3600;

/// Steps that have run in a copy.
#[derive(Debug)]
pub(super) struct Ready {
    branch: String,
    clone: CloneId,
    /// In the order in which they ran.
    steps: Vec<Step>,
    outputs: Vec<String>,
    /// The packages that each of them has changed.
    packages: Vec<Vec<String>>,
    /// The steps as the agent gave them.
    source: Json,
}

/// What is written down about a copy that becomes real, for after a crash.
pub(super) fn note(clone: &CloneId, outputs: &[String], applied: bool) -> Json {
    json_object([
        ("clone_id", clone.to_string().into()),
        ("applied", applied.into()),
        ("outputs", outputs.to_vec().into()),
    ])
}

impl Ready {
    pub(super) fn steps(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter()
    }
}

/// What runs ahead of the next plan of one owner.
#[derive(Debug)]
pub(super) struct Ahead {
    parent: Key,
    /// The next plan is there, or nobody wants this any more.
    over: AtomicBool,
    /// The copy in which something runs now.
    busy: Mutex<Option<CloneId>>,
    ready: Mutex<Vec<Ready>>,
    changed: Condvar,
    /// All copies are gone, apart from one that was a hit.
    done: AtomicBool,
}

/// Why a step cannot be tried ahead.
fn live(step: &Step) -> Option<String> {
    if let Some(why) = outside::reason(step) {
        return Some(format!("{} cannot be undone: {why}", step.step_id));
    }
    if trial::reads_all_of_tmp(step) {
        return Some("others make files in /tmp meanwhile".to_string());
    }
    trial::about_running(&step.run).map(|program| format!("{program} is about what is running"))
}

impl Engine {
    /// Whether `owner` had so few hits that nothing runs ahead for now. Then this says so.
    pub(super) fn paused(&self, owner: &str) -> Result<Option<String>, StoreError> {
        let (tries, hits, age) = lock(&self.store).tries(owner, TRIES)?;
        let few = tries >= TRIES && hits < ENOUGH;
        Ok((few && age < PAUSE_S).then(|| {
            let left = (PAUSE_S - age).div_ceil(60);
            format!(
                "Nothing is run ahead for {left} min: {hits} of the last {TRIES} candidates were \
                 what came next."
            )
        }))
    }

    /// Run candidates for what comes after a plan. Says about each whether it will be tried.
    ///
    /// # Errors
    ///
    /// Fails when there is no such plan or no way to try something.
    pub fn speculate(
        self: &Arc<Self>,
        key: &Key,
        user: User,
        candidates: Vec<Candidate>,
    ) -> Answer<Vec<Json>> {
        let failed = |error| stored(&error, &key.plan_id);
        let row = lock(&self.store).get(key).map_err(failed)?;
        let Some(clones) = self.clones.clone() else {
            let message = "planbusd cannot make copies of the system here.";
            let hint = "Submit the steps when they are needed.";
            let error = ErrorEnvelope::new("PLAN_UNSUPPORTED", Category::Validation, message, hint);
            return Err(error.exit(2));
        };
        let plan = Plan::read(&row.plan)?;
        let paused = self.paused(&key.owner).map_err(failed)?;
        let ended = matches!(row.state, PlanState::Failed | PlanState::Cancelled);
        let mut answer = Vec::new();
        let mut chosen = Vec::new();
        for candidate in candidates {
            let order = order::layers(&candidate.steps)?.concat();
            let least = plan.speculative_min_confidence;
            let why = if ended {
                Some(format!("{} is {}", key.plan_id, row.state))
            } else if paused.is_some() {
                paused.clone()
            } else if candidate.confidence < least {
                Some(format!("its confidence is below {least}"))
            } else {
                candidate
                    .steps
                    .iter()
                    .find_map(live)
                    .or_else(|| self.needs_permission(key, &candidate.steps))
            };
            let mut fields = vec![
                ("branch_id".to_string(), candidate.branch_id.as_str().into()),
                (
                    "state".to_string(),
                    if why.is_some() { "skipped" } else { "started" }.into(),
                ),
            ];
            match why {
                Some(why) => fields.push(("why".to_string(), why.into())),
                None => chosen.push((candidate, order)),
            }
            answer.push(Json::Object(fields));
        }
        if chosen.is_empty() {
            return Ok(answer);
        }
        // The most likely one first, if there is not enough time for all.
        chosen.sort_by(|(a, _), (b, _)| b.confidence.total_cmp(&a.confidence));
        let ahead = Arc::new(Ahead {
            parent: key.clone(),
            over: AtomicBool::new(false),
            busy: Mutex::default(),
            ready: Mutex::default(),
            changed: Condvar::new(),
            done: AtomicBool::new(false),
        });
        let old = lock(&self.ahead).insert(key.owner.clone(), Arc::clone(&ahead));
        if let Some(old) = old {
            self.end(&old);
        }
        let engine = Arc::clone(self);
        let run = move || {
            engine.run_ahead(&ahead, &plan, user, chosen, clones.as_ref());
            // As in `end`: not between a look and a sleep.
            let ready = lock(&ahead.ready);
            ahead.done.store(true, Ordering::SeqCst);
            drop(ready);
            ahead.changed.notify_all();
        };
        let thread = std::thread::Builder::new().spawn(run);
        if thread.is_err() {
            lock(&self.ahead).remove(&key.owner);
            let message = "There is no thread for this. Nothing is run ahead.";
            let hint = "Submit the steps when they are needed.";
            let busy = ErrorEnvelope::new("PLAN_BUSY", Category::Conflict, message, hint);
            return Err(busy.exit(1).retryable());
        }
        Ok(answer)
    }

    /// Why none of these may have run before somebody has allowed it.
    fn needs_permission<'a>(
        &self,
        key: &Key,
        steps: impl IntoIterator<Item = &'a Step>,
    ) -> Option<String> {
        let whose = Whose {
            owner: &key.owner,
            plan: &key.plan_id,
            run: None,
        };
        let (step, why) = self.not_free(whose, steps)?;
        Some(format!("{} needs a permission: {why}", step.step_id))
    }

    /// The whole life of the candidates of one plan, on a thread of its own.
    fn run_ahead(
        &self,
        ahead: &Ahead,
        plan: &Plan,
        user: User,
        chosen: Vec<(Candidate, Vec<usize>)>,
        clones: &dyn CloneBackend,
    ) {
        let over = || ahead.over.load(Ordering::SeqCst);
        // What comes next, comes after this plan.
        let used = loop {
            let Ok(row) = self.get(&ahead.parent, Duration::from_secs(60)) else {
                return;
            };
            match row.state {
                PlanState::Succeeded => {
                    let ms = |result: &Json| result.get("ms").and_then(Json::as_i64);
                    let used = row.steps.iter().filter_map(|step| ms(&step.result));
                    break Duration::from_millis(used.sum::<i64>().unsigned_abs());
                }
                state if state.is_final() || state == PlanState::AwaitingConfirm => return,
                _ if over() => return,
                _ => {}
            }
        };
        let allowed: u64 = plan.steps.iter().map(|step| step.budget.time_s).sum();
        let left = Duration::from_secs(allowed).saturating_sub(used);
        let end = Instant::now() + left.mul_f64(plan.speculative_budget_fraction);
        for (candidate, order) in chosen {
            let left = end.saturating_duration_since(Instant::now()).as_secs();
            if over() || left == 0 {
                break;
            }
            // The plan has run since somebody asked, and could have brought a file from outside.
            if self
                .needs_permission(&ahead.parent, &candidate.steps)
                .is_some()
            {
                continue;
            }
            self.try_ahead(ahead, candidate, order, left, user, clones);
        }
        let ready = ahead.ready.lock().unwrap_or_else(PoisonError::into_inner);
        let waits = |ready: &mut Vec<Ready>| !over() && !ready.is_empty();
        let waited = ahead.changed.wait_timeout_while(ready, WAITS, waits);
        let mut ready = waited.unwrap_or_else(PoisonError::into_inner).0;
        ahead.over.store(true, Ordering::SeqCst);
        for one in std::mem::take(&mut *ready) {
            self.missed(&ahead.parent, &one, "something else came next");
        }
    }

    fn try_ahead(
        &self,
        ahead: &Ahead,
        candidate: Candidate,
        order: Vec<usize>,
        left: u64,
        user: User,
        clones: &dyn CloneBackend,
    ) {
        let Candidate {
            branch_id,
            mut steps,
            source,
            ..
        } = candidate;
        let clone = match clones.create(&trial::request()) {
            Ok(mut made) => made.remove(0).clone_id,
            Err(error) => {
                eprintln!("planbusd: nothing is run ahead: {error}");
                return;
            }
        };
        for step in &mut steps {
            step.budget.time_s = step.budget.time_s.min(left);
        }
        *lock(&ahead.busy) = Some(clone.clone());
        let over = || ahead.over.load(Ordering::SeqCst);
        let end = Instant::now() + Duration::from_secs(left);
        let trier = Trier {
            clones,
            clone: &clone,
            user,
            cancelled: &|| over() || Instant::now() >= end,
            program: &self.program,
            // Whoever wants something from systemd has to hear that it is not there.
            pretend: false,
        };
        let trial = trier.run(&steps, &order);
        *lock(&ahead.busy) = None;
        let mut one = Ready {
            branch: branch_id,
            clone,
            steps: order.iter().map(|index| steps[*index].clone()).collect(),
            outputs: Vec::new(),
            packages: Vec::new(),
            source,
        };
        let why = match &trial {
            Ok(trial) => {
                let tried = match trial.result.get("steps") {
                    Some(Json::Array(tried)) => tried.as_slice(),
                    _ => &[],
                };
                let text = |step: &Json, key: &str| {
                    let text = step.get(key).and_then(Json::as_str);
                    text.unwrap_or("").to_string()
                };
                one.outputs = tried.iter().map(|step| text(step, "output")).collect();
                let packages = |step: &Json| match step.get("packages") {
                    Some(Json::Array(all)) => {
                        let all = all.iter().filter_map(Json::as_str);
                        all.map(str::to_string).collect()
                    }
                    _ => Vec::new(),
                };
                one.packages = tried.iter().map(packages).collect();
                match (trial.failed, tried.last()) {
                    (Some(_), Some(step)) => {
                        let id = text(step, "step_id");
                        Some(format!("in the copy {id} failed: {}", text(step, "why")))
                    }
                    _ if tried.len() < steps.len() => Some("there was no time left".to_string()),
                    _ => None,
                }
            }
            Err(error) => Some(error.to_string()),
        };
        // Whether it can be used at all. What has changed by then is asked again.
        let why = match why {
            None if !over() => match clones.promotable(&one.clone) {
                Ok(()) => None,
                Err(SeamError::Stale(why) | SeamError::Unsupported(why)) => Some(why),
                Err(error) => Some(error.to_string()),
            },
            why => why,
        };
        // Held, so that nobody can say that it is over between the look and the push.
        let mut ready = lock(&ahead.ready);
        let why = match over() {
            true => Some("it was not ready when it was needed".to_string()),
            false => why,
        };
        if let Some(why) = why {
            drop(ready);
            self.missed(&ahead.parent, &one, &why);
            return;
        }
        let names = match one.steps.len() {
            1 => "1 step is".to_string(),
            n => format!("{n} steps are"),
        };
        let summary = format!("{}: {names} ready in {}.", one.branch, one.clone);
        ready.push(one);
        drop(ready);
        self.tell_ahead(&ahead.parent, Kind::SpeculativeReady, &summary);
    }

    fn tell_ahead(&self, parent: &Key, kind: Kind, summary: &str) {
        if let Err(error) = lock(&self.store).tell(parent, kind, None, summary) {
            eprintln!("planbusd: {}: {error}", parent.plan_id);
        }
    }

    /// Remove a copy that nobody needs, and say why.
    fn missed(&self, parent: &Key, one: &Ready, why: &str) -> u64 {
        let freed = self.remove_copy(&one.clone);
        let summary = format!("{} was not used: {why}.", one.branch);
        self.tell_ahead(parent, Kind::SpeculativeMiss, &summary);
        freed
    }

    pub(super) fn remove_copy(&self, clone: &CloneId) -> u64 {
        let Some(clones) = &self.clones else { return 0 };
        match clones.destroy(clone) {
            Ok(freed) => return freed,
            Err(SeamError::UnknownClone(_)) => {}
            Err(error) => eprintln!("planbusd: {clone}: {error}"),
        }
        0
    }

    /// Nobody waits for this any more. What runs in it is stopped, without waiting for that.
    fn end(self: &Arc<Self>, ahead: &Arc<Ahead>) {
        ahead.over.store(true, Ordering::SeqCst);
        // Whoever waits holds this between its look and its sleep.
        drop(lock(&ahead.ready));
        ahead.changed.notify_all();
        if let Some(clone) = lock(&ahead.busy).clone() {
            let engine = Arc::clone(self);
            // Without a thread it ends at its limit.
            let _ = std::thread::Builder::new().spawn(move || engine.remove_copy(&clone));
        }
    }

    /// The next plan of an owner is here. Gives back the copy that has its first steps.
    pub(super) fn arrived(
        self: &Arc<Self>,
        key: &Key,
        plan: &Plan,
        order: &[usize],
        way: Way,
        promote: Option<&CloneId>,
    ) -> Option<(Key, Ready)> {
        if way == Way::Try {
            return None;
        }
        let ahead = lock(&self.ahead).remove(&key.owner)?;
        let same = |ready: &Ready| {
            if promote.is_some() {
                return promote == Some(&ready.clone);
            }
            let next = order.iter().map(|index| &plan.steps[*index]);
            let same = |(a, b): (&Step, &Step)| a.run == b.run && a.cwd == b.cwd;
            ready.steps.len() <= order.len() && ready.steps.iter().zip(next).all(same)
        };
        let mut ready = lock(&ahead.ready);
        // More steps are more that is done already.
        let best = ready.iter().enumerate().filter(|(_, one)| same(one));
        let best = best.max_by_key(|(_, one)| one.steps.len());
        let best = best
            .map(|(index, _)| index)
            .filter(|_| matches!(way, Way::Run | Way::Promote));
        let hit = best.map(|index| ready.remove(index));
        ahead.over.store(true, Ordering::SeqCst);
        drop(ready);
        self.end(&ahead);
        let hit = hit?;
        // The first step brings the changes of all, and only that one is asked about before.
        let came = order.iter().map(|index| &plan.steps[*index]);
        if let Some(why) = self.needs_permission(key, came.take(hit.steps.len())) {
            self.missed(&ahead.parent, &hit, &why);
            return None;
        }
        Some((ahead.parent.clone(), hit))
    }

    /// End what runs ahead of what comes after a plan. Wait for it with
    /// [`Engine::until_gone`], but not before the plan itself has ended.
    pub(super) fn forget_ahead(self: &Arc<Self>, key: &Key) -> Option<Arc<Ahead>> {
        let mut all = lock(&self.ahead);
        if all.get(&key.owner).map(|ahead| &ahead.parent) != Some(key) {
            return None;
        }
        let ahead = all.remove(&key.owner);
        drop(all);
        if let Some(ahead) = &ahead {
            self.end(ahead);
        }
        ahead
    }

    pub(super) fn until_gone(ahead: &Ahead) {
        const PATIENCE: Duration = Duration::from_secs(10);
        let there = |_: &mut Vec<Ready>| !ahead.done.load(Ordering::SeqCst);
        let ready = lock(&ahead.ready);
        let _ = ahead.changed.wait_timeout_while(ready, PATIENCE, there);
    }

    /// What came out of a step that ran ahead. The first one makes the copy real.
    /// With the packages that it has changed.
    pub(super) fn prepared(&self, work: &Work) -> Option<(Outcome, Vec<String>)> {
        if let Some(outcome) = lock(&work.prepared).pop_front() {
            return Some(outcome);
        }
        let (parent, one) = lock(&work.ahead).take()?;
        let start = Instant::now();
        let clones = self.clones.as_ref()?;
        let write = |ahead: Json| {
            let recovery = recovery(work.user, ahead);
            lock(&self.store).set_recovery(&work.key, &recovery)
        };
        if let Err(error) = write(note(&one.clone, &one.outputs, false)) {
            self.missed(&parent, &one, &error.to_string());
            return None;
        }
        match clones.promote(&one.clone, Path::new("/")) {
            Ok(_) => {
                // The copy goes last. After a crash it is what says that it became real.
                match write(note(&one.clone, &one.outputs, true)) {
                    Ok(()) => drop(self.remove_copy(&one.clone)),
                    Err(error) => eprintln!("planbusd: {}: {error}", work.key.plan_id),
                }
                let summary = format!("{} is what came next.", one.branch);
                self.tell_ahead(&parent, Kind::SpeculativeHit, &summary);
                let outcomes = one.outputs.iter().map(|text| Outcome {
                    end: End::Exited(0),
                    output: Output {
                        text: text.clone(),
                        stdout: text.clone(),
                        ..Output::default()
                    },
                    ms: 0,
                });
                let mut outcomes = outcomes.zip(one.packages.iter().cloned());
                let mut first = outcomes.next()?;
                first.0.ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                lock(&work.prepared).extend(outcomes);
                Some(first)
            }
            Err(error @ SeamError::Unavailable(_)) => {
                let why = format!("it was run ahead, and then {error}");
                self.missed(&parent, &one, &why);
                Some((not_started(&why), Vec::new()))
            }
            Err(error) => {
                let why = match error {
                    SeamError::Stale(why) | SeamError::Unsupported(why) => why,
                    error => error.to_string(),
                };
                if let Err(error) = write(Json::Null) {
                    eprintln!("planbusd: {}: {error}", work.key.plan_id);
                }
                self.missed(&parent, &one, &why);
                // Nobody asked to run it again.
                let only = work.way == Way::Promote;
                only.then(|| {
                    let why = format!("the copy is out of date: {why}");
                    (not_started(&why), Vec::new())
                })
            }
        }
    }

    fn no_clone(key: &Key, clone: &CloneId) -> ErrorEnvelope {
        let message = format!("{} has no copy {clone} that is ready.", key.plan_id);
        let hint = "A copy is gone when the next plan comes, after 10 minutes, or once it was \
                    used.";
        let code = "PLAN_CLONE_NOT_FOUND";
        ErrorEnvelope::new(code, Category::NotFound, &message, hint).exit(1)
    }

    /// The copies that are ready for what comes after a plan.
    ///
    /// # Errors
    ///
    /// Fails when there is no such plan.
    pub fn ready(&self, key: &Key) -> Answer<Vec<Json>> {
        self.get(key, Duration::ZERO)?;
        let Some(ahead) = self.ahead_of(key) else {
            return Ok(Vec::new());
        };
        let ready = lock(&ahead.ready);
        let one = |ready: &Ready| {
            let steps: Vec<String> = ready.steps().map(|step| step.run.shown()).collect();
            json_object([
                ("clone_id", ready.clone.to_string().into()),
                ("branch_id", ready.branch.as_str().into()),
                ("steps", steps.into()),
            ])
        };
        Ok(ready.iter().map(one).collect())
    }

    fn ahead_of(&self, key: &Key) -> Option<Arc<Ahead>> {
        let ahead = lock(&self.ahead).get(&key.owner).cloned();
        ahead.filter(|ahead| ahead.parent == *key)
    }

    /// Make a copy real as a plan of its own, which has the same steps and runs none.
    ///
    /// # Errors
    ///
    /// Fails when there is no such copy.
    pub fn promote(self: &Arc<Self>, key: &Key, user: User, clone: &CloneId) -> Answer<Key> {
        self.get(key, Duration::ZERO)?;
        let source = self.ahead_of(key).and_then(|ahead| {
            let ready = lock(&ahead.ready);
            let one = ready.iter().find(|one| one.clone == *clone);
            one.map(|one| one.source.clone())
        });
        let source = source.ok_or_else(|| Self::no_clone(key, clone))?;
        let plan = json_object([("steps", source)]);
        self.submit_as(&key.owner, user, &plan, Some(clone))
    }

    /// Remove a copy that nobody needs. Gives back how many bytes that freed.
    ///
    /// # Errors
    ///
    /// Fails when there is no such copy.
    pub fn discard(&self, key: &Key, clone: &CloneId) -> Answer<u64> {
        self.get(key, Duration::ZERO)?;
        let one = self.ahead_of(key).and_then(|ahead| {
            let mut ready = lock(&ahead.ready);
            let at = ready.iter().position(|one| one.clone == *clone)?;
            Some(ready.remove(at))
        });
        let one = one.ok_or_else(|| Self::no_clone(key, clone))?;
        Ok(self.missed(key, &one, "it was thrown away"))
    }

    /// The plan has ended before its first step.
    pub(super) fn unused(&self, work: &Work) {
        if let Some((parent, one)) = lock(&work.ahead).take() {
            self.missed(&parent, &one, "the next plan did not run");
        }
    }
}
