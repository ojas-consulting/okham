//! Keeps the state before each step and takes back what steps have changed (ST-RLB.15,
//! `DESIGN.md` ADR-65).
//!
//! What a step changed is what is different between the state before it and the one after it.
//! The state before the next step is the one after this one, if nothing can come between
//! them. If steps of two plans ran at the same time, nobody can tell who changed what, so
//! neither is undone. The same is true if `planbusd` was stopped before a step was over.
//!
//! Whatever was not undone is said. A step counts as undone only if all of it was.

use super::{lock, marked, stored, Answer, Engine, Failure, Work};
use crate::events::Kind;
use crate::order;
use crate::outside;
use crate::packages::changes_packages;
use crate::plan::{Impact, Plan, Step};
use crate::rollback::{NoUndo, Undone};
use crate::runner::User;
use crate::store::{Key, PlanRow, PlanState, States, StepRow, StepState, StoreError};
use okham_core::ids::{SnapshotId, StepId};
use okham_core::ipc::{json_object, Json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Things that are still different that a warning names.
const NAMED: usize = 5;
/// Why a step has no state from before it.
const NOT_WANTED: &str = "\"rollback_on_fail\" is false, so nothing was kept";
/// The code of an undo that went wrong.
pub(super) const BROKE: &str = "ROLLBACK_ERROR";

#[derive(Debug)]
struct Open {
    id: u64,
    key: Key,
    /// Plans that changed something meanwhile.
    others: Vec<Key>,
}

/// What changes the system now, of all plans.
#[derive(Debug, Default)]
pub(super) struct Changing(Arc<Mutex<(u64, Vec<Open>)>>);

impl Changing {
    fn enter(&self, key: &Key) -> Place {
        let mut all = lock(&self.0);
        all.0 += 1;
        let id = all.0;
        let mut others = Vec::new();
        for open in all.1.iter_mut().filter(|open| open.key != *key) {
            others.push(open.key.clone());
            open.others.push(key.clone());
        }
        all.1.push(Open {
            id,
            key: key.clone(),
            others,
        });
        Place {
            all: Arc::clone(&self.0),
            id,
        }
    }
}

/// One of them. It is over when this is dropped.
#[derive(Debug)]
struct Place {
    all: Arc<Mutex<(u64, Vec<Open>)>>,
    id: u64,
}

impl Place {
    /// Why this cannot be told from what others did, if there were any.
    fn others(&self) -> Option<String> {
        let all = lock(&self.all);
        let open = all.1.iter().find(|open| open.id == self.id)?;
        let other = open.others.first()?;
        // Nobody hears about the plans of others.
        let who = match other.owner == open.key.owner {
            true => other.plan_id.to_string(),
            false => "a plan of another user".to_string(),
        };
        Some(format!("{who} changed something at the same time"))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.all).1.retain(|open| open.id != self.id);
    }
}

/// The time in which a step changes something, or some that ran ahead together.
#[derive(Debug)]
pub(super) struct Window {
    steps: Vec<StepId>,
    before: Option<SnapshotId>,
    place: Place,
}

fn changes(step: &Step) -> bool {
    step.impact_class != Some(Impact::ReadOnly)
}

fn wants(step: &Step) -> bool {
    changes(step) && step.rollback_on_fail != Some(false)
}

/// Whose files are taken back. Root gets everything back.
fn only(user: User) -> Option<u32> {
    (user.uid != 0).then_some(user.uid)
}

/// What an undo did, for the result of a step.
fn say(result: &Json, done: &Result<Undone, NoUndo>) -> Json {
    let mut fields = match result {
        Json::Object(fields) => fields.clone(),
        _ => Vec::new(),
    };
    fields.retain(|(key, _)| !["rolled_back", "warning", "undo"].contains(&key.as_str()));
    let mut add = |key: &str, value: Json| fields.push((key.to_string(), value));
    let (all, warning) = match done {
        Ok(undone) => {
            add("undo", undone.detail.clone());
            (undone.complete(), rest(undone))
        }
        Err(NoUndo::Failed(why)) => (false, format!("The undo went wrong: {why}.")),
        Err(why) => (false, format!("Nothing was undone: {why}.")),
    };
    add("rolled_back", all.into());
    if !all {
        add("warning", warning.into());
    }
    if broke(done) {
        fields.retain(|(key, _)| key != "code");
        fields.push(("code".to_string(), BROKE.into()));
    }
    Json::Object(fields)
}

fn broke(done: &Result<Undone, NoUndo>) -> bool {
    match done {
        Ok(undone) => undone.error.is_some(),
        Err(why) => matches!(why, NoUndo::Failed(_)),
    }
}

/// What to say about a step if `planbusd` was stopped while it was undone.
pub(super) fn cut_off(step: &StepRow) -> Json {
    let why = "planbusd was restarted meanwhile, so how far it came is not known";
    say(&step.result, &Err(NoUndo::Failed(why.to_string())))
}

/// What an undo did not do.
fn rest(undone: &Undone) -> String {
    let mut all = Vec::new();
    if undone.reboot_required {
        all.push("It is undone when the machine starts the next time, not before.".to_string());
    }
    if let Some(error) = &undone.error {
        all.push(format!(
            "The undo went wrong: {}.",
            error.trim_end_matches('.')
        ));
    }
    if !undone.left.is_empty() {
        let named: Vec<&str> = undone.left.iter().take(NAMED).map(String::as_str).collect();
        let more = match undone.left.len().saturating_sub(NAMED) {
            0 => String::new(),
            n => format!("; and {n} more"),
        };
        all.push(format!("Not undone: {}{more}.", named.join("; ")));
    }
    all.join(" ")
}

impl Engine {
    /// What a plan should know that asks for a way back.
    pub(super) fn no_way_back(&self, plan: &Plan) -> Option<String> {
        let asks = |step: &Step| step.rollback_on_fail == Some(true);
        if !plan.steps.iter().any(asks) {
            return None;
        }
        let Some(undo) = &self.undo else {
            let why = "Nothing is rolled back without rollbackd: what a failed step changed stays changed.";
            return Some(why.to_string());
        };
        match undo.ready() {
            Err(NoUndo::Unsupported(why)) => {
                let why = why.trim_end_matches('.');
                Some(format!("What a failed step changed stays changed: {why}."))
            }
            // The step will see.
            _ => None,
        }
    }

    /// Keep the state before a step. Call this right before it starts.
    pub(super) fn open(&self, work: &Work, step: &Step) -> Result<(), Failure> {
        let Some(undo) = &self.undo else {
            return Ok(());
        };
        let failed = |error: StoreError| Failure::new(format!("It was not run: {error}."));
        let write = |all: &[States]| lock(&self.store).set_states(&work.key, all).map_err(failed);
        let mut window = lock(&work.window);
        if !lock(&work.prepared).is_empty() {
            // It has run already, together with those before it.
            let Some(window) = window.as_mut() else {
                return Ok(());
            };
            window.steps.push(step.step_id.clone());
            return write(&[States {
                step: Some(step.step_id.clone()),
                before: window.before.as_ref().map(SnapshotId::to_string),
                ..States::default()
            }]);
        }
        // The first step brings the changes of all that ran ahead.
        let ahead = lock(&work.ahead);
        let ahead = ahead.iter().flat_map(|(_, ready)| ready.steps());
        let all: Vec<&Step> = ahead.chain([step]).collect();
        if !all.iter().any(|step| changes(step)) {
            return Ok(());
        }
        let place = self.changing.enter(&work.key);
        let kept = all.iter().any(|step| wants(step)).then(|| {
            let (owner, plan) = (&work.key.owner, &work.key.plan_id);
            undo.keep(owner, plan, &step.step_id, false)
        });
        let mut states = match window.take() {
            Some(old) => self.over(&old, kept.clone()),
            None => Vec::new(),
        };
        let mut new = States {
            step: Some(step.step_id.clone()),
            ..States::default()
        };
        let mut refused = None;
        let before = match kept {
            Some(Ok(id)) => {
                new.before = Some(id.to_string());
                Some(id)
            }
            Some(Err(why)) => {
                new.no_undo = Some(why.to_string());
                refused = self.goes_without(work, step, &why).err();
                None
            }
            None => {
                new.no_undo = Some(NOT_WANTED.to_string());
                None
            }
        };
        states.push(new);
        write(&states)?;
        if let Some(refused) = refused {
            return Err(refused);
        }
        *window = Some(Window {
            steps: vec![step.step_id.clone()],
            before,
            place,
        });
        Ok(())
    }

    /// Whether a step may run although its state before was not kept.
    fn goes_without(&self, work: &Work, step: &Step, why: &NoUndo) -> Result<(), Failure> {
        let refused = format!("It was not run, because it could not be undone: {why}.");
        let anyway = "With \"rollback_on_fail\": false it runs without a way back.";
        match why {
            // The plan was told when it came, if it wanted to know.
            NoUndo::Unsupported(_) => Ok(()),
            NoUndo::Full(_) => {
                let hint = format!("Free some room on the disk. {anyway}");
                Err(Failure::new(refused).code("RLB_POOL_FULL").hint(hint))
            }
            _ if step.rollback_on_fail == Some(true) => {
                Err(Failure::new(refused).code("RLB_FAILED").hint(anyway))
            }
            _ => {
                let warning = format!("There is no way back for some steps: {why}.");
                if let Err(error) = lock(&self.store).warn(&work.key, &warning) {
                    eprintln!("planbusd: {}: {error}", work.key.plan_id);
                }
                Ok(())
            }
        }
    }

    /// What to write down when a window is over. `after` is the state from then, if one was
    /// kept.
    fn over(&self, window: &Window, after: Option<Result<SnapshotId, NoUndo>>) -> Vec<States> {
        if window.before.is_none() {
            return Vec::new();
        }
        let (after, failed) = match after {
            Some(Ok(id)) => (Some(id.to_string()), None),
            Some(Err(why)) => (None, Some(why.to_string())),
            None => (None, Some("its state after it was not kept".to_string())),
        };
        let no_undo = window.place.others().or(failed);
        let one = |step: &StepId| States {
            step: Some(step.clone()),
            after: after.clone(),
            no_undo: no_undo.clone(),
            ..States::default()
        };
        window.steps.iter().map(one).collect()
    }

    /// Nothing more belongs to what the last step changed.
    pub(super) fn end_window(&self, work: &Work) {
        let Some(window) = lock(&work.window).take() else {
            return;
        };
        let (Some(undo), Some(last)) = (&self.undo, window.steps.last()) else {
            return;
        };
        let after = window.before.as_ref().map(|_| {
            let (owner, plan) = (&work.key.owner, &work.key.plan_id);
            undo.keep(owner, plan, last, true)
        });
        let states = self.over(&window, after);
        if let Err(error) = lock(&self.store).set_states(&work.key, &states) {
            eprintln!("planbusd: {}: {error}", work.key.plan_id);
        }
    }

    /// The same, unless the state before the next step will do.
    pub(super) fn end_window_unless_next(&self, work: &Work, index: usize) {
        if !lock(&work.prepared).is_empty() {
            return;
        }
        let mut order = work.order.iter().skip_while(|one| **one != index);
        let next = order.nth(1).map(|next| &work.plan.steps[*next]);
        // These may wait before they start.
        let waits = |step: &Step| changes_packages(step) || !step.taint_inputs.is_empty();
        if !next.is_some_and(|next| wants(next) && !waits(next)) {
            self.end_window(work);
        }
    }

    /// Whether to take back a step that has failed.
    pub(super) fn takes_back(&self, work: &Work, step: &Step) -> bool {
        self.undo.is_some()
            && step.rollback_on_fail == Some(true)
            && outside::reason(step).is_none()
            && lock(&work.window).is_some()
    }

    /// Take back a step that has failed with `result`. Gives back what to say about it.
    pub(super) fn take_back_failed(
        &self,
        work: &Work,
        index: usize,
        step: &Step,
        result: &Json,
    ) -> Result<Json, StoreError> {
        let key = &work.key;
        self.end_window(work);
        let row = lock(&self.store).get(key)?;
        let (this, all) = (&row.steps[index], &row.steps);
        if this.snapshot.is_none() {
            // It was told why.
            let why = this.no_undo.clone().unwrap_or_default();
            return Ok(say(result, &Err(NoUndo::Refused(why))));
        }
        let first = work.order.iter().map(|index| &all[*index]);
        let first = first.into_iter().find(|row| row.snapshot == this.snapshot);
        if let Some(first) = first.filter(|first| first.step_id != this.step_id) {
            let why = format!(
                "it ran ahead together with {}. `plan cancel {} --rollback` takes back the \
                 whole plan",
                first.step_id, key.plan_id
            );
            return Ok(say(result, &Err(NoUndo::Refused(why))));
        }
        lock(&self.store).set_step(key, &step.step_id, StepState::RollingBack, Some(result))?;
        self.to(key, PlanState::RollingBack)?;
        let done = self.take_back_one(key, this, this, work.user);
        let result = say(result, &done);
        if broke(&done) {
            let warning = result.get("warning").and_then(Json::as_str);
            self.tell(work, step, Kind::RollbackError, warning.unwrap_or(""));
        } else if done.as_ref().is_ok_and(Undone::complete) {
            self.tell(work, step, Kind::StepRolledBack, "It was undone.");
        }
        Ok(result)
    }

    /// All from the first to the last of these. The error says why it was not done.
    fn take_back_one(
        &self,
        key: &Key,
        first: &StepRow,
        last: &StepRow,
        user: User,
    ) -> Result<Undone, NoUndo> {
        let refused = |why: &str| NoUndo::Refused(why.to_string());
        let undo = self.undo.as_ref();
        let undo = undo.ok_or_else(|| refused("there is no rollbackd"))?;
        if let Some(why) = &last.no_undo {
            return Err(refused(why));
        }
        let id = |id: &Option<String>| SnapshotId::parse(id.as_deref()?).ok();
        let before = id(&first.snapshot).ok_or_else(|| refused("nothing was kept before it"))?;
        let after = id(&last.after).ok_or_else(|| {
            refused(&format!(
                "planbusd was restarted before it was over, so nobody knows what it changed. \
                 The state before it is {before}"
            ))
        })?;
        // One after the other. What other plans change meanwhile is not only theirs.
        let _turn = lock(&self.undoing);
        let _place = self.changing.enter(key);
        let done = undo.undo(&before, &after, only(user));
        self.note_undo(key, &last.step_id, &done);
        done
    }

    fn note_undo(&self, key: &Key, step: &StepId, done: &Result<Undone, NoUndo>) {
        let detail = json_object([
            ("complete", done.as_ref().is_ok_and(Undone::complete).into()),
            (
                "why",
                match done {
                    Ok(undone) => rest(undone).into(),
                    Err(why) => why.to_string().into(),
                },
            ),
        ]);
        let row = lock(&self.store).get(key).ok();
        let run = row.as_ref().map(|row| row.run);
        let plan = row.and_then(|row| Plan::read(&row.plan).ok());
        let submitted = plan.and_then(|plan| {
            let mut steps = plan.steps.into_iter();
            steps.find(|submitted| submitted.step_id == *step)
        });
        let detail = match &submitted {
            Some(step) => marked(detail, step),
            None => detail,
        };
        if let Err(error) = self.note_of(key, run.as_ref(), Some(step), "step.rolled_back", detail)
        {
            eprintln!("planbusd: {error}");
        }
    }

    /// Take back everything that a plan has changed, the last step first. It stops where
    /// something was not taken back, because what is before that may be needed for it.
    /// Gives back the plan and what is still changed. Doing it again does no harm.
    ///
    /// # Errors
    ///
    /// Fails when there is no such plan, or when it has not ended.
    pub fn take_back(&self, key: &Key, user: User) -> Answer<(PlanRow, Vec<String>)> {
        let failed = |error: StoreError| stored(&error, &key.plan_id);
        let row = self.get(key, Duration::ZERO)?;
        let plan = Plan::read(&row.plan)?;
        let order = order::layers(&plan.steps)?.concat();
        let mut said = Vec::new();
        let ran = order.iter().rev().copied().filter(|index| {
            let row = &row.steps[*index];
            // Whatever has run says how long it took, except after a restart.
            row.snapshot.is_some()
                || (row.result.get("ms").is_some() && changes(&plan.steps[*index]))
        });
        // Each with all steps that ran ahead together.
        let mut windows: Vec<Vec<usize>> = Vec::new();
        for index in ran {
            let before = &row.steps[index].snapshot;
            let same = |window: &&mut Vec<usize>| {
                before.is_some() && row.steps[window[0]].snapshot == *before
            };
            match windows.last_mut().filter(same) {
                Some(window) => window.push(index),
                None => windows.push(vec![index]),
            }
        }
        let step = |window: &Vec<usize>| &row.steps[window[0]];
        let named = |windows: &[Vec<usize>]| {
            let all = windows.iter().rev().flat_map(|window| window.iter().rev());
            let all = all.map(|index| row.steps[*index].step_id.as_str());
            all.collect::<Vec<_>>().join(", ")
        };
        // One after the other up to here.
        let mut single = 0;
        let mut at = 0;
        while let Some(window) = windows.get(at) {
            let last = step(window);
            let id = &last.step_id;
            if last.result.get("undo").is_some() {
                if let Some(warning) = last.result.get("warning").and_then(Json::as_str) {
                    said.push(format!("{id}: {warning}"));
                }
                at += 1;
                continue;
            }
            // Whoever wrote the plan has said so.
            if last.no_undo.as_deref() == Some(NOT_WANTED) {
                said.push(format!("{id} was not undone: {NOT_WANTED}."));
                at += 1;
                continue;
            }
            // Many in one go take as long as one.
            let mut end = at + 1;
            while at >= single
                && end < windows.len()
                && follows(step(&windows[end - 1]), step(&windows[end]))
            {
                end += 1;
            }
            let these = &windows[at..end];
            let done = self.take_back_one(key, step(&windows[end - 1]), last, user);
            if let Err(why) = &done {
                if end - at > 1 && !broke(&done) {
                    // Those after the one that is in the way can go back.
                    single = end;
                    continue;
                }
                let mut why = format!("{} was not undone: {why}.", named(these));
                if end < windows.len() {
                    let rest = named(&windows[end..]);
                    why.push_str(&format!(" What came before it stays, too: {rest}."));
                }
                said.push(why);
                break;
            }
            if let Some(warning) = say(&Json::Null, &done).get("warning") {
                let warning = warning.as_str().unwrap_or("");
                said.push(format!("{}: {warning}", named(these)));
            }
            for index in these.iter().flatten() {
                let (step, one) = (&plan.steps[*index], &row.steps[*index]);
                let result = say(&one.result, &done);
                let mut store = lock(&self.store);
                store
                    .set_undone(key, &step.step_id, &result)
                    .map_err(failed)?;
                drop(store);
                if let Some(why) = outside::reason(step) {
                    said.push(format!(
                        "{} is not undone: {why}. Only its files were taken back.",
                        step.step_id
                    ));
                }
            }
            at = end;
        }
        let row = self.get(key, Duration::ZERO)?;
        if !row
            .steps
            .iter()
            .any(|step| step.result.get("undo").is_some())
        {
            let why = match said.is_empty() {
                true => " No step had changed anything.".to_string(),
                false => format!(" {}", said.join(" ")),
            };
            said = vec![format!("Nothing was rolled back.{why}")];
        }
        Ok((row, said))
    }

    /// Say what became of steps whose plans have ended, so that their states expire. If
    /// nobody hears it, the end of the next plan says it again.
    pub(super) fn mark(&self) {
        let Some(undo) = &self.undo else { return };
        let all = match lock(&self.store).unmarked() {
            Ok(all) => all,
            Err(error) => return eprintln!("planbusd: {error}"),
        };
        for passed in [true, false] {
            let ids = all.iter().filter(|(_, good)| *good == passed);
            let ids: Vec<String> = ids.map(|(id, _)| id.clone()).collect();
            let known = ids.iter().filter_map(|id| SnapshotId::parse(id).ok());
            let known: Vec<SnapshotId> = known.collect();
            if known.is_empty() {
                continue;
            }
            let told = undo.mark(&known, passed).map_err(|error| error.to_string());
            let told = told.and_then(|()| {
                let written = lock(&self.store).set_marked(&ids);
                written.map_err(|error| error.to_string())
            });
            if let Err(error) = told {
                eprintln!("planbusd: states that could expire do not yet: {error}");
            }
        }
    }
}

/// Whether nothing was between two steps, so that both can go back at once.
fn follows(later: &StepRow, earlier: &StepRow) -> bool {
    let whole = |step: &StepRow| step.no_undo.is_none() && step.result.get("undo").is_none();
    earlier.after.is_some() && earlier.after == later.snapshot && whole(earlier) && whole(later)
}
