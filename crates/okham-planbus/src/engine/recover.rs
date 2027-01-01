//! Finds out what is true about plans that ran when `planbusd` was stopped (ST-PLN.13).
//!
//! No step starts here. A step whose command is known to have ended well gets its checks
//! once more, because these only look. One that ran ahead is known to have, if its copy
//! became real. systemd may know how another one failed. Of all others nobody knows how far
//! they came, and what comes after them is for the agent to decide.

use super::{ahead, lock, result, undo, why, Engine, Failure, Running, Way, Work};
use crate::order;
use crate::plan::Plan;
use crate::runner::{check_unit, step_unit, End, Outcome, Output, User};
use crate::store::{Key, PlanRow, PlanState, StepRow, StepState, StoreError};
use okham_core::ids::CloneId;
use okham_core::ipc::{json_object, Json};
use std::sync::Arc;

/// A step whose command ended well.
struct Over {
    index: usize,
    outcome: Outcome,
    ran_ahead: bool,
}

/// What the results of a command were, from what is stored with [`StepState::Checking`].
fn outcome(stored: &Json) -> Outcome {
    let number = |key: &str| {
        let number = stored.get(key).and_then(Json::as_i64).unwrap_or(0);
        u64::try_from(number).unwrap_or(0)
    };
    let text = |key: &str| Some(stored.get(key)?.as_str()?.to_string());
    Outcome {
        end: End::Exited(0),
        output: Output {
            text: text("output").unwrap_or_default(),
            omitted: number("omitted_lines"),
            handle: text("handle"),
            ..Output::default()
        },
        ms: number("ms"),
    }
}

/// Whom the steps of a plan run as.
fn user(row: &PlanRow) -> Option<User> {
    let number = |key: &str| u32::try_from(row.recovery.get(key)?.as_i64()?).ok();
    let (uid, gid) = (number("uid")?, number("gid")?);
    Some(User { uid, gid })
}

impl Engine {
    /// Deal with plans that were running when `planbusd` was stopped. Call this before
    /// anything is submitted. Checks that are made again go on in the background.
    ///
    /// # Errors
    ///
    /// Fails when the store does not work.
    pub fn reconcile(self: &Arc<Self>) -> Result<usize, StoreError> {
        let mut found = 0;
        let keys = lock(&self.store).in_flight()?;
        for key in keys {
            let row = lock(&self.store).get(&key)?;
            // Nothing of those that wait has run.
            if row.state != PlanState::AwaitingConfirm {
                found += 1;
                self.recover(&key, &row)?;
            }
        }
        self.runner.sweep();
        self.mark();
        Ok(found)
    }

    fn recover(self: &Arc<Self>, key: &Key, row: &PlanRow) -> Result<(), StoreError> {
        let mut known = None;
        for (index, step) in row.steps.iter().enumerate() {
            if step.state == StepState::Running {
                known = self.runner.failed(&step_unit(&row.run, index + 1));
            }
            if matches!(step.state, StepState::Running | StepState::Checking) {
                self.end_units(row, index);
            }
        }
        self.runner.forget(&row.run);
        match row.state {
            PlanState::DryRunning => {
                let why = json_object([("why", "planbusd was restarted during the trial.".into())]);
                lock(&self.store).set_trial(key, &why)?;
            }
            PlanState::RollingBack => {
                let steps = row.steps.iter();
                for step in steps.filter(|step| step.state == StepState::RollingBack) {
                    let result = undo::cut_off(step);
                    lock(&self.store).set_step(
                        key,
                        &step.step_id,
                        StepState::Failed,
                        Some(&result),
                    )?;
                }
                self.skip_rest(key);
                return self.to(key, PlanState::RollbackError);
            }
            _ => {}
        }
        let plan = Plan::read(&row.plan).ok();
        let order = plan
            .as_ref()
            .and_then(|plan| Some(order::layers(&plan.steps).ok()?.concat()))
            .unwrap_or_else(|| (0..row.steps.len()).collect());
        let started = matches!(
            row.state,
            PlanState::Running
                | PlanState::Checking
                | PlanState::StepDone
                | PlanState::WaitingGrant
        );
        let (clone, applied) = self.applied(row);
        // It was still about to begin.
        let untouched = clone.is_some() && applied.as_ref().is_ok_and(Vec::is_empty);
        let mut over = Vec::new();
        let mut last = None;
        for (place, index) in order.iter().copied().enumerate().filter(|_| started) {
            let step = &row.steps[index];
            let ahead = applied.as_ref().ok().and_then(|all| all.get(place));
            let mut add = |outcome, ran_ahead| {
                over.push(Over {
                    index,
                    outcome,
                    ran_ahead,
                });
            };
            match (step.state, ahead) {
                (StepState::Done, _) => {}
                (StepState::Checking, ahead) => add(outcome(&step.result), ahead.is_some()),
                (StepState::Pending | StepState::Running, Some(text)) => {
                    let stored = json_object([("output", text.as_str().into())]);
                    add(outcome(&stored), true);
                }
                _ => {
                    let wanted = plan.as_ref().map(|plan| &plan.steps[index]);
                    let known = known.as_ref().zip(wanted);
                    let known = known.and_then(|(end, step)| {
                        let ended = Outcome {
                            end: end.clone(),
                            ..outcome(&Json::Null)
                        };
                        why(&ended, step).map(|failure| (ended, failure))
                    });
                    last = Some((index, self.not_over(step, &applied, known, untouched)));
                    break;
                }
            }
        }
        if matches!(row.state, PlanState::Submitted | PlanState::Validating) {
            let failure = Failure::new("It was not run: planbusd was restarted before.");
            let why = result(None, &[], Some(&failure));
            last = order
                .first()
                .map(|index| (*index, (StepState::Failed, why)));
        }
        let recovered = Recovered {
            over,
            last,
            clone,
            outputs: applied.unwrap_or_default(),
        };
        let (Some(plan), Some(user)) = (plan, user(row)) else {
            // From before it was stored whom the steps run as. So there are no checks.
            return self.close(key, row, recovered);
        };
        let work = Work {
            ahead: Default::default(),
            prepared: Default::default(),
            window: Default::default(),
            key: key.clone(),
            run: row.run,
            user,
            plan,
            order,
            control: Arc::<Running>::default(),
            way: Way::Confirmed,
        };
        let checks = |over: &Over| !work.plan.steps[over.index].checks.is_empty();
        if !recovered.over.iter().any(checks) {
            return self.settle_all(&work, row.state, recovered);
        }
        lock(&self.running).insert(key.clone(), Arc::clone(&work.control));
        let (engine, state) = (Arc::clone(self), row.state);
        std::thread::spawn(move || {
            if let Err(error) = engine.settle_all(&work, state, recovered) {
                eprintln!("planbusd: {}: {error}", work.key.plan_id);
            }
            lock(&engine.running).remove(&work.key);
        });
        Ok(())
    }

    fn end_units(&self, row: &PlanRow, index: usize) {
        self.runner.stop(&step_unit(&row.run, index + 1));
        let checks = row.plan.get("steps").and_then(|steps| match steps {
            Json::Array(steps) => steps.get(index)?.get("checks"),
            _ => None,
        });
        if let Some(Json::Array(checks)) = checks {
            for check in 1..=checks.len() {
                self.runner.stop(&check_unit(&row.run, index + 1, check));
            }
        }
    }

    /// The copy that was about to become real, and what the steps printed in it if it did.
    /// The error says that only a part of it is in place.
    fn applied(&self, row: &PlanRow) -> (Option<CloneId>, Result<Vec<String>, String>) {
        let note = row.recovery.get("ahead");
        let clone = note.and_then(|note| note.get("clone_id")?.as_str());
        let Some(clone) = clone.and_then(|clone| CloneId::parse_canonical(clone).ok()) else {
            return (None, Ok(Vec::new()));
        };
        let outputs = match note.and_then(|note| note.get("outputs")) {
            Some(Json::Array(all)) => all.iter().filter_map(Json::as_str),
            _ => [].iter().filter_map(Json::as_str),
        };
        let real = match note.and_then(|note| note.get("applied")) {
            Some(Json::Bool(true)) => Ok(true),
            _ => match &self.clones {
                Some(clones) => clones.promoted(&clone).map_err(|error| error.to_string()),
                None => Err("there is no way to look".to_string()),
            },
        };
        let outputs = outputs.map(str::to_string).collect();
        (
            Some(clone),
            real.map(|real| if real { outputs } else { Vec::new() }),
        )
    }

    /// What to say about the first step that is not over.
    fn not_over(
        &self,
        step: &StepRow,
        applied: &Result<Vec<String>, String>,
        known: Option<(Outcome, Failure)>,
        untouched: bool,
    ) -> (StepState, Json) {
        let failure = match (step.state, applied) {
            (StepState::WaitingGrant, _) => {
                let why =
                    "It was not run: planbusd was restarted while it waited for a permission.";
                let failure = Failure::new(why);
                return (StepState::Cancelled, result(None, &[], Some(&failure)));
            }
            (StepState::Running, Err(why)) => Failure::new(format!(
                "planbusd was restarted while what ran ahead was put in place, and that could \
                 not be finished: {why}."
            )),
            (StepState::Running, Ok(_)) if untouched => {
                Failure::new("It was not run: planbusd was restarted before anything was changed.")
            }
            (StepState::Running, _) => match known {
                Some((ended, mut failure)) => {
                    failure.why.push_str(
                        " planbusd was restarted while it ran, so what it printed is lost.",
                    );
                    return (StepState::Failed, result(Some(&ended), &[], Some(&failure)));
                }
                None => Failure::new(
                    "planbusd was restarted while this step ran. It was stopped, and how far it \
                     came is not known.",
                ),
            },
            _ => Failure::new("It was not run: planbusd was restarted before."),
        };
        (StepState::Failed, result(None, &[], Some(&failure)))
    }

    /// Without the plan or its user only what is known already can be said.
    fn close(&self, key: &Key, row: &PlanRow, mut found: Recovered) -> Result<(), StoreError> {
        if let Some(over) = found.over.first() {
            let why = "planbusd was restarted during the checks of this step. The step itself ran \
                       to its end with exit code 0.";
            let failure = Failure::new(why);
            let result = result(None, &[], Some(&failure));
            found.last = Some((over.index, (StepState::Failed, result)));
        }
        if let Some((index, (state, result))) = &found.last {
            let id = &row.steps[*index].step_id;
            lock(&self.store).set_step(key, id, *state, Some(result))?;
        }
        self.finish(key, row.state, found.last.map(|(_, (state, _))| state))
    }

    /// Bring the plan to its end.
    fn settle_all(
        &self,
        work: &Work,
        mut state: PlanState,
        found: Recovered,
    ) -> Result<(), StoreError> {
        let key = &work.key;
        if let Some(clone) = &found.clone {
            if !found.outputs.is_empty() {
                let note = ahead::note(clone, &found.outputs, true);
                lock(&self.store).set_recovery(key, &recovery(work.user, note))?;
            }
            self.remove_copy(clone);
        }
        let last = found.last;
        for over in found.over {
            let step = &work.plan.steps[over.index];
            if state == PlanState::StepDone {
                self.to(key, PlanState::Running)?;
            }
            let from = lock(&self.store).get(key)?.steps[over.index].state;
            if from == StepState::Pending {
                lock(&self.store).set_step(key, &step.step_id, StepState::Running, None)?;
            }
            if over.ran_ahead || from == StepState::Running {
                self.record(work, over.index, step, &[]);
            }
            let (ended, mut result) =
                self.settle(work, over.index, step, &over.outcome, over.ran_ahead)?;
            if let (Json::Object(fields), false) = (&mut result, step.checks.is_empty()) {
                fields.push(("checked_again".to_string(), true.into()));
            }
            lock(&self.store).set_step(key, &step.step_id, ended, Some(&result))?;
            if ended != StepState::Done {
                self.runner.forget(&work.run);
                state = lock(&self.store).state(key)?;
                lock(&self.running).remove(key);
                return self.finish(key, state, Some(ended));
            }
            self.to(key, PlanState::StepDone)?;
            state = PlanState::StepDone;
        }
        self.runner.forget(&work.run);
        if let Some((index, (ended, result))) = &last {
            let step = &work.plan.steps[*index];
            let from = lock(&self.store).get(key)?.steps[*index].state;
            if from == StepState::Running && found.clone.is_none() {
                self.record(work, *index, step, &[]);
            }
            lock(&self.store).set_step(key, &step.step_id, *ended, Some(result))?;
            // The log says already that it began.
            if from == StepState::Running {
                self.ended(work, step, *ended, result.get("why").and_then(Json::as_str));
            }
        }
        lock(&self.running).remove(key);
        self.finish(key, state, last.map(|(_, (ended, _))| ended))
    }

    /// The plan is over. `last` is what became of its last step, if that was not done.
    fn finish(
        &self,
        key: &Key,
        from: PlanState,
        last: Option<StepState>,
    ) -> Result<(), StoreError> {
        let mut from = from;
        let row = lock(&self.store).get(key)?;
        if row.steps.iter().all(|step| step.state == StepState::Done) {
            // It was stopped between two lines that belong together.
            for next in [PlanState::Checking, PlanState::StepDone] {
                if from.next().contains(&next) {
                    self.to(key, next)?;
                    from = next;
                }
            }
        }
        self.skip_rest(key);
        let to = match (last, from) {
            (Some(StepState::Cancelled), _) => PlanState::Cancelled,
            (None, PlanState::StepDone) => PlanState::Succeeded,
            (_, from) if from.next().contains(&PlanState::Failed) => PlanState::Failed,
            _ => PlanState::Cancelled,
        };
        self.to(key, to)
    }
}

/// What is stored with a plan for after a crash.
pub(super) fn recovery(user: User, ahead: Json) -> Json {
    json_object([
        ("uid", user.uid.into()),
        ("gid", user.gid.into()),
        ("ahead", ahead),
    ])
}

struct Recovered {
    over: Vec<Over>,
    /// The first step that is not over, and what to say about it.
    last: Option<(usize, (StepState, Json))>,
    /// The copy that was about to become real.
    clone: Option<CloneId>,
    /// What its steps have printed, if it did.
    outputs: Vec<String>,
}
