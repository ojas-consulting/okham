//! Has a step wait for a permission (ST-PLN.13).

use super::{lock, result, Answer, Engine, Failure, Work};
use crate::events::Kind;
use crate::grant::{Decision, Verdict, Whose};
use crate::plan::Step;
use crate::store::{Key, PlanState, StepState, StoreError};
use okham_core::ids::{GrantId, StepId};
use okham_core::ipc::{json_object, Json};
use okham_databus::error::{Category, ErrorEnvelope};
use std::sync::atomic::Ordering;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

/// How long it takes to notice that a grant was denied.
const LOOK: Duration = Duration::from_secs(1);

/// A step that waits.
#[derive(Debug, Clone)]
pub(super) struct Waits {
    step: StepId,
    grant: GrantId,
    /// Somebody came back with the grant.
    go: bool,
}

impl Engine {
    /// The first of these steps that needs a permission, and why. No copy may run it: what
    /// a copy has changed becomes real in one go.
    pub(super) fn not_free<'a>(
        &self,
        whose: Whose<'_>,
        steps: impl IntoIterator<Item = &'a Step>,
    ) -> Option<(&'a Step, String)> {
        let gate = self.gate.as_ref()?;
        let mut steps = steps.into_iter();
        steps.find_map(|step| gate.free(whose, step).err().map(|why| (step, why)))
    }

    /// Whether a step may run, after waiting for a grant if it needs one. Gives back what
    /// became of it if it may not.
    pub(super) fn allowed(
        &self,
        work: &Work,
        step: &Step,
    ) -> Result<Option<(StepState, Json)>, StoreError> {
        let Some(gate) = &self.gate else {
            return Ok(None);
        };
        let key = &work.key;
        let (grant, why, within) = match gate.ask(work.whose(), step) {
            Verdict::Allowed => return Ok(None),
            Verdict::Denied(why) => {
                let failure = Failure::new(format!("It was not run: {why}.")).code("PLAN_DENIED");
                return Ok(Some((StepState::Failed, result(None, &[], Some(&failure)))));
            }
            Verdict::Needs { grant, why, within } => (grant, why, within),
        };
        let end = Instant::now() + within;
        let about = json_object([
            ("grant_id", grant.to_string().into()),
            ("why", why.as_str().into()),
        ]);
        // Before anybody is told, so that an answer that comes at once is not lost.
        *lock(&work.control.waits) = Some(Waits {
            step: step.step_id.clone(),
            grant: grant.clone(),
            go: false,
        });
        lock(&self.store).set_step(key, &step.step_id, StepState::WaitingGrant, Some(&about))?;
        self.to(key, PlanState::WaitingGrant)?;
        self.tell(work, step, Kind::GrantRequired, &format!("{grant}: {why}"));
        let mut waits = lock(&work.control.waits);
        let refused = loop {
            if work.control.cancelled.load(Ordering::SeqCst) {
                break Some("It was cancelled.".to_string());
            }
            match gate.decision(&grant) {
                Decision::Denied(why) => {
                    break Some(format!("It was not run: {grant} was denied: {why}."))
                }
                Decision::Granted if waits.as_ref().is_some_and(|waits| waits.go) => break None,
                Decision::Granted | Decision::Pending => {}
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Some(format!("It was not run: {grant} did not come in time."));
            }
            let woken = work.control.woken.wait_timeout(waits, left.min(LOOK));
            waits = woken.unwrap_or_else(PoisonError::into_inner).0;
        };
        *waits = None;
        drop(waits);
        let refused = refused.or_else(|| {
            let spent = gate.spend(work.whose(), step, &grant);
            spent.err().map(|why| format!("It was not run: {why}."))
        });
        let told = match &refused {
            None => format!("{grant} was given."),
            Some(why) => why.clone(),
        };
        self.tell(work, step, Kind::GrantResolved, &told);
        Ok(match refused {
            None => {
                self.to(key, PlanState::Running)?;
                None
            }
            Some(why) => {
                let failure = Failure::new(why);
                Some((StepState::Cancelled, result(None, &[], Some(&failure))))
            }
        })
    }

    /// Have a step go on that waits for this grant.
    ///
    /// # Errors
    ///
    /// Fails when it does not wait for this one, or when the grant was not given.
    pub fn resume(&self, key: &Key, step: &StepId, grant: &GrantId) -> Answer<()> {
        let run = self.get(key, Duration::ZERO)?.run;
        let error = |code: &str, message: &str, hint: &str| {
            ErrorEnvelope::new(code, Category::Permission, message, hint).exit(1)
        };
        let control = lock(&self.running).get(key).cloned();
        let mismatch = || {
            // Perhaps an old answer, or one for something else.
            let detail = json_object([("grant_id", grant.as_str().into())]);
            if let Err(error) = self.note_of(key, Some(&run), Some(step), "grant.mismatch", detail)
            {
                eprintln!("planbusd: {}: {error}", key.plan_id);
            }
            let message = format!("{step} of {} does not wait for {grant}.", key.plan_id);
            let hint = format!("`plan status {}` shows what it waits for.", key.plan_id);
            error("PLAN_GRANT_MISMATCH", &message, &hint)
        };
        let (Some(control), Some(gate)) = (control, &self.gate) else {
            return Err(mismatch());
        };
        let mut waits = lock(&control.waits);
        let Some(waits) = waits
            .as_mut()
            .filter(|waits| waits.step == *step && waits.grant == *grant)
        else {
            return Err(mismatch());
        };
        match gate.decision(grant) {
            Decision::Granted => {}
            Decision::Pending => {
                let message = format!("Nobody has given {grant} yet.");
                let hint = "A human decides, outside of this system's agents.";
                return Err(error("PLAN_GRANT_PENDING", &message, hint).retryable());
            }
            Decision::Denied(why) => {
                let message = format!("{grant} was denied: {why}.");
                return Err(error("PLAN_DENIED", &message, "Do without this step."));
            }
        }
        waits.go = true;
        control.woken.notify_all();
        Ok(())
    }
}
