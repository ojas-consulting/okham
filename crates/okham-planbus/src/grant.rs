//! Steps that need the permission of a human (ST-PLN.13).
//!
//! Who gives it is behind a trait. [`Capsd`] asks `capsd`, which asks a person (ST-CAP.11).
//! Without it a plan with `taint_inputs` is refused. `planbusd` only keeps the rules: such a
//! step does not run before the grant that it waits for was given and somebody came back with
//! exactly its name.

use crate::check;
use crate::plan::{Check, Run, Step};
use okham_caps::client::{self, Question};
use okham_caps::grants::WAITS;
use okham_core::ids::{GrantId, PlanId, Ulid};
use okham_core::ipc::{json_object, Json};
use okham_databus::error::ErrorEnvelope;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Whether a step may run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It may.
    Allowed,
    /// It may not, and nobody can change that.
    Denied(String),
    /// Only with this grant.
    Needs {
        /// Its name.
        grant: GrantId,
        /// Why it needs one.
        why: String,
        /// Then it is too late.
        within: Duration,
    },
}

/// What became of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Nobody has decided yet.
    Pending,
    /// The step may run.
    Granted,
    /// It may not.
    Denied(String),
}

/// Whose step it is, and of which plan.
#[derive(Debug, Clone, Copy)]
pub struct Whose<'a> {
    /// Who submitted the plan.
    pub owner: &'a str,
    /// The name of the plan.
    pub plan: &'a PlanId,
    /// The run of the plan, if it runs. A name can be used again.
    pub run: Option<&'a Ulid>,
}

/// Decides about steps.
pub trait Gate: Send + Sync {
    /// Whether anybody can decide now. Asked before a plan begins, because half a plan is
    /// worse than none.
    ///
    /// # Errors
    ///
    /// Fails with what its owner gets to read.
    fn there(&self) -> Result<(), ErrorEnvelope>;

    /// Whether this step needs no permission. Nobody is asked for one: this is for steps that
    /// would run in a copy, where nobody waits.
    ///
    /// # Errors
    ///
    /// Fails with the reason when it needs one, or when nobody knows.
    fn free(&self, whose: Whose<'_>, step: &Step) -> Result<(), String>;

    /// Whether this step may run. Asked once, right before it.
    fn ask(&self, whose: Whose<'_>, step: &Step) -> Verdict;

    /// What became of a grant that [`Gate::ask`] has named. Whoever wants a step to go on is
    /// not believed, this is asked.
    fn decision(&self, grant: &GrantId) -> Decision;

    /// Use a grant up, right before the step runs.
    ///
    /// # Errors
    ///
    /// Fails with the reason when it is not good for this step as it is now.
    fn spend(&self, whose: Whose<'_>, step: &Step, grant: &GrantId) -> Result<(), String>;
}

/// How long a step waits for a `capsd` that is restarted.
const BACK: Duration = Duration::from_secs(3);

/// Has `capsd` decide, and through it a person.
#[derive(Debug)]
pub struct Capsd(PathBuf);

/// Everything that a step will run, for the person who allows it.
fn action(plan: &PlanId, step: &Step) -> Json {
    let words = |words: &[String]| Json::from(words.to_vec());
    let check = |check: &Check| match check {
        Check::Shell(line) => line.as_str().into(),
        other => words(&check::argv(other, Path::new("planbusd"))),
    };
    json_object([
        (
            "cmd",
            match &step.run {
                Run::Shell(line) => line.as_str().into(),
                Run::Argv(argv) => words(argv),
            },
        ),
        ("cwd", step.cwd.to_string_lossy().into_owned().into()),
        (
            "checks",
            Json::Array(step.checks.iter().map(check).collect()),
        ),
        ("plan_id", plan.as_str().into()),
        ("step_id", step.step_id.as_str().into()),
    ])
}

impl Capsd {
    /// The one that listens at `socket`.
    pub fn at(socket: PathBuf) -> Self {
        Self(socket)
    }

    fn may(
        &self,
        whose: Whose<'_>,
        step: &Step,
        grant: Option<&GrantId>,
    ) -> Result<Option<String>, String> {
        let (action, trace) = (action(whose.plan, step), trace(whose));
        let question = question(whose, &action, step, trace.as_deref());
        let may = client::may(&self.0, &question, grant);
        may.map_err(|error| trimmed(&error.message))
    }
}

/// The same as in the events of the plan.
fn trace(whose: Whose<'_>) -> Option<String> {
    whose.run.map(|run| format!("tr-{run}"))
}

fn question<'a>(
    whose: Whose<'a>,
    action: &'a Json,
    step: &'a Step,
    trace: Option<&'a str>,
) -> Question<'a> {
    Question {
        sink: "planbus.step.cmd",
        owner: whose.owner,
        action,
        inputs: &step.taint_inputs,
        trace,
    }
}

/// It gets into a sentence.
fn trimmed(why: &str) -> String {
    why.trim_end_matches('.').to_string()
}

impl Gate for Capsd {
    fn there(&self) -> Result<(), ErrorEnvelope> {
        client::there(&self.0).map_err(ErrorEnvelope::retryable)
    }

    fn free(&self, whose: Whose<'_>, step: &Step) -> Result<(), String> {
        match self.may(whose, step, None)? {
            None => Ok(()),
            Some(why) => Err(trimmed(&why)),
        }
    }

    fn ask(&self, whose: Whose<'_>, step: &Step) -> Verdict {
        // An upgrade restarts it, and what has begun should not stay half done for that.
        let end = Instant::now() + BACK;
        while client::there(&self.0).is_err() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        let why = match self.may(whose, step, None) {
            Ok(None) => return Verdict::Allowed,
            Ok(Some(why)) => trimmed(&why),
            Err(error) => return Verdict::Denied(error),
        };
        let (action, trace) = (action(whose.plan, step), trace(whose));
        let question = question(whose, &action, step, trace.as_deref());
        match client::escalate(&self.0, &question, "") {
            Ok(grant) => Verdict::Needs {
                grant,
                why,
                within: Duration::from_secs(WAITS),
            },
            Err(error) => Verdict::Denied(format!("{why}. {}", trimmed(&error.message))),
        }
    }

    fn decision(&self, grant: &GrantId) -> Decision {
        match client::answer(&self.0, grant) {
            Ok(None) => Decision::Pending,
            Ok(Some(Ok(()))) => Decision::Granted,
            Ok(Some(Err(why))) => Decision::Denied(trimmed(&why)),
            Err(error) if error.code == "CAP_GRANT_NOT_FOUND" => {
                Decision::Denied(trimmed(&error.message))
            }
            // It may be there again in a moment. Until then nothing runs.
            Err(_) => Decision::Pending,
        }
    }

    fn spend(&self, whose: Whose<'_>, step: &Step, grant: &GrantId) -> Result<(), String> {
        match self.may(whose, step, Some(grant)) {
            Ok(None) => Ok(()),
            Ok(Some(why)) => Err(trimmed(&why)),
            Err(why) => Err(why),
        }
    }
}
