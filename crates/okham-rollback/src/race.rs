//! Several approaches at the same time, each in a clone of its own (ST-RLB.12, `DESIGN.md`
//! ADR-62). The first one that passes becomes real, and the others stop at once.

use crate::clones::Clones;
use crate::diff::Open;
use crate::promote::{list, Promoted, PROMOTE};
use crate::snapshot::{CheckOutcome, Kind};
use crate::undo::{Keeper, Result, UndoError, Wanted};
use okham_core::ids::CloneId;
use okham_core::ipc::Json;
use okham_core::seams::{CloneBackend, CloneRequest, SeamError};
use okham_planbus::order::layers;
use okham_planbus::plan::Step;
use okham_planbus::report::shorten;
use okham_planbus::runner::User;
use okham_planbus::trial::{request, Trier};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// Bytes of output of an approach that failed.
const OUTPUT: usize = 1024;

/// One way to do it.
#[derive(Debug, Clone, PartialEq)]
pub struct Approach {
    /// What the answer calls it.
    pub name: String,
    /// At least one. It passes when all of them and their checks do.
    pub steps: Vec<Step>,
}

/// How an approach ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// All of its steps and checks passed.
    Passed,
    /// A step or a check did not.
    Failed,
    /// Another one was faster, or the race was cancelled.
    Stopped,
    /// Its clone did not work. That says nothing about the approach.
    Broken(String),
}

/// What became of one approach.
#[derive(Debug, Clone, PartialEq)]
pub struct Tried {
    /// Its name.
    pub name: String,
    /// How it ended.
    pub ended: Ended,
    /// What a trial says about each step that ran.
    pub steps: Vec<Json>,
}

/// What became of a race.
#[derive(Debug)]
pub struct Raced {
    /// Which approach was the first to pass.
    pub winner: Option<usize>,
    /// All of them, in the order in which they were given.
    pub tried: Vec<Tried>,
    /// The winner in the system, or why it is not there. Then nothing has changed, unless the
    /// error says that the next start finishes it.
    pub promoted: Option<Result<Promoted>>,
    /// Bytes that the clones had.
    pub freed: u64,
    /// Clones and snapshots that could not be removed.
    pub left: Vec<String>,
    /// How long all of it took.
    pub ms: u64,
}

impl Raced {
    /// The answer, as `rollback.race.v1`. See [`crate::diff::Diff::answer`].
    pub fn answer(&self, max: usize, open: Open<'_>) -> Json {
        let winner = self.winner.map(|n| self.tried[n].name.as_str());
        let tried = self.tried.iter().map(Tried::answer).collect();
        let mut answer = vec![
            ("schema", Json::from("rollback.race.v1")),
            ("winner", winner.into()),
            ("tried", Json::Array(tried)),
        ];
        match &self.promoted {
            Some(Ok(promoted)) => answer.push(("promoted", promoted.answer(max, open))),
            Some(Err(why)) => answer.push(("not_promoted", why.to_string().into())),
            None => {}
        }
        if !self.left.is_empty() {
            answer.push(("left", list(&self.left, max)));
        }
        answer.push(("freed_bytes", self.freed.into()));
        answer.push(("time_ms", self.ms.into()));
        let answer = answer.into_iter();
        Json::Object(
            answer
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }
}

impl Tried {
    /// Of one that passed only what is still open, and of one that failed only why.
    fn answer(&self) -> Json {
        let (ended, keys): (_, &[&str]) = match &self.ended {
            Ended::Passed => ("passed", &["services", "checks_not_tried"]),
            Ended::Failed => ("failed", &["why", "hint", "output", "checks_failed"]),
            Ended::Stopped => ("stopped", &[]),
            Ended::Broken(_) => ("broken", &[]),
        };
        let mut answer = vec![
            ("name".to_string(), self.name.as_str().into()),
            ("ended".to_string(), ended.into()),
        ];
        if let Ended::Broken(why) = &self.ended {
            answer.push(("why".to_string(), why.as_str().into()));
        }
        let mut steps = Vec::new();
        for step in &self.steps {
            let mut said = Vec::new();
            for key in keys {
                let value = match step.get(key) {
                    Some(Json::String(text)) => shorten(text, OUTPUT).0.into(),
                    Some(value) => value.clone(),
                    None => continue,
                };
                said.push((key.to_string(), value));
            }
            // A step that went well in an approach that failed has only its output.
            let failed = step.get("why").is_some();
            if !said.is_empty() && (failed || self.ended == Ended::Passed) {
                let id = step.get("step_id").cloned().unwrap_or(Json::Null);
                said.insert(0, ("step_id".to_string(), id));
                steps.push(Json::Object(said));
            }
        }
        if !steps.is_empty() {
            answer.push(("steps".to_string(), Json::Array(steps)));
        }
        Json::Object(answer)
    }
}

/// What all approaches of a race have in common.
pub struct Race<'a> {
    /// Makes the clones.
    pub clones: &'a Clones,
    /// The one that `clones` was opened with.
    pub program: &'a Path,
    /// Whom the steps run as.
    pub user: User,
    /// Whether nobody wants it any more.
    pub cancelled: &'a (dyn Fn() -> bool + Sync),
}

/// What the threads of a race share.
#[derive(Default)]
struct Track {
    winner: Option<usize>,
    freed: u64,
    left: Vec<String>,
}

impl Race<'_> {
    /// Try all approaches and make the first one that passes real.
    ///
    /// # Errors
    ///
    /// Fails when the race cannot begin. That no approach passes is an answer.
    pub fn run(
        &self,
        keeper: &mut Keeper,
        owner: &str,
        wanted: Wanted,
        approaches: &[Approach],
    ) -> Result<Raced> {
        let start = Instant::now();
        let refused = |why: String| Err(UndoError::Refused(why));
        if approaches.is_empty() {
            return refused("there is no approach".to_string());
        }
        let mut orders = Vec::new();
        for approach in approaches {
            if approach.steps.is_empty() {
                return refused(format!("{} has no steps", approach.name));
            }
            let order = layers(&approach.steps);
            let order = order.map_err(|error| UndoError::Refused(error.message))?;
            orders.push(order.concat());
        }
        let base = Wanted {
            kind: Kind::PreStep,
            ..wanted.clone()
        };
        let base = keeper.snapshot(owner, base)?.snapshot_id;
        // After a crash nobody would remove it otherwise.
        keeper.expire(&base, CheckOutcome::Discarded);
        let request = CloneRequest {
            base: Some(base.clone()),
            count: u32::try_from(approaches.len()).unwrap_or(u32::MAX),
            ..request()
        };
        let made = match self.clones.create(&request) {
            Ok(made) => made,
            Err(error) => {
                let _ = keeper.discard(&base);
                return Err(error.into());
            }
        };
        let ids: Vec<CloneId> = made.into_iter().map(|made| made.clone_id).collect();
        let track = Mutex::new(Track::default());
        let tried = std::thread::scope(|scope| {
            let one = |n: usize| {
                let (ids, orders, track) = (&ids, &orders, &track);
                scope.spawn(move || {
                    let tried = self.attempt(&approaches[n], &orders[n], &ids[n], || {
                        lock(track).winner.is_some()
                    });
                    if tried.ended == Ended::Passed && lock(track).winner.get_or_insert(n) == &n {
                        // Whatever the others are doing ends now.
                        let others = ids.iter().filter(|id| **id != ids[n]);
                        for other in others {
                            scope.spawn(move || self.destroy(other, track));
                        }
                    } else {
                        self.destroy(&ids[n], track);
                    }
                    tried
                })
            };
            let threads: Vec<_> = (0..ids.len()).map(one).collect();
            let died = |n: usize| Tried {
                name: approaches[n].name.clone(),
                ended: Ended::Broken("its thread died".to_string()),
                steps: Vec::new(),
            };
            let threads = threads.into_iter().enumerate();
            let tried = threads.map(|(n, thread)| thread.join().unwrap_or_else(|_| died(n)));
            tried.collect::<Vec<_>>()
        });
        let winner = lock(&track).winner;
        let promoted = winner.filter(|_| !(self.cancelled)()).map(|n| {
            let done = self
                .clones
                .hold(&ids[n], |held| keeper.promote(owner, wanted.clone(), held));
            done.unwrap_or_else(|error| Err(error.into()))
        });
        let is_open = keeper.store().unfinished().map_or(true, |entries| {
            entries.iter().any(|entry| entry.operation == PROMOTE)
        });
        match winner {
            Some(n) if is_open => {
                let left = format!("{}: is needed to finish the promotion", ids[n]);
                lock(&track).left.push(left);
            }
            Some(n) => self.destroy(&ids[n], &track),
            None => {}
        }
        let mut track = track.into_inner().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = keeper.discard(&base) {
            track.left.push(format!("{base}: {error}"));
        }
        Ok(Raced {
            winner,
            tried,
            promoted,
            freed: track.freed,
            left: track.left,
            ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    fn attempt(
        &self,
        approach: &Approach,
        order: &[usize],
        clone: &CloneId,
        is_over: impl Fn() -> bool,
    ) -> Tried {
        let trier = Trier {
            clones: self.clones,
            clone,
            user: self.user,
            cancelled: &|| is_over() || (self.cancelled)(),
            program: self.program,
            pretend: true,
        };
        let trial = trier.run(&approach.steps, order);
        let mut steps = Vec::new();
        let ended = match trial {
            // Its clone was taken away while it ran.
            _ if is_over() => Ended::Stopped,
            Err(error) => Ended::Broken(error.to_string()),
            Ok(trial) => {
                if let Some(Json::Array(all)) = trial.result.get("steps") {
                    steps.clone_from(all);
                }
                match trial.failed {
                    Some(_) => Ended::Failed,
                    None if steps.len() < order.len() => Ended::Stopped,
                    None => Ended::Passed,
                }
            }
        };
        Tried {
            name: approach.name.clone(),
            ended,
            steps,
        }
    }

    fn destroy(&self, clone: &CloneId, track: &Mutex<Track>) {
        match self.clones.destroy(clone) {
            Ok(freed) => lock(track).freed += freed,
            // Somebody else was faster.
            Err(SeamError::UnknownClone(_)) => {}
            Err(error) => {
                let left = format!("{clone}: {error}");
                lock(track).left.push(left);
            }
        }
    }
}

fn lock(track: &Mutex<Track>) -> std::sync::MutexGuard<'_, Track> {
    track.lock().unwrap_or_else(PoisonError::into_inner)
}
