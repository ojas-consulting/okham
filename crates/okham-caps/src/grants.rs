//! Questions to a person, and the answers (ST-CAP.11, `DESIGN.md` ADR-82).
//!
//! An answer is for one action of one owner, for a short time and for one use. It has to be
//! signed with the key of the person ([`crate::human`]). All of it is only in memory: after a
//! restart of `capsd` every question is gone, and no old answer fits a new one.

use crate::human::{verify, Approval};
use crate::sink::Action;
use okham_core::ids::GrantId;
use okham_core::taint::Taint;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// How long a question waits for an answer, in seconds.
pub const WAITS: u64 = 3600;
/// The longest time that an answer can be good for.
pub const LONGEST: u64 = 3600;
/// Questions of one owner that wait. A person who is asked too often stops reading.
pub const PER_OWNER: usize = 10;
const MOST_WAITING: usize = 200;
/// Questions that are remembered, with the answered ones.
const MOST: usize = 1000;
const LONGEST_REASON: usize = 1000;

/// What became of a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Nobody has answered yet.
    Pending,
    /// Allowed, until this time and once.
    Approved(u64),
    /// Refused, and why.
    Denied(String),
    /// Allowed, and done.
    Used,
    /// Too late.
    Expired,
}

impl State {
    /// The name on the wire.
    pub const fn name(&self) -> &'static str {
        match self {
            State::Pending => "pending_human",
            State::Approved(_) => "approved",
            State::Denied(_) => "denied",
            State::Used => "used",
            State::Expired => "expired",
        }
    }

    /// Whether something can still come of it.
    pub const fn is_open(&self) -> bool {
        matches!(self, State::Pending | State::Approved(_))
    }

    /// Why a person refused it.
    pub fn why(&self) -> Option<&str> {
        match self {
            State::Denied(why) => Some(why),
            _ => None,
        }
    }

    /// How long it is allowed.
    pub const fn until(&self) -> Option<u64> {
        match self {
            State::Approved(until) => Some(*until),
            _ => None,
        }
    }
}

/// A question.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// Its name.
    pub id: GrantId,
    /// Who wants to do it.
    pub owner: String,
    /// What, in full.
    pub action: Action,
    /// What it was made from.
    pub taint: Taint,
    /// What the one who asks says about it. Nobody has checked that.
    pub reason: String,
    /// When it was asked.
    pub asked_at: u64,
    /// What became of it.
    pub state: State,
}

/// Writes something down before it counts. An error stops it.
pub type Write<'a> = dyn Fn(&Request) -> Result<(), String> + 'a;

/// All questions.
#[derive(Debug)]
pub struct Grants {
    /// The public key of the person. Looked at with every answer.
    key: PathBuf,
    /// The ids sort by time.
    all: Mutex<BTreeMap<GrantId, Request>>,
}

fn too_late(request: &mut Request, now: u64) {
    let late = match request.state {
        State::Pending => now >= request.asked_at.saturating_add(WAITS),
        State::Approved(until) => now >= until,
        _ => false,
    };
    if late {
        request.state = State::Expired;
    }
}

impl Grants {
    /// With the public key in this file. Without it nobody can allow anything.
    pub fn new(key: PathBuf) -> Self {
        Self {
            key,
            all: Mutex::default(),
        }
    }

    fn at(&self, now: u64) -> MutexGuard<'_, BTreeMap<GrantId, Request>> {
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        all.values_mut().for_each(|request| too_late(request, now));
        all
    }

    /// Ask. The same question of the same owner is not asked twice while it waits.
    ///
    /// # Errors
    ///
    /// Fails when too many wait, when a person could not read it all, and when `write` fails.
    pub fn ask(
        &self,
        owner: &str,
        action: Action,
        taint: Taint,
        reason: &str,
        now: u64,
        write: &Write<'_>,
    ) -> Result<Request, String> {
        if reason.len() > LONGEST_REASON {
            return Err(format!("The reason is longer than {LONGEST_REASON} bytes"));
        }
        let mut all = self.at(now);
        let waiting = || {
            all.values()
                .filter(|request| request.state == State::Pending)
        };
        let own = || waiting().filter(|request| request.owner == owner);
        if let Some(same) = own().find(|request| request.action == action) {
            return Ok(same.clone());
        }
        if own().count() >= PER_OWNER || waiting().count() >= MOST_WAITING {
            return Err("Too many questions wait for a person already".to_string());
        }
        let request = Request {
            id: GrantId::generate(),
            owner: owner.to_string(),
            action,
            taint,
            reason: reason.to_string(),
            asked_at: now,
            state: State::Pending,
        };
        write(&request)?;
        all.insert(request.id.clone(), request.clone());
        while all.len() > MOST {
            // Never one that waits: that would answer it.
            let done = all.values().find(|request| !request.state.is_open());
            let Some(done) = done.map(|request| request.id.clone()) else {
                break;
            };
            all.remove(&done);
        }
        Ok(request)
    }

    /// One question.
    pub fn get(&self, id: &GrantId, now: u64) -> Option<Request> {
        self.at(now).get(id).cloned()
    }

    /// Those that wait for an answer or for their use, the oldest first.
    pub fn list(&self, now: u64) -> Vec<Request> {
        let all = self.at(now);
        all.values()
            .filter(|one| one.state.is_open())
            .cloned()
            .collect()
    }

    /// All of one owner that are still known, the oldest first.
    pub fn of(&self, owner: &str, now: u64) -> Vec<Request> {
        let all = self.at(now);
        let own = all.values().filter(|one| one.owner == owner);
        own.cloned().collect()
    }

    /// Allow it until `expires_at`, if the person signed exactly that.
    ///
    /// # Errors
    ///
    /// Fails with the reason, and nothing has changed then.
    pub fn approve(
        &self,
        id: &GrantId,
        expires_at: u64,
        signature: &str,
        now: u64,
        write: &Write<'_>,
    ) -> Result<Request, String> {
        let mut all = self.at(now);
        let request = all.get_mut(id).ok_or("There is no such question")?;
        if request.state != State::Pending {
            return Err(format!("It is {} already", request.state.name()));
        }
        if expires_at <= now || expires_at > now.saturating_add(LONGEST) {
            return Err(format!("It can be good for 1 to {LONGEST} seconds"));
        }
        if let Some(file) = request.action.unknown_file() {
            return Err(format!(
                "Nobody can check {file}: it is too long, or closed"
            ));
        }
        let approval = Approval {
            grant_id: id.clone(),
            owner: request.owner.clone(),
            action_digest: request.action.digest(),
            expires_at,
        };
        match verify(&self.key, &approval, signature) {
            Ok(true) => {}
            Ok(false) => return Err("The signature is not that of the person".to_string()),
            Err(error) => return Err(format!("{}: {error}", self.key.display())),
        }
        let mut approved = request.clone();
        approved.state = State::Approved(expires_at);
        write(&approved)?;
        *request = approved.clone();
        Ok(approved)
    }

    /// Refuse it, or take back an answer that was not used yet.
    ///
    /// # Errors
    ///
    /// Fails with the reason when it is over already.
    pub fn deny(
        &self,
        id: &GrantId,
        why: &str,
        now: u64,
        write: &Write<'_>,
    ) -> Result<Request, String> {
        let mut all = self.at(now);
        let request = all.get_mut(id).ok_or("There is no such question")?;
        if !request.state.is_open() {
            return Err(format!("It is {} already", request.state.name()));
        }
        request.state = State::Denied(why.to_string());
        // A no counts also when it cannot be written down.
        write(request)?;
        Ok(request.clone())
    }

    /// Use the answer up for this action.
    ///
    /// # Errors
    ///
    /// Fails with the reason when it is not for exactly this, was used, or is too old.
    pub fn spend(
        &self,
        id: &GrantId,
        action: &Action,
        now: u64,
        write: &Write<'_>,
    ) -> Result<(), String> {
        let mut all = self.at(now);
        let request = all.get_mut(id).ok_or("There is no such grant")?;
        // First, so that nobody learns about a grant of somebody else.
        if request.action != *action {
            let why = "The grant is for something else, or a file that it names has changed";
            return Err(why.to_string());
        }
        match &request.state {
            State::Approved(_) => {}
            State::Denied(why) => return Err(format!("A person refused it: {why}")),
            other => return Err(format!("The grant is {}", other.name())),
        }
        write(request)?;
        request.state = State::Used;
        Ok(())
    }
}
