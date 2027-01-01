//! A model engine keeps the beginning of a prompt ready (ST-CTX.8), as long as it has the room
//! (ST-CTX.9).
//!
//! The steps of a plan begin with the same text. An engine that has read it once need not read
//! it again, and that is most of the waiting. Which engine there is and what it can do is
//! behind [`Engine`], and each lease says what was really done. All of this only saves time:
//! without an engine, or with one that does not answer, the prompt is read as always, and no
//! plan stops for it.

use crate::engine::{Abilities, Engine, Extra, Kept, Prompt, Room};
use crate::lease::{Lease, LeaseState};
use okham_core::audit_trail::AuditTrail;
use okham_core::ids::{KvLeaseId, PlanId, TaskId};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::schema::Timestamp;
use okham_core::seams::AuditEvent;
use okham_databus::error::{Category, ErrorEnvelope};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The longest time without a use: a day.
const LONGEST_TTL_S: u64 = 86_400;
/// The highest priority.
const TOP_PRIORITY: u64 = 100;
/// So many leases one user can have.
const MOST_LEASES: usize = 64;
/// So many users are counted.
const MOST_USERS: usize = 1000;
/// So long an engine that failed is left alone.
const PAUSE: Duration = Duration::from_secs(10);
/// So long making room goes on. The rest of the 2 s is for a call that is under way.
const HASTE: Duration = Duration::from_millis(900);
/// A token has at least about so many bytes, so this counts rather too many.
const BYTES_PER_TOKEN: usize = 3;

/// What an engine is asked to keep.
#[derive(Debug, Clone, PartialEq)]
pub struct Wish {
    /// Whose it is.
    pub task_id: Option<TaskId>,
    /// The plan whose steps begin with it.
    pub plan_id: Option<PlanId>,
    /// The beginning.
    pub prompt: Prompt,
    /// 0 to 100. The higher, the longer it stays when there is no room.
    pub priority: u64,
    /// So long it stays without being used.
    pub ttl_s: u64,
}

/// What the engine said about a request that began with a lease.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Use {
    /// So many tokens the prompt had.
    pub prompt_tokens: Option<u64>,
    /// So many of them were not read again.
    pub cached_tokens: Option<u64>,
    /// The time it took to read the others.
    pub prompt_ms: Option<u64>,
}

/// How much of an engine may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// All leases together never take more than this, in percent of what the engine can keep.
    pub pool_cap_pct: u64,
    /// When so much is in use, by whomever, leases have to go.
    pub high_pct: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            pool_cap_pct: 40,
            high_pct: 85,
        }
    }
}

impl Limits {
    fn cap(self, room: Room) -> u64 {
        room.total * self.pool_cap_pct / 100
    }

    fn is_high(self, room: Room, more: u64) -> bool {
        let used = u128::from(room.used) + u128::from(more);
        used * 100 >= u128::from(self.high_pct) * u128::from(room.total)
    }
}

/// A lease, and what is not in its record.
struct Held {
    owner: String,
    lease: Lease,
    /// So many messages it has.
    length: usize,
    /// What it takes of the room, in tokens. What lies in a file takes nothing.
    takes: u64,
    /// The time that reading it took.
    seconds: f64,
    used: Instant,
    /// The engine did not find it last time.
    lost: bool,
    /// It is over, but the engine has not let go of it, so it still takes room.
    over_since: Option<Instant>,
}

impl Held {
    fn stays(&self) -> Duration {
        Duration::from_secs(self.lease.ttl_s)
    }

    fn is_of(&self, owner: &str) -> bool {
        self.owner == owner && self.over_since.is_none()
    }

    fn is_read(&self) -> bool {
        self.lease.state != LeaseState::Reading
    }
}

/// What one user saved.
#[derive(Default)]
struct Sum {
    requests: u64,
    prompt: u64,
    reused: u64,
    prompt_ms: u64,
    saved_ms: f64,
}

/// What went wrong. Until then it is not tried again.
struct Trouble {
    what: String,
    until: Instant,
}

#[derive(Default)]
struct State {
    held: Vec<Held>,
    sums: HashMap<String, Sum>,
    /// The engine reads a beginning. One at a time, so that it is there for others too.
    reading: bool,
    trouble: Option<Trouble>,
    /// The engine did not read the beginning of this user. That says nothing about others.
    refused: Option<(String, String)>,
    /// The audit log did not take the last eviction.
    log: Option<String>,
}

impl State {
    fn at(&self, id: &KvLeaseId) -> Option<usize> {
        self.held.iter().position(|held| held.lease.lease_id == *id)
    }

    fn find(&self, owner: &str, id: &KvLeaseId) -> Option<usize> {
        self.at(id).filter(|&at| self.held[at].is_of(owner))
    }

    fn pool(&self) -> u64 {
        self.held.iter().map(|held| held.takes).sum()
    }

    /// Those that take room, or all of them, with those that go first at the start.
    fn ranked(&self, all: bool) -> Vec<usize> {
        let goes = |at: &usize| self.held[*at].is_read() && (all || self.held[*at].takes > 0);
        let mut order: Vec<usize> = (0..self.held.len()).filter(goes).collect();
        order.sort_by_key(|&at| {
            let held = &self.held[at];
            (held.over_since.is_none(), held.lease.priority, held.used)
        });
        order
    }
}

/// The leases of everybody. They are not on the disk: after a restart nobody has one, and the
/// engine forgets by itself what is not used.
pub struct Pool {
    engine: Arc<dyn Engine>,
    /// Never locked while the engine reads: that takes seconds.
    state: Mutex<State>,
    limits: Limits,
    audit: Option<Arc<AuditTrail>>,
    /// Makes a name for each user that nobody else can guess.
    secret: [u8; 32],
}

impl Pool {
    /// With this engine.
    #[must_use]
    pub fn new(engine: Arc<dyn Engine>) -> Self {
        let mut secret = [0; 32];
        let random = std::fs::File::open("/dev/urandom");
        if random
            .and_then(|mut it| it.read_exact(&mut secret))
            .is_err()
        {
            // Not a secret, but nobody else gets the same one.
            secret = Sha256::digest(KvLeaseId::generate().as_str()).into();
        }
        Self {
            engine,
            state: Mutex::default(),
            limits: Limits::default(),
            audit: None,
            secret,
        }
    }

    /// Use so much of the engine instead of the usual.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Note there what had to make room.
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<AuditTrail>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// What the kind of the engine is called.
    #[must_use]
    pub fn backend(&self) -> String {
        self.engine.name()
    }

    /// Have the beginning of a prompt read and kept. If `owner` has it already, that one is
    /// made ready. If nothing is kept, the state of the lease says why.
    ///
    /// # Errors
    ///
    /// Only if what is asked for makes no sense.
    pub fn pin(&self, owner: &str, wish: &Wish, now: Instant) -> Result<Lease, ErrorEnvelope> {
        check(wish)?;
        self.tidy(now);
        let chain = chain(&wish.prompt);
        if let Some(lease) = self.known(owner, &chain[chain.len() - 1..], now) {
            if lease.state != LeaseState::Evicted {
                return Ok(lease);
            }
        }
        let mut lease = Lease {
            lease_id: KvLeaseId::generate(),
            task_id: wish.task_id.clone(),
            plan_id: wish.plan_id.clone(),
            prefix_hash: chain[chain.len() - 1].1.clone(),
            backend: self.engine.name(),
            state: LeaseState::Reading,
            tokens: 0,
            request_fields: Json::Object(Vec::new()),
            first_turn: Vec::new(),
            priority: wish.priority,
            ttl_s: wish.ttl_s,
            hit_count: 0,
            reused_tokens: 0,
            last_used_at: Timestamp::now().to_rfc3339(),
        };
        let mut state = self.lock();
        let about = guess(&wish.prompt);
        let takes = match self.make_room(&mut state, owner, wish, about, now) {
            Ok(takes) => takes,
            Err(why) => {
                lease.state = why;
                return Ok(lease);
            }
        };
        state.reading = true;
        state.held.push(Held {
            owner: owner.to_string(),
            lease: lease.clone(),
            length: wish.prompt.messages.len(),
            takes,
            seconds: 0.0,
            used: now,
            lost: false,
            over_since: None,
        });
        drop(state);
        let name = lease.lease_id.to_string();
        let start = Instant::now();
        let read = self.engine.read(&wish.prompt, &name, &self.salt(owner));
        let now = now + start.elapsed();

        let mut state = self.lock();
        state.reading = false;
        let at = state.at(&lease.lease_id);
        state.refused = read
            .as_ref()
            .err()
            .map(|what| (owner.to_string(), what.clone()));
        let read = read.ok().filter(|read| read.kept != Kept::No);
        let (Some(at), Some(read)) = (at, read) else {
            state.held.retain(|it| it.lease.lease_id != lease.lease_id);
            lease.state = LeaseState::NotPossible;
            return Ok(lease);
        };
        let held = &mut state.held[at];
        held.used = now;
        held.seconds = read.seconds;
        // Before the first call nobody knew which one it is.
        held.lease.backend = self.engine.name();
        held.lease.tokens = read.tokens;
        held.lease.request_fields = Json::Object(read.fields);
        held.lease.first_turn = read.first_turn;
        held.lease.state = kept(read.kept);
        held.takes = if read.kept == Kept::Held {
            0
        } else {
            read.tokens
        };
        lease = held.lease.clone();
        if held.over_since.is_some() {
            // Nobody waits for it any more.
            lease.state = LeaseState::Released;
            self.let_go(&mut state, at, now);
        } else if let Some(room) = self.room(&mut state, now).flatten() {
            if state.pool() > self.limits.cap(room) {
                // It was longer than thought.
                lease.state = LeaseState::DeniedPressure;
                state.held[at].over_since = Some(now);
                self.let_go(&mut state, at, now);
            }
        }
        Ok(lease)
    }

    /// The longest lease of `owner` that this prompt begins with, ready to be used, or `None`.
    ///
    /// # Errors
    ///
    /// Only if the prompt makes no sense.
    pub fn find(
        &self,
        owner: &str,
        prompt: &Prompt,
        now: Instant,
    ) -> Result<Option<Lease>, ErrorEnvelope> {
        check_prompt(prompt)?;
        self.tidy(now);
        let found = self.known(owner, &chain(prompt), now);
        Ok(found.filter(|lease| lease.state != LeaseState::Evicted))
    }

    /// A request that began with it is done: its time starts again. It counts as a hit if the
    /// engine did not have to read it again.
    ///
    /// # Errors
    ///
    /// If `owner` has no such lease.
    pub fn touch(
        &self,
        owner: &str,
        id: &KvLeaseId,
        what: Use,
        now: Instant,
    ) -> Result<Lease, ErrorEnvelope> {
        self.tidy(now);
        let mut state = self.lock();
        let Some(at) = state.find(owner, id) else {
            return self.nothing(id);
        };
        let held = &mut state.held[at];
        let tokens = held.lease.tokens;
        // What was said about the request, and only as much of it as can be from this lease.
        let reused = what.cached_tokens.unwrap_or(0).min(tokens);
        let missed = what.cached_tokens.is_some() && reused * 2 < tokens;
        held.lost = missed;
        held.used = now;
        held.lease.hit_count += u64::from(!missed);
        held.lease.reused_tokens += reused;
        held.lease.last_used_at = Timestamp::now().to_rfc3339();
        let saved_ms = 1000.0 * held.seconds * reused as f64 / tokens.max(1) as f64;
        let lease = held.lease.clone();
        if state.sums.len() >= MOST_USERS && !state.sums.contains_key(owner) {
            state.sums.clear();
        }
        let sum = state.sums.entry(owner.to_string()).or_default();
        sum.requests += 1;
        sum.prompt = sum.prompt.saturating_add(what.prompt_tokens.unwrap_or(0));
        sum.reused = sum.reused.saturating_add(what.cached_tokens.unwrap_or(0));
        sum.prompt_ms = sum.prompt_ms.saturating_add(what.prompt_ms.unwrap_or(0));
        sum.saved_ms += saved_ms;
        drop(state);
        self.engine.used(id.as_str());
        Ok(lease)
    }

    /// It is no longer needed.
    ///
    /// # Errors
    ///
    /// If `owner` has no such lease.
    pub fn unpin(&self, owner: &str, id: &KvLeaseId, now: Instant) -> Result<Lease, ErrorEnvelope> {
        self.tidy(now);
        let mut state = self.lock();
        let Some(at) = state.find(owner, id) else {
            return self.nothing(id);
        };
        let held = &mut state.held[at];
        held.over_since = Some(now);
        let mut lease = held.lease.clone();
        lease.state = LeaseState::Released;
        if held.is_read() {
            self.let_go(&mut state, at, now);
        }
        Ok(lease)
    }

    /// End the leases that nobody used for as long as they said, and make room if the engine
    /// gets full. This has to be called every second or so.
    pub fn tidy(&self, now: Instant) {
        let start = Instant::now();
        let mut state = self.lock();
        for held in &mut state.held {
            let unused = now.saturating_duration_since(held.used);
            if held.is_read() && held.over_since.is_none() && unused >= held.stays() {
                held.over_since = Some(now);
            }
        }
        let over = |state: &State| {
            let mut held = state.held.iter();
            held.position(|it| it.over_since.is_some() && it.is_read())
        };
        while let Some(at) = over(&state) {
            if start.elapsed() >= HASTE || !self.let_go(&mut state, at, now) {
                break;
            }
        }
        // An engine that never answers has forgotten them by then, or is gone itself.
        state.held.retain(|held| {
            let over = held.over_since.map(|it| now.saturating_duration_since(it));
            !held.is_read() || over.map_or(true, |time| time < held.stays().max(PAUSE))
        });
        self.relieve(&mut state, start, now);
    }

    /// Which engine there is and what it can do, the leases of `owner` and what they saved, how
    /// full the engine is, and what went wrong last.
    pub fn status(&self, owner: &str, now: Instant) -> Json {
        self.tidy(now);
        let mut state = self.lock();
        let abilities = self.asked(&mut state, now, |engine| engine.abilities());
        let room = self.room(&mut state, now).flatten();
        let mine = state.held.iter().filter(|held| held.is_of(owner));
        let leases = mine.map(|held| held.lease.to_json()).collect();
        let mut fields: Vec<(&str, Json)> = vec![("backend", self.engine.name().into())];
        if let Some(can) = abilities.filter(|_| self.is_there()) {
            let keeps = match can.keeps {
                Kept::No => LeaseState::NotPossible,
                other => kept(other),
            };
            fields.extend([
                ("version", can.version.into()),
                ("keeps", keeps.name().into()),
                ("frees", can.frees.into()),
                ("separates_users", can.separates.into()),
            ]);
        }
        fields.push(("leases", Json::Array(leases)));
        if let Some(room) = room {
            fields.extend([
                ("pool_tokens", state.pool().into()),
                ("pool_cap_tokens", self.limits.cap(room).into()),
                ("used_tokens", room.used.into()),
                ("room_tokens", room.total.into()),
            ]);
        }
        if let Some(sum) = state.sums.get(owner) {
            fields.extend([
                ("requests", sum.requests.into()),
                ("prompt_tokens", sum.prompt.into()),
                ("reused_tokens", sum.reused.into()),
                ("prompt_ms", sum.prompt_ms.into()),
                ("saved_ms", (sum.saved_ms as u64).into()),
            ]);
        }
        let what = state.trouble.as_ref().map(|trouble| &trouble.what);
        let refused = state.refused.as_ref().filter(|(whose, _)| whose == owner);
        let what = what.or(refused.map(|(_, what)| what));
        if let Some(what) = what.or(state.log.as_ref()) {
            fields.push(("trouble", what.as_str().into()));
        }
        let owned = |(name, value): (&str, Json)| (name.to_string(), value);
        Json::Object(fields.into_iter().map(owned).collect())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_there(&self) -> bool {
        self.engine.name() != "none"
    }

    fn salt(&self, owner: &str) -> String {
        let hash = Sha256::new().chain_update(self.secret);
        hex(&hash.chain_update(owner).finalize())
    }

    /// The longest lease of `owner` that is one of `chain`, made ready.
    fn known(&self, owner: &str, chain: &[(usize, String)], now: Instant) -> Option<Lease> {
        let mut state = self.lock();
        let is_one = |held: &&mut Held| {
            let same = |(length, hash): &(usize, String)| {
                *length == held.length && *hash == held.lease.prefix_hash
            };
            held.is_of(owner) && chain.iter().any(same)
        };
        let held = state.held.iter_mut().filter(is_one);
        let held = held.max_by_key(|held| (held.is_read(), held.length))?;
        held.used = now;
        if !held.is_read() {
            return Some(held.lease.clone());
        }
        let (id, lost) = (held.lease.lease_id.clone(), held.lost);
        drop(state);
        // This can take a while: a file is read.
        let ready = self.engine.ready(id.as_str(), lost);
        let mut state = self.lock();
        let at = state.at(&id)?;
        let ready = match ready {
            Err(what) => {
                trouble(&mut state, what, now);
                None
            }
            Ok((Kept::No, _)) => None,
            Ok(ready) => Some(ready),
        };
        let Some((how, fields)) = ready else {
            let mut lease = state.held.remove(at).lease;
            lease.state = LeaseState::Evicted;
            return Some(lease);
        };
        let lease = &mut state.held[at].lease;
        lease.state = kept(how);
        add(&mut lease.request_fields, fields);
        Some(lease.clone())
    }

    /// Ask, unless that has just failed.
    fn asked<T>(
        &self,
        state: &mut State,
        now: Instant,
        ask: impl FnOnce(&dyn Engine) -> Result<T, String>,
    ) -> Option<T> {
        if matches!(&state.trouble, Some(trouble) if now < trouble.until) {
            return None;
        }
        match ask(&*self.engine) {
            Ok(answer) => {
                state.trouble = None;
                Some(answer)
            }
            Err(what) => {
                trouble(state, what, now);
                None
            }
        }
    }

    fn let_go(&self, state: &mut State, at: usize, now: Instant) -> bool {
        let name = state.held[at].lease.lease_id.to_string();
        let done = self.asked(state, now, |engine| engine.free(&name));
        if done.is_some() {
            state.held.remove(at);
        }
        done.is_some()
    }

    fn room(&self, state: &mut State, now: Instant) -> Option<Option<Room>> {
        self.asked(state, now, |engine| engine.room())
    }

    /// See to it that there is room for `more` tokens. Returns how many of them count. Leases
    /// that matter no more than the new one make room, but only if that is enough.
    fn make_room(
        &self,
        state: &mut State,
        owner: &str,
        wish: &Wish,
        more: u64,
        now: Instant,
    ) -> Result<u64, LeaseState> {
        let can: Option<Abilities> = self.asked(state, now, |engine| engine.abilities());
        let can = can.filter(|can| can.keeps != Kept::No);
        let can = can.ok_or(LeaseState::NotPossible)?;
        let denied = LeaseState::DeniedPressure;
        let own = state.held.iter().filter(|it| it.owner == owner).count();
        if state.reading || own >= MOST_LEASES {
            return Err(denied);
        }
        if can.most.is_some_and(|most| state.held.len() >= most) {
            let first = state.ranked(true).first().copied();
            let first = first.filter(|&at| state.held[at].lease.priority <= wish.priority);
            let id = state.held[first.ok_or(denied)?].lease.lease_id.clone();
            if !self.evict(state, &id, "room", now) {
                return Err(denied);
            }
        }
        let room = self.room(state, now).ok_or(denied)?;
        let Some(room) = room else {
            // It does not say how much it has, so there is no share of it.
            return Ok(more);
        };
        // While it is read, it takes room in any case.
        if self.limits.is_high(room, more) && !can.frees {
            return Err(denied);
        }
        let counts = if can.keeps == Kept::Held { 0 } else { more };
        let cap = self.limits.cap(room);
        let (mut left, mut pool) = (room, state.pool());
        let mut going = Vec::new();
        for at in state.ranked(false) {
            if pool + counts <= cap && !self.limits.is_high(left, more) {
                break;
            }
            let held = &state.held[at];
            if held.lease.priority > wish.priority {
                return Err(denied);
            }
            left.used = left.used.saturating_sub(held.takes);
            pool -= held.takes;
            going.push(held.lease.lease_id.clone());
        }
        if pool + counts > cap || self.limits.is_high(left, more) {
            return Err(denied);
        }
        if going.is_empty() {
            return Ok(counts);
        }
        let gone = going.iter().all(|id| self.evict(state, id, "room", now));
        // What counts is what is free then, not what was thought to be.
        let room = self.room(state, now).flatten();
        let fits = room.is_some_and(|room| !self.limits.is_high(room, more));
        (gone && fits).then_some(counts).ok_or(denied)
    }

    /// While the engine is too full, let leases go, whatever they matter.
    fn relieve(&self, state: &mut State, start: Instant, now: Instant) {
        while state.pool() > 0 {
            let Some(mut left) = self.room(state, now).flatten() else {
                return;
            };
            // Asking how full it is can take longer than letting go, so not after each.
            let mut going = Vec::new();
            for at in state.ranked(false) {
                if !self.limits.is_high(left, 0) {
                    break;
                }
                left.used = left.used.saturating_sub(state.held[at].takes);
                going.push(state.held[at].lease.lease_id.clone());
            }
            if going.is_empty() {
                return;
            }
            for id in going {
                if start.elapsed() >= HASTE || !self.evict(state, &id, "pressure", now) {
                    return;
                }
            }
        }
    }

    /// Take a lease away. Returns whether the engine did it.
    fn evict(&self, state: &mut State, id: &KvLeaseId, reason: &str, now: Instant) -> bool {
        let Some(at) = state.at(id) else {
            return true;
        };
        let Some(freed) = self.asked(state, now, |engine| engine.free(id.as_str())) else {
            return false;
        };
        let held = state.held.remove(at);
        let Some(audit) = &self.audit else {
            return true;
        };
        let lease = held.lease;
        let detail = json_object([
            ("lease_id", id.as_str().into()),
            ("owner", held.owner.as_str().into()),
            ("backend", lease.backend.as_str().into()),
            ("tokens", lease.tokens.into()),
            ("priority", lease.priority.into()),
            ("hit_count", lease.hit_count.into()),
            ("reason", reason.into()),
            // Some engines only drop it when they need the room.
            ("freed", freed.into()),
        ]);
        let mut event = AuditEvent::on_host("ctx.kv.evicted", detail);
        (event.task_id, event.plan_id) = (lease.task_id, lease.plan_id);
        // The engine comes first: without the note the room is needed all the same.
        let failed = audit.record(&held.owner, &event).err();
        state.log = failed.map(|error| format!("an eviction is not in the audit log: {error}"));
        true
    }

    /// Without an engine nothing is ever kept, and asking for it is no mistake.
    fn nothing(&self, id: &KvLeaseId) -> Result<Lease, ErrorEnvelope> {
        if self.is_there() {
            let message = format!("There is no lease {id}.");
            let hint = "It ran out, or made room. Go on without it, or pin the beginning again.";
            let code = "CTX_NO_LEASE";
            return Err(ErrorEnvelope::new(code, Category::NotFound, &message, hint));
        }
        Ok(Lease {
            lease_id: id.clone(),
            task_id: None,
            plan_id: None,
            prefix_hash: "unknown".to_string(),
            backend: self.engine.name(),
            state: LeaseState::NotPossible,
            tokens: 0,
            request_fields: Json::Object(Vec::new()),
            first_turn: Vec::new(),
            priority: 0,
            ttl_s: 0,
            hit_count: 0,
            reused_tokens: 0,
            last_used_at: Timestamp::now().to_rfc3339(),
        })
    }
}

fn trouble(state: &mut State, what: String, now: Instant) {
    let until = now + PAUSE;
    state.trouble = Some(Trouble { what, until });
}

fn kept(how: Kept) -> LeaseState {
    match how {
        Kept::Held => LeaseState::Held,
        Kept::Likely => LeaseState::Likely,
        Kept::No => LeaseState::Evicted,
    }
}

/// Put `more` into an object. What is there already gets the new value.
fn add(object: &mut Json, more: Extra) {
    let Json::Object(fields) = object else {
        return;
    };
    for (key, value) in more {
        match fields.iter_mut().find(|(name, _)| *name == key) {
            Some((_, old)) => *old = value,
            None => fields.push((key, value)),
        }
    }
}

/// How many tokens it will have, rather too many.
fn guess(prompt: &Prompt) -> u64 {
    let messages = prompt.messages.iter().chain(&prompt.tools);
    let bytes: usize = messages.map(|one| to_json_string(one).len()).sum();
    bytes.div_ceil(BYTES_PER_TOKEN) as u64
}

/// For each beginning of a prompt how many messages it has, and its hash. Each builds on the one
/// before, so finding the longest that is known does not need the texts.
fn chain(prompt: &Prompt) -> Vec<(usize, String)> {
    let start = json_object([
        ("model", prompt.model.as_deref().into()),
        ("tools", prompt.tools.clone().unwrap_or(Json::Null)),
    ]);
    let mut hash = Sha256::digest(to_json_string(&start));
    let messages = prompt.messages.iter().enumerate();
    let step = |(at, message): (usize, &Json)| {
        let next = Sha256::new().chain_update(hash);
        hash = next.chain_update(to_json_string(message)).finalize();
        (at + 1, format!("sha256:{}", hex(&hash)))
    };
    messages.map(step).collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        // Writing into a text cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn invalid(hint: &str) -> ErrorEnvelope {
    let message = "Nothing can be kept like this.";
    ErrorEnvelope::new("CTX_LEASE_INVALID", Category::Validation, message, hint).exit(2)
}

fn check_prompt(prompt: &Prompt) -> Result<(), ErrorEnvelope> {
    let is_message = |one: &Json| one.get("role").and_then(Json::as_str).is_some();
    if prompt.messages.is_empty() || !prompt.messages.iter().all(is_message) {
        return Err(invalid(
            "messages: a list of what comes first in each request, as {\"role\": …, \"content\": …}",
        ));
    }
    match prompt.tools {
        None | Some(Json::Array(_)) => Ok(()),
        _ => Err(invalid("tools: is not a list")),
    }
}

fn check(wish: &Wish) -> Result<(), ErrorEnvelope> {
    check_prompt(&wish.prompt)?;
    if wish.priority > TOP_PRIORITY {
        return Err(invalid("priority: 0 to 100"));
    }
    if !(1..=LONGEST_TTL_S).contains(&wish.ttl_s) {
        return Err(invalid("ttl_s: 1 to 86400"));
    }
    Ok(())
}
