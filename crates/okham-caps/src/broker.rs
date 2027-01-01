//! What `capsd` does: it gives every task a token, and tells other daemons whether a
//! token is good (ST-CAP.1).
//!
//! | Method | Who | Answer |
//! |---|---|---|
//! | `task.create` | root | starts `command` in a task of its own, and does not wait for its end |
//! | `task.register` | root, which is `cap task run` | `cap_token` for a task that has its slice |
//! | `task.validate_peer` | daemons | who a process is and what it may do |
//! | `taint.observe` | daemons, with what they are about to give a task | `max_taint_read` from now on |
//! | `taint.check_sink` | daemons, before they do what a caller wants | whether data from outside is in it |
//! | `taint.escalate.request` | everybody for themselves, daemons for others | `grant_id` of a question to a person |
//! | `grant.get` | whoever asked, and daemons | what became of it |
//! | `grant.approve`, `grant.deny` | nobody | an entry in the audit log |
//! | `task.revoke` | root | stops the task, and its token is worth nothing |
//! | `health` | everybody | for `okhamctl doctor` |
//!
//! A daemon asks about the process that called it, and `capsd` looks up itself which task
//! that is. It takes nobody's word for it. After the answer the daemon has to check that
//! the process is still there (`AuthenticatedPeer::still_there`), as before every request.
//!
//! A person has another socket, which no task gets to and only root can open:
//!
//! | Method | Answer |
//! |---|---|
//! | `grant.list` | the questions that are open, the oldest first |
//! | `grant.show` | one of them, in full |
//! | `grant.approve` | allowed, if it is signed ([`crate::human`]) |
//! | `grant.deny` | refused, or taken back |
//!
//! A failure is an answer too: a `databus.error.v1` object in `result`, and never
//! `valid: false`, which could be overlooked.

use crate::grants::{Grants, Request, State};
use crate::manifest::Manifest;
use crate::peer;
use crate::sandbox::{running, see_it_end, slice_dir};
use crate::sink::{self, Action, Lookup};
use crate::start::Starter;
use crate::token::{Grant, Key};
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{identify, pin_process, Caller, CgroupReader, PeerCredentials};
use okham_core::auth::{task_slice, OKHAM_SLICE};
use okham_core::auth::{AuthError, ProcCgroupReader};
use okham_core::health::{HealthReporter, HealthStatus};
use okham_core::ids::{GrantId, TaskId, Ulid};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_core::redact;
use okham_core::schema::Timestamp;
use okham_core::seams::AuditEvent;
use okham_core::taint::{Taint, TaintLevel};
use okham_databus::error::{Category, ErrorEnvelope};
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Where the control groups are.
pub const CGROUPS: &str = "/sys/fs/cgroup";

const SECOND: u64 = 1_000_000_000;

/// Questions in one answer. An agent wants to know about its last ones.
const LISTED: usize = 20;

/// Somebody tried to answer who is no person.
const ATTEMPT: &str = "CAP_UNAUTHORIZED_GRANT_ATTEMPT";

/// How long a task can take to start. systemd is slow on a machine that has much to do.
const PATIENCE: Duration = Duration::from_secs(20);
/// How often to look whether it has failed.
const LOOK: Duration = Duration::from_millis(250);

type Answer = Result<Json, ErrorEnvelope>;
type Method = fn(&Broker, &Caller, &Json) -> Answer;

/// Makes tokens and checks them.
pub struct Broker {
    key: Key,
    cgroups: PathBuf,
    reader: Box<dyn CgroupReader>,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    audit: Option<AuditTrail>,
    /// Revoked tasks with the inode of their slice. When that is gone, so is the reason to
    /// remember them.
    revoked: Mutex<HashMap<TaskId, u64>>,
    /// The most tainted data that each task was given, with the inode of its slice. It only
    /// goes up.
    read: Mutex<HashMap<TaskId, (u64, TaintLevel)>>,
    lookup: Box<Lookup>,
    grants: Grants,
    /// Users whose programs are daemons, and root.
    daemons: BTreeSet<u32>,
    /// Starts tasks, and where each has a directory for as long as something of it is left.
    starter: Option<(Box<dyn Starter>, PathBuf)>,
    /// Tasks that were started and have no token yet, and then the token.
    waiting: Mutex<HashMap<TaskId, Option<(String, u64)>>>,
    registered: Condvar,
}

/// The methods for each of the two sockets.
#[derive(Debug)]
pub struct Routers {
    /// For daemons, users and agents.
    pub agents: Router,
    /// For a person. Only root may get to it.
    pub human: Router,
}

impl std::fmt::Debug for Broker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Broker").finish_non_exhaustive()
    }
}

fn usage(message: &str) -> ErrorEnvelope {
    let hint = "DESIGN.md 3.6.2 has the methods of capsd.";
    ErrorEnvelope::new("CAP_USAGE", Category::Validation, message, hint).exit(2)
}

pub(crate) fn not_found(task: &TaskId) -> ErrorEnvelope {
    let message = format!("There is no running task {task}.");
    let hint = "It may have ended already.";
    ErrorEnvelope::new("CAP_TASK_NOT_FOUND", Category::NotFound, &message, hint).exit(1)
}

pub(crate) fn denied(code: &str, message: &str, hint: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(code, Category::Permission, message, hint).exit(126)
}

fn revoked() -> ErrorEnvelope {
    let hint = "It was stopped with `cap task revoke`.";
    denied("CAP_TOKEN_REVOKED", "This task was revoked.", hint)
}

fn text<'a>(params: &'a Json, key: &str) -> Result<&'a str, ErrorEnvelope> {
    let value = params.get(key).and_then(Json::as_str);
    value.ok_or_else(|| usage(&format!("{key:?} has to be a text.")))
}

fn task(params: &Json) -> Result<TaskId, ErrorEnvelope> {
    let task = TaskId::parse_canonical(text(params, "task_id")?).ok();
    let task = task.filter(TaskId::is_ulid);
    task.ok_or_else(|| usage("\"task_id\" is not a task id."))
}

fn root_only(caller: &Caller) -> Result<(), ErrorEnvelope> {
    match caller {
        Caller::Host { credentials } if credentials.uid == 0 => Ok(()),
        _ => Err(denied(
            "CAP_PERMISSION_DENIED",
            "Only root starts and stops tasks.",
            "Use `cap task run` or `cap task revoke` as root.",
        )),
    }
}

impl Broker {
    /// With the control groups in `cgroups`, which is [`CGROUPS`] outside of tests.
    pub fn new(key: Key, cgroups: &Path) -> Self {
        Self {
            key,
            cgroups: cgroups.to_path_buf(),
            reader: Box::new(ProcCgroupReader),
            clock: Box::new(|| Timestamp::now().wall_ns() / SECOND),
            audit: None,
            revoked: Mutex::default(),
            read: Mutex::default(),
            lookup: Box::new(|path, name, buffer| rustix::fs::lgetxattr(path, name, buffer)),
            grants: Grants::new(PathBuf::new()),
            daemons: [0].into(),
            starter: None,
            waiting: Mutex::default(),
            registered: Condvar::new(),
        }
    }

    /// With another source for the control group of a process. For tests.
    pub fn with_cgroup_reader(mut self, reader: Box<dyn CgroupReader>) -> Self {
        self.reader = reader;
        self
    }

    /// With another clock, in seconds since 1970. For tests.
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// With another source for the attributes of files. For tests.
    pub fn with_lookup(mut self, lookup: Box<Lookup>) -> Self {
        self.lookup = lookup;
        self
    }

    /// With the file that has the public key of the person. Without it nobody can allow
    /// anything.
    pub fn with_human_key(mut self, file: PathBuf) -> Self {
        self.grants = Grants::new(file);
        self
    }

    /// With the users that daemons run as. They can ask about others. Without it that is root.
    pub fn with_daemons(mut self, uids: BTreeSet<u32>) -> Self {
        self.daemons = uids;
        self
    }

    /// With somebody who starts tasks. In `tasks` every running task has a directory.
    pub fn with_starter(mut self, starter: Box<dyn Starter>, tasks: &Path) -> Self {
        self.starter = Some((starter, tasks.to_path_buf()));
        self
    }

    /// Write down which tokens were made, refused and revoked.
    pub fn with_audit(mut self, audit: AuditTrail) -> Self {
        self.audit = Some(audit);
        self
    }

    /// The methods for daemons, users and agents. See [`Broker::routers`].
    pub fn router(self) -> Router {
        self.routers().agents
    }

    /// The methods for each `IpcServer`.
    pub fn routers(self) -> Routers {
        const AGENTS: [(&str, Method); 11] = [
            ("task.create", Broker::create),
            ("task.register", Broker::register),
            ("task.validate_peer", Broker::validate_peer),
            ("task.revoke", Broker::revoke),
            ("taint.observe", Broker::observe),
            ("taint.check_sink", Broker::check_sink),
            ("taint.escalate.request", Broker::escalate),
            ("grant.get", Broker::get),
            ("grant.list", Broker::list_own),
            ("grant.approve", |broker, caller, params| {
                Err(broker.attempt(caller, "grant.approve", params))
            }),
            ("grant.deny", |broker, caller, params| {
                Err(broker.attempt(caller, "grant.deny", params))
            }),
        ];
        const HUMAN: [(&str, Method); 4] = [
            ("grant.list", Broker::list),
            ("grant.show", Broker::show),
            ("grant.approve", Broker::approve),
            ("grant.deny", Broker::deny),
        ];
        let broker = Arc::new(self);
        let mut agents = Router::new();
        for (name, method) in AGENTS {
            let broker = Arc::clone(&broker);
            agents.register(name, move |caller, params| {
                let answer = method(&broker, caller, params);
                Ok(answer.unwrap_or_else(|error| error.to_json()))
            });
        }
        HealthReporter::new("capsd").register(&mut agents, HealthStatus::default);
        let mut human = Router::new();
        for (name, method) in HUMAN {
            let broker = Arc::clone(&broker);
            human.register(name, move |caller, params| {
                // The socket lets in nobody else. This is for the day when it does.
                let answer = if own(caller) {
                    method(&broker, caller, params)
                } else {
                    Err(broker.attempt(caller, name, params))
                };
                Ok(answer.unwrap_or_else(|error| error.to_json()))
            });
        }
        Routers { agents, human }
    }

    fn is_daemon(&self, caller: &Caller) -> bool {
        matches!(caller, Caller::Host { credentials } if self.daemons.contains(&credentials.uid))
    }

    fn daemons_only(&self, caller: &Caller) -> Result<(), ErrorEnvelope> {
        if self.is_daemon(caller) {
            return Ok(());
        }
        Err(denied(
            "CAP_PERMISSION_DENIED",
            "Only the okham daemons ask this.",
            "Use the command of the daemon, such as `plan` or `obj`.",
        ))
    }

    /// The inode of the slice of a task, if it has one.
    fn inode(&self, task: &TaskId) -> Option<u64> {
        let slice = std::fs::symlink_metadata(slice_dir(&self.cgroups, task));
        slice.ok().filter(|slice| slice.is_dir()).map(|s| s.ino())
    }

    fn is_revoked(&self, task: &TaskId, inode: u64) -> bool {
        let revoked = self.revoked.lock().unwrap_or_else(PoisonError::into_inner);
        revoked.get(task) == Some(&inode)
    }

    fn write(&self, kind: &str, event: &AuditEvent) -> Result<(), String> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        let written = audit.record(kind, event);
        written.map_err(|error| format!("The audit log cannot be written: {error}."))
    }

    /// What a question is part of. Only a daemon is believed: nobody else gets into the trace
    /// of another one's plan.
    fn trace(&self, caller: &Caller, params: &Json) -> Result<Option<String>, ErrorEnvelope> {
        match params.get("trace_id") {
            Some(Json::String(trace)) if self.is_daemon(caller) => {
                let run = trace
                    .strip_prefix("tr-")
                    .and_then(|run| Ulid::parse(run).ok());
                let run = run.ok_or_else(|| usage("\"trace_id\" is not a trace."))?;
                Ok(Some(format!("tr-{run}")))
            }
            _ => Ok(None),
        }
    }

    fn note(&self, kind: &str, event: &AuditEvent) {
        if let Err(error) = self.write(kind, event) {
            eprintln!("capsd: {error}");
        }
    }

    /// Start a task for somebody who does not wait for its end.
    fn create(&self, caller: &Caller, params: &Json) -> Answer {
        root_only(caller)?;
        let Some((starter, _)) = &self.starter else {
            return Err(crate::init_failed("This capsd cannot start tasks."));
        };
        let command = match params.get("command") {
            Some(Json::Array(words)) if !words.is_empty() => {
                let word = |word: &Json| {
                    word.as_str()
                        .filter(|word| !word.contains('\0'))
                        .map(str::to_string)
                };
                words.iter().map(word).collect::<Option<Vec<_>>>()
            }
            _ => None,
        };
        let command = command.ok_or_else(|| usage("\"command\" has to be a list of texts."))?;
        let manifest = text(params, "manifest")?;
        let task = Manifest::parse(manifest, (self.clock)())?.task_id;
        // With its name, or `cap` would make another one.
        let Ok(Json::Object(mut fields)) = parse_json(manifest) else {
            return Err(usage("\"manifest\" has to be JSON."));
        };
        fields.retain(|(name, _)| name != "task_id");
        fields.push(("task_id".to_string(), task.as_str().into()));
        {
            let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            if self.inode(&task).is_some() || waiting.contains_key(&task) {
                return Err(running(&task));
            }
            waiting.insert(task.clone(), None);
        }
        let started = starter.start(&task, &to_json_string(&Json::Object(fields)), &command);
        let token = started.and_then(|()| self.token_of(&task, &**starter));
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.remove(&task);
        let (token, expires_at) = token?;
        drop(waiting);
        starter.started(&task);
        Ok(json_object([
            ("ok", true.into()),
            ("task_id", task.as_str().into()),
            ("cap_token", token.into()),
            (
                "cgroup_path",
                format!("/{OKHAM_SLICE}/{}", task_slice(&task)).into(),
            ),
            ("apparmor_profile", crate::apparmor::name(&task).into()),
            ("expires_at", time(expires_at)),
        ]))
    }

    /// The token of a task that was just started, as soon as its `cap` has it.
    fn token_of(
        &self,
        task: &TaskId,
        starter: &dyn Starter,
    ) -> Result<(String, u64), ErrorEnvelope> {
        let end = Instant::now() + PATIENCE;
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(Some(token)) = waiting.get(task) {
                return Ok(token.clone());
            }
            if Instant::now() >= end {
                let seconds = PATIENCE.as_secs();
                let why = format!("The task has not started within {seconds} s.");
                return Err(crate::init_failed(&why));
            }
            let woken = self.registered.wait_timeout(waiting, LOOK);
            let (now, late) = woken.unwrap_or_else(PoisonError::into_inner);
            waiting = now;
            if late.timed_out() {
                // Not while this is held: `cap` could not register then.
                drop(waiting);
                let failure = starter.failure(task);
                waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
                if let (Some(why), Some(None)) = (failure, waiting.get(task)) {
                    return Err(why);
                }
            }
        }
    }

    fn register(&self, caller: &Caller, params: &Json) -> Answer {
        root_only(caller)?;
        let task = task(params)?;
        let now = (self.clock)();
        let manifest = Manifest::parse_for(&task, text(params, "manifest")?, now)?;
        let inode = self.inode(&task).ok_or_else(|| not_found(&task))?;
        if self.is_revoked(&task, inode) {
            return Err(revoked());
        }
        let grant = Grant {
            task_id: task.clone(),
            cgroup_inode: inode,
            issued_at: now,
            // The task is stopped by then. This is never later than its manifest.
            expires_at: now.saturating_add(manifest.budgets.wall_time_s),
            capabilities: manifest.capabilities(),
        };
        let token = self.key.sign(&grant)?;
        let expires_at = time(grant.expires_at);
        let detail = json_object([
            ("expires_at", expires_at.clone()),
            ("capabilities", grant.capabilities),
        ]);
        // What cannot be written down is not done.
        self.write("issued", &AuditEvent::new(&task, "token.issued", detail))
            .map_err(|error| crate::init_failed(&error))?;
        // A task reads its files, its input and the network itself, and nobody sees that.
        self.raise(&task, inode, TaintLevel::External);
        {
            let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(waits) = waiting.get_mut(&task) {
                *waits = Some((token.clone(), grant.expires_at));
                self.registered.notify_all();
            }
        }
        Ok(json_object([
            ("ok", true.into()),
            ("task_id", task.as_str().into()),
            ("cap_token", token.into()),
            ("expires_at", expires_at),
        ]))
    }

    fn validate_peer(&self, caller: &Caller, params: &Json) -> Answer {
        self.daemons_only(caller)?;
        let pid = params.get("pid").and_then(Json::as_i64);
        let pid = pid.and_then(|pid| u32::try_from(pid).ok());
        let pid = pid.ok_or_else(|| usage("\"pid\" has to be the number of a process."))?;
        let token = text(params, "cap_token")?;
        let mut peer = None;
        self.check(pid, token, &mut peer).map_err(|error| {
            let detail = json_object([("pid", pid.into()), ("error", error.code.as_str().into())]);
            let what = "token.refused";
            // Counted for each task, so that none can hide what others do.
            match &peer {
                Some(task) => self.note(task.as_str(), &AuditEvent::new(task, what, detail)),
                None => self.note("host", &AuditEvent::on_host(what, detail)),
            }
            error
        })
    }

    /// `peer` becomes the task of the process as soon as that is known.
    fn check(&self, pid: u32, token: &str, peer: &mut Option<TaskId>) -> Answer {
        let no_task = |error: AuthError| {
            let message = format!("The process {pid} is in no running task: {error}.");
            let hint = "Only processes that `cap task run` started have a token.";
            denied("CAP_PEER_NOT_IN_TASK", &message, hint)
        };
        let pin = pin_process(pid).map_err(no_task)?;
        let file = self.reader.read(pid).map_err(no_task)?;
        // Which user it is makes no difference here.
        let credentials = PeerCredentials {
            pid,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let caller = identify(&credentials, &file).map_err(no_task)?;
        let task = caller.task_id();
        let task = task.ok_or_else(|| no_task(AuthError::NoTaskSlice))?;
        *peer = Some(task.clone());
        let inode = self.inode(task);
        // Alive now means alive all along, so all of this was about one process.
        if !pin.is_alive() {
            return Err(no_task(AuthError::PeerExited));
        }
        let inode = inode.ok_or_else(|| no_task(AuthError::NoTaskSlice))?;

        let grant = self.key.verify(token, (self.clock)())?;
        if grant.task_id != *task || grant.cgroup_inode != inode {
            return Err(ErrorEnvelope::new(
                "CAP_TOKEN_MISMATCH",
                Category::Security,
                "This token belongs to another task.",
                "A task finds its own token in OKHAM_CAP_TOKEN.",
            )
            .exit(126));
        }
        if self.is_revoked(task, inode) {
            return Err(revoked());
        }
        Ok(json_object([
            ("ok", true.into()),
            ("valid", true.into()),
            ("task_id", task.as_str().into()),
            ("capabilities", grant.capabilities),
            ("expires_at", time(grant.expires_at)),
            ("max_taint_read", self.read_by(task, inode).name().into()),
        ]))
    }

    /// Join `level` to what a task was given. Gives back the result.
    fn raise(&self, task: &TaskId, inode: u64, level: TaintLevel) -> TaintLevel {
        let mut read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        read.retain(|task, (inode, _)| self.inode(task) == Some(*inode));
        let known = read.entry(task.clone()).or_insert((inode, level));
        known.1 = known.1.max(level);
        known.1
    }

    /// A `capsd` that was started again does not know any more, so it expects the worst.
    fn read_by(&self, task: &TaskId, inode: u64) -> TaintLevel {
        let read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        match read.get(task) {
            Some((of, level)) if *of == inode => *level,
            _ => TaintLevel::RestrictedSecret,
        }
    }

    /// A daemon says what it is about to give to a task. Nobody can lower anything here.
    fn observe(&self, caller: &Caller, params: &Json) -> Answer {
        self.daemons_only(caller)?;
        let task = task(params)?;
        let level = TaintLevel::from_name(text(params, "level")?);
        let level = level.ok_or_else(|| usage("\"level\" is not a level of caps.taint.v1."))?;
        let inode = self.inode(&task).ok_or_else(|| not_found(&task))?;
        let level = self.raise(&task, inode, level.max(self.read_by(&task, inode)));
        Ok(json_object([
            ("ok", true.into()),
            ("max_taint_read", level.name().into()),
        ]))
    }

    /// Whether an action may be done with what it was made from. The answer to anything that
    /// cannot be found out is no.
    fn check_sink(&self, caller: &Caller, params: &Json) -> Answer {
        self.daemons_only(caller)?;
        let owner = text(params, "owner")?;
        let trace = self.trace(caller, params)?;
        let about = |kind: &str, detail: Json| AuditEvent {
            trace_id: trace.clone(),
            ..AuditEvent::on_host(kind, detail)
        };
        let (mut action, inputs) = action(owner, params)?;
        let grant = match params.get("grant_id") {
            None | Some(Json::Null) => None,
            Some(_) => Some(grant_id(params)?),
        };
        let (taint, unknown) = self.taint(&action, owner, inputs);
        let clean = !taint.is_at_least(TaintLevel::External);
        if !clean && grant.is_some() {
            action = action.with_files();
        }
        let digest = action.digest();
        let detail = |more: (&str, Json)| {
            json_object([
                ("action", redacted(action.json())),
                ("action_digest", digest.as_str().into()),
                ("taint", taint.level().name().into()),
                more,
            ])
        };
        let refused = match (&grant, unknown) {
            _ if clean => None,
            (Some(id), _) => {
                let write = |_: &Request| {
                    let detail = detail(("grant_id", id.as_str().into()));
                    // Counted for each grant, so that nobody can hide that it was used.
                    self.must_write(id.as_str(), &about("taint.granted", detail))
                };
                let spent = self.grants.spend(id, &action, (self.clock)(), &write);
                spent.err()
            }
            (None, Some(why)) => Some(format!(
                "It could not be found out where this is from: {why}."
            )),
            (None, None) => Some(match taint.url().or(taint.source()) {
                Some(origin) => format!("This was made from what came from outside: {origin}."),
                None => "This was made from what came from outside.".to_string(),
            }),
        };
        let mut answer = vec![
            ("ok".to_string(), true.into()),
            ("allowed".to_string(), refused.is_none().into()),
            ("grant_required".to_string(), (!clean).into()),
            ("action_digest".to_string(), digest.as_str().into()),
            // A permission changes nothing about where it is from.
            (
                "taint".to_string(),
                parse_json(&taint.to_json()).unwrap_or(Json::Null),
            ),
        ];
        if let Some(why) = refused {
            self.note(
                owner,
                &about("taint.blocked", detail(("why", why.as_str().into()))),
            );
            answer.push(("code".to_string(), "CAP_TAINT_EXEC_DENIED".into()));
            answer.push(("why".to_string(), why.into()));
        }
        Ok(Json::Object(answer))
    }

    /// How far an action can be trusted that `owner` wants to do, and what could not be found
    /// out about it.
    fn taint(&self, action: &Action, owner: &str, inputs: &[Json]) -> (Taint, Option<String>) {
        // A task reads what it wants, so what it says about its inputs is not enough.
        let by = match owner.strip_prefix("task:").map(TaskId::parse_canonical) {
            None => TaintLevel::TrustedSystem,
            Some(Ok(task)) => match self.inode(&task) {
                Some(inode) => self.read_by(&task, inode),
                None => TaintLevel::RestrictedSecret,
            },
            Some(Err(_)) => TaintLevel::RestrictedSecret,
        };
        match sink::taint(action, inputs, &self.lookup) {
            Ok(taint) => (taint.join(&Taint::from_level(by)), None),
            Err(why) => (Taint::from_level(TaintLevel::External), Some(why)),
        }
    }

    /// For what may only happen when it is in the audit log.
    fn must_write(&self, kind: &str, event: &AuditEvent) -> Result<(), String> {
        if self.audit.is_none() {
            return Err("There is no audit log".to_string());
        }
        self.write(kind, event)
    }

    /// Somebody wants to answer a question at the wrong place.
    fn attempt(&self, caller: &Caller, method: &str, params: &Json) -> ErrorEnvelope {
        let owner = peer::owner(caller);
        let id = grant_id(params).ok().map(|id| id.as_str().to_string());
        let detail = json_object([
            ("code", ATTEMPT.into()),
            ("method", method.into()),
            ("caller", owner.as_str().into()),
            ("pid", caller.credentials().pid.into()),
            ("grant_id", id.into()),
        ]);
        let event = AuditEvent::on_host("grant.attempt", detail);
        self.note(&format!("attempt {owner}"), &event);
        denied(
            ATTEMPT,
            "Only a person can answer this, and not here. The attempt was written down.",
            "Wait for the answer, or go on without this. A person uses `sudo cap-human grant`.",
        )
    }

    /// Ask a person.
    fn escalate(&self, caller: &Caller, params: &Json) -> Answer {
        let own = peer::owner(caller);
        let owner = match params.get("owner") {
            None | Some(Json::Null) => own,
            Some(owner) if owner.as_str() == Some(&own) || self.is_daemon(caller) => {
                text(params, "owner")?.to_string()
            }
            Some(_) => {
                let hint = "Leave out \"owner\".";
                let message = "Nobody can ask for somebody else.";
                return Err(denied("CAP_PERMISSION_DENIED", message, hint));
            }
        };
        if let Caller::Task { task_id, .. } = caller {
            let token = text(params, "cap_token")?;
            let mut peer = None;
            self.check(caller.credentials().pid, token, &mut peer)?;
            if peer.as_ref() != Some(task_id) {
                return Err(not_found(task_id));
            }
        }
        let reason = params.get("reason").and_then(Json::as_str);
        let reason = reason.unwrap_or_default();
        let (action, inputs) = action(&owner, params)?;
        if !action.is_readable() {
            let most = sink::MAX_ACTION / 1024;
            let why = format!("It is longer than {most} KiB, and nobody can check that");
            return Err(refused(&why));
        }
        let (taint, _) = self.taint(&action, &owner, inputs);
        let trace = self.trace(caller, params)?;
        let write = |request: &Request| {
            let detail = json_object([
                ("grant_id", request.id.as_str().into()),
                ("action", redacted(request.action.json())),
                ("action_digest", request.action.digest().into()),
                ("taint", request.taint.level().name().into()),
                ("reason", redact::text(&request.reason).into()),
            ]);
            let mut event = AuditEvent::on_host("grant.requested", detail);
            event.trace_id.clone_from(&trace);
            self.must_write(request.id.as_str(), &event)
        };
        let action = action.with_files();
        let now = (self.clock)();
        let asked = self.grants.ask(&owner, action, taint, reason, now, &write);
        let asked = asked.map_err(|why| refused(&why))?;
        Ok(brief(&asked))
    }

    /// What became of a question. It does not have the digest of the action, which would tell
    /// something about files that are closed to the caller.
    fn get(&self, caller: &Caller, params: &Json) -> Answer {
        let found = self.grants.get(&grant_id(params)?, (self.clock)());
        let may =
            |request: &Request| self.is_daemon(caller) || request.owner == peer::owner(caller);
        found
            .filter(may)
            .map(|request| brief(&request))
            .ok_or_else(no_question)
    }

    /// The questions of the caller, and what became of them.
    fn list_own(&self, caller: &Caller, params: &Json) -> Answer {
        let pending = match params.get("pending") {
            None | Some(Json::Null | Json::Bool(false)) => false,
            Some(Json::Bool(true)) => true,
            Some(_) => return Err(usage("\"pending\" is true or false.")),
        };
        let mut own = self.grants.of(&peer::owner(caller), (self.clock)());
        own.retain(|request| !pending || request.state == State::Pending);
        let older = own.len().saturating_sub(LISTED);
        let one = |request: &Request| {
            let mut fields = vec![
                ("grant_id".to_string(), request.id.as_str().into()),
                ("state".to_string(), request.state.name().into()),
                ("asked_at".to_string(), time(request.asked_at)),
                ("starts_with".to_string(), start_of(request).into()),
            ];
            let why = request.state.why();
            fields.extend(why.map(|why| ("why".to_string(), why.into())));
            Json::Object(fields)
        };
        let grants = Json::Array(own.iter().skip(older).map(one).collect());
        let mut answer = vec![
            ("ok".to_string(), true.into()),
            ("grants".to_string(), grants),
        ];
        if older > 0 {
            answer.push(("older".to_string(), older.into()));
        }
        Ok(Json::Object(answer))
    }

    fn list(&self, _: &Caller, _: &Json) -> Answer {
        let all = self.grants.list((self.clock)());
        let one = |request: &Request| {
            let mut fields = vec![
                ("grant_id".to_string(), request.id.as_str().into()),
                ("state".to_string(), request.state.name().into()),
                ("owner".to_string(), request.owner.as_str().into()),
                ("asked_at".to_string(), time(request.asked_at)),
            ];
            // `grant.show` has all of it.
            fields.push(("starts_with".to_string(), start_of(request).into()));
            Json::Object(fields)
        };
        let grants = Json::Array(all.iter().map(one).collect());
        Ok(json_object([("ok", true.into()), ("grants", grants)]))
    }

    fn show(&self, _: &Caller, params: &Json) -> Answer {
        let request = self.grants.get(&grant_id(params)?, (self.clock)());
        let request = request.ok_or_else(no_question)?;
        let Json::Object(mut fields) = brief(&request) else {
            return Err(no_question());
        };
        let taint = parse_json(&request.taint.to_json()).unwrap_or(Json::Null);
        for (name, value) in [
            ("owner", request.owner.as_str().into()),
            ("action", request.action.json().clone()),
            ("action_digest", request.action.digest().into()),
            ("taint", taint),
            ("reason", request.reason.as_str().into()),
            ("asked_at", time(request.asked_at)),
        ] {
            fields.push((name.to_string(), value));
        }
        Ok(Json::Object(fields))
    }

    fn approve(&self, _: &Caller, params: &Json) -> Answer {
        let (id, signature) = (grant_id(params)?, text(params, "signature")?);
        let until = params.get("expires_at").and_then(Json::as_i64);
        let until = until.and_then(|until| u64::try_from(until).ok());
        let until = until.ok_or_else(|| usage("\"expires_at\" has to be a time in seconds."))?;
        self.resolve(&id, "approved", |write| {
            let now = (self.clock)();
            self.grants.approve(&id, until, signature, now, write)
        })
    }

    fn deny(&self, _: &Caller, params: &Json) -> Answer {
        let (id, reason) = (grant_id(params)?, text(params, "reason")?);
        self.resolve(&id, "denied", |write| {
            self.grants.deny(&id, reason, (self.clock)(), write)
        })
    }

    /// Write down what a person decided, before it counts, and what was not accepted.
    fn resolve(
        &self,
        id: &GrantId,
        decision: &str,
        decide: impl FnOnce(&crate::grants::Write<'_>) -> Result<Request, String>,
    ) -> Answer {
        let audit_id = Cell::new(None);
        let decided = decide(&|request: &Request| {
            let detail = json_object([
                ("grant_id", id.as_str().into()),
                ("owner", request.owner.as_str().into()),
                ("action_digest", request.action.digest().into()),
                ("why", request.state.why().map(redact::text).into()),
                (
                    "expires_at",
                    request.state.until().map(time).unwrap_or(Json::Null),
                ),
            ]);
            let event = AuditEvent::on_host(&format!("grant.{decision}"), detail);
            audit_id.set(Some(event.event_id.as_str().to_string()));
            self.must_write(id.as_str(), &event)
        });
        let request = decided.map_err(|why| {
            let detail = json_object([
                ("grant_id", id.as_str().into()),
                ("decision", decision.into()),
                ("why", why.as_str().into()),
            ]);
            self.note(
                "refused answers",
                &AuditEvent::on_host("grant.refused", detail),
            );
            refused(&why)
        })?;
        Ok(json_object([
            ("ok", true.into()),
            ("grant_id", id.as_str().into()),
            ("decision", decision.into()),
            ("audit_id", audit_id.take().into()),
            (
                "expires_at",
                request.state.until().map(time).unwrap_or(Json::Null),
            ),
        ]))
    }

    fn revoke(&self, caller: &Caller, params: &Json) -> Answer {
        root_only(caller)?;
        let task = task(params)?;
        let inode = self.inode(&task).ok_or_else(|| not_found(&task))?;
        {
            let mut revoked = self.revoked.lock().unwrap_or_else(PoisonError::into_inner);
            revoked.retain(|task, inode| self.inode(task) == Some(*inode));
            // First, so that the token is worth nothing whatever comes next.
            revoked.insert(task.clone(), inode);
        }
        let event = AuditEvent::new(&task, "token.revoked", Json::Null);
        self.note("revoked", &event);
        crate::sandbox::kill(&self.cgroups, &task)?;
        Ok(json_object([
            ("ok", true.into()),
            ("revoked", true.into()),
            ("cleared", self.is_cleared(&task).into()),
        ]))
    }

    /// Wait until nothing is left of a task that was stopped. Its `cap` takes the AppArmor
    /// profile out of the kernel, and removes the directory after that.
    fn is_cleared(&self, task: &TaskId) -> bool {
        let Some((starter, tasks)) = &self.starter else {
            return false;
        };
        see_it_end(&self.cgroups, tasks, task) || {
            starter.clear(task);
            see_it_end(&self.cgroups, tasks, task)
        }
    }
}

/// The action in a question, and what it was made from.
fn action<'a>(owner: &str, params: &'a Json) -> Result<(Action, &'a [Json]), ErrorEnvelope> {
    let what = params.get("action").unwrap_or(&Json::Null);
    let action = Action::new(text(params, "sink")?, owner, what).ok_or_else(|| {
        let known = sink::SINKS.join(", ");
        usage(&format!(
            "\"action\" has to be an object, and \"sink\" one of: {known}."
        ))
    })?;
    let inputs = match params.get("inputs") {
        None | Some(Json::Null) => &[][..],
        Some(Json::Array(inputs)) => inputs,
        Some(_) => return Err(usage("\"inputs\" has to be a list.")),
    };
    Ok((action, inputs))
}

fn grant_id(params: &Json) -> Result<GrantId, ErrorEnvelope> {
    let id = GrantId::parse_canonical(text(params, "grant_id")?).ok();
    id.ok_or_else(|| usage("\"grant_id\" looks like gr-, and 26 letters."))
}

/// Whether it is the user that `capsd` runs as, which is root, and no task.
fn own(caller: &Caller) -> bool {
    let own = rustix::process::geteuid().as_raw();
    matches!(caller, Caller::Host { credentials } if [0, own].contains(&credentials.uid))
}

fn refused(why: &str) -> ErrorEnvelope {
    let hint = "`sudo cap-human grant list` has the questions that wait.";
    denied(
        "CAP_GRANT_REFUSED",
        &format!("{}.", why.trim_end_matches('.')),
        hint,
    )
}

fn no_question() -> ErrorEnvelope {
    let message = "There is no such question to a person.";
    let hint = "They are gone when capsd starts again. Ask again.";
    ErrorEnvelope::new("CAP_GRANT_NOT_FOUND", Category::NotFound, message, hint).exit(1)
}

fn start_of(request: &Request) -> String {
    let what = to_json_string(request.action.json().get("what").unwrap_or(&Json::Null));
    what.chars().take(200).collect()
}

/// What everybody may know who asked.
fn brief(request: &Request) -> Json {
    json_object([
        ("ok", true.into()),
        ("grant_id", request.id.as_str().into()),
        ("state", request.state.name().into()),
        ("why", request.state.why().into()),
        (
            "expires_at",
            request.state.until().map(time).unwrap_or(Json::Null),
        ),
    ])
}

/// For the audit log: a command can hold a password.
fn redacted(json: &Json) -> Json {
    match json {
        Json::String(text) => redact::text(text).into(),
        Json::Array(items) => Json::Array(items.iter().map(redacted).collect()),
        Json::Object(fields) => {
            let field = |(key, value): &(String, Json)| (key.clone(), redacted(value));
            Json::Object(fields.iter().map(field).collect())
        }
        other => other.clone(),
    }
}

fn time(seconds: u64) -> Json {
    let time = Timestamp::from_parts(seconds.saturating_mul(SECOND), 0);
    time.to_rfc3339().into()
}
