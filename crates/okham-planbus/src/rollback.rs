//! What `planbusd` asks `rollbackd` for (ST-RLB.15, `DESIGN.md` ADR-65).
//!
//! [`RollbackCloneBackend`] is the [`CloneBackend`] of every plan as soon as there is a
//! `rollbackd`, and its [`Undo`]. [`wire`] is how both sides write what goes over the socket.

use okham_core::ids::{CloneId, PlanId, SnapshotId, StepId};
use okham_core::ipc::{json_object, IpcClient, Json};
use okham_core::seams::{
    CloneBackend, CloneCommand, CloneDiff, CloneInfo, CloneRequest, ExecOutcome, SeamError,
};
use okham_databus::error::ErrorEnvelope;
use std::fmt;
use std::path::{Path, PathBuf};

/// Where `rollbackd` listens.
pub const SOCKET: &str = "/run/okham/rollback/rollback.sock";

/// Why a state was not kept, or nothing was undone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoUndo {
    /// This file system cannot do it.
    Unsupported(String),
    /// There is no room.
    Full(String),
    /// It would be wrong, or it is not the time for it. Nothing was changed.
    Refused(String),
    /// Nobody answers. Nothing was changed.
    Gone(String),
    /// It went wrong, and something may have changed.
    Failed(String),
}

impl fmt::Display for NoUndo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (NoUndo::Unsupported(why)
        | NoUndo::Full(why)
        | NoUndo::Refused(why)
        | NoUndo::Gone(why)
        | NoUndo::Failed(why)) = self;
        f.write_str(why.trim_end_matches('.'))
    }
}

/// What an undo did.
#[derive(Debug, Clone, PartialEq)]
pub struct Undone {
    /// What is still different from before, and why.
    pub left: Vec<String>,
    /// Nothing has changed yet. It happens when the machine starts the next time.
    pub reboot_required: bool,
    /// Packages do not fit to the files. Somebody has to look at it.
    pub error: Option<String>,
    /// All of it, as `rollback.undo.v1`.
    pub detail: Json,
}

impl Default for Undone {
    fn default() -> Self {
        Self {
            left: Vec::new(),
            reboot_required: false,
            error: None,
            detail: Json::Null,
        }
    }
}

impl Undone {
    /// Whether everything that can be seen is as it was before.
    pub fn complete(&self) -> bool {
        self.left.is_empty() && !self.reboot_required && self.error.is_none()
    }
}

/// Keeps states of the system and goes back to them.
pub trait Undo: Send + Sync {
    /// Whether there is a way back on this system at all.
    ///
    /// # Errors
    ///
    /// Says why there is none.
    fn ready(&self) -> Result<(), NoUndo>;

    /// Keep the state of now: before a step, or `after` it.
    ///
    /// # Errors
    ///
    /// Nothing was kept.
    fn keep(
        &self,
        owner: &str,
        plan: &PlanId,
        step: &StepId,
        after: bool,
    ) -> Result<SnapshotId, NoUndo>;

    /// Say whether the steps of these states went well. They expire from then on.
    ///
    /// # Errors
    ///
    /// Nobody has heard it.
    fn mark(&self, ids: &[SnapshotId], passed: bool) -> Result<(), NoUndo>;

    /// Take back what changed between two states. What others have changed since is not
    /// touched. With `only` neither is what belongs to somebody else than this user.
    ///
    /// # Errors
    ///
    /// Nothing was changed, except after [`NoUndo::Failed`].
    fn undo(
        &self,
        before: &SnapshotId,
        after: &SnapshotId,
        only: Option<u32>,
    ) -> Result<Undone, NoUndo>;
}

/// What `rollbackd` can do for plans.
///
/// Every call has a connection of its own, because a command in a clone can take an hour and
/// somebody has to be able to destroy the clone meanwhile.
#[derive(Debug, Clone)]
pub struct RollbackCloneBackend {
    socket: PathBuf,
}

/// Said about a file system that keeps no older state.
const NEEDS: &str = "undo needs / on btrfs or ZFS";

type Seam<T> = Result<T, SeamError>;

impl RollbackCloneBackend {
    /// The daemon at `socket`. It need not be there yet.
    pub fn new(socket: &Path) -> Self {
        Self {
            socket: socket.to_path_buf(),
        }
    }

    fn call(&self, method: &str, clone: Option<&CloneId>, mut params: Json) -> Seam<Json> {
        if let (Json::Object(fields), Some(clone)) = (&mut params, clone) {
            fields.push(("clone_id".to_string(), clone.as_str().into()));
        }
        let failed = |error: &dyn std::fmt::Display| {
            SeamError::Unavailable(format!("rollbackd does not answer: {error}"))
        };
        let mut client = IpcClient::connect(&self.socket).map_err(|error| failed(&error))?;
        let answer = client.call(method, Some(params));
        let answer = answer.map_err(|error| failed(&error))?;
        let nobody = CloneId::generate();
        match wire::seam_error(&answer, clone.unwrap_or(&nobody)) {
            Some(error) => Err(error),
            None => Ok(answer),
        }
    }
}

impl RollbackCloneBackend {
    fn ask(&self, method: &str, params: Json) -> Result<Json, NoUndo> {
        let mut client = IpcClient::connect(&self.socket)
            .map_err(|error| NoUndo::Gone(format!("rollbackd does not answer: {error}")))?;
        // From here on it may do what it was asked.
        let answer = client.call(method, Some(params));
        let answer =
            answer.map_err(|error| NoUndo::Failed(format!("rollbackd did not answer: {error}")))?;
        let Some(error) = ErrorEnvelope::from_json(&answer) else {
            return Ok(answer);
        };
        let why = error.message;
        Err(match error.code.as_str() {
            "RLB_UNSUPPORTED" => NoUndo::Unsupported(why),
            "RLB_POOL_FULL" => NoUndo::Full(why),
            "RLB_CHANGED" | "RLB_BUSY" | "RLB_REFUSED" | "RLB_NOT_FOUND" | "RLB_USAGE" => {
                NoUndo::Refused(why)
            }
            _ => NoUndo::Failed(why),
        })
    }
}

impl Undo for RollbackCloneBackend {
    fn ready(&self) -> Result<(), NoUndo> {
        let health = self.ask("health", Json::Null)?;
        match health.get("degraded") {
            Some(Json::Bool(true)) => Err(NoUndo::Unsupported(NEEDS.to_string())),
            _ => Ok(()),
        }
    }

    fn keep(
        &self,
        owner: &str,
        plan: &PlanId,
        step: &StepId,
        after: bool,
    ) -> Result<SnapshotId, NoUndo> {
        let kind = if after { "post_step" } else { "pre_step" };
        let params = json_object([
            ("owner", owner.into()),
            ("plan_id", plan.as_str().into()),
            ("step_id", step.as_str().into()),
            ("kind", kind.into()),
        ]);
        let answer = self.ask("snapshot.create", params)?;
        let id = answer.get("snapshot_id").and_then(Json::as_str);
        SnapshotId::parse(id.unwrap_or(""))
            .map_err(|error| NoUndo::Failed(format!("rollbackd gave an odd answer: {error}")))
    }

    fn mark(&self, ids: &[SnapshotId], passed: bool) -> Result<(), NoUndo> {
        let ids = ids.iter().map(|id| id.as_str().into()).collect();
        let outcome = if passed { "passed" } else { "failed" };
        let params = json_object([
            ("snapshot_ids", Json::Array(ids)),
            ("check_outcome", outcome.into()),
        ]);
        self.ask("snapshot.mark", params).map(drop)
    }

    fn undo(
        &self,
        before: &SnapshotId,
        after: &SnapshotId,
        only: Option<u32>,
    ) -> Result<Undone, NoUndo> {
        let params = json_object([
            ("snapshot_id", before.as_str().into()),
            ("after_id", after.as_str().into()),
            ("only_uid", only.into()),
        ]);
        let answer = self.ask("snapshot.restore", params)?;
        let odd = || NoUndo::Failed("rollbackd gave an odd answer".to_string());
        wire::read_undone(answer.get("undo").ok_or_else(odd)?).ok_or_else(odd)
    }
}

fn odd(why: String) -> SeamError {
    SeamError::Unavailable(format!("rollbackd gave an odd answer: {why}"))
}

impl CloneBackend for RollbackCloneBackend {
    fn create(&self, request: &CloneRequest) -> Seam<Vec<CloneInfo>> {
        let answer = self.call("clone.create", None, wire::request(request))?;
        wire::read_clones(&answer).map_err(odd)
    }

    fn exec(&self, clone: &CloneId, command: &CloneCommand) -> Seam<ExecOutcome> {
        let answer = self.call("clone.exec", Some(clone), wire::command(command))?;
        wire::read_outcome(&answer).map_err(odd)
    }

    fn diff(&self, clone: &CloneId) -> Seam<CloneDiff> {
        let (mut diff, mut from) = (CloneDiff::default(), Some(0));
        while let Some(start) = from {
            let params = json_object([("from", (start as u64).into())]);
            let part = self.call("clone.diff", Some(clone), params)?;
            from = wire::add_diff(&mut diff, &part).map_err(odd)?;
        }
        Ok(diff)
    }

    fn promote(&self, clone: &CloneId, scope: &Path) -> Seam<Option<SnapshotId>> {
        let params = json_object([
            ("target_scope", wire::path(scope)),
            // ADR-47: the steps count as done, so the result has to be that of now.
            ("strict", true.into()),
        ]);
        let answer = self.call("clone.promote", Some(clone), params)?;
        let id = answer.get("pre_promote_snapshot_id").and_then(Json::as_str);
        let id = id.map(SnapshotId::parse).transpose();
        id.map_err(|error| odd(error.to_string()))
    }

    fn promotable(&self, clone: &CloneId) -> Seam<()> {
        self.call("clone.promotable", Some(clone), json_object([]))?;
        Ok(())
    }

    fn promoted(&self, clone: &CloneId) -> Seam<bool> {
        let answer = self.call("clone.promoted", Some(clone), json_object([]))?;
        Ok(answer.get("promoted") == Some(&true.into()))
    }

    fn destroy(&self, clone: &CloneId) -> Seam<u64> {
        let answer = self.call("clone.destroy", Some(clone), json_object([]))?;
        let freed = answer.get("bytes_reclaimed").and_then(Json::as_i64);
        Ok(freed
            .and_then(|freed| u64::try_from(freed).ok())
            .unwrap_or(0))
    }
}

/// The types of [`okham_core::seams`] as JSON.
pub mod wire {
    use super::Undone;
    use super::{json_object, CloneCommand, CloneDiff, CloneId, CloneInfo, CloneRequest};
    use super::{ExecOutcome, Json, Path, PathBuf, SeamError, SnapshotId};
    use okham_core::ids::{ObjectHandleId, TaskId};
    use okham_core::seams::{Limits, NetMode};
    use okham_databus::error::{Category, ErrorEnvelope};
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::time::Duration;

    type Read<T> = Result<T, String>;

    /// An error as the daemon sends it.
    pub fn failure(error: &SeamError) -> ErrorEnvelope {
        let (code, category, why) = match error {
            SeamError::UnknownClone(clone) => {
                let why = format!("There is no clone {clone}.");
                let hint = "It was destroyed, or its time was over.";
                let code = "RLB_UNKNOWN_CLONE";
                return ErrorEnvelope::new(code, Category::NotFound, &why, hint).exit(1);
            }
            SeamError::InvalidRequest(why) => ("RLB_USAGE", Category::Validation, why),
            SeamError::Unsupported(why) => ("RLB_UNSUPPORTED", Category::Backend, why),
            SeamError::Stale(why) => ("RLB_STALE", Category::Conflict, why),
            SeamError::Unavailable(why) if why.starts_with("RLB_POOL_FULL") => {
                ("RLB_POOL_FULL", Category::Io, why)
            }
            SeamError::Unavailable(why) => ("RLB_FAILED", Category::Backend, why),
            SeamError::UnknownReservation(_) => {
                let why = error.to_string();
                return ErrorEnvelope::new("RLB_FAILED", Category::Backend, &why, "").exit(1);
            }
        };
        ErrorEnvelope::new(code, category, why, "`rb status` shows how rollbackd is.").exit(1)
    }

    /// What [`failure`] was made from, if `answer` is a failure. `clone` is what was asked
    /// about.
    pub fn seam_error(answer: &Json, clone: &CloneId) -> Option<SeamError> {
        if answer.get("ok") == Some(&true.into()) {
            return None;
        }
        let Some(error) = ErrorEnvelope::from_json(answer) else {
            let why = "rollbackd gave an odd answer".to_string();
            return Some(SeamError::Unavailable(why));
        };
        let why = error.message;
        Some(match error.code.as_str() {
            "RLB_UNKNOWN_CLONE" => SeamError::UnknownClone(clone.clone()),
            "RLB_USAGE" => SeamError::InvalidRequest(why),
            "RLB_UNSUPPORTED" => SeamError::Unsupported(why),
            "RLB_STALE" => SeamError::Stale(why),
            _ => SeamError::Unavailable(why),
        })
    }

    /// What an undo did, from `rollback.undo.v1`. It is `None` if that makes no sense: then
    /// nobody may say that everything is as before.
    pub fn read_undone(undo: &Json) -> Option<Undone> {
        let Some(Json::Array(left)) = undo.get("left") else {
            return None;
        };
        let left = left.iter().map(|left| left.as_str().map(str::to_string));
        let undone = Undone {
            left: left.collect::<Option<_>>()?,
            reboot_required: undo.get("reboot_required") != Some(&false.into()),
            error: undo.get("error").and_then(Json::as_str).map(str::to_string),
            detail: undo.clone(),
        };
        let complete = undo.get("complete") == Some(&true.into());
        (undone.complete() == complete).then_some(undone)
    }

    /// A path. One that is no text is a list of its bytes.
    pub fn path(path: &Path) -> Json {
        match path.to_str() {
            Some(text) => text.into(),
            None => {
                let bytes = path.as_os_str().as_bytes().iter();
                Json::Array(bytes.map(|byte| u32::from(*byte).into()).collect())
            }
        }
    }

    /// See [`path()`].
    ///
    /// # Errors
    ///
    /// Fails when it is something else.
    pub fn read_path(json: &Json) -> Read<PathBuf> {
        let byte = |byte: &Json| byte.as_i64().and_then(|byte| u8::try_from(byte).ok());
        let path = match json {
            Json::String(text) => Some(PathBuf::from(text)),
            Json::Array(bytes) => {
                let bytes: Option<Vec<u8>> = bytes.iter().map(byte).collect();
                bytes.map(|bytes| OsString::from_vec(bytes).into())
            }
            _ => None,
        };
        path.ok_or_else(|| "a path is no text".to_string())
    }

    fn member<'a>(json: &'a Json, key: &str) -> Option<&'a Json> {
        json.get(key).filter(|value| !value.is_null())
    }

    fn unsigned(json: &Json, key: &str) -> Read<Option<u64>> {
        let Some(value) = member(json, key) else {
            return Ok(None);
        };
        let value = value.as_i64().and_then(|value| u64::try_from(value).ok());
        let wrong = || format!("{key}: is not a number from 0");
        value.ok_or_else(wrong).map(Some)
    }

    fn small(json: &Json, key: &str) -> Read<Option<u32>> {
        let value = unsigned(json, key)?.map(u32::try_from).transpose();
        value.map_err(|_| format!("{key}: is too large"))
    }

    fn text<'a>(json: &'a Json, key: &str) -> Read<Option<&'a str>> {
        let Some(value) = member(json, key) else {
            return Ok(None);
        };
        let wrong = || format!("{key}: is no text");
        value.as_str().ok_or_else(wrong).map(Some)
    }

    const fn net(mode: NetMode) -> &'static str {
        match mode {
            NetMode::None => "none",
            NetMode::Routed => "routed",
        }
    }

    fn read_net(json: &Json) -> Read<NetMode> {
        match text(json, "net_mode")? {
            None | Some("none") => Ok(NetMode::None),
            Some("routed") => Ok(NetMode::Routed),
            Some(_) => Err("net_mode: is neither none nor routed".to_string()),
        }
    }

    /// The parameters of `clone.create`.
    pub fn request(request: &CloneRequest) -> Json {
        json_object([
            (
                "base_snapshot_id",
                request.base.as_ref().map(SnapshotId::as_str).into(),
            ),
            ("count", request.count.into()),
            ("net_mode", net(request.net).into()),
            ("ttl_s", request.ttl.as_secs().into()),
            ("task_id", request.task_id.as_str().into()),
        ])
    }

    /// See [`request()`]. Without anything it is one clone of the system for an hour.
    ///
    /// # Errors
    ///
    /// Names what is wrong.
    pub fn read_request(json: &Json) -> Read<CloneRequest> {
        let base = text(json, "base_snapshot_id")?.map(SnapshotId::parse);
        let base = base.transpose();
        let task = text(json, "task_id")?.map(TaskId::parse).transpose();
        Ok(CloneRequest {
            base: base.map_err(|error| format!("base_snapshot_id: {error}"))?,
            count: small(json, "count")?.unwrap_or(1),
            net: read_net(json)?,
            ttl: Duration::from_secs(unsigned(json, "ttl_s")?.unwrap_or(3600)),
            task_id: task
                .map_err(|error| format!("task_id: {error}"))?
                .unwrap_or_else(TaskId::generate),
        })
    }

    /// The answer to `clone.create`.
    pub fn clones(made: &[CloneInfo]) -> Json {
        let one = |made: &CloneInfo| {
            json_object([
                ("clone_id", made.clone_id.as_str().into()),
                ("root_path", path(&made.root)),
                ("degraded", made.degraded.into()),
            ])
        };
        Json::Array(made.iter().map(one).collect())
    }

    /// See [`clones`].
    ///
    /// # Errors
    ///
    /// Names what is missing.
    pub fn read_clones(answer: &Json) -> Read<Vec<CloneInfo>> {
        let Some(Json::Array(made)) = answer.get("clones") else {
            return Err("clones: is no list".to_string());
        };
        let one = |made: &Json| {
            let id = text(made, "clone_id")?.unwrap_or("");
            Ok(CloneInfo {
                clone_id: CloneId::parse(id).map_err(|error| format!("clone_id: {error}"))?,
                root: read_path(made.get("root_path").unwrap_or(&Json::Null))?,
                degraded: made.get("degraded") != Some(&false.into()),
            })
        };
        let made: Vec<CloneInfo> = made.iter().map(one).collect::<Read<_>>()?;
        match made.is_empty() {
            true => Err("clones: is empty".to_string()),
            false => Ok(made),
        }
    }

    /// The parameters of `clone.exec`, without the clone.
    pub fn command(command: &CloneCommand) -> Json {
        let env = command.env.iter();
        let env = env.map(|(key, value)| (key.clone(), value.as_str().into()));
        let limits = &command.limits;
        json_object([
            ("argv", command.argv.clone().into()),
            ("env", Json::Object(env.collect())),
            (
                "budget",
                json_object([
                    ("time_s", limits.time_s.into()),
                    ("mem_mb", limits.mem_mb.into()),
                    ("cpu_quota_pct", limits.cpu_quota_pct.into()),
                    ("pids", limits.pids.into()),
                ]),
            ),
            ("uid", command.user.map(|user| user.0).into()),
            ("gid", command.user.map(|user| user.1).into()),
            ("cwd", command.cwd.as_deref().map_or(Json::Null, path)),
            ("net_mode", net(command.net).into()),
        ])
    }

    /// See [`command()`].
    ///
    /// # Errors
    ///
    /// Names what is wrong.
    pub fn read_command(json: &Json) -> Read<CloneCommand> {
        let word = |word: &Json| word.as_str().map(str::to_string);
        let argv = match json.get("argv") {
            Some(Json::Array(words)) => words.iter().map(word).collect::<Option<Vec<_>>>(),
            _ => None,
        };
        let env = match member(json, "env") {
            None => Some(Default::default()),
            Some(Json::Object(all)) => all
                .iter()
                .map(|(key, value)| Some((key.clone(), word(value)?)))
                .collect(),
            Some(_) => None,
        };
        let budget = json.get("budget").unwrap_or(&Json::Null);
        let user = match (small(json, "uid")?, small(json, "gid")?) {
            (None, None) => None,
            (Some(uid), Some(gid)) => Some((uid, gid)),
            _ => return Err("uid and gid: there is only one of them".to_string()),
        };
        Ok(CloneCommand {
            argv: argv.ok_or("argv: is no list of words")?,
            env: env.ok_or("env: is no object with texts")?,
            limits: Limits {
                time_s: unsigned(budget, "time_s")?,
                mem_mb: unsigned(budget, "mem_mb")?,
                cpu_quota_pct: small(budget, "cpu_quota_pct")?,
                pids: small(budget, "pids")?,
            },
            user,
            cwd: member(json, "cwd").map(read_path).transpose()?,
            net: read_net(json)?,
        })
    }

    /// The answer to `clone.exec`.
    pub fn outcome(done: &ExecOutcome) -> [(&'static str, Json); 4] {
        [
            ("exit_code", done.exit_code.into()),
            ("databus_summary", done.summary.clone()),
            ("output", done.output.as_str().into()),
            (
                "diff_handle",
                done.diff.as_ref().map(ObjectHandleId::as_str).into(),
            ),
        ]
    }

    /// See [`outcome()`].
    ///
    /// # Errors
    ///
    /// Names what is missing.
    pub fn read_outcome(answer: &Json) -> Read<ExecOutcome> {
        let code = answer.get("exit_code").and_then(Json::as_i64);
        let code = code.and_then(|code| i32::try_from(code).ok());
        let handle = text(answer, "diff_handle")?.map(ObjectHandleId::parse);
        Ok(ExecOutcome {
            exit_code: code.ok_or("exit_code: is missing")?,
            summary: answer.get("databus_summary").cloned().unwrap_or(Json::Null),
            output: text(answer, "output")?.unwrap_or("").to_string(),
            diff: handle
                .transpose()
                .map_err(|error| format!("diff_handle: {error}"))?,
        })
    }

    /// Changes from the one with the number `from` on, about `limit` bytes of them. All of
    /// them can be more than fits into one answer.
    pub fn diff(diff: &CloneDiff, from: usize, limit: usize) -> Json {
        let lists = [
            ('A', &diff.added),
            ('M', &diff.modified),
            ('D', &diff.removed),
        ];
        let all = lists
            .iter()
            .flat_map(|(kind, paths)| paths.iter().map(move |path| (*kind, path)));
        let (mut part, mut bytes, mut next) = (Vec::new(), 0, None);
        for (n, (kind, file)) in all.enumerate().skip(from) {
            // A control character takes six bytes, and so does a byte in a list at most.
            let long = file.as_os_str().as_bytes().iter();
            let plain = |byte: &u8| (0x20..0x7f).contains(byte);
            let long: usize = long.map(|byte| if plain(byte) { 1 } else { 6 }).sum();
            bytes += long + 32;
            if bytes > limit && n > from {
                next = Some(n as u64);
                break;
            }
            let version = diff.versions.get(file).copied();
            let row = vec![kind.to_string().into(), path(file), version.into()];
            part.push(Json::Array(row));
        }
        let total = diff.added.len() + diff.modified.len() + diff.removed.len();
        json_object([
            ("changes", Json::Array(part)),
            ("total", (total as u64).into()),
            ("next", next.into()),
            (
                "diff_handle",
                diff.handle.as_ref().map(ObjectHandleId::as_str).into(),
            ),
        ])
    }

    /// Add what [`diff()`] made. Gives back where the next part begins, if there is one.
    ///
    /// # Errors
    ///
    /// Fails when it makes no sense, or when the clone has changed between two parts.
    pub fn add_diff(whole: &mut CloneDiff, part: &Json) -> Read<Option<usize>> {
        let Some(Json::Array(changes)) = part.get("changes") else {
            return Err("changes: is no list".to_string());
        };
        for change in changes {
            let Json::Array(row) = change else {
                return Err("a change is no list".to_string());
            };
            let [kind, file, version] = &row[..] else {
                return Err("a change does not have three parts".to_string());
            };
            let file = read_path(file)?;
            if let Some(version) = version.as_i64() {
                whole.versions.insert(file.clone(), version);
            }
            match kind.as_str() {
                Some("A") => whole.added.push(file),
                Some("M") => whole.modified.push(file),
                Some("D") => whole.removed.push(file),
                _ => return Err("a change is of no known kind".to_string()),
            }
        }
        let handle = text(part, "diff_handle")?.map(ObjectHandleId::parse);
        whole.handle = handle.transpose().map_err(|error| error.to_string())?;
        let known = whole.added.len() + whole.modified.len() + whole.removed.len();
        let index = |key| Ok::<_, String>(unsigned(part, key)?.and_then(|n| n.try_into().ok()));
        let (next, total) = (index("next")?, index("total")?);
        let expected = next.or(total);
        if expected != Some(known) || (next.is_some() && changes.is_empty()) {
            return Err("the clone has changed meanwhile".to_string());
        }
        Ok(next)
    }
}
