//! How `cap` and the other daemons ask `capsd`.

use okham_core::ids::{GrantId, TaskId};
use okham_core::ipc::{json_object, IpcClient, Json};
use okham_core::taint::TaintLevel;
use okham_databus::error::{Category, ErrorEnvelope};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// Where `capsd` listens.
pub const SOCKET: &str = "/run/okham/caps/caps.sock";

/// The environment variable that names another place.
pub const SOCKET_VARIABLE: &str = "OKHAM_CAPS_SOCKET";

/// `capsd` only reads small files and writes one line.
const DEADLINE: Duration = Duration::from_secs(5);

/// Calls that wait at the same time. While `capsd` hangs, a daemon must not collect more
/// and more threads.
const MAX_WAITING: usize = 32;
static WAITING: AtomicUsize = AtomicUsize::new(0);

fn unreachable(why: &str) -> ErrorEnvelope {
    let message = format!("capsd does not answer: {why}.");
    let hint = "Start it with `systemctl start capsd`.";
    ErrorEnvelope::new("CAP_CAPSD_UNREACHABLE", Category::Backend, &message, hint).exit(1)
}

/// The socket for `cap`.
pub(crate) fn socket() -> PathBuf {
    let socket = std::env::var_os(SOCKET_VARIABLE);
    socket.unwrap_or_else(|| SOCKET.into()).into()
}

/// Whether the `capsd` at `socket` answers.
///
/// # Errors
///
/// Fails when it does not. Then nothing may begin that has to ask it later.
pub fn there(socket: &Path) -> Result<(), ErrorEnvelope> {
    ask(socket.to_path_buf(), "health", Json::Null).map(|_| ())
}

pub(crate) fn call(
    socket: PathBuf,
    method: &'static str,
    params: Json,
) -> Result<Json, ErrorEnvelope> {
    let answer = ask(socket, method, params)?;
    if answer.get("ok") == Some(&Json::Bool(true)) {
        return Ok(answer);
    }
    Err(ErrorEnvelope::from_json(&answer).unwrap_or_else(|| unreachable("it makes no sense")))
}

/// What it says, whatever that is.
fn ask(socket: PathBuf, method: &'static str, params: Json) -> Result<Json, ErrorEnvelope> {
    if WAITING.fetch_add(1, Ordering::Relaxed) >= MAX_WAITING {
        WAITING.fetch_sub(1, Ordering::Relaxed);
        return Err(unreachable("too many calls wait for it").retryable());
    }
    let (send, receive) = mpsc::channel();
    // A thread of its own, because a daemon that hangs can block connect, write and read
    // alike. One that never returns ends with this program.
    std::thread::spawn(move || {
        let client = IpcClient::connect(&socket);
        let answer = client.and_then(|mut client| client.call(method, Some(params)));
        WAITING.fetch_sub(1, Ordering::Relaxed);
        let _ = send.send(answer.map_err(|error| format!("{}: {error}", socket.display())));
    });
    receive
        .recv_timeout(DEADLINE)
        .map_err(|_| unreachable(&format!("nothing came within {} s", DEADLINE.as_secs())))?
        .map_err(|error| unreachable(&error))
}

/// Get the token for a task whose slice is there. `manifest` is the text of the file.
///
/// # Errors
///
/// Fails when `capsd` does not answer or refuses.
pub fn register(task: &TaskId, manifest: &str) -> Result<String, ErrorEnvelope> {
    let params = [
        ("task_id", task.as_str().into()),
        ("manifest", manifest.into()),
    ];
    let answer = call(socket(), "task.register", json_object(params))?;
    let token = answer.get("cap_token").and_then(Json::as_str);
    let token = token.ok_or_else(|| unreachable("there is no token in what it says"))?;
    Ok(token.to_string())
}

/// Stop a task and make its token worthless.
///
/// # Errors
///
/// Fails when `capsd` does not answer or the task cannot be stopped.
pub fn revoke(task: &TaskId) -> Result<(), ErrorEnvelope> {
    let params = json_object([("task_id", task.as_str().into())]);
    call(socket(), "task.revoke", params).map(|_| ())
}

/// What `capsd` says that a task may do, as far as other daemons need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permit {
    /// The task that the process is in and that the token belongs to.
    pub task_id: TaskId,
    /// Files and directories that it may read, with all that is in them.
    pub paths: Vec<PathBuf>,
    /// Daemons that it may ask, such as `objstore:ro`.
    pub scopes: Vec<String>,
    /// The most tainted data that daemons gave it. What it makes is at least as tainted.
    pub max_taint_read: TaintLevel,
}

/// Tell the `capsd` at `socket` that `task` is about to get data of this `level`.
///
/// # Errors
///
/// Fails when `capsd` does not answer. Then the task must not get it.
pub fn observe(socket: &Path, task: &TaskId, level: TaintLevel) -> Result<(), ErrorEnvelope> {
    let params = json_object([
        ("task_id", task.as_str().into()),
        ("level", level.name().into()),
    ]);
    call(socket.to_path_buf(), "taint.observe", params).map(|_| ())
}

/// Something that somebody wants to do.
#[derive(Debug, Clone, Copy)]
pub struct Question<'a> {
    /// One of [`crate::sink::SINKS`].
    pub sink: &'a str,
    /// Who wants it, see [`crate::peer::owner`].
    pub owner: &'a str,
    /// Everything that makes a difference.
    pub action: &'a Json,
    /// What it was made from.
    pub inputs: &'a [Json],
    /// What it is part of, for the audit log.
    pub trace: Option<&'a str>,
}

impl Question<'_> {
    fn with(&self, more: (&str, Json)) -> Json {
        json_object([
            ("sink", self.sink.into()),
            ("owner", self.owner.into()),
            ("action", self.action.clone()),
            ("inputs", Json::Array(self.inputs.to_vec())),
            ("trace_id", self.trace.map(str::to_string).into()),
            more,
        ])
    }
}

/// Ask whether this may be done, and use `grant` up if it needs one. `Some` says why not.
///
/// # Errors
///
/// Fails when `capsd` does not answer. Then it must not be done.
pub fn may(
    socket: &Path,
    question: &Question<'_>,
    grant: Option<&GrantId>,
) -> Result<Option<String>, ErrorEnvelope> {
    let grant = grant.map(|grant| grant.as_str().to_string());
    let params = question.with(("grant_id", grant.into()));
    let answer = call(socket.to_path_buf(), "taint.check_sink", params)?;
    match (answer.get("allowed"), answer.get("why")) {
        (Some(Json::Bool(true)), _) => Ok(None),
        (Some(Json::Bool(false)), Some(why)) => {
            Ok(Some(why.as_str().unwrap_or_default().to_string()))
        }
        _ => Err(unreachable("it makes no sense")),
    }
}

/// Ask a person. Gives back the name of the question.
///
/// # Errors
///
/// Fails when `capsd` does not answer, or when nobody can be asked this.
pub fn escalate(
    socket: &Path,
    question: &Question<'_>,
    reason: &str,
) -> Result<GrantId, ErrorEnvelope> {
    let params = question.with(("reason", reason.into()));
    let answer = call(socket.to_path_buf(), "taint.escalate.request", params)?;
    let id = answer.get("grant_id").and_then(Json::as_str);
    let id = id.and_then(|id| GrantId::parse_canonical(id).ok());
    id.ok_or_else(|| unreachable("there is no grant in what it says"))
}

/// What a person has answered: nothing yet, yes, or why not.
///
/// # Errors
///
/// Fails when `capsd` does not answer, or does not know the question any more.
pub fn answer(socket: &Path, grant: &GrantId) -> Result<Option<Result<(), String>>, ErrorEnvelope> {
    let params = json_object([("grant_id", grant.as_str().into())]);
    let answer = call(socket.to_path_buf(), "grant.get", params)?;
    let text = |key: &str| answer.get(key).and_then(Json::as_str);
    Ok(match text("state") {
        Some("pending_human") => None,
        Some("approved") => Some(Ok(())),
        Some("denied") => Some(Err(text("why").unwrap_or_default().to_string())),
        Some(over) => Some(Err(format!("it is {over}"))),
        None => return Err(unreachable("it makes no sense")),
    })
}

/// Ask the `capsd` at `socket` whether `token` is good for the process `pid`, and for what.
///
/// # Errors
///
/// Fails when the token is not good for this process, and when `capsd` does not answer.
pub fn validate(socket: &Path, pid: u32, token: &str) -> Result<Permit, ErrorEnvelope> {
    let params = json_object([("pid", pid.into()), ("cap_token", token.into())]);
    let answer = call(socket.to_path_buf(), "task.validate_peer", params)?;
    permit(&answer).ok_or_else(|| unreachable("it makes no sense"))
}

/// `None` if anything in it is not as expected, because half of it could mean more or less.
fn permit(answer: &Json) -> Option<Permit> {
    if answer.get("valid") != Some(&Json::Bool(true)) {
        return None;
    }
    let list = |key: &str| match answer.get("capabilities")?.get(key)? {
        Json::Array(items) => Some(items),
        _ => None,
    };
    let path = |item: &Json| item.get("path")?.as_str().map(PathBuf::from);
    let scope = |item: &Json| item.as_str().map(str::to_string);
    Some(Permit {
        task_id: TaskId::parse_canonical(answer.get("task_id")?.as_str()?).ok()?,
        paths: list("fs")?.iter().map(path).collect::<Option<_>>()?,
        max_taint_read: TaintLevel::from_name(answer.get("max_taint_read")?.as_str()?)?,
        scopes: list("ipc_scopes")?
            .iter()
            .map(scope)
            .collect::<Option<_>>()?,
    })
}
