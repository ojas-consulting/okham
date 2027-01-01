//! The `cap` program.

use crate::apparmor::{self, Loaded};
use crate::audit::{self, Log};
use crate::broker::CGROUPS;
use crate::client;
use crate::egress::Gate;
use crate::init_failed;
use crate::inside::{self, Expected};
use crate::inspect::inspect;
use crate::manifest::Manifest;
use crate::sandbox::{kill, left_of, properties, see_it_end, slice_dir, unit, Place, LAUNCHER};
use crate::taint::Tagger;
use okham_core::auth::task_slice;
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::redact;
use okham_core::schema::Timestamp;
use okham_core::taint::{
    LabelFlags, MinimalTaint, Taint, TaintLabel, TaintLevel, VERDICT_DATA_ONLY,
};
use okham_databus::error::{Category, End, ErrorEnvelope};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

/// Shown for `--help`.
pub const USAGE: &str = "\
usage: cap task run --manifest=FILE [--without-limits] [--without-apparmor]
                    [--without-token] -- COMMAND [ARGS]
           run COMMAND so that it can only do what the manifest says
       cap task create --manifest=FILE -- COMMAND [ARGS]
           the same, but do not wait. What COMMAND prints is in the journal
       cap task check --manifest=FILE
           show the sandbox that this manifest makes, and run nothing
       cap task inspect TASK_ID
           what a running task may do, and what it uses now
       cap task revoke TASK_ID
           stop a task and everything that it started, at once
       cap taint tag PATH --source=SOURCE [--url=URL] [--taint=LEVEL] [--verdict=TEXT]
                    [--label=secret|pii|untrusted_text]...
           write on a file where its content is from. LEVEL is external if nothing is
           said. A tag never gets lower, and no task can remove it
       cap taint get PATH
           show the tag of a file
       cap taint escalate --action=COMMAND --reason=TEXT [--input=URL|PATH|LEVEL]...
                    [--sink=execve|eval|config|planbus.step.cmd] [--task=TASK_ID]
           ask a person to allow what was made from outside text. --task is for root.
           `plan submit` asks by itself for its steps
       cap grant list [--pending]
           your questions to a person, and the answers. A person answers with
           `sudo cap-human`

`task` and `taint tag` need root and systemd. The command itself never runs as root.

A small manifest:
  {\"schema\": \"caps.manifest.v1\", \"expires_at\": \"2027-01-31T00:00:00Z\",
   \"capabilities\": {\"fs\": [{\"path\": \"/srv/app\", \"mode\": \"ro\"}],
                    \"net\": {\"egress_allow\": [\"deb.debian.org:443\"]}},
   \"budgets\": {\"wall_time_s\": 600, \"cpu_s\": 120, \"mem_mb\": 1024, \"pids\": 256}}

--without-limits is for systems without control groups for memory, processes and
processor time, such as some containers. --without-apparmor is for kernels that do not
have it. Everything else still has to be there.

capsd gives the task a signed token that says what it may do. The command finds it in
OKHAM_CAP_TOKEN. --without-token is for systems where capsd does not run. Such a task can
do no more than others, and daemons that ask for a token will turn it away.
";

/// The schema of every answer.
pub const ANSWER: &str = "caps.answer.v1";

/// Where running tasks have their directories.
pub const TASKS: &str = "/run/okham/tasks";

/// In the directory of a task while the audit log has its start, but not its end.
const STARTED: &str = "started";

fn usage(message: &str) -> ErrorEnvelope {
    let hint = "`cap --help` shows how it is used.";
    ErrorEnvelope::new("CAP_USAGE", Category::Validation, message, hint).exit(2)
}

/// Run the program. Gives back its exit code.
pub fn main(args: &[String]) -> i32 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words[..] {
        ["--inside", expected] => Ok(inside::main(expected)),
        ["--ended"] => Ok(inside::ended()),
        // For `capsd`, after `task.revoke`.
        ["--clear", id] => {
            if let Ok(task) = TaskId::parse_canonical(id) {
                clear_left(&task);
            }
            Ok(0)
        }
        ["task", "run", ..] => run(&args[2..]),
        ["task", "create", ..] => create(&args[2..]),
        ["task", "inspect", id] => about(id),
        ["task", "check", manifest] => check(manifest),
        ["task", "revoke", id] => revoke(id),
        ["taint", "tag", ..] => tag(&words[2..]),
        ["taint", "get", path] => show_tag(path),
        ["taint", "escalate", ..] => escalate(&words[2..]),
        ["grant", "list"] => grants(false),
        ["grant", "list", "--pending"] => grants(true),
        ["--help" | "-h", ..] | [] => {
            print!("{USAGE}");
            Ok(0)
        }
        _ => Err(usage("There is no such command.")),
    };
    result.unwrap_or_else(|error| {
        eprintln!("{}", to_json_string(&error.to_json()));
        error.exit_code.unwrap_or(1)
    })
}

/// The manifest, and the text that it is from.
fn read(option: &str) -> Result<(Manifest, String), ErrorEnvelope> {
    let file = option.strip_prefix("--manifest=");
    let file = file.ok_or_else(|| usage("--manifest=FILE is missing."))?;
    let text = std::fs::read_to_string(file)
        .map_err(|error| usage(&format!("{file} cannot be read: {error}.")))?;
    let manifest = Manifest::parse(&text, Timestamp::now().wall_ns() / 1_000_000_000)?;
    Ok((manifest, text))
}

fn task(id: &str) -> Result<TaskId, ErrorEnvelope> {
    let task = TaskId::parse_canonical(id).ok().filter(TaskId::is_ulid);
    task.ok_or_else(|| usage(&format!("{id:?} is not a task id.")))
}

fn about(id: &str) -> Result<i32, ErrorEnvelope> {
    let about = inspect(Path::new(CGROUPS), Path::new(TASKS), &task(id)?)?;
    print(&about);
    Ok(0)
}

fn print(answer: &Json) {
    println!("{}", to_json_string(answer));
}

/// An answer, with its schema.
fn done(fields: impl IntoIterator<Item = (String, Json)>) -> Json {
    let start = [("ok", true.into()), ("schema", ANSWER.into())];
    let start = start.map(|(name, value): (&str, Json)| (name.to_string(), value));
    let fields = fields.into_iter().filter(|(name, _)| name != "ok");
    Json::Object(start.into_iter().chain(fields).collect())
}

/// Ask `capsd`, and show what it says.
fn ask(method: &'static str, params: Json) -> Result<i32, ErrorEnvelope> {
    if let Json::Object(fields) = client::call(client::socket(), method, params)? {
        // It is worth nothing outside of its task, and is long.
        print(&done(
            fields.into_iter().filter(|(name, _)| name != "cap_token"),
        ));
    }
    Ok(0)
}

/// Start a task and do not wait for its end.
fn create(args: &[String]) -> Result<i32, ErrorEnvelope> {
    let [option, dashes, command @ ..] = args else {
        return Err(usage("--manifest=FILE, `--` and a command are missing."));
    };
    if dashes != "--" || command.is_empty() {
        return Err(usage("`--` and a command are missing."));
    }
    let (_, manifest) = read(option)?;
    let params = json_object([
        ("manifest", manifest.into()),
        ("command", command.to_vec().into()),
    ]);
    ask("task.create", params)
}

/// Ask a person to allow something.
fn escalate(words: &[&str]) -> Result<i32, ErrorEnvelope> {
    let (mut action, mut reason, mut owner) = (None, None, None);
    let (mut sink, mut inputs) = ("execve", Vec::new());
    for word in words {
        match word.split_once('=') {
            Some(("--action", value)) if !value.trim().is_empty() => action = Some(value),
            Some(("--reason", value)) if !value.trim().is_empty() => reason = Some(value),
            Some(("--sink", value)) => sink = value,
            Some(("--input", value)) => inputs.push(Json::from(value)),
            Some(("--task", value)) => owner = Some(format!("task:{}", task(value)?)),
            _ => return Err(usage(&format!("{word:?} is not understood."))),
        }
    }
    let action = action.ok_or_else(|| usage("--action=COMMAND is missing."))?;
    let reason = reason.ok_or_else(|| usage("--reason=TEXT is missing."))?;
    if inputs.is_empty() {
        inputs.push(TaintLevel::External.name().into());
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| "/".into());
    let cwd = cwd.to_string_lossy().into_owned();
    ask(
        "taint.escalate.request",
        json_object([
            ("sink", sink.into()),
            (
                "action",
                json_object([("cmd", action.into()), ("cwd", cwd.into())]),
            ),
            ("inputs", Json::Array(inputs)),
            ("reason", reason.into()),
            ("owner", owner.into()),
            ("cap_token", std::env::var("OKHAM_CAP_TOKEN").ok().into()),
        ]),
    )
}

fn grants(pending: bool) -> Result<i32, ErrorEnvelope> {
    ask("grant.list", json_object([("pending", pending.into())]))
}

/// The file that somebody names, also as `file:PATH`. Nothing else has a tag.
fn file(name: &str) -> Result<&Path, ErrorEnvelope> {
    let path = name.strip_prefix("file:").unwrap_or(name);
    let path = path
        .strip_prefix("//")
        .filter(|_| path != name)
        .unwrap_or(path);
    if path.contains("://") {
        return Err(usage(&format!(
            "{name:?} is no file, and only files have tags."
        )));
    }
    Ok(Path::new(path))
}

fn check(option: &str) -> Result<i32, ErrorEnvelope> {
    let (manifest, _) = read(option)?;
    let dir = Path::new(TASKS).join(manifest.task_id.as_str());
    let property = |(key, value): (String, String)| Json::from(format!("{key}={value}"));
    let all = properties(&manifest, &dir, Path::new("/usr/bin/cap"), true);
    let answer = json_object([
        ("ok", true.into()),
        ("schema", ANSWER.into()),
        ("unit", unit(&manifest.task_id).into()),
        (
            "properties",
            Json::Array(all.into_iter().map(property).collect()),
        ),
        ("apparmor", apparmor::profile(&manifest, &dir).into()),
    ]);
    print(&answer);
    Ok(0)
}

fn revoke(id: &str) -> Result<i32, ErrorEnvelope> {
    let task = task(id)?;
    // First, whatever state capsd is in. Then nobody is left who could use the token.
    if let Err(error) = kill(Path::new(CGROUPS), &task) {
        // The task may still run. It must at least not pass for a good one.
        let _ = client::revoke(&task);
        return Err(error);
    }
    match Log::open(Path::new(audit::DIR), &task) {
        Ok(log) => log.note("task.revoked", Json::Null),
        Err(error) => eprintln!("cap: The audit log cannot be opened: {error}."),
    }
    if !see_it_end(Path::new(CGROUPS), Path::new(TASKS), &task) {
        clear_left(&task);
    }
    print(&done([("revoked".to_string(), true.into())]));
    Ok(0)
}

/// Write a tag on a file.
fn tag(words: &[&str]) -> Result<i32, ErrorEnvelope> {
    let (mut path, mut source, mut labels) = (None, None, LabelFlags::EMPTY);
    let (mut url, mut level, mut verdict) = (None, TaintLevel::External.name(), None);
    for word in words {
        match word.split_once('=') {
            Some(("--source", value)) => source = Some(value),
            Some(("--url", value)) => url = Some(value),
            Some(("--taint", value)) => level = value,
            Some(("--verdict", value)) => verdict = Some(value),
            Some(("--label", value)) => {
                let label = TaintLabel::from_name(value);
                let label = label.ok_or_else(|| usage(&format!("There is no label {value:?}.")))?;
                labels = labels.insert(label);
            }
            _ if word.starts_with("--") || path.is_some() => {
                return Err(usage(&format!("{word:?} is not understood.")));
            }
            _ => path = Some(file(word)?),
        }
    }
    let path = path.ok_or_else(|| usage("There is no path."))?;
    let mut tag = MinimalTaint::new(source.unwrap_or(""), level);
    tag.url = url.map(str::to_string);
    // Text from outside is never an instruction, also if nobody says so.
    let outside = level == TaintLevel::External.name();
    tag.verdict = verdict
        .or(outside.then_some(VERDICT_DATA_ONLY))
        .map(str::to_string);
    let taint = Taint::normalize(&tag).map_err(|error| usage(&format!("{error}.")))?;
    let detail = json_object([
        ("path", path.to_string_lossy().into_owned().into()),
        ("source", tag.source.as_str().into()),
        ("url", tag.url.as_deref().map(redact::text).into()),
        ("level", level.into()),
    ]);
    // What cannot be written down is not done.
    audit::on_host(Path::new(audit::DIR), "taint.tag", detail).map_err(|error| {
        let hint = "Nothing was changed. Tags need root.";
        ErrorEnvelope::new("CAP_TAINT_REFUSED", Category::Security, &error, hint).exit(1)
    })?;
    let taint = Tagger::default().tag(path, &taint.with_labels(labels))?;
    print_tag(path, Some(&taint));
    Ok(0)
}

fn show_tag(path: &str) -> Result<i32, ErrorEnvelope> {
    let path = file(path)?;
    let tag = Tagger::default().read(path).map_err(|error| {
        let message = format!("The tag of {} cannot be read: {error}.", path.display());
        let hint = "Such a file counts as external.";
        ErrorEnvelope::new("CAP_TAINT_UNKNOWN", Category::Io, &message, hint).exit(1)
    })?;
    print_tag(path, tag.map(|tag| tag.taint).as_ref());
    Ok(0)
}

fn print_tag(path: &Path, taint: Option<&Taint>) {
    let tag = taint.and_then(|taint| parse_json(&taint.to_json()).ok());
    let answer = json_object([
        ("ok", true.into()),
        ("schema", ANSWER.into()),
        ("path", path.to_string_lossy().into_owned().into()),
        ("tag", tag.unwrap_or(Json::Null)),
    ]);
    print(&answer);
}

/// What the sandbox said about itself.
#[derive(Default)]
struct Report {
    ready: bool,
    problem: Option<String>,
}

fn run(args: &[String]) -> Result<i32, ErrorEnvelope> {
    let split = args.iter().position(|arg| arg == "--");
    let split = split.ok_or_else(|| usage("`--` and a command are missing."))?;
    let (options, command) = (&args[..split], &args[split + 1..]);
    if command.is_empty() {
        return Err(usage("There is no command after `--`."));
    }
    let (mut manifest, mut limits, mut profile, mut token) = (None, true, true, true);
    for option in options {
        if option == "--without-limits" {
            limits = false;
        } else if option == "--without-apparmor" {
            profile = false;
        } else if option == "--without-token" {
            token = false;
        } else {
            manifest = Some(read(option)?);
        }
    }
    let (manifest, text) = manifest.ok_or_else(|| usage("--manifest=FILE is missing."))?;
    let failed = |what: &str, error: std::io::Error| init_failed(&format!("{what}: {error}."));

    // Where the kernel has it, there is no reason to go without.
    if !apparmor::available() {
        if profile {
            return Err(init_failed(
                "This kernel has no AppArmor. --without-apparmor goes on without it.",
            ));
        }
    } else if !profile {
        return Err(usage(
            "This kernel has AppArmor. Leave out --without-apparmor.",
        ));
    }

    let place = Place::create(Path::new(TASKS), &manifest, clear)?;
    let socket = place.path().join("control");
    let listener = UnixListener::bind(&socket).map_err(|e| failed("No control socket", e))?;
    // The task runs as another user. On the host the directory above keeps others out.
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))
        .map_err(|error| failed("No control socket", error))?;
    let log = Log::open(Path::new(audit::DIR), &manifest.task_id)
        .map_err(|error| failed("No audit log", error))?;
    let log = Arc::new(log);
    // What cannot be written down is not done.
    log.write("task.started", describe(&manifest, command))
        .map_err(|error| init_failed(&error))?;
    crate::inspect::note(place.path(), &manifest, command)
        .map_err(|error| failed("No note for `cap task inspect`", error))?;
    let started = place.path().join(STARTED);
    std::fs::write(&started, "").map_err(|error| failed("No note of the start", error))?;
    let gate = Gate::new(manifest.egress.clone()).with_log(Arc::clone(&log));
    let given = Given {
        command,
        limits,
        profile,
        token: token.then_some(text.as_str()),
    };
    let result = supervise(&manifest, &place, listener, &given, gate);
    let detail = match &result {
        Ok(code) => json_object([("exit_code", i64::from(*code).into())]),
        Err(error) => json_object([
            ("exit_code", i64::from(error.exit_code.unwrap_or(1)).into()),
            ("error", error.code.as_str().into()),
            ("message", error.message.as_str().into()),
        ]),
    };
    log.note("task.ended", detail);
    let _ = std::fs::remove_file(started);
    result
}

/// The same as [`clear`], if the `cap` of this task was killed.
fn clear_left(task: &TaskId) {
    if let Some((dir, _lock)) = left_of(Path::new(TASKS), task) {
        clear(task, &dir);
    }
}

/// Take away what is left of a task whose `cap` was killed. The command itself is gone by
/// then or about to be, because it ends with the connection to its `cap`.
fn clear(task: &TaskId, dir: &Path) {
    drop(Slice(task.clone())); // Stops it, with anything that is still in it.
    drop(Loaded::left_in(dir));
    if std::fs::remove_file(dir.join(STARTED)).is_ok() {
        let detail = json_object([
            ("error", "CAP_LOST".into()),
            (
                "message",
                "cap was killed before the task ended. How it ended is not known.".into(),
            ),
        ]);
        match Log::open(Path::new(audit::DIR), task) {
            Ok(log) => log.note("task.ended", detail),
            Err(error) => eprintln!("cap: The audit log cannot be opened: {error}."),
        }
    }
    if let Err(error) = std::fs::remove_dir_all(dir) {
        eprintln!("cap: {} cannot be removed: {error}.", dir.display());
    }
}

/// What the audit log says about a task that starts.
fn describe(manifest: &Manifest, command: &[String]) -> Json {
    let mounts = manifest.mounts.iter();
    let paths = |writable: bool| -> Vec<String> {
        let some = mounts.clone().filter(|mount| mount.writable == writable);
        some.map(|mount| mount.path.clone()).collect()
    };
    let egress = manifest.egress.iter();
    let egress: Vec<String> = egress
        .map(|to| format!("{}:{}", to.host, to.port))
        .collect();
    json_object([
        (
            "command",
            redact::command(command.iter().map(String::as_str)).into(),
        ),
        ("reads", paths(false).into()),
        ("writes", paths(true).into()),
        ("egress", egress.into()),
        ("objstore", manifest.objstore.into()),
        ("ctxmgr", manifest.ctxmgr.into()),
    ])
}

/// What the command line asks for, apart from the manifest.
struct Given<'a> {
    command: &'a [String],
    limits: bool,
    profile: bool,
    /// The text of the manifest, if the task gets a token for it.
    token: Option<&'a str>,
}

/// Start the sandbox with the command in it and wait for its end.
fn supervise(
    manifest: &Manifest,
    place: &Place,
    listener: UnixListener,
    given: &Given<'_>,
    gate: Gate,
) -> Result<i32, ErrorEnvelope> {
    let failed = |what: &str, error: std::io::Error| init_failed(&format!("{what}: {error}."));
    let ending = Ending::listen(&place.path().join("ended"))
        .map_err(|error| failed("No socket for the end", error))?;
    // Declared after `place`, so that it is gone before its file is.
    let _profile = match given.profile {
        true => Some(Loaded::new(place.path(), manifest)?),
        false => None,
    };
    let launcher = std::env::current_exe().map_err(|e| failed("cap does not find itself", e))?;

    let slice = Slice::start(&manifest.task_id)?;
    // Only now, because the token is bound to the slice.
    let token = given
        .token
        .map(|text| client::register(&manifest.task_id, text));
    let token = token.transpose().map_err(|error| {
        let more = "--without-token goes on without one.";
        init_failed(&format!("No token for the task: {} {more}", error.message))
    })?;
    let order = json_object([
        ("argv", given.command.to_vec().into()),
        ("task_id", manifest.task_id.as_str().into()),
        ("proxy", (!manifest.egress.is_empty()).into()),
        ("cap_token", token.into()),
    ]);
    let report = Arc::new(Mutex::new(Report::default()));
    let shared = Arc::clone(&report);
    let gate = Arc::new(gate);
    std::thread::spawn(move || {
        // The first one is from the program that checks the sandbox. Nothing else runs yet.
        let Ok((first, _)) = listener.accept() else {
            return;
        };
        let ready = answer(&first, &order, &shared);
        for task in listener.incoming().flatten().take_while(|_| ready) {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || gate.serve(task));
        }
        drop(first); // Until now, because the task ends with this connection.
    });

    let expected = Expected::of(manifest, given.limits, given.profile);
    let mut service = Command::new("systemd-run");
    service
        .args([
            "--quiet",
            "--pipe",
            "--wait",
            "--collect",
            "--service-type=exec",
        ])
        .arg(format!("--unit={}", unit(&manifest.task_id)))
        .arg(format!("--slice={}", task_slice(&manifest.task_id)))
        // Otherwise it is the command line, which anyone can read.
        .arg("--description=okham task");
    for (key, value) in properties(manifest, place.path(), &launcher, given.profile) {
        service.arg(format!("--property={key}={value}"));
    }
    service.args([
        "--",
        LAUNCHER,
        "--inside",
        &to_json_string(&expected.to_json()),
    ]);
    // A task must not get hold of a terminal: it could read what is typed there.
    // Anything else goes through a pipe, so that no file of the host gets in there.
    let input = !std::io::stdin().is_terminal();
    service.stdin(if input { Stdio::piped() } else { Stdio::null() });
    let mut child = service
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| failed("systemd-run does not start", error))?;
    if let Some(to) = child.stdin.take() {
        // Not waited for: the command may end before its input does.
        copy(std::io::stdin(), to);
    }
    let copies = [
        child
            .stdout
            .take()
            .map(|from| copy(from, std::io::stdout())),
        child
            .stderr
            .take()
            .map(|from| copy(from, std::io::stderr())),
    ];
    let status = child
        .wait()
        .map_err(|error| failed("systemd-run was lost", error))?;
    let mut ended = ending.wait(&place.path().join("ended"));
    if !status.success() && slice.out_of_memory() {
        ended = "oom-kill".to_string();
    }
    drop(slice);
    for copy in copies.into_iter().flatten() {
        let _ = copy.join();
    }

    let report = report.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(problem) = &report.problem {
        return Err(init_failed(&format!(
            "The sandbox is not complete: {problem}."
        )));
    }
    if !report.ready {
        return Err(init_failed("systemd did not start the sandbox."));
    }
    let budgets = &manifest.budgets;
    let exhausted = |message: String, hint: &str, code: i32| {
        ErrorEnvelope::new("CAP_BUDGET_EXHAUSTED", Category::Budget, &message, hint).exit(code)
    };
    match ended.as_str() {
        "timeout" => {
            let limit = budgets.wall_time_s;
            return Err(exhausted(
                format!("The task was stopped after {limit} s, its limit wall_time_s."),
                "Allow more time in the manifest, or do less in one task.",
                End::TimedOut(limit).exit_code(),
            ));
        }
        "oom-kill" => {
            let limit = budgets.mem_mb;
            return Err(exhausted(
                format!("The task was stopped because it needed more than {limit} MiB, its limit mem_mb."),
                "Allow more memory in the manifest, or handle less at a time. Files in /work count.",
                End::Signaled(9).exit_code(),
            ));
        }
        _ => {}
    }
    let signal = || End::Signaled(status.signal().unwrap_or(0)).exit_code();
    Ok(status.code().unwrap_or_else(signal))
}

/// The slice of the task. It is held until the end, because the kernel counts in it what
/// it stopped for lack of memory. systemd knows that, too, but often hears of the end of
/// the task first, and then reports only that.
struct Slice(TaskId);

impl Slice {
    fn start(task: &TaskId) -> Result<Self, ErrorEnvelope> {
        let slice = Self(task.clone());
        match slice.systemctl("start") {
            Ok(status) if status.success() => Ok(slice),
            Ok(status) => Err(init_failed(&format!("No slice for the task: {status}."))),
            Err(error) => Err(init_failed(&format!("No slice for the task: {error}."))),
        }
    }

    fn systemctl(&self, action: &str) -> std::io::Result<std::process::ExitStatus> {
        let mut command = Command::new("systemctl");
        command.args(["--quiet", action, &task_slice(&self.0)]);
        command.stdin(Stdio::null()).stdout(Stdio::null());
        command.stderr(Stdio::null()).status()
    }

    fn out_of_memory(&self) -> bool {
        let file = slice_dir(Path::new(CGROUPS), &self.0).join("memory.events");
        let events = std::fs::read_to_string(file).unwrap_or_default();
        let mut lines = events.lines();
        let count = lines.find_map(|line| line.strip_prefix("oom_kill "));
        count.is_some_and(|count| count != "0")
    }
}

impl Drop for Slice {
    fn drop(&mut self) {
        let _ = self.systemctl("stop");
    }
}

/// Hears from systemd why the task ended.
///
/// The task could send something, too, but what comes last is from after its end. All it
/// can do is to lie about itself in a message that nobody acts on.
struct Ending {
    last: std::thread::JoinHandle<String>,
}

/// What `cap` sends to itself. systemd has no such result.
const NO_MORE: &[u8] = b"-";

impl Ending {
    fn listen(path: &Path) -> std::io::Result<Self> {
        let socket = UnixDatagram::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        let last = std::thread::spawn(move || {
            let (mut last, mut buffer) = (String::new(), [0; 64]);
            while let Ok(length) = socket.recv(&mut buffer) {
                if &buffer[..length] == NO_MORE {
                    break;
                }
                last = String::from_utf8_lossy(&buffer[..length]).into_owned();
            }
            last
        });
        Ok(Self { last })
    }

    fn wait(self, path: &Path) -> String {
        let told = UnixDatagram::unbound().and_then(|socket| socket.send_to(NO_MORE, path));
        match told {
            Ok(_) => self.last.join().unwrap_or_default(),
            Err(_) => String::new(),
        }
    }
}

/// Hear whether the sandbox is good, and only then say what to run.
fn answer(control: &UnixStream, order: &Json, report: &Mutex<Report>) -> bool {
    let mut line = String::new();
    let mut reader = BufReader::new(control.take(4096));
    let heard = reader.read_line(&mut line).is_ok();
    let mut report = report.lock().unwrap_or_else(PoisonError::into_inner);
    let mut control = control;
    if heard && line == "READY\n" {
        report.ready = writeln!(control, "{}", to_json_string(order)).is_ok();
    } else {
        let problem = line
            .trim()
            .strip_prefix("FAILED ")
            .unwrap_or("it says nothing");
        report.problem = Some(problem.to_string());
    }
    report.ready
}

fn copy(
    mut from: impl Read + Send + 'static,
    mut to: impl Write + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buffer = [0; 16 * 1024];
        while let Ok(length @ 1..) = from.read(&mut buffer) {
            if to
                .write_all(&buffer[..length])
                .and_then(|()| to.flush())
                .is_err()
            {
                return; // Nobody listens. The task gets a broken pipe.
            }
        }
    })
}
