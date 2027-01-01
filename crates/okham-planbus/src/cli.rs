//! The `plan` program (ST-PLN.15).

use crate::plan::EXAMPLE;
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcClient, Json, TransportError};
use okham_databus::error::{Category, ErrorEnvelope};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Shown for `--help`. An agent should not need anything else.
pub const USAGE: &str = "\
usage: plan submit FILE                    run the plan in FILE, or - for stdin
       plan submit --step='CMD' [--check='CMD']... [--step='CMD' ...]
       plan dry-run FILE                   try it in a copy of the system, change nothing
       plan confirm PLAN                   run a plan that was tried
       plan resume PLAN STEP GRANT         wait until a person has allowed a step, and go on
       plan check FILE                     look for mistakes, run nothing
       plan status [PLAN] [--wait=SECONDS] the report again. Without PLAN the newest
       plan show PLAN STEP                 all output that was kept of one step
       plan cancel PLAN [--rollback]       stop it, undo all that it changed
       plan speculate PLAN FILE            run what may come after PLAN ahead of time
       plan clone list [PLAN]              the copies in which that is ready
       plan clone promote PLAN CLONE       make one real without running it again
       plan clone discard PLAN CLONE       throw one away
       plan events [PLAN]                  what happens, one line each, as it happens

One call runs all steps in order, tests each, and stops at the first that fails. The
answer has the output of every step and says which checks passed, so there is no need to
look again. Good for a change that takes several commands. For one simple command or a
question use the shell or `obj`.

A plan, with everything but \"cmd\" optional:
  {\"steps\": [
    {\"cmd\": \"apt-get install -y nginx\",
     \"checks\": [\"systemctl is-active nginx\"]},
    {\"cmd\": \"nginx -t && systemctl reload nginx\",
     \"checks\": [{\"type\": \"http\", \"url\": \"http://localhost/\", \"status\": 200}]}]}

- Each step is a new shell (bash), as the user who calls and in the current directory.
  Variables and `cd` do not carry over. Other fields: cwd, step_id, depends_on, argv.
- A check is a command that exits with 0, or an object with one of these types:
  systemd_active {unit}, http {url, status}, file_exists_hash {path, sha256},
  objstore_sql {sql, expect}, json_assert {cmd, path, expect}. expect is like \">= 1\".
- What a step leaves running is stopped when the step ends. Use a systemd service.
- A step that still runs after an hour is stopped. For more: \"budget\": {\"time_s\": 7200}.
- What a failed step changed stays, unless it has \"rollback_on_fail\": true. That needs / on
  btrfs or ZFS, and the answer says what was and was not undone.
- A step that sends mail, posts data, or changes another machine or a running database can
  never be undone. The plan names it and waits: `plan confirm PLAN` runs it. For what only
  a script shows: \"non_snapshot_atomic\": true. false says that there is no such thing.
- A command made from what came from outside, such as a downloaded script, waits until a
  person allows it. You cannot do that yourself. The answer has the `plan resume` for it.
- A dry run shows which files, packages and services every step changes. In the copy
  packages can be installed, but there is no other network and no service runs.
  \"dry_run_first\": true in a plan runs it only if that went well.

- What you will probably do next can run while you think, in a copy of the system:
    \"speculative\": true, \"candidates\": [{\"confidence\": 0.9, \"steps\": [...]}]
  If your next plan begins with the same steps, they are done already. It works for what
  only changes files, such as installing packages without a service, or building. If any
  file changes in between, they run as always. A new file in /tmp does not count, but one
  that is overwritten does. So hand the next plan over with `plan submit -`.

--wait=SECONDS  how long to wait for the end, default 100. The plan goes on after that,
                and `plan status --wait=100` waits for the rest.
--watch         with submit and dry-run: print events until the end instead of one report,
                which `plan status` still has. For people. The report alone is shorter
--filter=TYPE,...  only these events, as step.failed,plan.done. A plan can have them, too:
                   \"notify\": [\"step.failed\", \"plan.done\"]
--since-seq=N      events after number N, also old ones. Without N and PLAN: from now on
--socket=PATH   where planbusd listens
Exit code: 0 succeeded, 1 failed or cancelled, 2 not a good plan, 3 nothing was run yet and
it waits for `plan confirm`, 75 still running.
";

/// Less than the two minutes after which many agents give up on a command.
const WAIT_S: u32 = 100;

/// `sysexits.h` calls this a temporary failure: ask again later.
const STILL_RUNNING: i32 = 75;

/// The plan should run and has a step that nothing can undo. So it waits.
const WAITS: i32 = 3;

fn waits(answer: &Json) -> bool {
    let state = answer.get("state").and_then(Json::as_str);
    answer.get("ok") == Some(&false.into()) && state == Some("awaiting_confirm")
}

fn usage(message: &str) -> ErrorEnvelope {
    let hint = format!(
        "Submit a plan as JSON: plan submit - <<'EOF'\n{EXAMPLE}\nEOF\n`plan --help` has the rest."
    );
    ErrorEnvelope::new("PLAN_USAGE", Category::Validation, message, &hint).exit(2)
}

const OPTIONS: [&str; 7] = [
    "step",
    "check",
    "wait",
    "socket",
    "plan",
    "filter",
    "since-seq",
];

/// Options for the mode of a plan.
const MODES: [(&str, &str); 2] = [("execute", "execute"), ("dry-run", "dry_run")];

#[derive(Default)]
struct Options {
    words: Vec<String>,
    /// Commands with their checks.
    steps: Vec<(String, Vec<Json>)>,
    wait: Option<u32>,
    /// What `mode` in the plan has to be, whatever it is.
    mode: Option<&'static str>,
    watch: bool,
    rollback: bool,
    plan: Option<String>,
    filter: Option<String>,
    since: Option<u64>,
    socket: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Options, ErrorEnvelope> {
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let Some(option) = arg.strip_prefix("--") else {
            options.words.push(arg.clone());
            continue;
        };
        if let Some(mode) = MODES.iter().find(|(name, _)| *name == option) {
            if options.mode.is_some_and(|other| other != mode.1) {
                return Err(usage("Give --execute or --dry-run, not both."));
            }
            options.mode = Some(mode.1);
            continue;
        }
        if option == "watch" {
            options.watch = true;
            continue;
        }
        if option == "rollback" {
            options.rollback = true;
            continue;
        }
        let (name, value) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (option, None),
        };
        if !OPTIONS.contains(&name) {
            return Err(usage(&format!("There is no option --{name}.")));
        }
        let value = value.or_else(|| args.next().cloned());
        let value = value.ok_or_else(|| usage(&format!("--{name} needs a value.")))?;
        match name {
            "step" => options.steps.push((value, Vec::new())),
            "check" => {
                let step = options.steps.last_mut();
                let step =
                    step.ok_or_else(|| usage("--check comes after the --step it is for."))?;
                step.1.push(value.into());
            }
            "socket" => options.socket = Some(value.into()),
            "plan" => options.plan = Some(value),
            "filter" => options.filter = Some(value),
            "since-seq" => {
                let what = "--since-seq has to be the \"seq\" of an event.";
                options.since = Some(value.parse().map_err(|_| usage(what))?);
            }
            _ => {
                let seconds = value.parse().ok().filter(|seconds| *seconds <= 3600);
                let what = "--wait has to be a number of seconds up to 3600.";
                options.wait = Some(seconds.ok_or_else(|| usage(what))?);
            }
        }
    }
    Ok(options)
}

/// The plan from a file, stdin or `--step`.
fn read(options: &Options, files: &[&str]) -> Result<Json, ErrorEnvelope> {
    let mut plan = match (files, options.steps.is_empty()) {
        ([], false) => {
            let step = |(cmd, checks): &(String, Vec<Json>)| {
                json_object([
                    ("cmd", cmd.as_str().into()),
                    ("checks", Json::Array(checks.clone())),
                ])
            };
            json_object([(
                "steps",
                Json::Array(options.steps.iter().map(step).collect()),
            )])
        }
        ([file], true) => {
            let mut text = String::new();
            let read = match *file {
                "-" => std::io::stdin().read_to_string(&mut text).map(|_| ()),
                file => std::fs::read_to_string(file).map(|read| text = read),
            };
            read.map_err(|error| usage(&format!("{file} cannot be read: {error}.")))?;
            parse_json(&text).map_err(|error| usage(&format!("The plan is not JSON: {error}.")))?
        }
        ([], true) => return Err(usage("There is no plan.")),
        (_, false) => return Err(usage("Give a file or --step, not both.")),
        _ => {
            return Err(usage(
                "There can only be one file. Commands go into the plan or --step='CMD'.",
            ))
        }
    };
    if let (Some(mode), Json::Object(fields)) = (options.mode, &mut plan) {
        fields.retain(|(key, _)| key != "mode");
        fields.push(("mode".to_string(), mode.into()));
    }
    if let Ok(here) = std::env::current_dir() {
        fill_in(&mut plan, &here);
    }
    Ok(plan)
}

/// Steps without a directory run where `plan` was called, as everything in a shell does.
fn fill_in(plan: &mut Json, here: &Path) {
    let Json::Object(fields) = plan else { return };
    for (_, value) in fields.iter_mut().filter(|(key, _)| key == "candidates") {
        if let Json::Array(candidates) = value {
            for candidate in candidates {
                fill_in(candidate, here);
            }
        }
    }
    let steps = fields.iter_mut().find(|(key, _)| key == "steps");
    let Some((_, Json::Array(steps))) = steps else {
        return;
    };
    for step in steps {
        if let Json::Object(fields) = step {
            if !fields.iter().any(|(key, _)| key == "cwd") {
                fields.push((
                    "cwd".to_string(),
                    here.to_string_lossy().into_owned().into(),
                ));
            }
        }
    }
}

fn call(socket: &Path, method: &str, params: Json) -> Result<Json, ErrorEnvelope> {
    let answer =
        IpcClient::connect(socket).and_then(|mut client| client.call(method, Some(params)));
    answer.map_err(|error| lost(socket, &error))
}

/// `planbusd` did not answer.
fn lost(socket: &Path, error: &TransportError) -> ErrorEnvelope {
    let (code, category, hint) = match error {
        TransportError::Remote { .. } => (
            "PLAN_REFUSED",
            Category::Permission,
            "planbusd takes plans from root and the users that --allow-user names in \
                 /etc/okham/planbusd.conf.",
        ),
        TransportError::Io {
            context: "connect", ..
        } => (
            "PLAN_BACKEND_UNAVAILABLE",
            Category::Backend,
            "Nothing was run. Start planbusd: `systemctl start planbusd`.",
        ),
        _ => (
            "PLAN_BACKEND_LOST",
            Category::Backend,
            "The plan may have run. Look before you submit it again: `plan status`.",
        ),
    };
    let message = format!("No answer from planbusd at {}: {error}.", socket.display());
    ErrorEnvelope::new(code, category, &message, hint).exit(1)
}

/// An event as an agent needs it.
fn short(event: Json) -> Json {
    match event {
        Json::Object(mut fields) => {
            fields.retain(|(key, _)| !["schema", "event_id", "ts"].contains(&key.as_str()));
            Json::Object(fields)
        }
        event => event,
    }
}

/// Submit a plan and print what happens to it. The events say all that is asked for, so
/// nobody asks for the report.
fn watch(options: Options, socket: &Path, out: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    if !matches!(options.words.first(), Some(word) if ["submit", "run", "dry-run"].contains(&word.as_str()))
    {
        return Err(usage("--watch is for `plan submit` and `plan dry-run`."));
    }
    let submit = Options {
        wait: Some(0),
        ..options
    };
    let (answer, code) = answer(&submit, socket)?;
    let plan = answer.get("plan_id").and_then(Json::as_str);
    let Some(plan) = plan else {
        let _ = out.write_all((to_json_string(&answer) + "\n").as_bytes());
        return Ok(code);
    };
    let subscribe = Options {
        words: vec!["events".to_string(), plan.to_string()],
        wait: options.wait,
        filter: submit.filter,
        ..Options::default()
    };
    events(&subscribe, socket, out)
}

/// Print events. When `planbusd` is restarted meanwhile, this goes on where it was.
fn events(options: &Options, socket: &Path, out: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    const AGAIN: Duration = Duration::from_millis(200);
    let plan = match &options.words[1..] {
        [] => options.plan.clone(),
        [plan] if options.plan.is_none() => Some(plan.clone()),
        _ => return Err(usage("It is `plan events PLAN`, with one PLAN at most.")),
    };
    let full = std::env::var("OKHAM_OUTPUT").is_ok_and(|mode| mode == "full");
    let names = options.filter.iter().flat_map(|names| names.split(','));
    let names: Vec<Json> = names.map(Json::from).collect();
    let end = Instant::now() + Duration::from_secs(options.wait.unwrap_or(WAIT_S).into());
    let params = |since: Option<u64>, wait: u64| {
        json_object([
            ("plan_id", plan.clone().into()),
            ("events", Json::Array(names.clone())),
            ("since_seq", since.into()),
            ("wait_s", wait.into()),
        ])
    };
    let method = "plan.events.subscribe";
    let mut since = options.since;
    if plan.is_none() && since.is_none() {
        // Now has a number. With it nothing is missed when the connection is lost.
        let now = call(socket, method, params(None, 0))?;
        since = now
            .get("seq")
            .and_then(Json::as_i64)
            .and_then(|seq| u64::try_from(seq).ok());
    }
    let mut connected = false;
    let answer = loop {
        let left = end.saturating_duration_since(Instant::now());
        let request = params(since, left.as_secs_f64().ceil() as u64);
        let result = IpcClient::connect(socket).and_then(|mut client| {
            connected = true;
            client.stream(method, Some(request), &mut |event| {
                let seq = event.get("seq").and_then(Json::as_i64);
                since = seq.and_then(|seq| u64::try_from(seq).ok()).or(since);
                let event = if full { event } else { short(event) };
                let line = to_json_string(&event) + "\n";
                out.write_all(line.as_bytes())
                    .and_then(|()| out.flush())
                    .is_ok()
            })
        });
        match result {
            Ok(Some(answer)) => break answer,
            // Nobody reads it any more.
            Ok(None) => return Ok(0),
            Err(TransportError::Eof | TransportError::Io { .. })
                if connected && !left.is_zero() =>
            {
                std::thread::sleep(AGAIN);
            }
            Err(error) => return Err(lost(socket, &error)),
        }
    };
    if let Some(error) = answer.get("error") {
        let _ = out.write_all((to_json_string(&answer) + "\n").as_bytes());
        let code = error.get("exit_code").and_then(Json::as_i64);
        return Ok(code.and_then(|code| i32::try_from(code).ok()).unwrap_or(1));
    }
    if waits(&answer) {
        return Ok(WAITS);
    }
    Ok(match answer.get("state").and_then(Json::as_str) {
        None | Some("succeeded" | "awaiting_confirm") => 0,
        Some("failed" | "cancelled" | "rejected" | "rollback_error") => 1,
        Some(_) => STILL_RUNNING,
    })
}

/// Wait for a person, and then for the plan. That is one call for an agent.
fn resume(
    options: &Options,
    socket: &Path,
    plan: &str,
    step: &str,
    grant: &str,
) -> Result<(Json, i32), ErrorEnvelope> {
    const AGAIN: Duration = Duration::from_millis(500);
    let end = Instant::now() + Duration::from_secs(options.wait.unwrap_or(WAIT_S).into());
    let mut waited = false;
    loop {
        let params = [("plan_id", plan), ("step_id", step), ("grant_id", grant)];
        let params = json_object(params.map(|(name, value)| (name, value.into())));
        let answer = call(socket, "plan.resume_after_grant", params)?;
        let error = ErrorEnvelope::from_json(&answer);
        let left = end.saturating_duration_since(Instant::now());
        match error {
            Some(error) if error.code == "PLAN_GRANT_PENDING" && !left.is_zero() => {
                waited = true;
                std::thread::sleep(AGAIN.min(left));
            }
            // Refused or cancelled in the meantime. The report says that.
            Some(error) if !waited || error.code == "PLAN_GRANT_PENDING" => return Err(error),
            _ => {
                let status = Options {
                    words: vec!["status".to_string(), plan.to_string()],
                    wait: u32::try_from(left.as_secs()).ok(),
                    ..Options::default()
                };
                return self::answer(&status, socket);
            }
        }
    }
}

fn answer(options: &Options, socket: &Path) -> Result<(Json, i32), ErrorEnvelope> {
    let words: Vec<&str> = options.words.iter().map(String::as_str).collect();
    let wait = options.wait.unwrap_or(WAIT_S);
    let (method, params) = match words[..] {
        ["submit" | "run" | "dry-run", ref files @ ..] => {
            if words[0] == "dry-run" && options.mode == Some("execute") {
                return Err(usage("Give --execute or dry-run, not both."));
            }
            let plan = read(options, files)?;
            let method = match words[0] {
                "dry-run" => "plan.dry_run",
                _ => "plan.submit",
            };
            (
                method,
                json_object([("plan", plan), ("wait_s", wait.into())]),
            )
        }
        ["confirm", plan] => (
            "plan.confirm",
            json_object([("plan_id", plan.into()), ("wait_s", wait.into())]),
        ),
        ["resume", plan, step, grant] => return resume(options, socket, plan, step, grant),
        ["speculate", plan, file] => {
            let mut given = read(options, &[file])?;
            if let Json::Object(fields) = &mut given {
                fields.push(("plan_id".to_string(), plan.into()));
            }
            ("plan.speculate", given)
        }
        ["check", ref files @ ..] => ("plan.check", json_object([("plan", read(options, files)?)])),
        ["status"] => (
            "plan.get",
            json_object([("wait_s", options.wait.unwrap_or(0).into())]),
        ),
        ["status", plan] => {
            let wait = options.wait.unwrap_or(0).into();
            (
                "plan.get",
                json_object([("plan_id", plan.into()), ("wait_s", wait)]),
            )
        }
        ["show", plan, step] => (
            "plan.get",
            json_object([("plan_id", plan.into()), ("step_id", step.into())]),
        ),
        ["cancel", plan] => (
            "plan.cancel",
            json_object([
                ("plan_id", plan.into()),
                ("rollback", options.rollback.into()),
            ]),
        ),
        ["clone", "list"] => ("plan.clone.list", json_object([])),
        ["clone", "list", plan] => ("plan.clone.list", json_object([("plan_id", plan.into())])),
        ["clone", what @ ("promote" | "discard"), plan, clone] => {
            let fields = [
                ("plan_id", plan.into()),
                ("clone_id", clone.into()),
                ("wait_s", wait.into()),
            ];
            let method = match what {
                "promote" => "plan.clone.promote",
                _ => "plan.clone.discard",
            };
            (method, json_object(fields))
        }
        ["clone", ..] => {
            return Err(usage(
                "It is `plan clone list [PLAN]`, `plan clone promote PLAN CLONE` or \
                 `plan clone discard PLAN CLONE`.",
            ))
        }
        [] => return Err(usage("There is no command.")),
        ["show" | "cancel" | "status" | "confirm" | "resume", ..] => {
            return Err(usage(
                "It is `plan status PLAN`, `plan show PLAN STEP`, `plan cancel PLAN`, \
                 `plan confirm PLAN` or `plan resume PLAN STEP GRANT`.",
            ))
        }
        [other, ..] => return Err(usage(&format!("There is no command {other:?}."))),
    };
    let json = call(socket, method, params)?;
    let code = match (json.get("ok"), json.get("state").and_then(Json::as_str)) {
        _ if json.get("error").is_some() => {
            let code = json.get("error").and_then(|error| error.get("exit_code"));
            code.and_then(Json::as_i64)
                .and_then(|code| i32::try_from(code).ok())
                .unwrap_or(1)
        }
        // An undo that was asked for and is not complete.
        (Some(Json::Bool(false)), _) if options.rollback => 1,
        // What a stopped plan and a shown step are asked for is what they give.
        _ if method == "plan.cancel" || words[0] == "show" => 0,
        (Some(Json::Bool(true)), None | Some("succeeded" | "awaiting_confirm")) => 0,
        _ if waits(&json) => WAITS,
        // With --wait=0 nobody wanted to wait.
        (Some(Json::Bool(true)), _) if options.wait == Some(0) => 0,
        (Some(Json::Bool(true)), _) => STILL_RUNNING,
        _ => 1,
    };
    Ok((json, code))
}

/// Run the program. Gives back its exit code.
pub fn main(args: &[String], out: &mut dyn Write) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        let _ = out.write_all(USAGE.as_bytes());
        return 0;
    }
    let failed = |error: ErrorEnvelope| (error.to_json(), error.exit_code.unwrap_or(1));
    let options = parse(args);
    let result = options.and_then(|options| {
        let variable = std::env::var_os("OKHAM_PLANBUS_SOCKET").map(PathBuf::from);
        let socket = options.socket.clone().or(variable);
        let socket = socket.unwrap_or_else(|| crate::SOCKET.into());
        if options.words.first().is_some_and(|word| word == "events") {
            return events(&options, &socket, out).map(|code| (None, code));
        }
        if options.watch {
            return watch(options, &socket, out).map(|code| (None, code));
        }
        answer(&options, &socket).map(|(json, code)| (Some(json), code))
    });
    let (json, code) = match result {
        Ok((Some(json), code)) => (json, code),
        Ok((None, code)) => return code,
        Err(error) => failed(error),
    };
    // With nowhere to write, the exit code is all that is left.
    let _ = out
        .write_all((to_json_string(&json) + "\n").as_bytes())
        .and_then(|()| out.flush());
    code
}
