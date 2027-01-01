//! The `databus` program.

use crate::error::{Category, ErrorEnvelope};
use crate::fmt::{convert, From};
use crate::launch::{self, Mode};
use crate::record::{Ids, OutputMode, Writer};
use crate::registry::{Registry, SCHEMA_DIR};
use crate::wrap::{MAX_INLINE_BYTES, TAINT, WRAPPER_FAILED};
use okham_core::ids::{PlanId, StepId, TaskId};
use okham_core::ipc::{json_object, Json};
use std::ffi::OsString;
use std::io::{BufReader, Write};
use std::path::PathBuf;
use std::time::Duration;

/// Shown for `--help`.
pub const USAGE: &str = "\
usage: databus wrap [options] -- COMMAND [ARGS...]
       databus fmt [options] < input
       databus validate --schema=ID < stream.jsonl
       databus schemas list
       databus schemas describe ID

wrap runs COMMAND without a terminal and prints records instead of text.
  --output=jsonl|json|full|text
                             default jsonl, or OKHAM_OUTPUT; full has every field
  --schema=ID                COMMAND prints JSON of this schema
  --spill-max=BYTES          show at most this much, default 16384
  --timeout=SECONDS          stop COMMAND after this time (exit code 124)
  --objstore=SOCKET          where longer output goes
  --stdin                    COMMAND reads the stdin of databus, not nothing
  --stream                   for a stage in the middle of a pipeline: COMMAND reads and
                             writes the pipes itself, and only the label of the data
                             goes through databus
In a pipeline the label of the input comes from the pipe OKHAM_TAINT_FD, and that of
the output goes to OKHAM_TAINT_OUT_FD. If one is set and does not work, nothing runs.
OKHAM_MODE=human runs COMMAND as if databus were not there.

fmt makes records out of JSON or text. What is no valid JSON stays a line, and the
exit code is 1.
  --from=auto|json|jsonl|lines   default auto: the first line tells
  --to=jsonl|json|full           default jsonl, or OKHAM_OUTPUT
";

const FROM: &str = "it is auto, json, jsonl or lines";

/// Where `objstored` listens.
pub const OBJSTORE_SOCKET: &str = "/run/okham/objstore.sock";

fn usage(message: &str) -> ErrorEnvelope {
    let hint = "`databus --help` shows how it is used.";
    ErrorEnvelope::new("DATABUS_USAGE", Category::Validation, message, hint).exit(2)
}

fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Run `command` for an agent and print records, as `databus wrap` does.
///
/// Gives back the exit code of the command, also when its output was too long and could
/// not be stored: whoever calls a shim would take 125 for a failure of the command. With
/// `input` the command reads the stdin of this process.
pub fn shim(command: Vec<OsString>, output: OutputMode, input: bool, out: &mut dyn Write) -> i32 {
    let mut args = match wrap_args(&["--".into(), "true".into()]) {
        Ok(args) => args,
        Err(error) => return report(&error, out),
    };
    (args.command, args.output, args.input) = (command, output, input);
    run_for_an_agent(&args, 0, out).unwrap_or_else(|error| report(&error, out))
}

/// Run the program. Gives back its exit code.
pub fn main(args: &[OsString], out: &mut dyn Write) -> i32 {
    let result = match args.first().and_then(|arg| arg.to_str()) {
        Some("--help" | "-h") => {
            let _ = out.write_all(USAGE.as_bytes());
            return 0;
        }
        Some("wrap") => wrap(&args[1..], out),
        Some("fmt") => fmt(&args[1..], out),
        Some("validate") => validate(&args[1..], out),
        Some("schemas") => schemas(&args[1..], out),
        Some(other) => Err(usage(&format!("There is no command {other:?}."))),
        None => Err(usage("No command was given.")),
    };
    result.unwrap_or_else(|error| report(&error, out))
}

fn report(error: &ErrorEnvelope, out: &mut dyn Write) -> i32 {
    // With nowhere to write, the exit code is all that is left.
    let mut writer = Writer::new(out, OutputMode::Full);
    let _ = writer.emit(&error.to_json());
    error.exit_code.unwrap_or(1)
}

fn registry() -> Result<Registry, ErrorEnvelope> {
    let dir = variable("OKHAM_SCHEMA_DIR").map_or(PathBuf::from(SCHEMA_DIR), PathBuf::from);
    Registry::load(Some(&dir)).map_err(|error| {
        ErrorEnvelope::new(
            "DATABUS_SCHEMA_BROKEN",
            Category::Validation,
            &format!("A schema cannot be used: {error}."),
            &format!("Correct or remove the file in {}.", dir.display()),
        )
        .exit(1)
    })
}

fn write_error(error: &std::io::Error) -> ErrorEnvelope {
    ErrorEnvelope::from_errno(error.raw_os_error().unwrap_or(5), "writing the output")
}

/// `--name=value`.
fn option<'a>(arg: &'a str, name: &str) -> Option<&'a str> {
    arg.strip_prefix("--")?
        .strip_prefix(name)?
        .strip_prefix('=')
}

fn fmt(args: &[OsString], out: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    let (mut from, mut to) = (From::Auto, None);
    for arg in args {
        let arg = arg.to_str().unwrap_or("");
        if let Some(name) = option(arg, "from") {
            from = From::parse(name)
                .ok_or_else(|| usage(&format!("--from cannot be {name:?}: {FROM}.")))?;
        } else if let Some(name) = option(arg, "to") {
            to = Some(name);
        } else {
            return Err(usage(&format!("fmt has no option {arg:?}.")));
        }
    }
    let output = OutputMode::choose(to, variable("OKHAM_OUTPUT").as_deref())
        .map_err(|error| usage(&format!("{error}.")))?;
    if output == OutputMode::Text {
        let message = "fmt makes records, which text is not: use --to=jsonl, json or full.";
        return Err(usage(message));
    }
    let taint = label(TAINT)?;
    let writer = Writer::new(out, output);
    convert(&mut std::io::stdin().lock(), from, ids(), taint, writer)
        .map_err(|error| write_error(&error))
}

fn validate(args: &[OsString], out: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    let id = match args {
        [arg] => arg.to_str().and_then(|arg| option(arg, "schema")),
        _ => None,
    };
    let id = id.ok_or_else(|| usage("validate needs --schema=ID."))?;
    let stdin = std::io::stdin();
    let count = registry()?.validate(id, &mut BufReader::new(stdin.lock()))?;
    let result = json_object([
        ("ok", true.into()),
        ("schema", id.into()),
        ("valid_lines", count.into()),
    ]);
    let mut writer = Writer::new(out, OutputMode::Full);
    writer.emit(&result).map_err(|error| write_error(&error))?;
    Ok(0)
}

fn schemas(args: &[OsString], out: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    let registry = registry()?;
    let words: Vec<_> = args.iter().filter_map(|arg| arg.to_str()).collect();
    let lines: Vec<Json> = match words[..] {
        ["list"] => {
            let mut lines = Vec::new();
            for id in registry.ids() {
                let title = registry.get(id)?.title().to_string();
                lines.push(json_object([("id", id.into()), ("title", title.into())]));
            }
            lines
        }
        ["describe", id] => vec![registry.get(id)?.json().clone()],
        _ => return Err(usage("schemas needs `list` or `describe ID`.")),
    };
    let mut writer = Writer::new(out, OutputMode::Full);
    for line in lines {
        writer.emit(&line).map_err(|error| write_error(&error))?;
    }
    Ok(0)
}

/// Ids from the environment. One that is malformed is left out: a wrong label would
/// be worse than none.
fn ids() -> Ids {
    let valid = |name: &str, check: fn(&str) -> bool| variable(name).filter(|id| check(id));
    Ids {
        task_id: valid("OKHAM_TASK_ID", |id| TaskId::parse_canonical(id).is_ok()),
        plan_id: valid("OKHAM_PLAN_ID", |id| PlanId::parse_canonical(id).is_ok()),
        step_id: valid("OKHAM_STEP_ID", |id| StepId::parse_canonical(id).is_ok()),
    }
}

struct WrapArgs {
    command: Vec<OsString>,
    output: OutputMode,
    schema: Option<String>,
    max_inline: usize,
    timeout: Option<Duration>,
    objstore: PathBuf,
    input: bool,
    stream: bool,
}

fn wrap_args(args: &[OsString]) -> Result<WrapArgs, ErrorEnvelope> {
    let split = args.iter().position(|arg| arg == "--");
    let split = split.ok_or_else(|| usage("wrap needs `--` in front of the command."))?;
    let command = args[split + 1..].to_vec();
    if command.is_empty() {
        return Err(usage("There is no command after `--`."));
    }
    let (mut output, mut schema, mut max_inline) = (None, None, None);
    let (mut timeout, mut objstore) = (None, None);
    let (mut input, mut stream) = (false, false);
    for arg in &args[..split] {
        let arg = arg.to_str().unwrap_or("");
        match arg {
            "--stdin" => input = true,
            "--stream" => stream = true,
            _ => {}
        }
        if ["--stdin", "--stream"].contains(&arg) {
            continue;
        }
        let slot = [
            ("output", &mut output),
            ("schema", &mut schema),
            ("spill-max", &mut max_inline),
            ("timeout", &mut timeout),
            ("objstore", &mut objstore),
        ];
        let found = slot.into_iter().find_map(|(name, slot)| {
            option(arg, name).map(|value| *slot = Some(value.to_string()))
        });
        found.ok_or_else(|| usage(&format!("wrap has no option {arg:?}.")))?;
    }
    let number = |name: &str, text: Option<String>| match text.map(|text| text.parse::<u64>()) {
        None => Ok(None),
        Some(Ok(number)) if number > 0 => Ok(Some(number)),
        Some(_) => Err(usage(&format!("{name} has to be a number above 0."))),
    };
    let max_inline = max_inline.or_else(|| variable("OKHAM_MAX_INLINE_BYTES"));
    let max_inline = number("--spill-max", max_inline)?;
    let output = OutputMode::choose(output.as_deref(), variable("OKHAM_OUTPUT").as_deref());
    Ok(WrapArgs {
        command,
        output: output.map_err(|error| usage(&format!("{error}.")))?,
        schema,
        max_inline: max_inline.map_or(MAX_INLINE_BYTES, |n| {
            usize::try_from(n).unwrap_or(usize::MAX)
        }),
        timeout: number("--timeout", timeout)?.map(Duration::from_secs),
        objstore: objstore
            .or_else(|| variable("OKHAM_OBJSTORE_SOCKET"))
            .map_or(PathBuf::from(OBJSTORE_SOCKET), PathBuf::from),
        input,
        stream,
    })
}

fn wrap(args: &[OsString], out: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    let args = wrap_args(args)?;
    if args.stream {
        return stream(&args.command);
    }
    if Mode::choose(variable("OKHAM_MODE").as_deref()) == Mode::Human {
        return run_for_a_person(&args.command);
    }
    run_for_an_agent(&args, WRAPPER_FAILED, out)
}

fn run_for_a_person(command: &[OsString]) -> Result<i32, ErrorEnvelope> {
    use crate::error::End;
    use std::os::unix::process::ExitStatusExt;
    let name = command[0].to_string_lossy();
    let path = std::env::var_os("PATH");
    let cannot = |error| ErrorEnvelope::cannot_start(&name, &error);
    let program = launch::find_program(&command[0], path.as_deref()).map_err(cannot)?;
    let mut child = std::process::Command::new(program);
    let status = child.args(&command[1..]).status().map_err(cannot)?;
    Ok(match (status.code(), status.signal()) {
        (Some(code), _) => code,
        (None, signal) => End::Signaled(signal.unwrap_or(0)).exit_code(),
    })
}

#[cfg(target_os = "linux")]
use crate::sideband::label;

#[cfg(not(target_os = "linux"))]
fn label(stage: okham_core::taint::TaintLevel) -> Result<okham_core::taint::Taint, ErrorEnvelope> {
    Ok(okham_core::taint::Taint::from_level(stage))
}

/// Send the label on and become the command. The data never comes by here, however much
/// it is. Only comes back when that did not work.
#[cfg(target_os = "linux")]
fn stream(command: &[OsString]) -> Result<i32, ErrorEnvelope> {
    use std::os::unix::process::CommandExt;
    if !crate::sideband::is_wanted() {
        let message = "--stream needs OKHAM_TAINT_OUT_FD, where the label of the output goes.";
        return Err(usage(message));
    }
    let become_it = || {
        label(TAINT)?;
        let cannot = |error| ErrorEnvelope::cannot_start(&command[0].to_string_lossy(), &error);
        let path = std::env::var_os("PATH");
        let program = launch::find_program(&command[0], path.as_deref()).map_err(cannot)?;
        let error = std::process::Command::new(program)
            .args(&command[1..])
            .envs(launch::AGENT_ENV)
            .env("OKHAM_MODE", "agent")
            .env_remove(crate::sideband::FROM)
            .env_remove(crate::sideband::TO)
            .exec();
        Err(cannot(error))
    };
    // The next stage takes stdout for data.
    let error: ErrorEnvelope = match become_it() {
        Ok(code) => return Ok(code),
        Err(error) => error,
    };
    Ok(report(&error, &mut std::io::stderr()))
}

#[cfg(not(target_os = "linux"))]
fn stream(_: &[OsString]) -> Result<i32, ErrorEnvelope> {
    Err(usage("wrap needs Linux."))
}

#[cfg(target_os = "linux")]
fn run_for_an_agent(args: &WrapArgs, lost: i32, out: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    use crate::wrap::{run, Options};
    let schema = match &args.schema {
        None => None,
        Some(id) => {
            let schema = registry()?.get(id).cloned();
            Some((
                id.clone(),
                schema.map_err(|error| error.exit(WRAPPER_FAILED))?,
            ))
        }
    };
    let taint = label(TAINT)?;
    let level = taint.level();
    let options = Options {
        schema,
        max_inline: args.max_inline,
        timeout: args.timeout,
        input: args.input,
        taint,
        open_spill: &|source| crate::spill::open_for(&args.objstore, source, None, level),
    };
    let report = run(&args.command, &options)?;
    let (envelopes, code) = report.envelopes_or(&ids(), lost);
    let mut writer = Writer::new(out, args.output);
    let written = writer.emit_all(&envelopes);
    written
        .and_then(|()| writer.finish())
        .map_err(|error| write_error(&error))?;
    Ok(code)
}

#[cfg(not(target_os = "linux"))]
fn run_for_an_agent(_: &WrapArgs, _: i32, _: &mut dyn Write) -> Result<i32, ErrorEnvelope> {
    Err(usage("wrap needs Linux."))
}
