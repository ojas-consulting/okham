//! The `compat` program (ST-CMP.3, ST-CMP.5).

use crate::check::{check, Mismatch};
use crate::link::link;
use crate::registry::{Entry, Registry, Status, ENTRY, REGISTRY};
use okham_core::ipc::{json_object, Json};
use okham_core::schema::Timestamp;
use okham_core::taint::Taint;
use okham_databus::error::{Category, ErrorEnvelope};
use okham_databus::record::{to_table, Ids, Kind, OutputMode, Record, Writer};
use okham_databus::wrap::TAINT;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Shown for `--help`.
pub const USAGE: &str = "\
usage: compat [options] list [--status=STATUS]   which commands are different for an agent
       compat [options] describe COMMAND         all about one of them
       compat [options] check                    whether the shims and programs are there
       compat [options] link                     make the shims that are missing

STATUS is identical, structured_default, dry_run_default or renamed_alias.
  --output=jsonl|json|full|text
                             default jsonl, or OKHAM_OUTPUT; full has every field
  --root=DIR                 look at the system in DIR
";

/// One row of `compat list`.
const COMMAND: &str = "compat.command.v1";
/// What `compat check` says if all is well.
const CHECK: &str = "compat.check.v1";

fn usage(message: &str) -> ErrorEnvelope {
    let hint = "`compat --help` shows how it is used.";
    ErrorEnvelope::new("COMPAT_USAGE", Category::Validation, message, hint).exit(2)
}

/// Run the program. Gives back its exit code.
pub fn main(args: &[String], out: &mut dyn Write) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        let _ = out.write_all(USAGE.as_bytes());
        return 0;
    }
    let mut root = PathBuf::from("/");
    let mut output = None;
    let mut words = Vec::new();
    for arg in args {
        if let Some(dir) = arg.strip_prefix("--root=") {
            root = PathBuf::from(dir);
        } else if let Some(mode) = arg.strip_prefix("--output=") {
            output = Some(mode);
        } else {
            words.push(arg.as_str());
        }
    }
    let variable = std::env::var("OKHAM_OUTPUT").ok();
    let variable = variable.as_deref().filter(|mode| !mode.is_empty());
    let mode = OutputMode::choose(output, variable);
    let result = match &mode {
        Ok(_) => run(&words, &root),
        Err(error) => Err(usage(&format!("{error}."))),
    };
    let (envelope, code) = match result {
        Ok((schema, data)) => (record(schema, data), 0),
        Err(error) => (error.to_json(), error.exit_code.unwrap_or(1)),
    };
    let mut writer = Writer::new(out, mode.unwrap_or(OutputMode::Jsonl));
    match writer.emit(&envelope).and_then(|()| writer.finish()) {
        Ok(()) => code,
        // With nowhere to write, the exit code is all that is left.
        Err(_) => code.max(1),
    }
}

fn record(schema: &str, data: Json) -> Json {
    let record = Record {
        seq: 0,
        ts: Timestamp::now().to_rfc3339(),
        ids: Ids::default(),
        kind: Kind::Record,
        payload_schema: schema.to_string(),
        taint: Taint::from_level(TAINT),
        data,
    };
    record.to_json()
}

fn run(words: &[&str], root: &Path) -> Result<(&'static str, Json), ErrorEnvelope> {
    let registry = || {
        let file = root.join(REGISTRY.trim_start_matches('/'));
        Registry::load(&file).map_err(|error| {
            let message = format!("The registry cannot be used: {error}.");
            let hint = "Install okham-compat again. Until then use the commands as they are.";
            ErrorEnvelope::new("COMPAT_REGISTRY_BROKEN", Category::Backend, &message, hint).exit(1)
        })
    };
    match words {
        ["list"] => Ok((COMMAND, list(&registry()?, None))),
        ["list", option] => {
            let name = option.strip_prefix("--status=");
            let status = name.and_then(Status::from_name);
            let status = status.ok_or_else(|| usage(&format!("list has no option {option:?}.")))?;
            Ok((COMMAND, list(&registry()?, Some(status))))
        }
        ["describe", name] => match registry()?.get(name) {
            Some(entry) => Ok((ENTRY, entry.json.clone())),
            None => {
                let message = format!("{name:?} is not in the registry.");
                let hint = "Then nothing changes it: it is the command that you know.";
                let error =
                    ErrorEnvelope::new("COMPAT_NOT_FOUND", Category::NotFound, &message, hint);
                Err(error.exit(1))
            }
        },
        ["check"] => {
            let registry = registry()?;
            let found = check(&registry, root).map_err(|error| {
                let number = error.raw_os_error().unwrap_or(5);
                ErrorEnvelope::from_errno(number, "reading the shims").exit(1)
            })?;
            if !found.is_empty() {
                return Err(mismatch(&found));
            }
            Ok((CHECK, counts(&registry)))
        }
        ["link"] => {
            let registry = registry()?;
            link(&registry, root).map_err(|(path, error)| {
                let message = format!("{}: {error}.", path.display());
                let hint = "`compat check` shows everything that is not as it should be.";
                ErrorEnvelope::new("COMPAT_LINK_FAILED", Category::Conflict, &message, hint).exit(1)
            })?;
            Ok((CHECK, counts(&registry)))
        }
        [] => Err(usage("No command was given.")),
        _ => Err(usage(&format!(
            "{:?} is no call of compat.",
            words.join(" ")
        ))),
    }
}

fn counts(registry: &Registry) -> Json {
    let shims = registry
        .entries()
        .iter()
        .filter(|entry| entry.shim_path.is_some());
    json_object([
        ("commands", registry.entries().len().into()),
        ("shims", shims.count().into()),
    ])
}

/// Only what helps to choose. `describe` has the rest.
fn list(registry: &Registry, status: Option<Status>) -> Json {
    let row = |entry: &Entry| {
        json_object([
            ("name", entry.name.as_str().into()),
            ("status", entry.status.name().into()),
            ("shim", entry.shim_path.is_some().into()),
        ])
    };
    let entries = registry.entries().iter();
    let chosen = entries.filter(|entry| status.map_or(true, |status| entry.status == status));
    let mut rows: Vec<_> = chosen.map(row).collect();
    let table = to_table(&rows);
    table.or_else(|| rows.pop()).unwrap_or(Json::Array(rows))
}

fn mismatch(found: &[Mismatch]) -> ErrorEnvelope {
    let message = match found {
        [one] => format!("{}: {}.", one.path.display(), one.problem),
        many => format!("{} things are not as the registry says.", many.len()),
    };
    let hint = "Install the packages of the commands and okham-compat again. Until then the \
                programs in /usr/bin work as always.";
    let list = found.iter().map(Mismatch::to_json).collect();
    ErrorEnvelope::new("COMPAT_MISMATCH", Category::Conflict, &message, hint)
        .exit(1)
        .details(json_object([("mismatches", Json::Array(list))]))
}
