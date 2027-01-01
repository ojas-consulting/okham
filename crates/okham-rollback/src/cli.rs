//! The `rb` program (ST-RLB.16, `DESIGN.md` ADR-66).
//!
//! Every line of the output is one JSON object with its schema. An error of `rollbackd` is
//! printed as it came. What a human has to see before going on is on stderr, too.

use crate::policy::{GcPolicy, POLICY};
use crate::snapshot::{Snapshot, SNAPSHOT};
use okham_core::ids::{CloneId, SnapshotId};
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcClient, Json, TransportError};
use okham_databus::error::{Category, ErrorEnvelope};
use okham_databus::record::RECORD_SCHEMA;
use okham_databus::short::short;
use okham_planbus::rollback::{wire, SOCKET};
use std::io::Write;
use std::path::PathBuf;

/// Shown for `--help`.
pub const USAGE: &str = "\
usage: rb status                          can anything be undone here, and how full is the disk
       rb snap list [--plan=ID] [--task=ID] [--limit=N]      the newest last
       rb snap create [--label=NAME] [--pin]    keep the state of now
       rb snap diff SNAP [SNAP2|live]     what is different, by default until now
       rb snap restore SNAP               only show what --force would take back
       rb snap restore SNAP --force       take back everything since then, whoever did it
       rb snap restore SNAP --after=SNAP2 [--keep-changed]
                                          take back only what changed between the two
       rb snap pin SNAP | unpin SNAP      keep it for good, or no longer
       rb clone create [--count=N] [--base=SNAP] [--ttl=SECONDS]     copies to try something in
       rb clone exec CLONE -- COMMAND ARG...    run something in one, without network
       rb clone diff CLONE                what is different in it
       rb clone promote CLONE             make that real
       rb clone destroy CLONE             throw it away
       rb gc run [--dry-run]              remove old snapshots, or only name them
       rb gc policy show                  how long they stay
       rb gc policy set KEY=VALUE...      change only these

Needs root. Snapshots cover /etc, /usr, /opt, /srv, /var/lib and /home/agent, and nothing that
left the machine. An undo says \"complete\": true only if nothing is left, and names in \"left\" what is.
A file that others changed since is never overwritten with --after: then nothing changes, or
with --keep-changed that file stays. The undo can be undone: \"safety_id\" is the state before it.

A snapshot by hand goes after some days (`rb gc policy show`), a pinned one never.
OKHAM_OUTPUT=full gives every field of `snap list`, one snapshot per line.
--socket=PATH   where rollbackd listens
Exit code: 0 done, 1 failed or not complete, 2 not a good command, 3 nothing has changed yet:
it needs --force, or a reboot.
";

/// It was asked for, and nothing has changed yet.
const NOT_YET: i32 = 3;

type Answer<T> = Result<T, ErrorEnvelope>;

fn usage(why: &str) -> ErrorEnvelope {
    let hint = "`rb --help` has all commands.";
    ErrorEnvelope::new("RLB_USAGE", Category::Validation, why, hint).exit(2)
}

fn odd(why: &str) -> ErrorEnvelope {
    let message = format!("rollbackd gave an odd answer: {why}.");
    let hint = "It may have done what was asked. Look before you try it again: `rb snap diff`.";
    ErrorEnvelope::new("RLB_FAILED", Category::Backend, &message, hint).exit(1)
}

/// The command, how many names it takes at least and at most, and its options.
type Command = (
    &'static [&'static str],
    (usize, usize),
    &'static [&'static str],
);

const MANY: usize = usize::MAX;
const COMMANDS: [Command; 15] = [
    (&["status"], (0, 0), &[]),
    (&["snap", "list"], (0, 0), &["task", "plan", "limit"]),
    (&["snap", "create"], (0, 0), &["label", "pin"]),
    (&["snap", "diff"], (1, 2), &[]),
    (
        &["snap", "restore"],
        (1, 1),
        &["force", "after", "keep-changed"],
    ),
    (&["snap", "pin"], (1, 1), &[]),
    (&["snap", "unpin"], (1, 1), &[]),
    (
        &["clone", "create"],
        (0, 0),
        &["count", "base", "net", "ttl"],
    ),
    (&["clone", "exec"], (2, MANY), &[]),
    (&["clone", "diff"], (1, 1), &[]),
    (&["clone", "promote"], (1, 1), &[]),
    (&["clone", "destroy"], (1, 1), &[]),
    (&["gc", "run"], (0, 0), &["dry-run"]),
    (&["gc", "policy", "show"], (0, 0), &[]),
    (&["gc", "policy", "set"], (1, MANY), &[]),
];

/// Options without a value.
const FLAGS: [&str; 4] = ["pin", "force", "keep-changed", "dry-run"];

/// A command line that makes sense.
struct Call {
    command: String,
    names: Vec<String>,
    /// A flag has no value.
    options: Vec<(String, String)>,
    socket: Option<PathBuf>,
}

impl Call {
    fn read(args: &[String]) -> Answer<Self> {
        let (args, rest) = match args.iter().position(|arg| arg == "--") {
            Some(at) => (&args[..at], &args[at + 1..]),
            None => (args, &[][..]),
        };
        let (mut words, mut options, mut socket) = (Vec::new(), Vec::new(), None);
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let Some(option) = arg.strip_prefix("--") else {
                words.push(arg.clone());
                continue;
            };
            let (name, value) = match option.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (option, None),
            };
            let known = |(.., known): &Command| known.contains(&name);
            if name != "socket" && !COMMANDS.iter().any(known) {
                return Err(usage(&format!("There is no option --{name}.")));
            }
            let value = match (FLAGS.contains(&name), value) {
                (true, None) => String::new(),
                (true, Some(_)) => return Err(usage(&format!("--{name} takes no value."))),
                (false, value) => {
                    let value = value.or_else(|| args.next().cloned());
                    value.ok_or_else(|| usage(&format!("--{name} needs a value.")))?
                }
            };
            match name {
                "socket" => socket = Some(value.into()),
                _ => options.push((name.to_string(), value)),
            }
        }
        let is = |(command, ..): &&Command| {
            command.len() <= words.len() && command.iter().zip(&words).all(|(a, b)| a == b)
        };
        let Some((command, (least, most), known)) = COMMANDS.iter().find(is) else {
            return Err(usage(&match words.is_empty() {
                true => "There is no command.".to_string(),
                false => format!("There is no command `rb {}`.", words.join(" ")),
            }));
        };
        let name = command.join(" ");
        if let Some((option, _)) = options.iter().find(|(o, _)| !known.contains(&o.as_str())) {
            return Err(usage(&format!("`rb {name}` has no option --{option}.")));
        }
        let mut names = words.split_off(command.len());
        // What comes after `--` is no option, whatever it looks like.
        names.extend_from_slice(rest);
        if names.len() < *least || names.len() > *most {
            let what = match (least, most) {
                (_, 0) => "takes no names",
                (1, 1) => "takes one name",
                (1, 2) => "takes one snapshot, and a second one or `live`",
                (2, _) => "takes a clone and a command: rb clone exec CLONE -- COMMAND",
                _ => "takes fields: rb gc policy set failed_ttl_s=3600",
            };
            return Err(usage(&format!("`rb {name}` {what}.")));
        }
        Ok(Self {
            command: name,
            names,
            options,
            socket,
        })
    }

    fn option(&self, name: &str) -> Option<&str> {
        let mut options = self.options.iter().rev();
        let found = options.find(|(option, _)| option == name);
        found.map(|(_, value)| value.as_str())
    }

    fn has(&self, name: &str) -> bool {
        self.option(name).is_some()
    }

    fn number(&self, name: &str, least: u32) -> Answer<Json> {
        let Some(value) = self.option(name) else {
            return Ok(Json::Null);
        };
        let value = value.parse().ok().filter(|value: &u32| *value >= least);
        let wrong = || usage(&format!("--{name} has to be a number from {least}."));
        value.ok_or_else(wrong).map(Json::from)
    }
}

fn snap(name: &str) -> Answer<Json> {
    let id = SnapshotId::parse(name);
    let id = id.map_err(|error| usage(&format!("{name:?} is no snapshot: {error}.")))?;
    Ok(id.as_str().into())
}

fn clone(name: &str) -> Answer<(&'static str, Json)> {
    let id = CloneId::parse(name);
    let id = id.map_err(|error| usage(&format!("{name:?} is no clone: {error}.")))?;
    Ok(("clone_id", id.as_str().into()))
}

/// `rollbackd` did not answer.
fn lost(socket: &std::path::Path, error: &TransportError) -> ErrorEnvelope {
    let (code, category, hint) = match error {
        TransportError::Remote { .. } => (
            "RLB_NOT_ALLOWED",
            Category::Permission,
            "rollbackd answers only root. Plans of other users: `plan cancel PLAN --rollback`.",
        ),
        TransportError::Io {
            context: "connect", ..
        } => (
            "RLB_BACKEND_UNAVAILABLE",
            Category::Backend,
            "Nothing was done. rollbackd has to run: `systemctl status rollbackd`.",
        ),
        _ => (
            "RLB_BACKEND_LOST",
            Category::Backend,
            "It may have been done, or may still go on. Look before you try it again: `rb snap \
             diff`.",
        ),
    };
    let message = format!("No answer from rollbackd at {}: {error}.", socket.display());
    ErrorEnvelope::new(code, category, &message, hint).exit(1)
}

/// `fields` without those that are `null`, after the schema.
fn line(schema: &str, fields: impl IntoIterator<Item = (String, Json)>) -> Json {
    let mut all = vec![("schema".to_string(), schema.into())];
    all.extend(fields.into_iter().filter(|(_, value)| !value.is_null()));
    Json::Object(all)
}

/// What one needs to know about a snapshot.
const COLUMNS: [&str; 9] = [
    "snapshot_id",
    "plan_id",
    "step_id",
    "kind",
    "check_outcome",
    "pinned",
    "label",
    "created_at",
    "expires_at",
];

fn cell(record: &Json, column: &str) -> Json {
    let value = record.get(column).cloned().unwrap_or(Json::Null);
    match (column, value.as_str().and_then(|text| text.split_once('.'))) {
        // Nobody needs less than a second.
        ("created_at" | "expires_at", Some((seconds, _))) => format!("{seconds}Z").into(),
        _ => value,
    }
}

/// The snapshots as one line of `databus.short.v1`.
fn table(records: &[Json], total: usize) -> Json {
    let mut fields = match records.is_empty() {
        true => vec![
            ("schema".to_string(), SNAPSHOT.into()),
            ("rows".to_string(), 0.into()),
        ],
        false => {
            let cells = |column: &&str| records.iter().any(|r| !cell(r, column).is_null());
            let columns: Vec<&str> = COLUMNS.iter().copied().filter(cells).collect();
            let row = |record| Json::Array(columns.iter().map(|c| cell(record, c)).collect());
            let rows = records.iter().map(row).collect();
            let columns = columns.iter().map(|column| Json::from(*column)).collect();
            let data = [
                ("columns", Json::Array(columns)),
                ("rows", Json::Array(rows)),
            ];
            let envelope = json_object([
                ("schema", RECORD_SCHEMA.into()),
                ("payload_schema", SNAPSHOT.into()),
                // The names are ours, but a label could be anything.
                ("taint", json_object([("level", "agent_internal".into())])),
                ("data", json_object(data)),
            ]);
            match short(&[envelope]).pop() {
                Some(Json::Object(fields)) => fields,
                _ => Vec::new(),
            }
        }
    };
    if total > records.len() {
        fields.push(("meta".to_string(), json_object([("total", total.into())])));
    }
    Json::Object(fields)
}

struct Rb<'a> {
    call: Call,
    socket: PathBuf,
    full: bool,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl Rb<'_> {
    fn ask<const N: usize>(&self, method: &str, params: [(&str, Json); N]) -> Answer<Json> {
        self.send(method, json_object(params))
    }

    fn send(&self, method: &str, params: Json) -> Answer<Json> {
        let answer = IpcClient::connect(&self.socket)
            .and_then(|mut client| client.call(method, Some(params)));
        let answer = answer.map_err(|error| lost(&self.socket, &error))?;
        match ErrorEnvelope::from_json(&answer) {
            Some(error) => Err(error),
            None => Ok(answer),
        }
    }

    /// One part of an answer.
    fn part<const N: usize>(
        &self,
        method: &str,
        params: [(&str, Json); N],
        part: &str,
    ) -> Answer<Json> {
        let answer = self.ask(method, params)?;
        let found = answer.get(part).filter(|part| !part.is_null()).cloned();
        found.ok_or_else(|| odd(&format!("it has no \"{part}\"")))
    }

    /// With nowhere to write, the exit code is all that is left.
    fn print(&mut self, json: &Json) {
        let text = to_json_string(json) + "\n";
        let _ = self.out.write_all(text.as_bytes());
    }

    fn warn(&mut self, text: &str) {
        let _ = writeln!(self.err, "rb: {text}");
    }

    fn run(&mut self) -> Answer<i32> {
        let names = self.call.names.clone();
        let first = names.first().map_or("", String::as_str);
        match self.call.command.as_str() {
            "status" => self.status(),
            "snap list" => self.list(),
            "snap create" => {
                let params = [
                    ("label", self.call.option("label").into()),
                    ("pin", self.call.has("pin").into()),
                ];
                self.snapshot("snapshot.create", params)
            }
            "snap diff" => {
                let to = match names.get(1).map(String::as_str) {
                    None | Some("live") => "live".into(),
                    Some(to) => snap(to)?,
                };
                self.diff(snap(first)?, to)
            }
            "snap restore" => self.restore(first),
            command @ ("snap pin" | "snap unpin") => {
                let pinned = command == "snap pin";
                let params = [("snapshot_id", snap(first)?), ("pinned", pinned.into())];
                self.snapshot("snapshot.pin", params)
            }
            "clone create" => self.clones(),
            "clone exec" => self.exec(first, &names[1..]),
            "clone diff" => {
                // As many as `snap diff` names.
                let max = crate::diff::MAX_INLINE;
                let params = [clone(first)?, ("max_inline_entries", max.into())];
                let diff = self.part("clone.diff", params, "diff")?;
                self.print(&diff);
                Ok(0)
            }
            "clone promote" => self.promote(first),
            "clone destroy" => {
                let answer = self.ask("clone.destroy", [clone(first)?])?;
                self.clone_line(first, &answer);
                Ok(0)
            }
            "gc run" => {
                let params = [("dry_run", self.call.has("dry-run").into())];
                let done = self.part("gc.run", params, "gc")?;
                self.print(&done);
                // What could not be removed is named there.
                Ok(done.get("left").is_some().into())
            }
            "gc policy show" => {
                let policy = self.part("gc.policy.get", [], "policy")?;
                self.policy(policy)
            }
            _ => self.set_policy(&names),
        }
    }

    fn status(&mut self) -> Answer<i32> {
        let health = self.ask("health", [])?;
        let degraded = health.get("degraded") == Some(&true.into());
        let snapshots = match degraded {
            true => Json::Null,
            false => self.part("snapshot.list", [("limit", 0.into())], "total")?,
        };
        let field = |key: &str| health.get(key).cloned().unwrap_or(Json::Null);
        let count = |key: &str| {
            let count = health.get("quotas").and_then(|quotas| quotas.get(key));
            match count {
                // These are whole numbers, written as others are not.
                Some(Json::Number(count)) => (*count as u32).into(),
                count => count.cloned().unwrap_or(Json::Null),
            }
        };
        let note = "Nothing can be undone here, because that needs / on btrfs or ZFS. Clones work.";
        let status = [
            ("backend", field("backend")),
            ("degraded", degraded.into()),
            ("pool_free_pct", count("pool_free_pct")),
            ("snapshots", snapshots),
            ("clones_active", count("clones_active")),
            ("errors", field("errors")),
            ("note", degraded.then_some(note).into()),
        ];
        let status = status.map(|(key, value)| (key.to_string(), value));
        self.print(&line("rollback.status.v1", status));
        Ok(0)
    }

    fn list(&mut self) -> Answer<i32> {
        let params = [
            ("task_id", self.call.option("task").into()),
            ("plan_id", self.call.option("plan").into()),
            ("limit", self.call.number("limit", 1)?),
        ];
        let answer = self.ask("snapshot.list", params)?;
        let total = answer.get("total").and_then(Json::as_i64);
        let (Some(Json::Array(records)), Some(total)) = (answer.get("snapshots"), total) else {
            return Err(odd("it has no list"));
        };
        let total = usize::try_from(total).unwrap_or(0);
        if !self.full {
            self.print(&table(records, total));
            return Ok(0);
        }
        for record in records {
            self.print(record);
        }
        if total > records.len() {
            let shown = records.len();
            self.warn(&format!(
                "These are the newest {shown} of {total}. See --limit, --plan and --task."
            ));
        }
        Ok(0)
    }

    /// Something about one snapshot.
    fn snapshot<const N: usize>(&mut self, method: &str, params: [(&str, Json); N]) -> Answer<i32> {
        let record = self.part(method, params, "snapshot")?;
        Snapshot::from_json(&record).map_err(|why| odd(&why))?;
        let fields = COLUMNS.map(|column| (column.to_string(), cell(&record, column)));
        self.print(&line(SNAPSHOT, fields));
        Ok(0)
    }

    fn diff(&mut self, from: Json, to: Json) -> Answer<i32> {
        let params = [("base_id", from), ("target_id", to)];
        let diff = self.part("snapshot.diff", params, "diff")?;
        self.print(&diff);
        Ok(0)
    }

    fn restore(&mut self, name: &str) -> Answer<i32> {
        let id = snap(name)?;
        let after = self.call.option("after").map(snap).transpose()?;
        let (force, keep) = (self.call.has("force"), self.call.has("keep-changed"));
        if force && after.is_some() {
            return Err(usage(
                "--force takes back everything until now, and --after only a part. Give one.",
            ));
        }
        if keep && !force && after.is_none() {
            return Err(usage("--keep-changed needs --after=SNAP2 or --force."));
        }
        if !force && after.is_none() {
            self.diff(id, "live".into())?;
            self.warn(&format!(
                "Nothing was changed. This is what would be taken back, whoever did it. If that \
                 is right: rb snap restore {name} --force. To take back only what changed until a \
                 later snapshot: --after=SNAP2."
            ));
            return Ok(NOT_YET);
        }
        let params = [
            ("snapshot_id", id),
            ("after_id", after.into()),
            ("keep_changed", keep.into()),
        ];
        let undo = self.part("snapshot.restore", params, "undo")?;
        let read = wire::read_undone(&undo);
        let undone = read.ok_or_else(|| odd("it does not say what was undone"))?;
        self.print(&undo);
        if undone.reboot_required {
            self.warn(
                "REBOOT REQUIRED. Nothing has been taken back yet: a file is in use that cannot \
                 be replaced now. It happens at the next boot, before any service starts. Until \
                 then no other undo is possible.",
            );
            return Ok(NOT_YET);
        }
        Ok((!undone.complete()).into())
    }

    fn clones(&mut self) -> Answer<i32> {
        let net = self.call.option("net");
        if net.is_some_and(|net| !["none", "routed"].contains(&net)) {
            return Err(usage("--net has to be none or routed."));
        }
        let params = [
            ("count", self.call.number("count", 1)?),
            (
                "base_snapshot_id",
                self.call.option("base").map(snap).transpose()?.into(),
            ),
            ("net_mode", net.into()),
            ("ttl_s", self.call.number("ttl", 1)?),
        ];
        let answer = self.ask("clone.create", params)?;
        for made in wire::read_clones(&answer).map_err(|why| odd(&why))? {
            // `root_path` is an empty directory for everybody outside of the clone.
            let degraded = made.degraded.then_some(true);
            let fields = json_object([("degraded", degraded.into())]);
            self.clone_line(made.clone_id.as_str(), &fields);
        }
        Ok(0)
    }

    /// One line about a clone with the fields of an answer.
    fn clone_line(&mut self, clone: &str, answer: &Json) {
        let mut fields = vec![("clone_id".to_string(), clone.into())];
        if let Json::Object(more) = answer {
            let more = more.iter().filter(|(key, _)| key != "ok");
            fields.extend(more.cloned());
        }
        self.print(&line("rollback.clone.v1", fields));
    }

    fn exec(&mut self, name: &str, argv: &[String]) -> Answer<i32> {
        let params = [clone(name)?, ("argv", argv.to_vec().into())];
        let answer = self.ask("clone.exec", params)?;
        let done = wire::read_outcome(&answer).map_err(|why| odd(&why))?;
        let fields = json_object([
            ("exit_code", done.exit_code.into()),
            ("output", done.output.as_str().into()),
            (
                "diff_handle",
                answer.get("diff_handle").cloned().unwrap_or(Json::Null),
            ),
        ]);
        self.clone_line(name, &fields);
        Ok((done.exit_code != 0).into())
    }

    fn promote(&mut self, name: &str) -> Answer<i32> {
        let answer = self.ask("clone.promote", [clone(name)?])?;
        if answer.get("promoted") != Some(&true.into()) {
            return Err(odd("it does not say that the clone is real"));
        }
        self.clone_line(name, &answer);
        // It is real, but not all of it.
        Ok(answer.get("left").is_some().into())
    }

    fn policy(&mut self, policy: Json) -> Answer<i32> {
        let Json::Object(fields) = policy else {
            return Err(odd("the policy is no object"));
        };
        self.print(&line(POLICY, fields));
        Ok(0)
    }

    fn set_policy(&mut self, changes: &[String]) -> Answer<i32> {
        let mut read = Vec::new();
        for change in changes {
            let wrong = || usage(&format!("{change:?} has to be KEY=VALUE."));
            let (key, value) = change.split_once('=').ok_or_else(wrong)?;
            // What is no number and no truth is for the policy to refuse.
            read.push((key, parse_json(value).unwrap_or_else(|_| value.into())));
        }
        let Json::Object(mut fields) = self.part("gc.policy.get", [], "policy")? else {
            return Err(odd("the policy is no object"));
        };
        for (key, value) in read {
            fields.retain(|(known, _)| known != key);
            fields.push((key.to_string(), value));
        }
        let policy = GcPolicy::from_json(&Json::Object(fields));
        let policy = policy.map_err(|why| usage(&format!("{why}.")))?;
        let answer = self.send("gc.policy.set", policy.to_json())?;
        self.policy(answer.get("policy").cloned().unwrap_or(Json::Null))
    }
}

/// Run a command line. `full` is for every field in a list. Gives back the exit code.
pub fn run(args: &[String], full: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let ours = args.iter().take_while(|arg| *arg != "--");
    if ours.clone().any(|arg| arg == "--help" || arg == "-h") {
        let _ = out.write_all(USAGE.as_bytes());
        return 0;
    }
    let done = Call::read(args).and_then(|call| {
        let variable = std::env::var_os("OKHAM_ROLLBACK_SOCKET").map(PathBuf::from);
        let socket = call.socket.clone().or(variable);
        let mut rb = Rb {
            socket: socket.unwrap_or_else(|| SOCKET.into()),
            call,
            full,
            out: &mut *out,
            err,
        };
        rb.run()
    });
    let code = done.unwrap_or_else(|error| {
        let _ = out.write_all((to_json_string(&error.to_json()) + "\n").as_bytes());
        error.exit_code.unwrap_or(1)
    });
    let _ = out.flush();
    code
}

/// Run the program. Gives back its exit code.
pub fn main(args: &[String]) -> i32 {
    let full = std::env::var("OKHAM_OUTPUT").is_ok_and(|mode| mode == "full");
    run(args, full, &mut std::io::stdout(), &mut std::io::stderr())
}
