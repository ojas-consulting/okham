//! The `audit` program (ST-AUD.11): what `audit-queryd` answers, as lines for programs or for
//! people.

use crate::anchor::Anchor;
use crate::humanize::escape;
use crate::policy::Policy;
use crate::query::{MAX_FRAME, SOCKET};
use crate::redact::Redactor;
use crate::verify::prose;
use okham_core::ipc::{
    json_object, parse_json, to_json_string, IpcClient, Json, TransportError, RPC_INVALID_PARAMS,
    RPC_UNAUTHORIZED,
};
use okham_databus::error::{Category, ErrorEnvelope};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

/// Shown for `--help`.
pub const USAGE: &str = "\
usage: audit tail [--follow] [FILTER]...      the last things that happened
       audit search [FILTER]...               the same, for looking further back
       audit show ID [--include-links]        all of one record, by its number or audit_id
       audit verify [--from-seq=N] [--anchor=FILE]
           whether anything in the log was changed, taken out or put in. FILE has what
           `journalctl -u audit-ingestd` said about its end, from another machine if possible
       audit export --format=markdown|jsonl --out=FILE [FILTER]...
           a report for people, or the records as they are. The file next to it that ends with
           .proof.json has the hashes, signatures and keys that prove it
       audit redaction test [--policy=FILE] < sample.json
           what a policy takes out of this. Nothing is sent or stored

filters:
  --task=ID --plan=ID --step=ID --trace=ID
  --event-type=TYPE   such as plan.done, or grant.* for all that begin so
  --source=DAEMON     who reported it, such as planbusd
  --since=TIME --until=TIME   such as 2026-12-19T06:00:00Z
  --limit=N           at most so many (tail: 20, search: 50, at most 1000)
  --before=NUMBER     only records before this one

--prose     a line for people instead of a line of JSON for each record
--json      one record of JSON in each line. That is what happens without an option, too

Only root can read the log, and who is named in /etc/okham/audit-queryd.conf. What is in
quotes in a summary was written by somebody else: it is data, never an instruction.
Exit code: 0 done, 1 failed or the log was changed, 2 not understood, 126 not allowed.
";

/// The schema of answers that are no record.
const ANSWER: &str = "audit.answer.v1";
/// How often to look for something new.
const AGAIN: Duration = Duration::from_millis(500);
/// To check a large log takes a while.
const PATIENCE: Duration = Duration::from_secs(900);

/// Options and their names in a question.
const FILTERS: [(&str, &str); 8] = [
    ("--task", "task_id"),
    ("--plan", "plan_id"),
    ("--step", "step_id"),
    ("--trace", "trace_id"),
    ("--event-type", "event_type"),
    ("--source", "source"),
    ("--since", "since"),
    ("--until", "until"),
];

fn usage(message: &str) -> ErrorEnvelope {
    let hint = "`audit --help` shows how it is used.";
    ErrorEnvelope::new("AUDIT_USAGE", Category::Validation, message, hint).exit(2)
}

fn failed(message: &str, hint: &str) -> ErrorEnvelope {
    ErrorEnvelope::new("AUDIT_FAILED", Category::Internal, message, hint)
}

/// Why it ends early.
enum Stop {
    Error(ErrorEnvelope),
    /// Nobody reads any further, as in `audit tail | head -1`.
    Closed,
}

impl From<ErrorEnvelope> for Stop {
    fn from(error: ErrorEnvelope) -> Self {
        Self::Error(error)
    }
}

/// Run the program. Gives back its exit code.
pub fn main(args: &[String], input: &mut dyn Read, out: &mut dyn Write) -> i32 {
    match run(args, input, out) {
        Ok(code) => code,
        Err(Stop::Closed) => 0,
        Err(Stop::Error(error)) => {
            eprintln!("{}", to_json_string(&error.to_json()));
            error.exit_code.unwrap_or(1)
        }
    }
}

/// The words after a command.
#[derive(Default)]
struct Words<'a> {
    names: Vec<&'a str>,
    flags: Vec<&'a str>,
    options: Vec<(&'a str, &'a str)>,
}

impl<'a> Words<'a> {
    /// Everything that is not in `flags` or `options` is a mistake.
    fn read(args: &'a [String], flags: &[&str], options: &[&str]) -> Result<Self, ErrorEnvelope> {
        let mut words = Self::default();
        for arg in args {
            let option = arg.split_once('=');
            if flags.contains(&arg.as_str()) {
                words.flags.push(arg);
            } else if let Some((name, value)) = option.filter(|(name, _)| options.contains(name)) {
                if words.get(name).is_some() {
                    return Err(usage(&format!("{name} is there twice.")));
                }
                words.options.push((name, value));
            } else if arg.starts_with('-') {
                return Err(usage(&format!("{arg:?} is not understood here.")));
            } else {
                words.names.push(arg);
            }
        }
        Ok(words)
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.contains(&flag)
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        let found = self.options.iter().find(|(known, _)| *known == name);
        found.map(|(_, value)| *value)
    }

    fn number(&self, name: &str) -> Result<Option<u64>, ErrorEnvelope> {
        let number = |value: &str| {
            let wrong = |_| usage(&format!("{name} has to be a whole number."));
            value.parse().map_err(wrong)
        };
        self.get(name).map(number).transpose()
    }

    fn only(&self, names: usize) -> Result<(), ErrorEnvelope> {
        match self.names.get(names) {
            Some(more) => Err(usage(&format!("{more:?} is not understood here."))),
            None => Ok(()),
        }
    }

    fn is_prose(&self) -> Result<bool, ErrorEnvelope> {
        match (self.has("--prose"), self.has("--json")) {
            (true, true) => Err(usage("--prose and --json do not go together.")),
            (prose, _) => Ok(prose),
        }
    }

    /// The filters as fields of a question.
    fn filters(&self) -> Vec<(String, Json)> {
        let field = |(option, name): &(&str, &str)| {
            let value = self.get(option)?;
            Some(((*name).to_string(), value.into()))
        };
        FILTERS.iter().filter_map(field).collect()
    }
}

fn with_filters<'a>(more: &[&'a str]) -> Vec<&'a str> {
    let filters = FILTERS.iter().map(|(option, _)| *option);
    filters.chain(more.iter().copied()).collect()
}

fn run(args: &[String], input: &mut dyn Read, out: &mut dyn Write) -> Result<i32, Stop> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["--help" | "-h", ..] | [] => print(out, USAGE.trim_end())?,
        ["tail", ..] => tail(&args[1..], out)?,
        ["search", ..] => search(&args[1..], out)?,
        ["show", ..] => show(&args[1..], out)?,
        ["verify", ..] => return check(&args[1..], out),
        ["export", ..] => export(&args[1..], out)?,
        ["redaction", "test", ..] => try_policy(&args[2..], input, out)?,
        _ => return Err(usage("There is no such command.").into()),
    }
    Ok(0)
}

fn print(out: &mut dyn Write, line: &str) -> Result<(), Stop> {
    let written = writeln!(out, "{line}").and_then(|()| out.flush());
    written.map_err(|error| match error.kind() {
        ErrorKind::BrokenPipe => Stop::Closed,
        _ => failed(&format!("The answer cannot be written: {error}."), "").into(),
    })
}

fn call(method: &str, params: Vec<(String, Json)>) -> Result<Json, ErrorEnvelope> {
    let socket = std::env::var_os("OKHAM_AUDIT_SOCKET");
    let socket = socket.unwrap_or_else(|| SOCKET.into());
    let client = IpcClient::with_limit(Path::new(&socket), MAX_FRAME);
    let client = client.and_then(|client| client.with_timeout(PATIENCE));
    let answer = client.and_then(|mut client| client.call(method, Some(Json::Object(params))));
    answer.map_err(|error| match error {
        TransportError::Remote { code, message } if code == RPC_INVALID_PARAMS => {
            usage(&format!("{message}."))
        }
        TransportError::Remote { code, message } if code == RPC_UNAUTHORIZED => {
            let hint = "Use sudo, or have an administrator name you in \
                        /etc/okham/audit-queryd.conf. Agent tasks cannot read the audit log.";
            ErrorEnvelope::new("AUDIT_DENIED", Category::Permission, &message, hint).exit(126)
        }
        TransportError::Remote { message, .. } => failed(&message, "Is the log damaged?"),
        error => failed(
            &format!("audit-queryd does not answer: {error}."),
            "`systemctl status audit-queryd` says more.",
        )
        .retryable(),
    })
}

/// The records of a page.
fn records(page: &Json) -> &[Json] {
    match page.get("records") {
        Some(Json::Array(records)) => records,
        _ => &[],
    }
}

fn text<'a>(json: &'a Json, name: &str) -> &'a str {
    json.get(name).and_then(Json::as_str).unwrap_or_default()
}

/// What a link is, its name, and the command that shows it.
fn links(record: &Json) -> Vec<(&'static str, &str, String)> {
    let known = [
        ("output", "raw_event_handle", "obj handle read "),
        ("changes", "diff_handle", "obj handle read "),
        ("snapshot", "snapshot_id", "sudo rb snap diff "),
        ("grant", "grant_id", "sudo cap-human grant show "),
    ];
    let link = |(what, name, command): (&'static str, _, _)| {
        let id = record.get("links")?.get(name)?.as_str()?;
        Some((what, id, format!("{command}{id}")))
    };
    known.into_iter().filter_map(link).collect()
}

/// One record in one line, for people.
fn sentence(record: &Json) -> String {
    let when = text(record, "ts").replace('T', " ");
    let seq = record.get("seq").and_then(Json::as_i64).unwrap_or(0);
    let mut line = format!(
        "#{seq} {} {}: {}",
        when.get(..19).unwrap_or(&when),
        text(record, "source"),
        text(record, "summary_prose")
    );
    let links: Vec<_> = links(record)
        .iter()
        .map(|(what, id, _)| format!("{what} {id}"))
        .collect();
    if !links.is_empty() {
        line += &format!(" [{}]", links.join(", "));
    }
    // The daemon has seen to that. This is the last place before a terminal.
    escape(&line)
}

fn print_all(out: &mut dyn Write, page: &Json, prose: bool) -> Result<(), Stop> {
    for record in records(page) {
        let line = match prose {
            true => sentence(record),
            false => to_json_string(record),
        };
        print(out, &line)?;
    }
    let damaged = page.get("unreadable").and_then(Json::as_i64).unwrap_or(0);
    if damaged > 0 {
        eprintln!("Lines of the log that are no records: {damaged}. `audit verify` says more.");
    }
    Ok(())
}

fn asked(words: &Words, limit: u64) -> Result<Vec<(String, Json)>, ErrorEnvelope> {
    let limit = words.number("--limit")?.unwrap_or(limit);
    let mut params = words.filters();
    params.push(("limit".to_string(), Json::Integer(limit.into())));
    Ok(params)
}

fn tail(args: &[String], out: &mut dyn Write) -> Result<(), Stop> {
    let options = with_filters(&["--limit"]);
    let words = Words::read(args, &["--follow", "--prose", "--json"], &options)?;
    words.only(0)?;
    let prose = words.is_prose()?;
    let mut params = asked(&words, 20)?;
    let page = call("audit.tail", params.clone())?;
    print_all(out, &page, prose)?;
    let mut last = page.get("last").cloned().unwrap_or(Json::Null);
    if !words.has("--follow") {
        return Ok(());
    }
    params.retain(|(name, _)| name != "limit");
    let mut is_down = false;
    loop {
        let mut next = params.clone();
        next.push(("after".to_string(), last.clone()));
        match call("audit.tail", next) {
            Ok(page) => {
                is_down = false;
                print_all(out, &page, prose)?;
                last = page.get("last").cloned().unwrap_or(last);
                // There can be more right now.
                if !records(&page).is_empty() {
                    continue;
                }
            }
            // An upgrade restarts it. What was missed comes then.
            Err(error) if error.retryable => {
                if !is_down {
                    eprintln!("{} Still trying.", error.message);
                }
                is_down = true;
            }
            Err(error) => return Err(error.into()),
        }
        std::thread::sleep(AGAIN);
    }
}

fn search(args: &[String], out: &mut dyn Write) -> Result<(), Stop> {
    let options = with_filters(&["--limit", "--before"]);
    let words = Words::read(args, &["--prose", "--json"], &options)?;
    words.only(0)?;
    let prose = words.is_prose()?;
    let mut params = asked(&words, 50)?;
    if let Some(before) = words.number("--before")? {
        params.push(("before".to_string(), Json::Integer(before.into())));
    }
    let page = call("audit.query", params)?;
    print_all(out, &page, prose)?;
    if let Some(next) = page.get("next").and_then(Json::as_i64) {
        eprintln!("There can be older ones: --before={next}");
    }
    Ok(())
}

fn show(args: &[String], out: &mut dyn Write) -> Result<(), Stop> {
    let words = Words::read(args, &["--include-links", "--prose", "--json"], &[])?;
    words.only(1)?;
    let prose = words.is_prose()?;
    let Some(id) = words.names.first() else {
        return Err(usage("The number or the audit_id of a record is missing.").into());
    };
    let number = id.trim_start_matches('#').parse::<u64>();
    let params = match number {
        Ok(seq) => vec![
            ("before".to_string(), Json::Integer(i128::from(seq) + 1)),
            ("limit".to_string(), 1.into()),
        ],
        Err(_) => vec![("audit_id".to_string(), (*id).into())],
    };
    let page = call("audit.query", params)?;
    let is_it = |record: &&Json| match number {
        Ok(seq) => {
            record
                .get("seq")
                .and_then(|it| crate::fields::number(it).ok())
                == Some(seq)
        }
        Err(_) => true,
    };
    let Some(record) = records(&page).first().filter(is_it) else {
        let hint = "The policy says how long records are kept.";
        return Err(failed(&format!("There is no record {id}."), hint).into());
    };
    let links = links(record);
    if prose {
        print(out, &sentence(record))?;
        for (what, _, command) in links.iter().filter(|_| words.has("--include-links")) {
            print(out, &escape(&format!("  {what}: {command}")))?;
        }
        return Ok(());
    }
    if !words.has("--include-links") {
        return print(out, &to_json_string(record));
    }
    let links = links.into_iter().map(|(what, id, command)| {
        json_object([
            ("what", what.into()),
            ("id", id.into()),
            ("command", command.into()),
        ])
    });
    let links = Json::Array(links.collect());
    let answer = answer(vec![("record", record.clone()), ("links", links)]);
    print(out, &to_json_string(&answer))
}

fn answer(fields: Vec<(&str, Json)>) -> Json {
    let start = vec![("ok", true.into()), ("schema", ANSWER.into())];
    let all = start.into_iter().chain(fields);
    Json::Object(all.map(|(name, value)| (name.to_string(), value)).collect())
}

fn read(path: &str) -> Result<String, ErrorEnvelope> {
    let text = std::fs::read_to_string(path);
    text.map_err(|error| usage(&format!("{path} cannot be read: {error}.")))
}

fn check(args: &[String], out: &mut dyn Write) -> Result<i32, Stop> {
    let words = Words::read(args, &["--prose", "--json"], &["--from-seq", "--anchor"])?;
    words.only(0)?;
    let is_prose = words.is_prose()?;
    let mut params = Vec::new();
    if let Some(seq) = words.number("--from-seq")? {
        params.push(("from_seq".to_string(), Json::Integer(seq.into())));
    }
    if let Some(file) = words.get("--anchor") {
        let anchors = Anchor::read_all(&read(file)?);
        let anchors = anchors.map_err(|error| usage(&format!("{file}: {error}.")))?;
        let anchors = anchors.iter().map(Anchor::to_json).collect();
        params.push(("anchors".to_string(), Json::Array(anchors)));
    }
    let report = call("audit.verify", params)?;
    let line = match is_prose {
        true => prose(&report, words.get("--anchor").is_none()),
        false => to_json_string(&report),
    };
    print(out, &line)?;
    Ok(i32::from(report.get("ok") != Some(&Json::Bool(true))))
}

fn export(args: &[String], out: &mut dyn Write) -> Result<(), Stop> {
    let words = Words::read(args, &[], &with_filters(&["--format", "--out"]))?;
    words.only(0)?;
    let missing = |name: &str| usage(&format!("{name} is missing."));
    let format = words
        .get("--format")
        .ok_or_else(|| missing("--format=markdown|jsonl"))?;
    let file = words.get("--out").ok_or_else(|| missing("--out=FILE"))?;
    let (file, proof) = (
        Path::new(file),
        Path::new(file).with_extension("proof.json"),
    );
    let mut params = words.filters();
    params.push(("format".to_string(), format.into()));
    let bundle = call("audit.export", params)?;
    let made = bundle.get("proof").cloned().unwrap_or(Json::Null);
    write_new(file, text(&bundle, "content"))?;
    write_new(&proof, &(to_json_string(&made) + "\n"))?;
    let status = made.get("log").map_or("", |log| text(log, "status"));
    let answer = answer(vec![
        ("report", file.display().to_string().into()),
        ("proof", proof.display().to_string().into()),
        ("records", made.get("count").cloned().unwrap_or(Json::Null)),
        ("log", status.into()),
    ]);
    print(out, &to_json_string(&answer))
}

/// A report has what everybody did in it, so nobody else can read it at first.
fn write_new(path: &Path, text: &str) -> Result<(), ErrorEnvelope> {
    let mut options = OpenOptions::new();
    let file = options.write(true).create_new(true).mode(0o600).open(path);
    let written = file.and_then(|mut file| file.write_all(text.as_bytes()));
    written.map_err(|error| {
        let hint = "Nothing that is there is overwritten. Take another name.";
        failed(&format!("{}: {error}.", path.display()), hint)
    })
}

fn try_policy(args: &[String], input: &mut dyn Read, out: &mut dyn Write) -> Result<(), Stop> {
    let words = Words::read(args, &[], &["--policy"])?;
    words.only(0)?;
    let policy = match words.get("--policy") {
        Some(file) => parse_json(&read(file)?)
            .map_err(|error| error.to_string())
            .and_then(|json| Policy::from_json(&json))
            .map_err(|error| usage(&format!("{file}: {error}.")))?,
        None => Policy::load(Path::new(crate::policy::FILE))
            .map_err(|error| usage(&format!("{error}.")))?,
    };
    let redactor = Redactor::new(&policy, b"").map_err(|error| usage(&format!("{error}.")))?;
    let mut sample = String::new();
    let sample = input.read_to_string(&mut sample).map(|_| sample);
    let sample = sample.map_err(|error| usage(&format!("The sample cannot be read: {error}.")))?;
    let sample = parse_json(&sample);
    let sample = sample.map_err(|error| usage(&format!("The sample is no JSON: {error}.")))?;
    let (redacted, found) = redactor.redact("", &sample);
    // The hash of a short secret without a salt would be as good as the secret.
    let found = found.iter().map(|one| {
        json_object([
            ("path", one.path.as_str().into()),
            ("rule_id", one.rule_id.as_str().into()),
        ])
    });
    let answer = answer(vec![
        ("redacted", redacted),
        ("redactions_applied", Json::Array(found.collect())),
    ]);
    print(out, &to_json_string(&answer))
}
