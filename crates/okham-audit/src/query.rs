//! What `audit-queryd` answers (ST-AUD.10): pages of the log, whether it is as it was written,
//! and exports with what proves them. There is no method that changes anything.
//!
//! The daemon reads the files of [`segments`](crate::segments) from their end. It has no key and
//! no way to ask `audit-ingestd` for something.

use crate::anchor::Anchor;
use crate::canonical::hex;
use crate::fields::{line, number, or_null, Fields};
use crate::humanize::escape;
use crate::record::{id, time, Record};
use crate::segments::{epochs, open_regular, path_of};
use crate::verify::{first_seq, verify, Options, Report};
use okham_core::health::{HealthReporter, HealthStatus};
use okham_core::ids::{AuditRecordId, PlanId, StepId, TaskId};
use okham_core::ipc::{
    json_object, parse_json, Json, Router, RpcError, RPC_INTERNAL_ERROR, RPC_INVALID_PARAMS,
};
use okham_core::schema::Timestamp;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Where the daemon is.
pub const SOCKET: &str = "/run/okham/audit/audit.sock";
/// The longest message, for both sides.
pub const MAX_FRAME: usize = 24 << 20;

/// Records on a page if nobody says how many.
const LIMIT: usize = 50;
const MAX_LIMIT: usize = 1_000;
/// A page is full with this many bytes.
const PAGE: usize = 4 << 20;
/// Then a page ends, so that no question keeps the daemon busy for long.
const LOOKED_AT: u64 = 256 << 20;
const CHUNK: u64 = 256 << 10;
/// The largest export.
const MAX_EXPORT: usize = 8 << 20;
const MAX_EXPORTED: usize = 10_000;

/// The fields of a record that somebody can look for.
const TEXTS: [&str; 6] = [
    "audit_id", "task_id", "plan_id", "step_id", "trace_id", "source",
];
const FILTERS: [&str; 9] = [
    "audit_id",
    "task_id",
    "plan_id",
    "step_id",
    "trace_id",
    "source",
    "event_type",
    "since",
    "until",
];

/// Which records.
#[derive(Debug, Clone, Default)]
struct Filter {
    /// Fields and their values.
    texts: Vec<(&'static str, String)>,
    /// `grant.approved`, or `grant.*`.
    event_type: Option<String>,
    since: Option<String>,
    until: Option<String>,
}

impl Filter {
    fn read(all: &Fields) -> Result<Self, String> {
        let mut texts = Vec::new();
        for name in TEXTS {
            let good = |json| match name {
                "audit_id" => id(json, AuditRecordId::parse_canonical).map(drop),
                "task_id" => id(json, TaskId::parse_canonical).map(drop),
                "plan_id" => id(json, PlanId::parse_canonical).map(drop),
                "step_id" => id(json, StepId::parse_canonical).map(drop),
                _ => line(json).map(drop),
            };
            all.read(name, or_null(good))?;
            let text = all.get(name).as_str();
            texts.extend(text.map(|text| (name, text.to_string())));
        }
        let kind = |json: &Json| {
            let kind = line(json)?;
            let star = kind.find('*').map_or(true, |at| at + 1 == kind.len());
            star.then_some(kind)
                .ok_or("can have a * only at its end, such as grant.*")
        };
        let when =
            |json: &Json| time(json).map_err(|_| "has to be a time such as 2026-12-19T06:16:02Z");
        Ok(Self {
            texts,
            event_type: all.read("event_type", or_null(kind))?,
            since: all.read("since", or_null(when))?,
            until: all.read("until", or_null(when))?,
        })
    }

    /// A quick look at the line, to read only the few that can be meant. A name in a line is
    /// in quotes, and no text in a record can have quotes without a sign before them.
    fn can_be(&self, line: &str) -> bool {
        let kind = self.event_type.as_ref();
        let kind = kind.map(|kind| match kind.strip_suffix('*') {
            Some(start) => format!("\"event_type\":\"{start}"),
            None => format!("\"event_type\":\"{kind}\""),
        });
        let texts = self.texts.iter();
        let mut texts = texts.map(|(name, value)| format!("\"{name}\":\"{value}\""));
        texts.all(|text| line.contains(&text)) && kind.map_or(true, |kind| line.contains(&kind))
    }

    fn fits(&self, record: &Json) -> bool {
        let text = |name: &str| record.get(name).and_then(Json::as_str);
        let when = text("ts").map(seconds).unwrap_or_default();
        let kind = text("event_type").unwrap_or_default();
        self.texts
            .iter()
            .all(|(name, value)| text(name) == Some(value))
            && self
                .event_type
                .as_ref()
                .map_or(true, |wanted| match wanted.strip_suffix('*') {
                    Some(start) => kind.starts_with(start),
                    None => kind == wanted,
                })
            && self
                .since
                .as_ref()
                .map_or(true, |since| when >= seconds(since))
            && self
                .until
                .as_ref()
                .map_or(true, |until| when < seconds(until))
    }

    fn to_json(&self) -> Json {
        let texts = self.texts.iter().map(|(name, value)| (*name, value));
        let more = [
            ("event_type", &self.event_type),
            ("since", &self.since),
            ("until", &self.until),
        ];
        let more = more
            .iter()
            .filter_map(|(name, value)| Some((*name, value.as_ref()?)));
        let all = texts.chain(more);
        Json::Object(
            all.map(|(name, value)| (name.to_string(), value.as_str().into()))
                .collect(),
        )
    }
}

/// Without the `Z`, times with and without a fraction are in order.
fn seconds(ts: &str) -> &str {
    ts.trim_end_matches('Z')
}

/// Whole lines of a file, the last one first.
struct Backwards {
    file: File,
    /// Everything from here on is in `kept` or was given out.
    start: u64,
    kept: Vec<u8>,
}

impl Backwards {
    fn open(path: &Path) -> std::io::Result<Self> {
        let mut file = open_regular(path)?;
        let start = file.seek(SeekFrom::End(0))?;
        let kept = Vec::new();
        let mut lines = Self { file, start, kept };
        // What is after the last line break is no line yet.
        lines.next()?;
        Ok(lines)
    }

    fn next(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut looked = 0;
        loop {
            let new = self.kept.len() - looked;
            if let Some(at) = self.kept[..new].iter().rposition(|byte| *byte == b'\n') {
                let line = self.kept.split_off(at + 1);
                self.kept.truncate(at);
                return Ok(Some(line));
            }
            if self.start == 0 {
                let first = std::mem::take(&mut self.kept);
                return Ok((!first.is_empty()).then_some(first));
            }
            looked = self.kept.len();
            let from = self.start.saturating_sub(CHUNK);
            let mut chunk = vec![0; usize::try_from(self.start - from).unwrap_or(0)];
            self.file.seek(SeekFrom::Start(from))?;
            self.file.read_exact(&mut chunk)?;
            chunk.append(&mut self.kept);
            self.kept = chunk;
            self.start = from;
        }
    }
}

/// What to read.
#[derive(Debug, Clone, Copy)]
struct Part {
    /// Only records after this one, and of those the oldest.
    after: Option<u64>,
    /// Only records before this one.
    before: Option<u64>,
    limit: usize,
}

struct Found {
    seq: u64,
    /// As it is in the log.
    line: String,
    json: Json,
}

/// Records in the order of the log.
#[derive(Default)]
struct Page {
    records: VecDeque<Found>,
    /// Older ones are before this one.
    next: Option<u64>,
    /// The newest one that was looked at.
    last: u64,
    /// Lines that are no records.
    unreadable: u64,
}

fn number_of(record: &Json) -> Option<u64> {
    record.get("seq")?.as_i64()?.try_into().ok()
}

fn page(dir: &Path, filter: &Filter, part: Part) -> Result<Page, String> {
    let mut page = Page {
        last: part.after.unwrap_or(0),
        ..Page::default()
    };
    let (mut bytes, mut looked_at) = (0, 0);
    let mut newest = None;
    for epoch in epochs(dir)?.into_iter().rev() {
        let path = path_of(dir, epoch);
        let wrong = |error: std::io::Error| format!("{}: {error}", path.display());
        if part.before.is_some() && first_seq(dir, epoch) >= part.before {
            continue;
        }
        let mut lines = match Backwards::open(&path) {
            Ok(lines) => lines,
            // It was old enough to go, just now.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(wrong(error)),
        };
        while let Some(line) = lines.next().map_err(wrong)? {
            looked_at += line.len() as u64;
            let line = String::from_utf8(line).unwrap_or_default();
            let can_be = filter.can_be(&line);
            // The number is the last thing in a record that has this name.
            let seq = line.rfind(",\"seq\":").and_then(|at| {
                let rest = &line[at + 7..];
                rest[..rest.find(',')?].parse::<u64>().ok()
            });
            let is_old = part.after.is_some() && seq <= part.after;
            if !can_be && !is_old && seq.is_some() && newest.is_some() && looked_at < LOOKED_AT {
                continue;
            }
            // Only what is a record can end the page or say what is the newest.
            let json = parse_json(&line).ok();
            let json = json.filter(|json| Record::from_json(json).is_ok());
            let Some((json, seq)) = json.and_then(|json| {
                let seq = number_of(&json)?;
                Some((json, seq))
            }) else {
                page.unreadable += 1;
                continue;
            };
            newest.get_or_insert(seq);
            if part.after.is_some_and(|after| seq <= after) {
                page.last = page.last.max(newest.unwrap_or(0));
                return Ok(page);
            }
            if part.before.is_some_and(|before| seq >= before) {
                continue;
            }
            if can_be && filter.fits(&json) {
                bytes += line.len();
                let is_full = page.records.len() >= part.limit || bytes > PAGE;
                if let (None, true, Some(oldest)) = (part.after, is_full, page.records.front()) {
                    page.next = Some(oldest.seq);
                    break;
                }
                page.records.push_front(Found { seq, line, json });
                // Who follows the log wants the oldest ones first.
                while page.records.len() > part.limit || (bytes > PAGE && page.records.len() > 1) {
                    let gone = page.records.pop_back();
                    bytes -= gone.map_or(0, |found| found.line.len());
                    newest = page.records.back().map(|found| found.seq);
                }
            }
            if part.after.is_none() && looked_at >= LOOKED_AT {
                page.next = Some(seq);
                break;
            }
        }
        if page.next.is_some() {
            break;
        }
    }
    page.last = page.last.max(newest.unwrap_or(0));
    // Nothing is before the first record of all.
    page.next = page.next.filter(|next| *next > 1);
    Ok(page)
}

impl Page {
    fn into_json(self) -> Json {
        let number = |number: u64| Json::Integer(number.into());
        let records = self.records.into_iter().map(|found| found.json);
        json_object([
            ("schema", "audit.page.v1".into()),
            ("records", Json::Array(records.collect())),
            ("next", self.next.map_or(Json::Null, number)),
            ("last", number(self.last)),
            ("unreadable", number(self.unreadable)),
        ])
    }
}

/// Reads the log in one directory.
#[derive(Debug)]
pub struct Reader {
    dir: PathBuf,
    errors: AtomicU64,
    /// To check the whole log takes a processor. One is enough.
    checks: Mutex<()>,
}

impl Reader {
    /// Read the log in `dir`.
    pub fn new(dir: &Path) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.to_path_buf(),
            errors: AtomicU64::new(0),
            checks: Mutex::new(()),
        })
    }

    /// All methods of the socket.
    pub fn router(self: &Arc<Self>) -> Router {
        type Method = fn(&Reader, &Json) -> Result<Json, Failed>;
        let methods: [(&str, Method); 4] = [
            ("audit.query", Reader::query),
            ("audit.tail", Reader::tail),
            ("audit.verify", Reader::verify),
            ("audit.export", Reader::export),
        ];
        let mut router = Router::new();
        for (name, method) in methods {
            let reader = Arc::clone(self);
            router.register(name, move |_, params| {
                let nothing = json_object([]);
                let params = match params {
                    Json::Null => &nothing,
                    params => params,
                };
                method(&reader, params).map_err(|failed| match failed {
                    Failed::Question(why) => RpcError::new(RPC_INVALID_PARAMS, why),
                    Failed::Log(why) => {
                        reader.errors.fetch_add(1, Ordering::Relaxed);
                        RpcError::new(RPC_INTERNAL_ERROR, why)
                    }
                })
            });
        }
        let reader = Arc::clone(self);
        HealthReporter::new("audit-queryd").register(&mut router, move || HealthStatus {
            errors: reader.errors.load(Ordering::Relaxed),
            degraded: !epochs(&reader.dir).is_ok_and(|epochs| !epochs.is_empty()),
            ..HealthStatus::default()
        });
        router
    }

    fn query(&self, params: &Json) -> Result<Json, Failed> {
        self.pages(params, "before")
    }

    fn tail(&self, params: &Json) -> Result<Json, Failed> {
        self.pages(params, "after")
    }

    fn pages(&self, params: &Json, from: &'static str) -> Result<Json, Failed> {
        let more = [&FILTERS[..], &[from, "limit"]].concat();
        let all = Fields::with("", params, &[], &more).map_err(Failed::Question)?;
        let filter = Filter::read(&all).map_err(Failed::Question)?;
        let limit = |json: &Json| {
            let limit = number(json)?.try_into().unwrap_or(usize::MAX);
            let good = (1..=MAX_LIMIT).contains(&limit);
            good.then_some(limit).ok_or("has to be from 1 to 1000")
        };
        let limit = all
            .read("limit", or_null(limit))
            .map_err(Failed::Question)?;
        let from_seq = all.read(from, or_null(number)).map_err(Failed::Question)?;
        let part = Part {
            after: from_seq.filter(|_| from == "after"),
            before: from_seq.filter(|_| from == "before"),
            limit: limit.unwrap_or(LIMIT),
        };
        let page = page(&self.dir, &filter, part).map_err(Failed::Log)?;
        Ok(page.into_json())
    }

    fn check(&self, options: &Options) -> Result<Report, Failed> {
        let _one = self.checks.lock().unwrap_or_else(PoisonError::into_inner);
        verify(&self.dir, options).map_err(Failed::Log)
    }

    fn verify(&self, params: &Json) -> Result<Json, Failed> {
        let all = Fields::with("", params, &[], &["from_seq", "anchors"]);
        let all = all.map_err(Failed::Question)?;
        let from_seq = all.read("from_seq", or_null(number));
        let anchors = match all.get("anchors") {
            Json::Null => Ok(Vec::new()),
            _ => all.list("anchors", |at, json| {
                Anchor::from_json(json).map_err(|error| format!("{at}: {error}"))
            }),
        };
        let options = Options {
            from_seq: from_seq.map_err(Failed::Question)?.unwrap_or(0),
            anchors: anchors.map_err(Failed::Question)?,
        };
        Ok(self.check(&options)?.to_json())
    }

    fn export(&self, params: &Json) -> Result<Json, Failed> {
        let more = [&FILTERS[..], &["format"]].concat();
        let all = Fields::with("", params, &[], &more).map_err(Failed::Question)?;
        let filter = Filter::read(&all).map_err(Failed::Question)?;
        let is_report = match all.get("format").as_str() {
            Some("markdown") => true,
            Some("jsonl") => false,
            _ => {
                let what = "format has to be markdown or jsonl";
                return Err(Failed::Question(what.to_string()));
            }
        };
        let (records, unreadable) = self.all(&filter)?;
        let options = Options {
            from_seq: records.first().map_or(0, |found| found.seq),
            anchors: Vec::new(),
        };
        let report = self.check(&options)?;
        let made = Timestamp::now().to_rfc3339();
        let content = match is_report {
            true => markdown(&records, &filter, &report, unreadable, &made),
            false => records.iter().fold(String::new(), |all, found| {
                all + &found.line
                    + "
"
            }),
        };
        if content.len() > MAX_EXPORT {
            return Err(too_much());
        }
        let keys = report.keys.iter();
        let keys = keys.map(|(id, key)| (id.clone(), key.as_str().into()));
        let mut proof = vec![
            ("schema".to_string(), "audit.proof.v1".into()),
            ("made".to_string(), made.into()),
            ("filter".to_string(), filter.to_json()),
            (
                "content_sha256".to_string(),
                hex(&Sha256::digest(content.as_bytes())).into(),
            ),
            ("count".to_string(), Json::Integer(records.len() as i128)),
            ("log".to_string(), report.to_json()),
            ("keys".to_string(), Json::Object(keys.collect())),
        ];
        if is_report {
            // In the other form every line has this itself.
            let signed = records.iter().map(|found| {
                let names = ["seq", "record_hash", "key_id", "sig_ed25519"];
                let field = |name: &str| found.json.get(name).cloned().unwrap_or(Json::Null);
                json_object(names.map(|name| (name, field(name))))
            });
            proof.push(("records".to_string(), Json::Array(signed.collect())));
        }
        Ok(json_object([
            ("schema", "audit.export.v1".into()),
            ("content", content.into()),
            ("proof", Json::Object(proof)),
        ]))
    }

    /// All records that fit, and how many lines are none.
    fn all(&self, filter: &Filter) -> Result<(Vec<Found>, u64), Failed> {
        let mut part = Part {
            after: None,
            before: None,
            limit: MAX_LIMIT,
        };
        let (mut pages, mut unreadable) = (Vec::new(), 0);
        let (mut count, mut bytes) = (0, 0);
        loop {
            let page = page(&self.dir, filter, part).map_err(Failed::Log)?;
            count += page.records.len();
            bytes += page
                .records
                .iter()
                .map(|found| found.line.len())
                .sum::<usize>();
            unreadable += page.unreadable;
            if count > MAX_EXPORTED || bytes > MAX_EXPORT {
                return Err(too_much());
            }
            pages.push(page.records);
            if page.next.is_none() {
                break;
            }
            part.before = page.next;
        }
        Ok((pages.into_iter().rev().flatten().collect(), unreadable))
    }
}

fn too_much() -> Failed {
    Failed::Question(format!(
        "this is more than {MAX_EXPORTED} records or {} MiB, and half an export would look like a \
         whole one. Take a part: since, until, task_id, plan_id or event_type",
        MAX_EXPORT >> 20
    ))
}

/// Why there is no answer.
enum Failed {
    /// The question is wrong.
    Question(String),
    /// The log cannot be read.
    Log(String),
}

/// `text` in a report, where it cannot be a heading, a link or a tag.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Without a sign in between this would become a link.
    let text = escape(text)
        .replace("www.", "www\\.")
        .replace("://", "\\://");
    let mut signs = text.chars().peekable();
    while let Some(sign) = signs.next() {
        match sign {
            '\\' if matches!(signs.peek(), Some('.' | ':')) => out.push('\\'),
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '&' | '|' | '~' | '#' | '!' | '$'
            | '@' => {
                out.push('\\');
                out.push(sign);
            }
            sign => out.push(sign),
        }
    }
    out
}

/// A name of ours. What does not look like one is text.
fn code(text: &str) -> String {
    match text.contains('`') {
        true => plain(text),
        false => format!("`{}`", escape(text)),
    }
}

fn markdown(
    records: &[Found],
    filter: &Filter,
    report: &Report,
    unreadable: u64,
    made: &str,
) -> String {
    let mut out = "# Audit report\n\n".to_string();
    let parts = match filter.to_json() {
        Json::Object(parts) if !parts.is_empty() => parts
            .iter()
            .map(|(name, value)| format!("{name} {}", code(value.as_str().unwrap_or_default())))
            .collect::<Vec<_>>()
            .join(", "),
        _ => "everything".to_string(),
    };
    out += &format!(
        "- Asked for: {parts}\n- Made: {made}\n- Records: {}\n",
        records.len()
    );
    out += &match &report.problem {
        None => "- Checked: **VERIFIED**. The log is as it was written from the file of the first \
                 record here to its end.\n"
            .to_string(),
        Some(problem) => format!(
            "- Checked: **FAILED** at record {} in file {}: {}.\n",
            problem.seq,
            problem.epoch,
            plain(&problem.what)
        ),
    };
    if unreadable > 0 {
        out += &format!("- Lines of the log that are no records, and not in here: {unreadable}\n");
    }
    for warning in &report.warnings {
        out += &format!("- Note: {}\n", plain(warning));
    }
    out += "\n## Records\n";
    let mut day = String::new();
    let mut proven = true;
    for Found { seq, json, .. } in records {
        let text = |name: &str| json.get(name).and_then(Json::as_str).unwrap_or_default();
        if proven && report.problem.as_ref().is_some_and(|it| *seq >= it.seq) {
            proven = false;
            out += "\n**From here on nothing is proven.**\n";
            day.clear();
        }
        let (date, clock) = text("ts").split_once('T').unwrap_or_default();
        if date != day {
            day = date.to_string();
            out += &format!("\n**{date}** (UTC)\n\n");
        }
        out += &format!(
            "- {} {} {}\n",
            clock.get(..8).unwrap_or(clock),
            code(text("source")),
            plain(text("summary_prose"))
        );
        let mut more = vec![format!("record {seq}"), code(text("event_type"))];
        for (name, key) in [
            ("output", "raw_event_handle"),
            ("changes", "diff_handle"),
            ("snapshot", "snapshot_id"),
            ("grant", "grant_id"),
        ] {
            let link = json.get("links").and_then(|links| links.get(key));
            more.extend(
                link.and_then(Json::as_str)
                    .map(|link| format!("{name} {}", code(link))),
            );
        }
        out += &format!("  {}\n", more.join(", "));
    }
    out +=
        "\n## Proof\n\nThe proof beside this report has the SHA-256 of the report, and the hash \
            and the Ed25519 signature of every record in it. They show that the records come from \
            this log. They do not show that nothing was left out of the report: \
            `audit verify` on the machine checks the whole log.\n";
    out
}
