//! Check the audit log (ST-AUD.9): that nothing was changed, taken out or put in.
//!
//! What this proves: every record is as somebody wrote it who had the key, and none is missing
//! between the first and the last one. Whether the end was cut off, or all of it is new, only
//! shows with an [`Anchor`] from somewhere else: root on this machine can read the key.

use crate::anchor::Anchor;
use crate::canonical::{canonical, hex, record_hash, unhex};
use crate::humanize::{at, escape};
use crate::keys::key_id;
use crate::record::Record;
use crate::segments::{epochs, next_key, open_regular, path_of, SELF};
use ed25519_dalek::VerifyingKey;
use okham_core::ipc::{json_object, parse_json, Json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Duration;

/// The first record of every file. It has the public half of the key.
const OPENED: &str = "audit.opened";

/// How long a line can be in the making.
const WRITING: Duration = Duration::from_millis(200);

/// What to check.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Begin with the file that this record is in.
    pub from_seq: u64,
    /// What the end was at other times.
    pub anchors: Vec<Anchor>,
}

/// The first thing that is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// In this file.
    pub epoch: u64,
    /// Where this record should be.
    pub seq: u64,
    /// What is there instead.
    pub what: String,
}

/// The last good record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Its number.
    pub seq: u64,
    /// The file that it is in.
    pub epoch: u64,
    /// Its hash.
    pub hash: String,
    /// When it happened.
    pub ts: String,
    /// The key that has signed it.
    pub key_id: String,
}

/// What came out.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// How many good records there are before the problem, if there is one.
    pub records: u64,
    /// The number of the first one.
    pub first_seq: u64,
    /// The last good one.
    pub head: Option<Head>,
    /// `None` if all is well.
    pub problem: Option<Problem>,
    /// What does not prove a change, and should be known.
    pub warnings: Vec<String>,
    /// How many anchors fit.
    pub anchors: u64,
    /// The names of the keys that signed good records, and their public halves.
    pub keys: BTreeMap<String, String>,
}

impl Report {
    /// `VERIFIED` or `FAILED`.
    pub fn status(&self) -> &'static str {
        match self.problem {
            None => "VERIFIED",
            Some(_) => "FAILED",
        }
    }

    /// For people.
    pub fn prose(&self, without_anchor: bool) -> String {
        prose(&self.to_json(), without_anchor)
    }

    /// For programs.
    pub fn to_json(&self) -> Json {
        let number = |number: u64| Json::Integer(number.into());
        let head = self.head.as_ref().map(|head| {
            json_object([
                ("seq", number(head.seq)),
                ("segment_epoch", number(head.epoch)),
                ("record_hash", head.hash.as_str().into()),
                ("ts", head.ts.as_str().into()),
                ("key_id", head.key_id.as_str().into()),
            ])
        });
        let problem = self.problem.as_ref().map(|problem| {
            json_object([
                ("seq", number(problem.seq)),
                ("segment_epoch", number(problem.epoch)),
                ("what", problem.what.as_str().into()),
            ])
        });
        json_object([
            ("schema", "audit.verify.v1".into()),
            ("ok", self.problem.is_none().into()),
            ("status", self.status().into()),
            ("records", number(self.records)),
            ("first_seq", number(self.first_seq)),
            ("head", head.unwrap_or(Json::Null)),
            ("problem", problem.unwrap_or(Json::Null)),
            ("anchors", number(self.anchors)),
            ("warnings", self.warnings.clone().into()),
        ])
    }
}

/// [`Report::to_json`], for people.
pub fn prose(report: &Json, without_anchor: bool) -> String {
    let text = |json: &Json, name: &str| match json.get(name) {
        Some(Json::Integer(number)) => number.to_string(),
        Some(Json::String(text)) => escape(text),
        _ => String::new(),
    };
    let there = |name: &str| report.get(name).filter(|json| !json.is_null());
    let mut out = format!("{}: ", text(report, "status"));
    match there("head") {
        None => out += "no good record.",
        Some(head) => {
            out += &format!(
                "{} records are as they were written, from number {} to {}. The last one is from \
                 {}, in file {}, with hash {}.",
                text(report, "records"),
                text(report, "first_seq"),
                text(head, "seq"),
                text(head, "ts"),
                text(head, "segment_epoch"),
                text(head, "record_hash")
            );
        }
    }
    if let Some(problem) = there("problem") {
        out += &format!(
            "\nWRONG at record {} in file {}: {}. Nothing after it was checked.",
            text(problem, "seq"),
            text(problem, "segment_epoch"),
            text(problem, "what")
        );
    }
    if let Some(Json::Array(warnings)) = there("warnings") {
        for warning in warnings.iter().filter_map(Json::as_str) {
            out += &format!("\nNote: {}", escape(warning));
        }
    }
    out += &match without_anchor {
        true => "\nWithout an anchor nobody can tell whether the end was cut off.".to_string(),
        false => format!("\n{} anchors fit.", text(report, "anchors")),
    };
    out
}

/// What the policy has deleted, as the log says.
struct Expired {
    epoch: u64,
    seq: u64,
    hash: String,
}

struct Check<'a> {
    report: Report,
    /// The next record.
    epoch: u64,
    seq: u64,
    prev_hash: Option<String>,
    /// The key of this file.
    key: Option<(String, VerifyingKey)>,
    /// Keys that an older one has named.
    named: Vec<String>,
    /// Bytes at the end of the file before this one.
    rest: Vec<u8>,
    expired: Option<Expired>,
    /// The first record: its file, its number and the hash before it.
    before: Option<(u64, u64, String)>,
    anchors: HashMap<u64, Vec<&'a Anchor>>,
}

/// Check the log in `dir`.
///
/// # Errors
///
/// Fails if it cannot be read. What is wrong with the log itself is in the report.
pub fn verify(dir: &Path, options: &Options) -> Result<Report, String> {
    let mut epochs = epochs(dir)?;
    // The newest file that begins at `from_seq` or before it.
    let skipped = epochs
        .iter()
        .rposition(|epoch| first_seq(dir, *epoch).is_some_and(|seq| seq <= options.from_seq));
    epochs.drain(..skipped.unwrap_or(0));
    let mut anchors: HashMap<u64, Vec<&Anchor>> = HashMap::new();
    for anchor in &options.anchors {
        anchors.entry(anchor.seq).or_default().push(anchor);
    }
    let mut check = Check {
        report: Report::default(),
        epoch: epochs.first().copied().unwrap_or(1),
        seq: 1,
        prev_hash: None,
        key: None,
        named: Vec::new(),
        rest: Vec::new(),
        expired: None,
        before: None,
        anchors,
    };
    let newest = epochs.last().copied();
    for epoch in epochs {
        let result = match epoch == check.epoch {
            true => check.file(dir, epoch, Some(epoch) == newest)?,
            false => Err("this file is missing".to_string()),
        };
        if let Err(what) = result {
            check.fail(what);
            return Ok(check.report);
        }
        check.epoch = epoch + 1;
    }
    // What was before the part that somebody wants to have checked does not matter.
    if skipped.unwrap_or(0) > 0 {
        check.before = None;
    }
    check.end();
    Ok(check.report)
}

/// The number that a file begins with.
pub(crate) fn first_seq(dir: &Path, epoch: u64) -> Option<u64> {
    let mut line = Vec::new();
    let file = open_regular(&path_of(dir, epoch)).ok()?;
    BufReader::new(file).read_until(b'\n', &mut line).ok()?;
    let json = parse_json(std::str::from_utf8(&line).ok()?).ok()?;
    u64::try_from(json.get("seq")?.as_i64()?).ok()
}

impl Check<'_> {
    fn fail(&mut self, what: String) {
        self.report.problem = Some(Problem {
            epoch: self.epoch,
            seq: self.seq,
            what,
        });
    }

    /// Check one file. The inner error says what is wrong with it.
    fn file(
        &mut self,
        dir: &Path,
        epoch: u64,
        is_newest: bool,
    ) -> Result<Result<(), String>, String> {
        let path = path_of(dir, epoch);
        let wrong = |error: std::io::Error| format!("{}: {error}", path.display());
        let mut file = BufReader::new(open_regular(&path).map_err(wrong)?);
        let (mut line, mut is_first) = (Vec::new(), true);
        loop {
            line.clear();
            if file.read_until(b'\n', &mut line).map_err(wrong)? == 0 {
                break;
            }
            // The daemon can be in the middle of this one.
            if line.last() != Some(&b'\n') && is_newest {
                std::thread::sleep(WRITING);
                file.read_until(b'\n', &mut line).map_err(wrong)?;
            }
            if line.last() != Some(&b'\n') {
                if is_newest {
                    let what = "the log ends with what is no record";
                    return Ok(Err(format!("{what} ({} bytes)", line.len())));
                }
                self.rest.clone_from(&line);
                break;
            }
            line.pop();
            if let Err(what) = self.record(&line, epoch, is_first) {
                return Ok(Err(what));
            }
            is_first = false;
        }
        Ok(match is_first {
            true => Err("this file is empty".to_string()),
            false => Ok(()),
        })
    }

    fn record(&mut self, line: &[u8], epoch: u64, is_first: bool) -> Result<(), String> {
        let text = std::str::from_utf8(line).map_err(|_| "this is no text")?;
        let json = parse_json(text).map_err(|error| format!("this is no record: {error}"))?;
        let record =
            Record::from_json(&json).map_err(|error| format!("this is no record: {error}"))?;
        if canonical(&json) != text || record_hash(&json) != record.record_hash {
            return Err("this record was changed: it does not fit to its hash".to_string());
        }
        // The first one of all says itself where the log begins.
        let is_start = self.prev_hash.is_none();
        if is_start {
            self.seq = match epoch {
                1 => 1,
                _ => record.seq,
            };
        }
        if record.seq != self.seq {
            return Err(format!("record {} is here instead", record.seq));
        }
        if record.segment_epoch != epoch {
            return Err(format!("this belongs into file {}", record.segment_epoch));
        }
        let begins = "0".repeat(64);
        let prev = match (&self.prev_hash, epoch) {
            (Some(prev), _) => Some(prev),
            (None, 1) => Some(&begins),
            (None, _) => None,
        };
        if prev.is_some_and(|prev| *prev != record.prev_hash) {
            return Err("this does not follow the record before it".to_string());
        }
        if is_first {
            self.opened(&record)?;
        }
        let signed = self.key.as_ref().is_some_and(|(id, key)| {
            // Another record in this file cannot bring its own key.
            *id == record.key_id && record.is_signed_by(key)
        });
        if !signed {
            return Err("the signature is not of the key of this file".to_string());
        }
        for anchor in self.anchors.remove(&record.seq).unwrap_or_default() {
            if anchor.record_hash != record.record_hash {
                return Err(format!("it was another record at {}", anchor.ts));
            }
            self.report.anchors += 1;
        }
        self.note(&record);
        if is_start {
            self.report.first_seq = record.seq;
            let before = (epoch, record.seq, record.prev_hash.clone());
            self.before = Some(before);
        }
        self.report.records += 1;
        if let Some((id, key)) = self.key.as_ref().filter(|_| is_first) {
            let key = hex(key.as_bytes());
            self.report.keys.insert(id.clone(), key);
        }
        self.seq = record.seq + 1;
        self.prev_hash = Some(record.record_hash.clone());
        self.report.head = Some(Head {
            seq: record.seq,
            epoch,
            hash: record.record_hash,
            ts: record.draft.ts,
            key_id: record.key_id,
        });
        Ok(())
    }

    /// The first record of a file has the key, and says what the end of the last one was.
    fn opened(&mut self, record: &Record) -> Result<(), String> {
        let detail = &record.draft.detail;
        let text = |name: &str| at(detail, name).and_then(Json::as_str);
        let key = text("public_key").and_then(unhex);
        let key = key.and_then(|key| VerifyingKey::from_bytes(&key).ok());
        let key =
            key.filter(|key| record.draft.event_type == OPENED && key_id(key) == record.key_id);
        let key = key.ok_or("this file does not begin with its key")?;
        let id = record.key_id.clone();
        if let Some((old, _)) = self.key.as_ref().filter(|(old, _)| *old != id) {
            if !self.named.contains(&id) {
                self.report.warnings.push(format!(
                    "From record {} on the log is signed with {id}. The key before it, {old}, has \
                     not named it.",
                    record.seq
                ));
            }
        }
        self.key = Some((id, key));
        let rest = std::mem::take(&mut self.rest);
        if !rest.is_empty() {
            let said = text("cut_off.sha256");
            if said != Some(&hex(&Sha256::digest(&rest))) {
                return Err("the file before this one ends with what is no record".to_string());
            }
            self.report.warnings.push(format!(
                "File {} ends with a record that was cut off ({} bytes), and the next one says so. \
                 A crash does that.",
                record.segment_epoch - 1,
                rest.len()
            ));
        }
        Ok(())
    }

    fn note(&mut self, record: &Record) {
        self.named.extend(next_key(record).map(str::to_string));
        let detail = &record.draft.detail;
        let text = |name: &str| at(detail, name).and_then(Json::as_str);
        let number = |name: &str| {
            let number = at(detail, name).and_then(Json::as_i64);
            number.and_then(|number| u64::try_from(number).ok())
        };
        // A program could report such an event, too, but nobody else is this source.
        if record.draft.source != SELF {
            return;
        }
        if record.draft.event_type == "audit.expired" {
            if let (Some(epoch), Some(seq), Some(hash)) =
                (number("last_epoch"), number("last_seq"), text("last_hash"))
            {
                let hash = hash.to_string();
                self.expired = Some(Expired { epoch, seq, hash });
            }
        }
    }

    /// What only shows when everything was read.
    fn end(&mut self) {
        let Some(head) = &self.report.head else {
            return self.fail("there is no record at all".to_string());
        };
        let last = head.seq;
        self.epoch = head.epoch;
        if let Some((epoch, seq, hash)) = self.before.take().filter(|(epoch, ..)| *epoch > 1) {
            let said = self.expired.as_ref();
            let good = said.is_some_and(|said| {
                said.epoch + 1 == epoch && said.seq + 1 == seq && said.hash == hash
            });
            if !good {
                let next = said.map_or((1, 1), |said| (said.epoch + 1, said.seq + 1));
                (self.epoch, self.seq) = next;
                return self.fail(format!(
                    "the files before number {epoch} are missing, and the log does not say that \
                     they were deleted"
                ));
            }
        }
        let newest = self.anchors.keys().copied().max();
        if let Some(newest) = newest.filter(|newest| *newest > last) {
            return self.fail(format!(
                "the end was cut off: the log had {newest} records already"
            ));
        }
        if !self.anchors.is_empty() {
            self.report.warnings.push(format!(
                "{} anchors are of records that are not in this part of the log.",
                self.anchors.len()
            ));
        }
    }
}
