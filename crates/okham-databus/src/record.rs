//! `databus.record.v1` and `databus.summary.v1` (ST-DAT.1, `DESIGN.md` §3.2.3).

use crate::short::short;
use crate::taint::parse_taint;
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::taint::{Taint, TaintLevel};
use std::io::{self, Write};

/// The schema tag of [`Record`].
pub const RECORD_SCHEMA: &str = "databus.record.v1";
/// The schema tag of [`Summary`].
pub const SUMMARY_SCHEMA: &str = "databus.summary.v1";

/// What a record is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Data the caller asked for.
    Record,
    /// The footer of a stream.
    Summary,
    /// A reference to data that is stored elsewhere.
    Handle,
    /// Something went wrong.
    Error,
    /// Advice that changes nothing about the result.
    Advisory,
    /// Something happened, for example a step of an installation.
    Event,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 6] = [
        Kind::Record,
        Kind::Summary,
        Kind::Handle,
        Kind::Error,
        Kind::Advisory,
        Kind::Event,
    ];

    /// The name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Record => "record",
            Kind::Summary => "summary",
            Kind::Handle => "handle",
            Kind::Error => "error",
            Kind::Advisory => "advisory",
            Kind::Event => "event",
        }
    }
}

/// Which task, plan and step a record belongs to, as far as that is known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ids {
    /// `t-<ULID>`.
    pub task_id: Option<String>,
    /// `p-<slug|ULID>`.
    pub plan_id: Option<String>,
    /// `s-<slug>`.
    pub step_id: Option<String>,
}

/// One `databus.record.v1`.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// Position in the stream, from 0.
    pub seq: u64,
    /// RFC 3339 UTC.
    pub ts: String,
    /// Where it belongs.
    pub ids: Ids,
    /// What it is about.
    pub kind: Kind,
    /// The schema of `data`.
    pub payload_schema: String,
    /// How far `data` can be trusted.
    pub taint: Taint,
    /// The payload: one object, or a table (see [`to_table`]).
    pub data: Json,
}

impl Record {
    /// The envelope, with its fields in the order of the design. Unknown ids are
    /// left out: `null` would cost tokens and say nothing.
    pub fn to_json(&self) -> Json {
        let Json::Object(mut fields) = json_object([
            ("ok", (self.kind != Kind::Error).into()),
            ("schema", RECORD_SCHEMA.into()),
            ("payload_schema", self.payload_schema.as_str().into()),
            ("seq", self.seq.into()),
            ("ts", self.ts.as_str().into()),
        ]) else {
            return Json::Null;
        };
        for (key, id) in [
            ("task_id", &self.ids.task_id),
            ("plan_id", &self.ids.plan_id),
            ("step_id", &self.ids.step_id),
        ] {
            if let Some(id) = id {
                fields.push((key.to_string(), id.as_str().into()));
            }
        }
        fields.push(("kind".to_string(), self.kind.name().into()));
        let mut taint = vec![("level".to_string(), self.taint.level().name().into())];
        if let Some(id) = self.taint.origin_id() {
            taint.push(("origin_id".to_string(), id.into()));
        }
        let labels = self.taint.labels().names();
        if !labels.is_empty() {
            taint.push(("labels".to_string(), labels.into()));
        }
        fields.push(("taint".to_string(), Json::Object(taint)));
        fields.push(("data".to_string(), self.data.clone()));
        Json::Object(fields)
    }

    /// Read an envelope back. The error names the field that is missing or wrong.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let text = |key: &str| {
            let value = json.get(key).and_then(Json::as_str);
            value.ok_or_else(|| format!("`{key}` is missing or not a string"))
        };
        let optional = |key: &str| json.get(key).and_then(Json::as_str).map(str::to_string);
        if text("schema")? != RECORD_SCHEMA {
            return Err(format!("`schema` is not {RECORD_SCHEMA}"));
        }
        let kind = text("kind")?;
        let seq = json.get("seq").and_then(Json::as_i64);
        let taint = json.get("taint").map(to_json_string);
        Ok(Self {
            seq: seq
                .and_then(|seq| u64::try_from(seq).ok())
                .ok_or("`seq` is missing or not a position")?,
            ts: text("ts")?.to_string(),
            ids: Ids {
                task_id: optional("task_id"),
                plan_id: optional("plan_id"),
                step_id: optional("step_id"),
            },
            kind: Kind::ALL
                .into_iter()
                .find(|known| known.name() == kind)
                .ok_or_else(|| format!("`kind` is {kind:?}"))?,
            payload_schema: text("payload_schema")?.to_string(),
            taint: taint
                .and_then(|taint| parse_taint(&taint))
                .ok_or("`taint.level` is missing or unknown")?,
            data: json.get("data").ok_or("`data` is missing")?.clone(),
        })
    }
}

/// The last line of a stream that went well: `databus.summary.v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// What the command exited with.
    pub exit_code: i32,
    /// Payload items in this stream.
    pub records_emitted: u64,
    /// Payload items that went to `handle` instead.
    pub records_spilled: u64,
    /// `objstore://q/<id>` with every item, if something was spilled.
    pub handle: Option<String>,
    /// From start to exit.
    pub duration_ms: u64,
    /// What the command wrote to stderr.
    pub stderr_bytes: u64,
    /// The highest taint of any record.
    pub taint_max: TaintLevel,
}

impl Summary {
    /// The envelope, with its fields in the order of the design.
    pub fn to_json(&self) -> Json {
        json_object([
            ("ok", true.into()),
            ("schema", SUMMARY_SCHEMA.into()),
            ("kind", Kind::Summary.name().into()),
            ("exit_code", self.exit_code.into()),
            ("records_emitted", self.records_emitted.into()),
            ("records_spilled", self.records_spilled.into()),
            ("handle", self.handle.clone().into()),
            ("duration_ms", self.duration_ms.into()),
            ("stderr_bytes", self.stderr_bytes.into()),
            ("taint_max", self.taint_max.name().into()),
        ])
    }
}

/// Write `rows` as `{"columns":[...],"rows":[[...]]}`, naming every key once.
///
/// Repeating the keys in every row is most of the size of a typical listing, and
/// an agent pays for each byte. `None` if there are fewer than two rows or one is
/// not an object. A key that a row lacks becomes `null`.
pub fn to_table(rows: &[Json]) -> Option<Json> {
    if rows.len() < 2 {
        return None;
    }
    let mut columns: Vec<&str> = Vec::new();
    for row in rows {
        let Json::Object(fields) = row else {
            return None;
        };
        for (key, _) in fields {
            if !columns.contains(&key.as_str()) {
                columns.push(key);
            }
        }
    }
    let cells = |row: &Json| {
        let cell = |key: &&str| row.get(key).cloned().unwrap_or(Json::Null);
        Json::Array(columns.iter().map(cell).collect())
    };
    let cells = rows.iter().map(cells).collect();
    Some(json_object([
        ("columns", columns.clone().into()),
        ("rows", Json::Array(cells)),
    ]))
}

/// How records are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    /// One record per line, in the short form.
    Jsonl,
    /// One array with all of them, in the short form.
    Json,
    /// One envelope per line, with every field.
    Full,
    /// What the command printed, without the envelopes. Has to be asked for.
    Text,
}

impl OutputMode {
    /// `flag` is `--output`, `env` is `OKHAM_OUTPUT`. JSONL if neither is set.
    pub fn choose(flag: Option<&str>, env: Option<&str>) -> Result<Self, String> {
        match flag.or(env).unwrap_or("jsonl") {
            "jsonl" => Ok(OutputMode::Jsonl),
            "json" => Ok(OutputMode::Json),
            "full" => Ok(OutputMode::Full),
            "text" => Ok(OutputMode::Text),
            other => Err(format!("unknown output format {other:?}")),
        }
    }
}

/// Writes envelopes in an [`OutputMode`].
pub struct Writer<W: Write> {
    out: W,
    mode: OutputMode,
    any: bool,
}

impl<W: Write> Writer<W> {
    /// Start a stream.
    pub fn new(out: W, mode: OutputMode) -> Self {
        Self {
            out,
            mode,
            any: false,
        }
    }

    /// Write one envelope of a stream that goes on.
    pub fn emit(&mut self, envelope: &Json) -> io::Result<()> {
        self.emit_all(std::slice::from_ref(envelope))
    }

    /// Write envelopes that belong together. In the short form the exit code of a summary
    /// goes into the record before it.
    pub fn emit_all(&mut self, envelopes: &[Json]) -> io::Result<()> {
        match self.mode {
            OutputMode::Text => envelopes.iter().try_for_each(|one| self.emit_text(one)),
            OutputMode::Full => envelopes.iter().try_for_each(|one| self.line(one)),
            OutputMode::Jsonl => short(envelopes).iter().try_for_each(|one| self.line(one)),
            OutputMode::Json => short(envelopes).iter().try_for_each(|one| {
                let first = !std::mem::replace(&mut self.any, true);
                let before = if first { "[" } else { "," };
                write!(self.out, "{before}{}", to_json_string(one))
            }),
        }
    }

    fn line(&mut self, json: &Json) -> io::Result<()> {
        writeln!(self.out, "{}", to_json_string(json))
    }

    fn emit_text(&mut self, envelope: &Json) -> io::Result<()> {
        if let Some(error) = envelope.get("error") {
            let part = |key: &str| error.get(key).and_then(Json::as_str).unwrap_or("");
            return writeln!(self.out, "error: {} ({})", part("message"), part("hint"));
        }
        let Some(data) = envelope.get("data") else {
            return Ok(()); // The summary: its exit code is ours.
        };
        match (data.get("lines"), data.as_str()) {
            (Some(Json::Array(lines)), _) => {
                for line in lines.iter().filter_map(Json::as_str) {
                    writeln!(self.out, "{line}")?;
                }
                Ok(())
            }
            (_, Some(text)) => writeln!(self.out, "{text}"),
            _ => writeln!(self.out, "{}", to_json_string(data)),
        }
    }

    /// Send on what the inner writer holds back.
    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    /// End the stream.
    pub fn finish(mut self) -> io::Result<()> {
        if self.mode == OutputMode::Json {
            writeln!(self.out, "{}", if self.any { "]" } else { "[]" })?;
        }
        self.out.flush()
    }
}
