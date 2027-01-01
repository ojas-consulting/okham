//! What the functions do, without a pointer.

use okham_core::ids::{StepId, TaskId};
use okham_core::ipc::{parse_json, Json};
use okham_core::schema::Timestamp;
use okham_core::taint::{Taint, TaintLevel};
use okham_databus::error::{Category, ErrorEnvelope};
use okham_databus::record::{Ids, Kind, OutputMode, Record, Writer};
use okham_databus::taint::parse_taint;
use okham_databus::wrap::MAX_INLINE_BYTES;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

/// The schema of a handle.
const HANDLE: &str = "databus.handle.v1";

/// Why nothing was printed. The numbers are in `databus.h`.
#[derive(Debug, Clone, Copy)]
pub enum Failure {
    Null = -1,
    Utf8 = -2,
    Json = -3,
    Taint = -4,
    Value = -5,
    TooLarge = -6,
    Io = -7,
    Internal = -8,
}

impl Failure {
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// Collects a line and writes it in one piece, so that lines of several programs do not
/// mix. Rust's own `Stdout` would say nothing if it is closed.
#[derive(Default)]
struct Output(Vec<u8>);

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let line = std::mem::take(&mut self.0);
        let stdout = io::stdout().as_fd().try_clone_to_owned()?;
        File::from(stdout).write_all(&line)
    }
}

/// One stream of records.
pub struct Stream {
    writer: Writer<Output>,
    ids: Ids,
    seq: u64,
    max_inline: usize,
}

impl Stream {
    pub fn new(
        task: Option<&str>,
        step: Option<&str>,
        mode: Option<&str>,
        max_inline: usize,
    ) -> Result<Self, Failure> {
        let variable = std::env::var("OKHAM_OUTPUT").ok();
        let variable = variable.as_deref().filter(|mode| !mode.is_empty());
        let mode = OutputMode::choose(mode, variable).map_err(|_| Failure::Value)?;
        let valid = |id: Option<&str>, check: fn(&str) -> bool| {
            id.filter(|id| check(id)).map(str::to_string)
        };
        Ok(Self {
            writer: Writer::new(Output::default(), mode),
            ids: Ids {
                task_id: valid(task, |id| TaskId::parse_canonical(id).is_ok()),
                plan_id: None,
                step_id: valid(step, |id| StepId::parse_canonical(id).is_ok()),
            },
            seq: 0,
            max_inline: if max_inline == 0 {
                MAX_INLINE_BYTES
            } else {
                max_inline
            },
        })
    }

    pub fn record(&mut self, schema: &str, payload: &str, taint: &str) -> Result<(), Failure> {
        if schema.trim().is_empty() {
            return Err(Failure::Value);
        }
        let taint = parse_taint(taint).ok_or(Failure::Taint)?.level();
        let data = self.json(payload)?;
        self.print(Kind::Record, schema, taint, data)
    }

    pub fn error(
        &mut self,
        mut error: ErrorEnvelope,
        details: Option<&str>,
    ) -> Result<(), Failure> {
        error.details = self.object(details)?;
        self.emit(&error.to_json())
    }

    pub fn handle(&mut self, uri: &str, meta: Option<&str>) -> Result<(), Failure> {
        let id = uri.strip_prefix("objstore://");
        id.filter(|id| !id.is_empty()).ok_or(Failure::Value)?;
        let mut fields = vec![("handle".to_string(), uri.into())];
        let meta = self.object(meta)?;
        if !meta.is_null() {
            fields.push(("meta".to_string(), meta));
        }
        let data = Json::Object(fields);
        self.print(Kind::Handle, HANDLE, TaintLevel::External, data)
    }

    /// The end of an array.
    pub fn finish(self) {
        let _ = self.writer.finish();
    }

    fn json(&self, text: &str) -> Result<Json, Failure> {
        if text.len() > self.max_inline {
            return Err(Failure::TooLarge);
        }
        parse_json(text).map_err(|_| Failure::Json)
    }

    /// `null` if there is none.
    fn object(&self, text: Option<&str>) -> Result<Json, Failure> {
        match text.map(|text| self.json(text)).transpose()? {
            None => Ok(Json::Null),
            Some(object @ Json::Object(_)) => Ok(object),
            Some(_) => Err(Failure::Value),
        }
    }

    fn print(
        &mut self,
        kind: Kind,
        schema: &str,
        taint: TaintLevel,
        data: Json,
    ) -> Result<(), Failure> {
        let record = Record {
            seq: self.seq,
            ts: Timestamp::now().to_rfc3339(),
            ids: self.ids.clone(),
            kind,
            payload_schema: schema.to_string(),
            taint: Taint::from_level(taint),
            data,
        };
        self.emit(&record.to_json())?;
        self.seq += 1;
        Ok(())
    }

    fn emit(&mut self, envelope: &Json) -> Result<(), Failure> {
        let written = self.writer.emit(envelope);
        written
            .and_then(|()| self.writer.flush())
            .map_err(|_| Failure::Io)
    }
}

/// The envelope of an error, without its numbers.
pub fn error(
    (code, category): (&str, &str),
    message: &str,
    hint: Option<&str>,
) -> Result<ErrorEnvelope, Failure> {
    let mut known = Category::ALL.into_iter();
    let category = known.find(|known| known.name() == category);
    let category = category.ok_or(Failure::Value)?;
    if code.trim().is_empty() {
        return Err(Failure::Value);
    }
    let hint = hint.unwrap_or("");
    Ok(ErrorEnvelope::new(code, category, message, hint))
}
