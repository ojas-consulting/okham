//! `databus fmt`: JSON or lines from somewhere else as records (ST-DAT.14).
//!
//! It passes on everything it reads, in the same order. What was meant to be JSON and is
//! not becomes a raw line where it was, and an error at the end counts such lines. Input
//! of any length is fine: only a single JSON document has to fit into the memory.

use crate::adapters::RAW;
use crate::error::{Category, ErrorEnvelope};
use crate::normalize::{Line, Normalizer};
use crate::record::{Ids, Kind, Record, Writer};
use crate::wrap::{payload, Item};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::schema::Timestamp;
use okham_core::taint::Taint;
use std::io::{self, Read, Write};

/// Any JSON value.
pub const ITEM: &str = "json.item.v1";

/// The largest JSON document, or line of JSON, that is read.
const MAX_DOCUMENT: usize = 32 * 1024 * 1024;
/// About how much goes into one record.
const BATCH_BYTES: usize = 64 * 1024;
/// Objects with more keys do not go into a table.
const MAX_COLUMNS: usize = 256;
/// What an empty line costs in the memory.
const LINE_COST: usize = 64;

/// What the input is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum From {
    /// The first line that is not empty tells.
    Auto,
    /// One document. The elements of an array are the items.
    Json,
    /// One value per line.
    Jsonl,
    /// Text.
    Lines,
}

impl From {
    /// The value of `--from`.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "auto" => Some(From::Auto),
            "json" => Some(From::Json),
            "jsonl" => Some(From::Jsonl),
            "lines" => Some(From::Lines),
            _ => None,
        }
    }
}

/// Read `input` to its end. Gives back the exit code: 1 if something was not JSON that
/// should have been.
pub fn convert<W: Write>(
    input: &mut dyn Read,
    from: From,
    ids: Ids,
    taint: Taint,
    writer: Writer<W>,
) -> io::Result<i32> {
    let mut converter = Converter {
        from,
        auto: from == From::Auto,
        line: Vec::new(),
        held: Vec::new(),
        size: 0,
        array: None,
        broken: 0,
        out: Out {
            writer,
            ids,
            taint,
            seq: 0,
            batch: Vec::new(),
            size: 0,
        },
    };
    let mut normalizer = Normalizer::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                for line in normalizer.push(&buffer[..count]) {
                    converter.piece(line)?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    if let Some(line) = normalizer.finish() {
        converter.piece(line)?;
    }
    converter.finish()
}

/// Whether a text that is not JSON was meant to be: `[{` and `{"` yes, `[INFO]` no.
/// `None` if it ends too early to tell.
fn looks_like_json(text: &str) -> Option<bool> {
    let mut characters = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '\u{feff}');
    let next = match characters.next() {
        Some('{') => "\"}",
        Some('[') => "{[\"]",
        Some(_) => return Some(false),
        None => return None,
    };
    characters.next().map(|c| next.contains(c))
}

fn parse(text: &str) -> Option<Json> {
    parse_json(text.trim_start_matches('\u{feff}')).ok()
}

fn text_of(pieces: &[Line]) -> String {
    let mut bytes = Vec::new();
    for piece in pieces {
        bytes.extend_from_slice(&piece.bytes);
        if piece.complete {
            bytes.push(b'\n');
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

struct Converter<W: Write> {
    /// What the input is, as far as that is known.
    from: From,
    /// Whether that was found out here.
    auto: bool,
    /// The pieces of a line that has not ended.
    line: Vec<Line>,
    /// Lines that can only be understood with those that follow.
    held: Vec<Line>,
    /// About how much memory `line` and `held` take.
    size: usize,
    /// An array in the first line. If nothing follows, its elements are the items.
    array: Option<Json>,
    broken: u64,
    out: Out<W>,
}

impl<W: Write> Converter<W> {
    fn piece(&mut self, piece: Line) -> io::Result<()> {
        if self.from == From::Lines {
            return self.out.line(&piece);
        }
        self.size += piece.bytes.len() + LINE_COST;
        let complete = piece.complete;
        self.line.push(piece);
        if self.size > MAX_DOCUMENT {
            // Too much to look at. The next line may be a better one, but not of a document.
            let start = self.held.iter().chain(&self.line).next();
            let start = start.map_or(String::new(), Line::text);
            if self.from != From::Auto || looks_like_json(&start) == Some(true) {
                self.broken += 1;
            }
            if self.from != From::Jsonl {
                self.from = From::Lines;
            }
            return self.give_up();
        }
        if complete {
            self.whole_line()?;
        }
        Ok(())
    }

    fn whole_line(&mut self) -> io::Result<()> {
        let line = std::mem::take(&mut self.line);
        let text = text_of(&line);
        let empty = text.trim().is_empty();
        if self.from == From::Json || (empty && self.from == From::Auto) {
            self.held.extend(line);
            return Ok(());
        }
        if empty {
            self.size = 0;
            return Ok(());
        }
        if self.from == From::Auto {
            if self.array.is_some()
                && parse(&text).is_none()
                && !looks_like_json(&text).unwrap_or(true)
            {
                // `[1]` can also be the beginning of a text.
                self.from = From::Lines;
                self.held.extend(line);
                return self.give_up();
            }
            if let Some(array) = self.array.take() {
                // There is a second line, so the first one was an item.
                self.from = From::Jsonl;
                self.held.clear();
                self.out.item(array)?;
            } else {
                return self.first_line(line, &text);
            }
        }
        self.size = 0;
        match parse(&text) {
            Some(item) => self.out.item(item),
            None => {
                self.broken += 1;
                self.out.lines(&line)
            }
        }
    }

    /// Find out what the input is.
    fn first_line(&mut self, line: Vec<Line>, text: &str) -> io::Result<()> {
        self.held.extend(line);
        match parse(text) {
            Some(item @ Json::Object(_)) => {
                self.from = From::Jsonl;
                self.held.clear();
                self.size = 0;
                self.out.item(item)
            }
            Some(array @ Json::Array(_)) => {
                self.array = Some(array);
                Ok(())
            }
            None if looks_like_json(text) != Some(false) => {
                self.from = From::Json;
                Ok(())
            }
            _ => {
                self.from = From::Lines;
                self.give_up()
            }
        }
    }

    /// What was held back stays text.
    fn give_up(&mut self) -> io::Result<()> {
        self.size = 0;
        self.array = None;
        let held = std::mem::take(&mut self.held);
        self.out.lines(&held)?;
        let line = std::mem::take(&mut self.line);
        self.out.lines(&line)
    }

    fn finish(mut self) -> io::Result<i32> {
        if !self.line.is_empty() {
            self.whole_line()?;
        }
        let document = match self.array.take() {
            Some(array) => Some(array),
            None => parse(&text_of(&self.held)),
        };
        match document {
            _ if self.held.is_empty() => {}
            Some(Json::Array(items)) => {
                for item in items {
                    self.out.item(item)?;
                }
            }
            Some(item) => self.out.item(item)?,
            None => {
                let text = text_of(&self.held);
                let meant = !self.auto || looks_like_json(&text) == Some(true);
                if meant && !text.trim().is_empty() {
                    self.broken += self.held.len() as u64;
                }
                self.give_up()?;
            }
        }
        self.out.flush()?;
        if self.broken > 0 {
            let error = ErrorEnvelope::new(
                "DATABUS_PARSE_ERROR",
                Category::Parse,
                "Some of the input is not valid JSON.",
                "Nothing is missing: it is in the raw.lines.v1 records. For `jq` use -c, for \
                 text --from=lines.",
            );
            let details = json_object([("lines", self.broken.into())]);
            let error = error.exit(1).details(details);
            self.out.writer.emit(&error.to_json())?;
        }
        self.out.writer.finish()?;
        Ok(i32::from(self.broken > 0))
    }
}

/// Puts what belongs together into one record.
struct Out<W: Write> {
    writer: Writer<W>,
    ids: Ids,
    taint: Taint,
    seq: u64,
    batch: Vec<Item>,
    size: usize,
}

impl<W: Write> Out<W> {
    fn lines(&mut self, lines: &[Line]) -> io::Result<()> {
        lines.iter().try_for_each(|line| self.line(line))
    }

    fn line(&mut self, line: &Line) -> io::Result<()> {
        let item = Item::Line {
            stream: "stdout",
            text: line.text(),
            stripped: line.ansi_stripped,
            complete: line.complete,
        };
        self.push(item, line.bytes.len())
    }

    fn item(&mut self, data: Json) -> io::Result<()> {
        let size = to_json_string(&data).len();
        let schema = ITEM.to_string();
        self.push(Item::Data { schema, data }, size)
    }

    fn push(&mut self, item: Item, size: usize) -> io::Result<()> {
        let fits = match (self.batch.last(), &item) {
            (Some(Item::Line { .. }), Item::Line { .. }) => true,
            (Some(Item::Data { data: a, .. }), Item::Data { data: b, .. }) => same_keys(a, b),
            _ => false,
        };
        if !fits || self.size + size > BATCH_BYTES {
            self.flush()?;
        }
        self.size += size;
        self.batch.push(item);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.size = 0;
        let batch = std::mem::take(&mut self.batch);
        if batch.is_empty() {
            return Ok(());
        }
        let (payload_schema, data) = payload(0, &batch.iter().collect::<Vec<_>>());
        let record = Record {
            seq: self.seq,
            ts: Timestamp::now().to_rfc3339(),
            ids: self.ids.clone(),
            kind: Kind::Record,
            payload_schema,
            // Also if it says something else about itself.
            taint: self.taint.clone(),
            data,
        };
        debug_assert!([RAW, ITEM].contains(&record.payload_schema.as_str()));
        self.seq += 1;
        self.writer.emit(&record.to_json())
    }
}

/// Whether both can be rows of a table that says everything they do. A table has no
/// place for a key that is there twice, and none for the difference between `null` and
/// a missing key.
fn same_keys(a: &Json, b: &Json) -> bool {
    let (Json::Object(a), Json::Object(b)) = (a, b) else {
        return false;
    };
    // The width is limited because every key is compared with every other.
    if a.is_empty() || a.len() != b.len() || a.len() > MAX_COLUMNS {
        return false;
    }
    let has = |object: &[(String, Json)], key: &String| object.iter().any(|(k, _)| k == key);
    a.iter()
        .enumerate()
        .all(|(n, (key, _))| !has(&a[..n], key) && has(b, key))
}
