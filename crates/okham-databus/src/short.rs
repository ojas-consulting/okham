//! The short form of an answer: `databus.short.v1` (`DESIGN.md` ADR-43).
//!
//! It is made from the envelopes and leaves out what goes without saying. What is missing
//! has one meaning:
//!
//! | Missing | Means |
//! |---|---|
//! | `taint` | external, the level of everything that programs print |
//! | `kind` | a record |
//! | `schema` | `lines` are `raw.lines.v1` |
//! | `stream` | stdout |
//! | `exit`, and no `error` either, in the last line of `wrap` | the answer was cut off |
//!
//! Only our own fields are at the top level. An object that a program printed stays under
//! `data`, or its `taint` or `exit` would look like ours.

use crate::adapters::RAW;
use crate::error::ERROR_SCHEMA;
use crate::record::{Kind, RECORD_SCHEMA, SUMMARY_SCHEMA};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::taint::TaintLevel;

/// The schema of one line.
pub const SHORT_SCHEMA: &str = "databus.short.v1";
/// The schema of an answer of `objstored` to a query.
const QUERY_RESULT: &str = "objstore.query_result.v1";

type Fields = Vec<(String, Json)>;

fn put(fields: &mut Fields, key: &str, value: impl Into<Json>) {
    fields.push((key.to_string(), value.into()));
}

/// Shorten the envelopes of one answer. What is no envelope stays as it is.
pub fn short(envelopes: &[Json]) -> Vec<Json> {
    let mut lines: Vec<Json> = Vec::new();
    // Whether the last line is a record, which can take the exit code.
    let mut open = false;
    for envelope in envelopes {
        match envelope.get("schema").and_then(Json::as_str) {
            Some(RECORD_SCHEMA) => {
                lines.push(record(envelope));
                open = true;
                continue;
            }
            Some(SUMMARY_SCHEMA) => {
                let end = summary(envelope);
                match (lines.last_mut(), end) {
                    (Some(Json::Object(last)), Json::Object(end)) if open && end.len() == 1 => {
                        last.extend(end);
                    }
                    (_, end) => lines.push(end),
                }
            }
            Some(ERROR_SCHEMA) => lines.push(error(envelope)),
            _ => lines.push(envelope.clone()),
        }
        open = false;
    }
    lines
}

/// How far a line can be trusted, in the short and in the long form. Without a label that
/// can be read it is external.
pub fn taint(line: &Json) -> TaintLevel {
    let label = line.get("taint");
    let name = label.and_then(|label| label.as_str().or_else(|| label.get("level")?.as_str()));
    name.and_then(TaintLevel::from_name)
        .unwrap_or(TaintLevel::External)
}

fn put_taint(fields: &mut Fields, level: Option<&Json>) {
    let external = TaintLevel::External.name();
    if let Some(level) = level
        .and_then(Json::as_str)
        .filter(|name| *name != external)
    {
        put(fields, "taint", level);
    }
}

fn record(envelope: &Json) -> Json {
    let schema = envelope.get("payload_schema").and_then(Json::as_str);
    let schema = schema.unwrap_or("");
    let data = envelope.get("data").unwrap_or(&Json::Null);
    let lines = if schema == RAW { raw(data) } else { None };
    let mut fields = Fields::new();
    if lines.is_none() {
        put(&mut fields, "schema", schema);
    }
    let kind = envelope.get("kind").and_then(Json::as_str);
    if let Some(kind) = kind.filter(|kind| *kind != Kind::Record.name()) {
        put(&mut fields, "kind", kind);
    }
    put_taint(
        &mut fields,
        envelope.get("taint").and_then(|t| t.get("level")),
    );
    for key in ["origin_id", "labels"] {
        if let Some(value) = envelope.get("taint").and_then(|taint| taint.get(key)) {
            put(&mut fields, key, value.clone());
        }
    }
    match lines.or_else(|| table(data)) {
        Some(own) => fields.extend(own),
        None => put(&mut fields, "data", data.clone()),
    }
    Json::Object(fields)
}

/// The fields of `raw.lines.v1`, if there is nothing else in it.
fn raw(data: &Json) -> Option<Fields> {
    let Json::Object(fields) = data else {
        return None;
    };
    let mut own = Fields::new();
    let mut lines = false;
    for (index, (key, value)) in fields.iter().enumerate() {
        if fields[..index].iter().any(|(known, _)| known == key) {
            return None;
        }
        match (key.as_str(), value) {
            ("stream", Json::String(name)) if name == "stdout" => continue,
            ("stream", Json::String(name)) if name == "stderr" => {}
            ("omitted", Json::Integer(1..)) => {}
            ("ansi_stripped" | "incomplete", Json::Bool(true)) => {}
            ("lines", Json::Array(items)) if items.iter().all(|i| i.as_str().is_some()) => {
                lines = true;
            }
            _ => return None,
        }
        own.push((key.clone(), value.clone()));
    }
    lines.then_some(own)
}

/// The rows of a table, if there is nothing else in it.
fn table(data: &Json) -> Option<Fields> {
    let Json::Object(fields) = data else {
        return None;
    };
    let [(a, Json::Array(columns)), (b, Json::Array(rows))] = &fields[..] else {
        return None;
    };
    if (a.as_str(), b.as_str()) != ("columns", "rows") {
        return None;
    }
    let names: Vec<&str> = columns.iter().map(Json::as_str).collect::<Option<_>>()?;
    let mut cells: Vec<&[Json]> = Vec::new();
    for row in rows {
        match row {
            Json::Array(row) if row.len() == names.len() => cells.push(row),
            _ => return None,
        }
    }
    Some(shorter_table(&names, &cells))
}

/// Say once what is the same in every row.
fn shorter_table(names: &[&str], rows: &[&[Json]]) -> Fields {
    let mut fields = Fields::new();
    // With a name that is there twice, a reader could not tell which one is meant.
    let unique = (1..names.len()).all(|n| !names[..n].contains(&names[n]));
    let mut same = Fields::new();
    if let (true, [first, others @ ..]) = (unique, rows) {
        let mut saved = 0;
        for (index, name) in names.iter().enumerate() {
            let value = &first[index];
            if !value.is_null() && others.iter().all(|row| row[index] == *value) {
                saved += others.len() * (to_json_string(value).len() + 1);
                put(&mut same, name, value.clone());
            }
        }
        if saved <= r#""same":{},"#.len() {
            same.clear();
        }
    }
    let kept = |index: &usize| !same.iter().any(|(name, _)| name == names[*index]);
    let kept: Vec<usize> = (0..names.len()).filter(kept).collect();
    let path = kept.iter().copied().find(|&index| names[index] == "path");
    let dir = path.filter(|_| unique).and_then(|index| {
        let paths = rows.iter().map(|row| row[index].as_str());
        let dir = common_dir(&paths.collect::<Option<Vec<_>>>()?)?;
        Some((index, dir))
    });
    let cells = |row: &&[Json]| {
        let cell = |&index: &usize| match (dir, row[index].as_str()) {
            (Some((at, dir)), Some(path)) if at == index => path[dir.len() + 1..].into(),
            _ => row[index].clone(),
        };
        Json::Array(kept.iter().map(cell).collect())
    };
    let rows = rows.iter().map(cells).collect();
    if let Some((_, dir)) = dir {
        put(&mut fields, "dir", dir);
    }
    let columns: Vec<_> = kept.iter().map(|&index| names[index].into()).collect();
    put(&mut fields, "columns", Json::Array(columns));
    put(&mut fields, "rows", Json::Array(rows));
    if !same.is_empty() {
        fields.insert(0, ("same".to_string(), Json::Object(same)));
    }
    fields
}

/// What stands in front of a `/` in every path. The rest of each can be put behind it
/// again, and it is worth a field of its own.
fn common_dir<'a>(paths: &[&'a str]) -> Option<&'a str> {
    let (first, others) = paths.split_first()?;
    let mut length = first.len();
    for path in others {
        let pairs = first.bytes().zip(path.bytes()).take(length);
        length = pairs.take_while(|(a, b)| a == b).count();
    }
    let end = first.as_bytes()[..length]
        .iter()
        .rposition(|b| *b == b'/')?;
    let dir = &first[..end];
    // `dir/` would leave nothing, and `dir//x` something that looks absolute.
    let good = |path: &&str| !matches!(path.as_bytes().get(end + 1), None | Some(b'/'));
    let size = to_json_string(&dir.into()).len();
    let worth = (size - 1) * paths.len() > r#""dir":,"#.len() + size;
    (end > 0 && worth && paths.iter().all(good)).then_some(dir)
}

fn summary(envelope: &Json) -> Json {
    let mut fields = Fields::new();
    let mut copy = |from: &str, to: &str| {
        put(
            &mut fields,
            to,
            envelope.get(from).cloned().unwrap_or(Json::Null),
        );
    };
    copy("exit_code", "exit");
    if envelope
        .get("handle")
        .is_some_and(|handle| !handle.is_null())
    {
        copy("records_emitted", "shown");
        copy("records_spilled", "stored");
        copy("handle", "handle");
        put_taint(&mut fields, envelope.get("taint_max"));
    }
    Json::Object(fields)
}

/// An error says everything it did, except how long it took.
fn error(envelope: &Json) -> Json {
    let without = |object: &Json, name: &str, change: &dyn Fn(&Json) -> Option<Json>| {
        let Json::Object(fields) = object else {
            return object.clone();
        };
        let fields = fields.iter().filter_map(|(key, value)| {
            let value = if key == name {
                change(value)?
            } else {
                value.clone()
            };
            Some((key.clone(), value))
        });
        Json::Object(fields.collect())
    };
    without(envelope, "error", &|error| {
        Some(without(error, "details", &|details| {
            let details = without(details, "duration_ms", &|_| None);
            (details != json_object([])).then_some(details)
        }))
    })
}

/// An answer of `objstored` to a query without what an agent does not need. Anything else
/// stays as it is.
pub fn query_result(answer: &Json) -> Json {
    let Json::Object(all) = answer else {
        return answer.clone();
    };
    if answer.get("schema").and_then(Json::as_str) != Some(QUERY_RESULT) {
        return answer.clone();
    }
    let mut fields = Fields::new();
    for (key, value) in all {
        match key.as_str() {
            // `rows` has the rows, and shows how many there are.
            "ok" | "schema" | "count" | "meta" => {}
            "truncated" if *value == Json::Bool(false) => {}
            _ => fields.push((key.clone(), value.clone())),
        }
    }
    if let Some(Json::Object(meta)) = answer.get("meta") {
        let summary = answer
            .get("meta")
            .and_then(|meta| meta.get("taint_summary"));
        put_taint(
            &mut fields,
            summary.and_then(|summary| summary.get("max_level")),
        );
        let ours = ["taint_summary", "elapsed_ms", "bytes_stored", "format"];
        let mut meta = meta.clone();
        meta.retain(|(key, _)| !ours.contains(&key.as_str()));
        if !meta.is_empty() {
            put(&mut fields, "meta", Json::Object(meta));
        }
    }
    Json::Object(fields)
}

/// The payload objects of a line in the short form, each as it was.
pub fn items(line: &Json) -> Vec<Json> {
    if let Some(data) = line.get("data") {
        return vec![data.clone()];
    }
    if line.get("lines").is_some() {
        let Json::Object(all) = line else {
            return Vec::new();
        };
        let mut fields = Fields::new();
        if line.get("stream").is_none() {
            put(&mut fields, "stream", "stdout");
        }
        let ours = ["stream", "omitted", "lines", "ansi_stripped", "incomplete"];
        let known = all.iter().filter(|(key, _)| ours.contains(&key.as_str()));
        fields.extend(known.cloned());
        return vec![Json::Object(fields)];
    }
    let (Some(Json::Array(columns)), Some(Json::Array(rows))) =
        (line.get("columns"), line.get("rows"))
    else {
        return Vec::new();
    };
    let same = match line.get("same") {
        Some(Json::Object(same)) => same.clone(),
        _ => Fields::new(),
    };
    let dir = line.get("dir").and_then(Json::as_str);
    let row = |row: &Json| {
        let Json::Array(cells) = row else {
            return row.clone();
        };
        let mut fields = same.clone();
        for (name, cell) in columns.iter().filter_map(Json::as_str).zip(cells) {
            match (name, dir, cell.as_str()) {
                _ if cell.is_null() => {}
                ("path", Some(dir), Some(rest)) => put(&mut fields, name, format!("{dir}/{rest}")),
                _ => put(&mut fields, name, cell.clone()),
            }
        }
        Json::Object(fields)
    };
    rows.iter().map(row).collect()
}
