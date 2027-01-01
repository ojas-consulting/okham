//! JSON Schemas for every payload, and checking against them (ST-DAT.3, ST-DAT.4).
//!
//! The files are in `schemas/` and are also built into the program. A directory,
//! `/usr/share/okham/schemas` by default, can add to them or replace them.
//!
//! This is the part of Draft 2020-12 that the schemas use, not all of it. A schema
//! with any other keyword is refused when it is loaded: skipping the keyword would
//! mean calling something valid that nobody checked.

use crate::adapters::RAW;
use crate::error::ERROR_SCHEMA;
use crate::error::{Category, ErrorEnvelope};
use crate::record::RECORD_SCHEMA;
use crate::short::{self, SHORT_SCHEMA};
use okham_core::ipc::{json_object, parse_json, Json};
use okham_core::schema::SchemaTag;
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;

/// Where Debian packages put schemas.
pub const SCHEMA_DIR: &str = "/usr/share/okham/schemas";

macro_rules! built_in {
    ($($id:literal),* $(,)?) => {
        &[$(($id, include_str!(concat!("../../../schemas/", $id, ".json")))),*]
    };
}

const BUILT_IN: &[(&str, &str)] = built_in![
    "apt.package_action.v1",
    "audit.answer.v1",
    "audit.policy.v1",
    "audit.record.v1",
    "audit.verify.v1",
    "caps.answer.v1",
    "caps.taint.v1",
    "compat.alias_used.v1",
    "compat.check.v1",
    "compat.command.v1",
    "compat.entry.v1",
    "ctxmgr.answer.v1",
    "ctxmgr.bundle.v1",
    "ctxmgr.hits.v1",
    "ctxmgr.item.v1",
    "ctxmgr.kv_lease.v1",
    "databus.error.v1",
    "databus.handle.v1",
    "databus.record.v1",
    "databus.short.v1",
    "databus.summary.v1",
    "df.filesystem.v1",
    "file.entry.v1",
    "findmnt.mount.v1",
    "grep.match.v1",
    "ip.object.v1",
    "jc.item.v1",
    "journal.entry.v1",
    "json.item.v1",
    "lsblk.device.v1",
    "objstore.changes.v1",
    "objstore.query_result.v1",
    "planbus.answer.v1",
    "planbus.event.v1",
    "planbus.plan.v1",
    "planbus.report.v1",
    "planbus.step.v1",
    "ps.process.v1",
    "raw.lines.v1",
    "rollback.clone.v1",
    "rollback.diff.v1",
    "rollback.gc.v1",
    "rollback.gc_policy.v1",
    "rollback.preview.v1",
    "rollback.race.v1",
    "rollback.snapshot.v1",
    "rollback.status.v1",
    "rollback.undo.v1",
    "ss.socket.v1",
    "systemd.properties.v1",
    "systemd.unit.v1",
];

/// Keywords that say something about a schema and check nothing.
const ANNOTATIONS: [&str; 7] = [
    "$schema",
    "$id",
    "$comment",
    "title",
    "description",
    "examples",
    "default",
];

/// A schema whose every keyword is understood.
#[derive(Debug, Clone)]
pub struct Schema {
    root: Json,
}

impl Schema {
    /// Read a schema and refuse what could not be checked later.
    pub fn parse(text: &str) -> Result<Self, String> {
        let root = parse_json(text).map_err(|error| error.to_string())?;
        let schema = Self { root };
        schema.understand(&schema.root, "")?;
        Ok(schema)
    }

    /// The title, or an empty string.
    pub fn title(&self) -> &str {
        self.root.get("title").and_then(Json::as_str).unwrap_or("")
    }

    /// The schema itself.
    pub fn json(&self) -> &Json {
        &self.root
    }

    /// The fields that have to be there at the top level.
    pub fn required(&self) -> Vec<String> {
        strings(self.root.get("required"))
    }

    /// Check a value. The error says where it is wrong: `a[1].b: is not a string`.
    pub fn check(&self, value: &Json) -> Result<(), String> {
        self.check_at(&self.root, value, "")
    }

    fn resolve(&self, reference: &str) -> Result<&Json, String> {
        reference
            .strip_prefix("#/$defs/")
            .and_then(|name| self.root.get("$defs")?.get(name))
            .ok_or_else(|| format!("$ref {reference:?} leads nowhere"))
    }

    fn understand(&self, schema: &Json, at: &str) -> Result<(), String> {
        let Json::Object(fields) = schema else {
            return match schema {
                Json::Bool(_) => Ok(()),
                _ => Err(format!("{at}: a schema is an object")),
            };
        };
        for (key, value) in fields {
            let here = format!("{at}/{key}");
            let expect = |good: bool| match good {
                true => Ok(()),
                false => Err(format!("{here}: has the wrong type")),
            };
            match key.as_str() {
                key if ANNOTATIONS.contains(&key) => {}
                "const" => {}
                "enum" | "required" => expect(matches!(value, Json::Array(_)))?,
                "minimum" | "minLength" | "minItems" => expect(value.as_i64().is_some())?,
                "type" => {
                    let names = type_names(value);
                    let known = |name: &String| TYPES.contains(&name.as_str());
                    expect(!names.is_empty() && names.iter().all(known))?;
                }
                "$ref" => {
                    self.resolve(value.as_str().unwrap_or(""))?;
                }
                "items" | "additionalProperties" => self.understand(value, &here)?,
                "properties" | "$defs" => {
                    let Json::Object(members) = value else {
                        return Err(format!("{here}: has the wrong type"));
                    };
                    for (name, member) in members {
                        self.understand(member, &format!("{here}/{name}"))?;
                    }
                }
                "anyOf" => {
                    let Json::Array(options) = value else {
                        return Err(format!("{here}: has the wrong type"));
                    };
                    for option in options {
                        self.understand(option, &here)?;
                    }
                }
                _ => return Err(format!("{here}: this validator does not know `{key}`")),
            }
        }
        Ok(())
    }

    fn check_at(&self, schema: &Json, value: &Json, at: &str) -> Result<(), String> {
        let place = if at.is_empty() { "the value" } else { at };
        let fail = |what: String| Err(format!("{place}: {what}"));
        let fields = match schema {
            Json::Object(fields) => fields,
            Json::Bool(false) => return fail("is not allowed".to_string()),
            _ => return Ok(()),
        };
        for (key, rule) in fields {
            match (key.as_str(), value) {
                ("$ref", _) => {
                    let target = self.resolve(rule.as_str().unwrap_or(""))?;
                    self.check_at(target, value, at)?;
                }
                ("type", _) => {
                    let names = type_names(rule);
                    if !names.iter().any(|name| is_type(value, name)) {
                        return fail(format!("is not of type {}", names.join(" or ")));
                    }
                }
                ("const", _) if rule != value => {
                    return fail(format!("is not {}", okham_core::ipc::to_json_string(rule)))
                }
                ("enum", _) => {
                    let Json::Array(options) = rule else { continue };
                    if !options.contains(value) {
                        return fail("is not one of the allowed values".to_string());
                    }
                }
                ("anyOf", _) => {
                    let Json::Array(options) = rule else { continue };
                    let fits = |option| self.check_at(option, value, at).is_ok();
                    if !options.iter().any(fits) {
                        return fail("fits none of the alternatives".to_string());
                    }
                }
                ("minimum", Json::Integer(_) | Json::Number(_)) => {
                    let least = rule.as_i64().unwrap_or(0);
                    let small = match value {
                        Json::Integer(number) => *number < i128::from(least),
                        Json::Number(number) => *number < least as f64,
                        _ => false,
                    };
                    if small {
                        return fail(format!("is less than {least}"));
                    }
                }
                ("minLength", Json::String(text)) => {
                    let least = rule.as_i64().unwrap_or(0);
                    if (text.chars().count() as i64) < least {
                        return fail(format!("is shorter than {least}"));
                    }
                }
                ("minItems", Json::Array(items)) => {
                    let least = rule.as_i64().unwrap_or(0);
                    if (items.len() as i64) < least {
                        return fail(format!("has fewer than {least} items"));
                    }
                }
                ("required", Json::Object(_)) => {
                    for name in strings(Some(rule)) {
                        if value.get(&name).is_none() {
                            return fail(format!("has no `{name}`"));
                        }
                    }
                }
                ("properties", Json::Object(_)) => {
                    let Json::Object(rules) = rule else { continue };
                    for (name, rule) in rules {
                        if let Some(member) = value.get(name) {
                            self.check_at(rule, member, &join(at, name))?;
                        }
                    }
                }
                ("additionalProperties", Json::Object(members)) => {
                    let known = schema.get("properties");
                    for (name, member) in members {
                        if known.and_then(|known| known.get(name)).is_none() {
                            self.check_at(rule, member, &join(at, name))?;
                        }
                    }
                }
                ("items", Json::Array(items)) => {
                    for (index, item) in items.iter().enumerate() {
                        self.check_at(rule, item, &format!("{at}[{index}]"))?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

const TYPES: [&str; 7] = [
    "object", "array", "string", "integer", "number", "boolean", "null",
];

fn is_type(value: &Json, name: &str) -> bool {
    match value {
        Json::Object(_) => name == "object",
        Json::Array(_) => name == "array",
        Json::String(_) => name == "string",
        Json::Integer(_) => name == "integer" || name == "number",
        Json::Number(number) => name == "number" || (name == "integer" && number.fract() == 0.0),
        Json::Bool(_) => name == "boolean",
        Json::Null => name == "null",
    }
}

fn strings(value: Option<&Json>) -> Vec<String> {
    match value {
        Some(Json::Array(items)) => items
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn type_names(rule: &Json) -> Vec<String> {
    match rule.as_str() {
        Some(name) => vec![name.to_string()],
        None => strings(Some(rule)),
    }
}

fn join(at: &str, name: &str) -> String {
    if at.is_empty() {
        name.to_string()
    } else {
        format!("{at}.{name}")
    }
}

/// Every known schema by its tag.
#[derive(Debug, Clone)]
pub struct Registry {
    schemas: BTreeMap<String, Schema>,
}

impl Registry {
    /// The built-in schemas, and those in `dir` if it exists.
    pub fn load(dir: Option<&Path>) -> Result<Self, String> {
        let mut schemas = BTreeMap::new();
        for (id, text) in BUILT_IN {
            let schema = Schema::parse(text).map_err(|error| format!("{id}: {error}"))?;
            schemas.insert((*id).to_string(), schema);
        }
        for entry in dir
            .and_then(|dir| std::fs::read_dir(dir).ok())
            .into_iter()
            .flatten()
        {
            let path = entry.map_err(|error| error.to_string())?.path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            let text = std::fs::read_to_string(&path).map_err(|error| format!("{id}: {error}"))?;
            let schema = Schema::parse(&text).map_err(|error| format!("{id}: {error}"))?;
            schemas.insert(id.to_string(), schema);
        }
        Ok(Self { schemas })
    }

    /// Every tag, sorted.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.schemas.keys().map(String::as_str)
    }

    /// The schema for a tag.
    pub fn get(&self, id: &str) -> Result<&Schema, ErrorEnvelope> {
        if let Some(schema) = self.schemas.get(id) {
            return Ok(schema);
        }
        Err(match self.other_version(id) {
            Some(known) => mismatch(id, known),
            None => ErrorEnvelope::new(
                "DATABUS_SCHEMA_UNKNOWN",
                Category::NotFound,
                &format!("There is no schema {id:?}."),
                "`databus schemas list` shows the known ones.",
            )
            .exit(1),
        })
    }

    /// A known schema with the same name and another major version.
    fn other_version(&self, id: &str) -> Option<&str> {
        let wanted = SchemaTag::parse(id).ok()?;
        self.ids().find(|known| {
            SchemaTag::parse(known).is_ok_and(|known| {
                (known.plane(), known.entity()) == (wanted.plane(), wanted.entity())
            })
        })
    }

    /// Check a JSONL stream against one schema. Gives back the number of lines.
    pub fn validate(&self, id: &str, input: &mut dyn BufRead) -> Result<u64, ErrorEnvelope> {
        let schema = self.get(id)?;
        let mut count = 0;
        for (index, line) in input.lines().enumerate() {
            let number = index + 1;
            let place = |mut error: ErrorEnvelope| {
                error.details = json_object([("line", number.into()), ("schema", id.into())]);
                error.exit(1)
            };
            let line = line.map_err(|error| {
                place(ErrorEnvelope::from_errno(
                    error.raw_os_error().unwrap_or(5),
                    "reading the stream",
                ))
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let value = parse_json(&line).map_err(|error| {
                place(ErrorEnvelope::new(
                    "DATABUS_PARSE_ERROR",
                    Category::Parse,
                    &format!("Line {number} is not JSON: {error}."),
                    "Every line has to be one JSON value.",
                ))
            })?;
            self.check_line(id, schema, &value).map_err(place)?;
            count += 1;
        }
        Ok(count)
    }

    fn check_line(&self, id: &str, schema: &Schema, value: &Json) -> Result<(), ErrorEnvelope> {
        let tag = value.get("schema").and_then(Json::as_str).unwrap_or(id);
        if id == SHORT_SCHEMA {
            return self.check_short(schema, value);
        }
        if tag != id && self.other_version(tag) == Some(id) {
            return Err(mismatch(tag, id));
        }
        schema.check(value).map_err(|error| invalid(id, &error))?;
        if id != RECORD_SCHEMA {
            return Ok(());
        }
        let payload = value.get("payload_schema").and_then(Json::as_str);
        let (Some(payload), Some(data)) = (payload, value.get("data")) else {
            return Ok(());
        };
        self.check_items(payload, &items(data))
    }

    /// An answer in the short form has its errors as they are.
    fn check_short(&self, schema: &Schema, value: &Json) -> Result<(), ErrorEnvelope> {
        let tag = value.get("schema").and_then(Json::as_str);
        if tag == Some(ERROR_SCHEMA) {
            return self.check_line(ERROR_SCHEMA, self.get(ERROR_SCHEMA)?, value);
        }
        schema
            .check(value)
            .map_err(|error| invalid(SHORT_SCHEMA, &error))?;
        let lines = value.get("lines").map(|_| RAW);
        match tag.or(lines) {
            Some(payload) => self.check_items(payload, &short::items(value)),
            None => Ok(()),
        }
    }

    fn check_items(&self, payload: &str, items: &[Json]) -> Result<(), ErrorEnvelope> {
        let schema = self.get(payload)?;
        for (index, item) in items.iter().enumerate() {
            schema
                .check(item)
                .map_err(|error| invalid(payload, &format!("item {index}, {error}")))?;
        }
        Ok(())
    }
}

/// The payload objects in `data`: itself, or the rows of a table.
fn items(data: &Json) -> Vec<Json> {
    let (Some(Json::Array(columns)), Some(Json::Array(rows))) =
        (data.get("columns"), data.get("rows"))
    else {
        return vec![data.clone()];
    };
    let row = |row: &Json| {
        let Json::Array(cells) = row else {
            return row.clone();
        };
        let pairs = columns.iter().filter_map(Json::as_str).zip(cells);
        let present = pairs.filter(|(_, cell)| !cell.is_null());
        Json::Object(
            present
                .map(|(key, cell)| (key.to_string(), cell.clone()))
                .collect(),
        )
    };
    rows.iter().map(row).collect()
}

fn mismatch(wanted: &str, known: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        "DATABUS_SCHEMA_MISMATCH",
        Category::Validation,
        &format!("{wanted} and {known} are different major versions."),
        "Use a program and a schema of the same major version.",
    )
    .exit(1)
}

fn invalid(id: &str, error: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        "DATABUS_SCHEMA_INVALID",
        Category::Validation,
        &format!("This is not a {id}: {error}."),
        "`databus schemas describe <id>` shows what is expected.",
    )
}
