//! `audit.record.v1`: one thing that happened (ST-AUD.1).

use crate::canonical::{hex, record_hash, signed_bytes, unhex};
use crate::fields::{line, number, or_null, Fields};
use ed25519_dalek::{Signature, VerifyingKey};
use okham_core::ids::{AuditRecordId, PlanId, StepId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_core::taint::TaintLevel;

/// The tag of a record.
pub const SCHEMA: &str = "audit.record.v1";

/// Makes the Ed25519 signature of some bytes, or says why it cannot.
pub type Sign<'a> = dyn Fn(&[u8]) -> Result<[u8; 64], String> + 'a;

/// Who did it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// `agent`, `user` or `system`.
    pub kind: String,
    /// The task, or `uid:1000`, or the daemon.
    pub id: String,
    /// The worst that went into it, if that is known.
    pub taint_max: Option<TaintLevel>,
}

/// Where the rest of it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Links {
    /// What a command printed.
    pub raw_event_handle: Option<String>,
    /// The snapshot from before.
    pub snapshot_id: Option<String>,
    /// What changed.
    pub diff_handle: Option<String>,
    /// The answer of a person.
    pub grant_id: Option<String>,
}

/// Something that was taken out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    /// Where it was, such as `detail.env.API_TOKEN`.
    pub path: String,
    /// The rule that found it.
    pub rule_id: String,
    /// The hash of a salt and what was there.
    pub commitment_sha256: String,
}

impl Redaction {
    pub(crate) fn to_json(&self) -> Json {
        json_object([
            ("path", self.path.as_str().into()),
            ("rule_id", self.rule_id.as_str().into()),
            ("commitment_sha256", self.commitment_sha256.as_str().into()),
        ])
    }
}

/// A record that has no place in the log yet.
#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    /// The id of the event, with `au-` in front.
    pub audit_id: AuditRecordId,
    /// When it happened, RFC 3339 in UTC.
    pub ts: String,
    /// The task it happened in.
    pub task_id: Option<TaskId>,
    /// The plan, if there is one.
    pub plan_id: Option<PlanId>,
    /// The step of the plan, if there is one.
    pub step_id: Option<StepId>,
    /// What belongs together.
    pub trace_id: Option<String>,
    /// Who did it.
    pub actor: Actor,
    /// What happened, such as `step.succeeded`.
    pub event_type: String,
    /// The daemon that reported it.
    pub source: String,
    /// The same for people, from a template.
    pub summary_prose: String,
    /// Where the rest of it is.
    pub links: Links,
    /// What the daemon said about it, without secrets.
    pub detail: Json,
    /// What was taken out.
    pub redactions_applied: Vec<Redaction>,
}

/// A record of the log.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// What it says.
    pub draft: Draft,
    /// Its number. There is no gap in them.
    pub seq: u64,
    /// The number of the file it is in.
    pub segment_epoch: u64,
    /// The `record_hash` of the record before it.
    pub prev_hash: String,
    /// See [`record_hash`].
    pub record_hash: String,
    /// The key it is signed with.
    pub key_id: String,
    /// The signature, in hexadecimal.
    pub sig_ed25519: String,
}

impl Record {
    /// Give a record its place in the log, and sign it.
    ///
    /// # Errors
    ///
    /// Fails if `sign` does.
    pub fn sealed(
        draft: Draft,
        seq: u64,
        segment_epoch: u64,
        prev_hash: &str,
        key_id: &str,
        sign: &Sign<'_>,
    ) -> Result<Self, String> {
        let mut record = Self {
            draft,
            seq,
            segment_epoch,
            prev_hash: prev_hash.to_string(),
            record_hash: String::new(),
            key_id: key_id.to_string(),
            sig_ed25519: String::new(),
        };
        record.record_hash = record_hash(&record.to_json());
        record.sig_ed25519 = hex(&sign(&signed_bytes(&record.record_hash))?);
        Ok(record)
    }

    /// Whether the signature is that of `key`, for the hash that the record has.
    pub fn is_signed_by(&self, key: &VerifyingKey) -> bool {
        let signature = unhex(&self.sig_ed25519).map(|bytes| Signature::from_bytes(&bytes));
        let signed = signed_bytes(&self.record_hash);
        signature.is_some_and(|signature| key.verify_strict(&signed, &signature).is_ok())
    }

    /// Read a record. This does not look whether its hash and its signature are right.
    ///
    /// # Errors
    ///
    /// Names the field that is wrong, missing, unknown or there twice.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let all = Fields::of(
            "",
            json,
            &[
                "schema",
                "audit_id",
                "seq",
                "segment_epoch",
                "ts",
                "task_id",
                "plan_id",
                "step_id",
                "trace_id",
                "actor",
                "event_type",
                "source",
                "summary_prose",
                "summary_authoritative",
                "derived_narrative",
                "links",
                "detail",
                "redactions_applied",
                "prev_hash",
                "record_hash",
                "key_id",
                "sig_ed25519",
            ],
        )?;
        all.read("schema", |json| constant(json, &SCHEMA.into()))?;
        all.read("summary_authoritative", |json| constant(json, &true.into()))?;
        all.read("derived_narrative", |json| constant(json, &Json::Null))?;
        let actor = all.object("actor", &["kind", "id", "taint_max"])?;
        let links = all.object(
            "links",
            &["raw_event_handle", "snapshot_id", "diff_handle", "grant_id"],
        )?;
        let link = |key| links.read(key, or_null(line));
        let draft = Draft {
            audit_id: all.read("audit_id", |json| id(json, AuditRecordId::parse_canonical))?,
            ts: all.read("ts", time)?,
            task_id: all.read("task_id", or_null(|json| id(json, TaskId::parse_canonical)))?,
            plan_id: all.read("plan_id", or_null(|json| id(json, PlanId::parse_canonical)))?,
            step_id: all.read("step_id", or_null(|json| id(json, StepId::parse_canonical)))?,
            trace_id: all.read("trace_id", or_null(line))?,
            actor: Actor {
                kind: actor.read("kind", kind)?,
                id: actor.read("id", line)?,
                taint_max: actor.read("taint_max", or_null(level))?,
            },
            event_type: all.read("event_type", line)?,
            source: all.read("source", line)?,
            summary_prose: all.read("summary_prose", line)?,
            links: Links {
                raw_event_handle: link("raw_event_handle")?,
                snapshot_id: link("snapshot_id")?,
                diff_handle: link("diff_handle")?,
                grant_id: link("grant_id")?,
            },
            detail: all.get("detail").clone(),
            redactions_applied: all.list("redactions_applied", |at, json| {
                let one = Fields::of(at, json, &["path", "rule_id", "commitment_sha256"])?;
                Ok(Redaction {
                    path: one.read("path", line)?,
                    rule_id: one.read("rule_id", line)?,
                    commitment_sha256: one.read("commitment_sha256", hash::<32>)?,
                })
            })?,
        };
        Ok(Self {
            draft,
            seq: all.read("seq", number)?,
            segment_epoch: all.read("segment_epoch", number)?,
            prev_hash: all.read("prev_hash", hash::<32>)?,
            record_hash: all.read("record_hash", hash::<32>)?,
            key_id: all.read("key_id", line)?,
            sig_ed25519: all.read("sig_ed25519", hash::<64>)?,
        })
    }

    /// The record as `audit.record.v1`.
    pub fn to_json(&self) -> Json {
        let draft = &self.draft;
        let text = |text: &Option<String>| text.as_deref().map_or(Json::Null, Json::from);
        let taint = draft.actor.taint_max.map(TaintLevel::name);
        let redactions = draft.redactions_applied.iter().map(Redaction::to_json);
        json_object([
            ("schema", SCHEMA.into()),
            ("audit_id", draft.audit_id.as_str().into()),
            ("seq", Json::Integer(self.seq.into())),
            ("segment_epoch", Json::Integer(self.segment_epoch.into())),
            ("ts", draft.ts.as_str().into()),
            (
                "task_id",
                text(&draft.task_id.as_ref().map(ToString::to_string)),
            ),
            (
                "plan_id",
                text(&draft.plan_id.as_ref().map(ToString::to_string)),
            ),
            (
                "step_id",
                text(&draft.step_id.as_ref().map(ToString::to_string)),
            ),
            ("trace_id", text(&draft.trace_id)),
            (
                "actor",
                json_object([
                    ("kind", draft.actor.kind.as_str().into()),
                    ("id", draft.actor.id.as_str().into()),
                    ("taint_max", taint.map_or(Json::Null, Json::from)),
                ]),
            ),
            ("event_type", draft.event_type.as_str().into()),
            ("source", draft.source.as_str().into()),
            ("summary_prose", draft.summary_prose.as_str().into()),
            ("summary_authoritative", true.into()),
            ("derived_narrative", Json::Null),
            (
                "links",
                json_object([
                    ("raw_event_handle", text(&draft.links.raw_event_handle)),
                    ("snapshot_id", text(&draft.links.snapshot_id)),
                    ("diff_handle", text(&draft.links.diff_handle)),
                    ("grant_id", text(&draft.links.grant_id)),
                ]),
            ),
            ("detail", draft.detail.clone()),
            ("redactions_applied", Json::Array(redactions.collect())),
            ("prev_hash", self.prev_hash.as_str().into()),
            ("record_hash", self.record_hash.as_str().into()),
            ("key_id", self.key_id.as_str().into()),
            ("sig_ed25519", self.sig_ed25519.as_str().into()),
        ])
    }
}

fn constant(json: &Json, only: &Json) -> Result<(), &'static str> {
    if json == only {
        Ok(())
    } else {
        Err("has another value than it can have")
    }
}

pub(crate) fn id<T, E>(json: &Json, parse: fn(&str) -> Result<T, E>) -> Result<T, &'static str> {
    let id = json.as_str().and_then(|text| parse(text).ok());
    id.ok_or("is no such id")
}

fn kind(json: &Json) -> Result<String, &'static str> {
    match json.as_str() {
        Some(kind @ ("agent" | "user" | "system")) => Ok(kind.to_string()),
        _ => Err("has to be agent, user or system"),
    }
}

fn level(json: &Json) -> Result<TaintLevel, &'static str> {
    let level = json.as_str().and_then(TaintLevel::from_name);
    level.ok_or("is no taint level")
}

fn hash<const N: usize>(json: &Json) -> Result<String, &'static str> {
    let text = json.as_str().filter(|text| unhex::<N>(text).is_some());
    text.map(str::to_string)
        .ok_or("has the wrong length, or is not in small hexadecimal letters")
}

/// A time such as `2026-12-19T06:16:02.120Z`.
pub(crate) fn time(json: &Json) -> Result<String, &'static str> {
    const FORM: &[u8] = b"0000-00-00T00:00:00";
    let good = |text: &&str| {
        if text.len() < FORM.len() {
            return false;
        }
        let (seconds, rest) = text.as_bytes().split_at(FORM.len());
        let fits = |(byte, form): (&u8, &u8)| match form {
            b'0' => byte.is_ascii_digit(),
            form => byte == form,
        };
        let fraction = match rest {
            [b'Z'] => return seconds.iter().zip(FORM).all(fits),
            [b'.', digits @ .., b'Z'] => digits,
            _ => return false,
        };
        (1..=9).contains(&fraction.len())
            && fraction.iter().all(u8::is_ascii_digit)
            && seconds.iter().zip(FORM).all(fits)
    };
    let text = json.as_str().filter(good);
    text.map(str::to_string).ok_or("is no time in UTC")
}
