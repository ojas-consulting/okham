//! `audit.event.v1`: what a daemon reports (ST-AUD.3). `okham-core` writes it.

use crate::fields::{number, or_null, Fields};
use crate::record::{id, time};
use okham_core::ids::{EventId, PlanId, StepId, TaskId};
use okham_core::ipc::Json;
use okham_core::seams::AUDIT_EVENT_SCHEMA;

/// Something that happened, as a daemon reported it. It can have secrets in it.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// Unique id of this event.
    pub event_id: EventId,
    /// When it happened, RFC 3339 in UTC.
    pub ts: String,
    /// The same on the clock that starts with the machine.
    pub mono_ns: u64,
    /// What happened, such as `step.succeeded`.
    pub event_type: String,
    /// The task it happened in.
    pub task_id: Option<TaskId>,
    /// The plan, if there is one.
    pub plan_id: Option<PlanId>,
    /// The step of the plan, if there is one.
    pub step_id: Option<StepId>,
    /// What belongs together.
    pub trace_id: Option<String>,
    /// What depends on the event type.
    pub detail: Json,
}

impl Event {
    /// Read an event.
    ///
    /// # Errors
    ///
    /// Names the field that is wrong, missing, unknown or there twice.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let known = [
            "schema",
            "event_id",
            "ts",
            "mono_ns",
            "event_type",
            "detail",
        ];
        let more = ["task_id", "plan_id", "step_id", "trace_id"];
        let all = Fields::with("", json, &known, &more)?;
        if all.get("schema").as_str() != Some(AUDIT_EVENT_SCHEMA) {
            return Err(all.wrong("schema", &format!("has to be {AUDIT_EVENT_SCHEMA}")));
        }
        let text = |json: &Json| json.as_str().map(str::to_string).ok_or("has to be a text");
        Ok(Self {
            event_id: all.read("event_id", |json| id(json, EventId::parse))?,
            ts: all.read("ts", time)?,
            mono_ns: all.read("mono_ns", number)?,
            event_type: all.read("event_type", event_type)?,
            task_id: all.read("task_id", or_null(|json| id(json, TaskId::parse)))?,
            plan_id: all.read("plan_id", or_null(|json| id(json, PlanId::parse)))?,
            step_id: all.read("step_id", or_null(|json| id(json, StepId::parse)))?,
            trace_id: all.read("trace_id", or_null(text))?,
            detail: all.get("detail").clone(),
        })
    }
}

/// A name such as `grant.approved`.
fn event_type(json: &Json) -> Result<String, &'static str> {
    let good = |name: &&str| {
        let sign = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._".contains(&b);
        (1..=80).contains(&name.len()) && name.bytes().all(sign)
    };
    let name = json.as_str().filter(good);
    name.map(str::to_string)
        .ok_or("has to be a name such as step.succeeded")
}
