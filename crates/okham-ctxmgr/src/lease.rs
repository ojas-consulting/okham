//! `ctxmgr.kv_lease.v1`: a model engine keeps the beginning of a prompt ready (ST-CTX.1).

use crate::read::Fields;
use okham_core::ids::{KvLeaseId, PlanId, TaskId};
use okham_core::ipc::{json_object, Json};

/// The schema of a record.
pub const LEASE: &str = "ctxmgr.kv_lease.v1";

const FIELDS: [&str; 15] = [
    "schema",
    "lease_id",
    "task_id",
    "plan_id",
    "prefix_hash",
    "backend",
    "state",
    "tokens",
    "request_fields",
    "first_turn",
    "priority",
    "ttl_s",
    "hit_count",
    "reused_tokens",
    "last_used_at",
];

/// What became of a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// The engine can bring it back at any time.
    Held,
    /// The engine has it now, and drops it when it needs the room.
    Likely,
    /// The engine is reading it for the first time.
    Reading,
    /// There is no such engine, or it cannot do that. The prompt is read as always.
    NotPossible,
    /// There was no room. The prompt is read as always.
    DeniedPressure,
    /// It had to make room, or the engine lost it.
    Evicted,
    /// Whoever asked for it needs it no more, or nobody used it for too long.
    Released,
}

impl LeaseState {
    /// Every state.
    pub const ALL: [LeaseState; 7] = [
        LeaseState::Held,
        LeaseState::Likely,
        LeaseState::Reading,
        LeaseState::NotPossible,
        LeaseState::DeniedPressure,
        LeaseState::Evicted,
        LeaseState::Released,
    ];

    /// The name in the record.
    pub const fn name(self) -> &'static str {
        match self {
            LeaseState::Held => "held",
            LeaseState::Likely => "likely",
            LeaseState::Reading => "reading",
            LeaseState::NotPossible => "not_possible",
            LeaseState::DeniedPressure => "denied_pressure",
            LeaseState::Evicted => "evicted",
            LeaseState::Released => "released",
        }
    }
}

/// One beginning of a prompt that is kept.
#[derive(Debug, Clone, PartialEq)]
pub struct Lease {
    /// Its name.
    pub lease_id: KvLeaseId,
    /// Whose it is.
    pub task_id: Option<TaskId>,
    /// The plan whose steps begin with it.
    pub plan_id: Option<PlanId>,
    /// Which beginning. The text itself is not kept here.
    pub prefix_hash: String,
    /// Which kind of engine.
    pub backend: String,
    /// What became of it.
    pub state: LeaseState,
    /// How long it is.
    pub tokens: u64,
    /// What to add to each request, so that the engine finds it.
    pub request_fields: Json,
    /// Messages that have to follow the beginning in each request. Mostly none.
    pub first_turn: Vec<Json>,
    /// The higher, the longer it stays when there is no room.
    pub priority: u64,
    /// So long it stays without being used.
    pub ttl_s: u64,
    /// How often it was used.
    pub hit_count: u64,
    /// So many tokens the engine did not have to read again, as it says itself.
    pub reused_tokens: u64,
    /// RFC 3339 UTC.
    pub last_used_at: String,
}

impl Lease {
    /// Read a record. Every field has to be there.
    ///
    /// # Errors
    ///
    /// Names the field that is wrong.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let fields = Fields::of(json, &FIELDS)?;
        fields.schema(LEASE)?;
        let used = fields.time("last_used_at")?;
        let object = fields.get("request_fields");
        let object = object.filter(|json| matches!(json, Json::Object(_)));
        let Some(Json::Array(first_turn)) = fields.get("first_turn") else {
            return Err("first_turn: is not a list".to_string());
        };
        Ok(Self {
            lease_id: fields.id("lease_id", KvLeaseId::parse)?,
            task_id: fields.optional_id("task_id", TaskId::parse)?,
            plan_id: fields.optional_id("plan_id", PlanId::parse)?,
            prefix_hash: fields.text("prefix_hash")?.to_string(),
            backend: fields.text("backend")?.to_string(),
            state: fields.one_of("state", &LeaseState::ALL, LeaseState::name)?,
            tokens: fields.number("tokens")?,
            request_fields: object.ok_or("request_fields: is not an object")?.clone(),
            first_turn: first_turn.clone(),
            priority: fields.number("priority")?,
            ttl_s: fields.number("ttl_s")?,
            hit_count: fields.number("hit_count")?,
            reused_tokens: fields.number("reused_tokens")?,
            last_used_at: used.ok_or("last_used_at: is null")?,
        })
    }

    /// The record, with its fields in the order of the design.
    pub fn to_json(&self) -> Json {
        json_object([
            ("schema", LEASE.into()),
            ("lease_id", self.lease_id.as_str().into()),
            ("task_id", self.task_id.as_ref().map(TaskId::as_str).into()),
            ("plan_id", self.plan_id.as_ref().map(PlanId::as_str).into()),
            ("prefix_hash", self.prefix_hash.as_str().into()),
            ("backend", self.backend.as_str().into()),
            ("state", self.state.name().into()),
            ("tokens", self.tokens.into()),
            ("request_fields", self.request_fields.clone()),
            ("first_turn", Json::Array(self.first_turn.clone())),
            ("priority", self.priority.into()),
            ("ttl_s", self.ttl_s.into()),
            ("hit_count", self.hit_count.into()),
            ("reused_tokens", self.reused_tokens.into()),
            ("last_used_at", self.last_used_at.as_str().into()),
        ])
    }
}
