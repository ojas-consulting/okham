//! `rollback.snapshot.v1`: the record of a snapshot (ST-RLB.1).

use crate::driver::Backend;
use crate::{members, number, truth};
use okham_core::ids::{PlanId, SnapshotId, StepId, TaskId};
use okham_core::ipc::{json_object, Json};
use std::path::{Component, Path, PathBuf};

/// The schema of a record.
pub const SNAPSHOT: &str = "rollback.snapshot.v1";

const FIELDS: [&str; 20] = [
    "schema",
    "snapshot_id",
    "parent_id",
    "backend",
    "degraded",
    "task_id",
    "plan_id",
    "step_id",
    "kind",
    "scopes",
    "backend_ref",
    "nix_generation",
    "dpkg_digest_sha256",
    "check_outcome",
    "pinned",
    "exclusive_bytes",
    "shared_bytes",
    "created_at",
    "expires_at",
    "label",
];

/// Why a snapshot was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Before a step.
    PreStep,
    /// After a step.
    PostStep,
    /// Somebody asked for it.
    Manual,
    /// Before a clone became the system.
    PrePromote,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 4] = [
        Kind::PreStep,
        Kind::PostStep,
        Kind::Manual,
        Kind::PrePromote,
    ];

    /// The name in the record.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::PreStep => "pre_step",
            Kind::PostStep => "post_step",
            Kind::Manual => "manual",
            Kind::PrePromote => "pre_promote",
        }
    }
}

/// What became of the step that a snapshot was made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOutcome {
    /// Nobody knows yet.
    Pending,
    /// It did what it should.
    Passed,
    /// It did not.
    Failed,
    /// Its clone was thrown away.
    Discarded,
    /// Its clone became the system.
    Promoted,
}

impl CheckOutcome {
    /// Every outcome.
    pub const ALL: [CheckOutcome; 5] = [
        CheckOutcome::Pending,
        CheckOutcome::Passed,
        CheckOutcome::Failed,
        CheckOutcome::Discarded,
        CheckOutcome::Promoted,
    ];

    /// The name in the record.
    pub const fn name(self) -> &'static str {
        match self {
            CheckOutcome::Pending => "pending",
            CheckOutcome::Passed => "passed",
            CheckOutcome::Failed => "failed",
            CheckOutcome::Discarded => "discarded",
            CheckOutcome::Promoted => "promoted",
        }
    }
}

/// One snapshot. What is not known or does not apply is `None`, and `null` in the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Its name.
    pub snapshot_id: SnapshotId,
    /// The one before it in the same plan.
    pub parent_id: Option<SnapshotId>,
    /// Which driver made it.
    pub backend: Backend,
    /// Whether nothing can be undone with it.
    pub degraded: bool,
    /// Whose it is.
    pub task_id: Option<TaskId>,
    /// The plan that it was made for.
    pub plan_id: Option<PlanId>,
    /// The step that it was made for.
    pub step_id: Option<StepId>,
    /// Why it was made.
    pub kind: Kind,
    /// The directories that can be undone with it.
    pub scopes: Vec<PathBuf>,
    /// What the driver calls it.
    pub backend_ref: String,
    /// The Nix generation of that time.
    pub nix_generation: Option<u64>,
    /// A sum over the packages that were installed.
    pub dpkg_digest_sha256: Option<String>,
    /// What became of the step.
    pub check_outcome: CheckOutcome,
    /// Whether it stays until somebody unpins it.
    pub pinned: bool,
    /// What removing it would free.
    pub exclusive_bytes: Option<u64>,
    /// What it shares with others.
    pub shared_bytes: Option<u64>,
    /// RFC 3339 UTC.
    pub created_at: String,
    /// The same. `None` if it does not expire.
    pub expires_at: Option<String>,
    /// What somebody called it.
    pub label: Option<String>,
}

impl Snapshot {
    /// Read a record. Every field has to be there, except for `label`.
    ///
    /// # Errors
    ///
    /// Names the field that is wrong.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        members(json, &FIELDS)?;
        // `None` for null. A field that is missing is a mistake.
        let optional = |key: &str| match json.get(key) {
            Some(Json::Null) => Ok(None),
            Some(Json::String(text)) => Ok(Some(text.as_str())),
            _ => Err(format!("{key}: is neither text nor null")),
        };
        let text = |key: &str| optional(key)?.ok_or_else(|| format!("{key}: is null"));
        let count = |key: &str| match json.get(key) {
            Some(Json::Null) => Ok(None),
            _ => number(json, key).map(Some),
        };
        if text("schema")? != SNAPSHOT {
            return Err(format!("schema: is not {SNAPSHOT}"));
        }
        let unknown = |key: &str| format!("{key}: is unknown");
        let backend = Backend::from_name(text("backend")?).ok_or_else(|| unknown("backend"))?;
        let degraded = truth(json, "degraded")?;
        if backend.is_degraded() && !degraded {
            return Err(format!("degraded: is always true for {}", backend.name()));
        }
        let kind = text("kind")?;
        let kind = Kind::ALL.into_iter().find(|known| known.name() == kind);
        let outcome = text("check_outcome")?;
        let mut outcomes = CheckOutcome::ALL.into_iter();
        let outcome = outcomes.find(|known| known.name() == outcome);
        Ok(Self {
            snapshot_id: id(text("snapshot_id")?, "snapshot_id", SnapshotId::parse)?,
            parent_id: (optional("parent_id")?)
                .map(|parent| id(parent, "parent_id", SnapshotId::parse))
                .transpose()?,
            backend,
            degraded,
            task_id: (optional("task_id")?)
                .map(|task| id(task, "task_id", TaskId::parse))
                .transpose()?,
            plan_id: (optional("plan_id")?)
                .map(|plan| id(plan, "plan_id", PlanId::parse))
                .transpose()?,
            step_id: (optional("step_id")?)
                .map(|step| id(step, "step_id", StepId::parse))
                .transpose()?,
            kind: kind.ok_or_else(|| unknown("kind"))?,
            scopes: scopes(json)?,
            backend_ref: text("backend_ref")?.to_string(),
            nix_generation: count("nix_generation")?,
            dpkg_digest_sha256: optional("dpkg_digest_sha256")?.map(str::to_string),
            check_outcome: outcome.ok_or_else(|| unknown("check_outcome"))?,
            pinned: truth(json, "pinned")?,
            exclusive_bytes: count("exclusive_bytes")?,
            shared_bytes: count("shared_bytes")?,
            created_at: text("created_at")?.to_string(),
            expires_at: optional("expires_at")?.map(str::to_string),
            label: match json.get("label") {
                None => None,
                Some(_) => optional("label")?.map(str::to_string),
            },
        })
    }

    /// The record, with its fields in the order of the design.
    pub fn to_json(&self) -> Json {
        let scopes = self.scopes.iter();
        let scopes = scopes.map(|scope| scope.to_string_lossy().as_ref().into());
        let mut record = json_object([
            ("schema", SNAPSHOT.into()),
            ("snapshot_id", self.snapshot_id.as_str().into()),
            (
                "parent_id",
                self.parent_id.as_ref().map(SnapshotId::as_str).into(),
            ),
            ("backend", self.backend.name().into()),
            ("degraded", self.degraded.into()),
            ("task_id", self.task_id.as_ref().map(TaskId::as_str).into()),
            ("plan_id", self.plan_id.as_ref().map(PlanId::as_str).into()),
            ("step_id", self.step_id.as_ref().map(StepId::as_str).into()),
            ("kind", self.kind.name().into()),
            ("scopes", Json::Array(scopes.collect())),
            ("backend_ref", self.backend_ref.as_str().into()),
            ("nix_generation", self.nix_generation.into()),
            (
                "dpkg_digest_sha256",
                self.dpkg_digest_sha256.as_deref().into(),
            ),
            ("check_outcome", self.check_outcome.name().into()),
            ("pinned", self.pinned.into()),
            ("exclusive_bytes", self.exclusive_bytes.into()),
            ("shared_bytes", self.shared_bytes.into()),
            ("created_at", self.created_at.as_str().into()),
            ("expires_at", self.expires_at.as_deref().into()),
        ]);
        if let (Json::Object(fields), Some(label)) = (&mut record, &self.label) {
            fields.push(("label".to_string(), label.as_str().into()));
        }
        record
    }
}

fn id<T, E: std::fmt::Display>(
    text: &str,
    key: &str,
    parse: impl Fn(&str) -> Result<T, E>,
) -> Result<T, String> {
    parse(text).map_err(|error| format!("{key}: {error}"))
}

fn scopes(json: &Json) -> Result<Vec<PathBuf>, String> {
    let Some(Json::Array(list)) = json.get("scopes") else {
        return Err("scopes: is not a list".to_string());
    };
    let scope = |scope: &Json| {
        let path = scope.as_str().map(Path::new);
        let mut parts = path.map(Path::components).into_iter().flatten();
        let plain = parts.next() == Some(Component::RootDir)
            && parts.all(|part| matches!(part, Component::Normal(_)));
        let path = path.filter(|_| plain).map(Path::to_path_buf);
        path.ok_or_else(|| "scopes: has something that is no path from /".to_string())
    };
    list.iter().map(scope).collect()
}
