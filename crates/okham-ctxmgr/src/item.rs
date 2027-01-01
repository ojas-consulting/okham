//! `ctxmgr.item.v1`: something that is remembered, on one of four levels (ST-CTX.1).

use crate::read::Fields;
use okham_core::ids::{MemoryId, SnapshotId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_core::taint::{Taint, TaintLabel, TaintLevel};
use okham_databus::error::{Category, ErrorEnvelope};

/// The schema of a record.
pub const ITEM: &str = "ctxmgr.item.v1";
/// How a reference to a stored result starts.
pub const HANDLE: &str = "objstore://q/";

const FIELDS: [&str; 16] = [
    "schema",
    "mem_id",
    "tier",
    "kind",
    "task_id",
    "content",
    "summary",
    "token_count",
    "source_refs",
    "snapshot_epoch",
    "taint",
    "freshness",
    "stale_why",
    "superseded_by",
    "created_at",
    "valid_until",
];

/// What a reference can lead to.
const REFS: [&str; 10] = [
    "file:/", "package:", "unit:", HANDLE, "plan:", "step:", "snap-", "mem-", "https://", "http://",
];

/// Where something is kept. Each level has more room than the one before and costs more to
/// get at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// In what the model reads for one step.
    Window,
    /// A short note.
    Notes,
    /// Only what a search needs.
    Index,
    /// The original, in `objstore`.
    Raw,
}

impl Tier {
    /// Every level, the closest to the model first.
    pub const ALL: [Tier; 4] = [Tier::Window, Tier::Notes, Tier::Index, Tier::Raw];

    /// The name in the record.
    pub const fn name(self) -> &'static str {
        match self {
            Tier::Window => "window",
            Tier::Notes => "notes",
            Tier::Index => "index",
            Tier::Raw => "raw",
        }
    }

    /// The level with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tier| tier.name() == name)
    }
}

/// What a note is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Something that is so.
    Fact,
    /// Something that was chosen.
    Decision,
    /// Something that must hold.
    Constraint,
    /// Something that went wrong once, or right.
    Lesson,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 4] = [Kind::Fact, Kind::Decision, Kind::Constraint, Kind::Lesson];

    /// The name in the record.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Fact => "fact",
            Kind::Decision => "decision",
            Kind::Constraint => "constraint",
            Kind::Lesson => "lesson",
        }
    }

    /// The kind with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

/// Something that is remembered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Its name.
    pub mem_id: MemoryId,
    /// Where it is kept.
    pub tier: Tier,
    /// What it is.
    pub kind: Kind,
    /// Whose it is. `None`: of the host.
    pub task_id: Option<TaskId>,
    /// The text.
    pub content: String,
    /// The same in fewer words.
    pub summary: Option<String>,
    /// How much room `content` takes.
    pub token_count: u64,
    /// What it is about and what says so: `file:/etc/hosts`, `package:nginx`, a handle.
    pub source_refs: Vec<String>,
    /// The state of the system that it is about.
    pub snapshot_epoch: Option<SnapshotId>,
    /// How far it can be trusted, and where that is from.
    pub taint: Taint,
    /// Whether it still holds, as far as anybody knows.
    pub fresh: bool,
    /// Why it does not hold any more.
    pub stale_why: Option<String>,
    /// The item that says it better now.
    pub superseded_by: Option<MemoryId>,
    /// RFC 3339 UTC.
    pub created_at: String,
    /// The same. From then on it does not hold.
    pub valid_until: Option<String>,
}

/// Whether this can be in `source_refs`.
pub fn is_reference(text: &str) -> bool {
    let known = |start: &&str| {
        text.strip_prefix(*start)
            .is_some_and(|rest| !rest.is_empty())
    };
    (text == "file:/" || REFS.iter().any(known)) && !text.contains(['\n', '\0'])
}

/// The short form that memory uses: `{"level", "origin_id"?, "labels"?}`.
pub fn taint_json(taint: &Taint) -> Json {
    let mut fields = vec![("level".to_string(), taint.level().name().into())];
    if let Some(source) = taint.source() {
        fields.push(("origin_id".to_string(), source.into()));
    }
    let labels = taint.labels().names();
    if !labels.is_empty() {
        let labels = labels.into_iter().map(Json::from).collect();
        fields.push(("labels".to_string(), Json::Array(labels)));
    }
    Json::Object(fields)
}

/// Read what [`taint_json`] gives.
///
/// # Errors
///
/// Anything that is not known is refused, because it could ask for more care than this knows.
pub fn read_taint(json: &Json) -> Result<Taint, String> {
    let fields = Fields::of(json, &["level", "origin_id", "labels"])?;
    let level = fields.one_of("level", &TaintLevel::ALL, TaintLevel::name)?;
    let mut taint = Taint::from_level(level);
    if json.get("origin_id").is_some() {
        taint = taint.with_source(fields.text("origin_id")?);
    }
    match json.get("labels") {
        None => {}
        Some(Json::Array(labels)) => {
            for label in labels {
                let label = label.as_str().and_then(TaintLabel::from_name);
                taint = taint.with_label(label.ok_or("labels: has an unknown one")?);
            }
        }
        Some(_) => return Err("labels: is not a list".to_string()),
    }
    Ok(taint)
}

fn not_possible(from: Tier, to: Tier, why: &str) -> ErrorEnvelope {
    let message = format!("Nothing goes from {} to {}: {why}.", from.name(), to.name());
    let hint = "The way up is raw, notes or index, window. From everywhere it can go back down.";
    ErrorEnvelope::new("CTX_TIER_INVALID", Category::Validation, &message, hint).exit(2)
}

impl Item {
    /// The same on another level. Where it is from, what state it is about and how far it can
    /// be trusted stay as they are.
    ///
    /// # Errors
    ///
    /// Raw text does not go into the window without somebody choosing what of it, and what
    /// goes down to the originals needs a handle of one.
    pub fn moved_to(mut self, tier: Tier) -> Result<Self, ErrorEnvelope> {
        let refused = |why| Err(not_possible(self.tier, tier, why));
        if self.tier == tier {
            return refused("it is there");
        }
        if (self.tier, tier) == (Tier::Raw, Tier::Window) {
            return refused("a note has to say first what matters in it");
        }
        if tier == Tier::Raw && !self.has_original() {
            return refused("source_refs has no objstore:// handle with the original");
        }
        self.tier = tier;
        Ok(self)
    }

    fn has_original(&self) -> bool {
        self.source_refs
            .iter()
            .any(|source| source.starts_with(HANDLE))
    }

    /// Read a record. Every field has to be there.
    ///
    /// # Errors
    ///
    /// Names the field that is wrong.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let fields = Fields::of(json, &FIELDS)?;
        fields.schema(ITEM)?;
        let Some(Json::Array(sources)) = fields.get("source_refs") else {
            return Err("source_refs: is not a list".to_string());
        };
        let source = |source: &Json| {
            let source = source.as_str().filter(|source| is_reference(source));
            let wrong = || format!("source_refs: has something else than {}", REFS.join("…, "));
            source.map(str::to_string).ok_or_else(wrong)
        };
        let taint = fields.get("taint").unwrap_or(&Json::Null);
        Ok(Self {
            mem_id: fields.id("mem_id", MemoryId::parse)?,
            tier: fields.one_of("tier", &Tier::ALL, Tier::name)?,
            kind: fields.one_of("kind", &Kind::ALL, Kind::name)?,
            task_id: fields.optional_id("task_id", TaskId::parse)?,
            content: fields.text("content")?.to_string(),
            summary: fields.optional("summary")?.map(str::to_string),
            token_count: fields.number("token_count")?,
            source_refs: sources.iter().map(source).collect::<Result<_, _>>()?,
            snapshot_epoch: fields.optional_id("snapshot_epoch", SnapshotId::parse)?,
            taint: read_taint(taint).map_err(|error| format!("taint: {error}"))?,
            fresh: fields.one_of("freshness", &[true, false], freshness)?,
            stale_why: match fields.get("stale_why") {
                None => None,
                Some(_) => fields.optional("stale_why")?.map(str::to_string),
            },
            superseded_by: fields.optional_id("superseded_by", MemoryId::parse)?,
            created_at: fields.time("created_at")?.ok_or("created_at: is null")?,
            valid_until: fields.time("valid_until")?,
        })
    }

    /// The record, with its fields in the order of the design.
    pub fn to_json(&self) -> Json {
        let sources = self.source_refs.iter().map(|source| source.as_str().into());
        let mut json = json_object([
            ("schema", ITEM.into()),
            ("mem_id", self.mem_id.as_str().into()),
            ("tier", self.tier.name().into()),
            ("kind", self.kind.name().into()),
            ("task_id", self.task_id.as_ref().map(TaskId::as_str).into()),
            ("content", self.content.as_str().into()),
            ("summary", self.summary.as_deref().into()),
            ("token_count", self.token_count.into()),
            ("source_refs", Json::Array(sources.collect())),
            (
                "snapshot_epoch",
                self.snapshot_epoch.as_ref().map(SnapshotId::as_str).into(),
            ),
            ("taint", taint_json(&self.taint)),
            ("freshness", freshness(self.fresh).into()),
            (
                "superseded_by",
                self.superseded_by.as_ref().map(MemoryId::as_str).into(),
            ),
            ("created_at", self.created_at.as_str().into()),
            ("valid_until", self.valid_until.as_deref().into()),
        ]);
        if let (Json::Object(fields), Some(why)) = (&mut json, &self.stale_why) {
            fields.insert(12, ("stale_why".to_string(), why.as_str().into()));
        }
        json
    }
}

fn freshness(fresh: bool) -> &'static str {
    if fresh {
        "fresh"
    } else {
        "stale"
    }
}
