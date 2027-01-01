//! Takes passwords out of what is kept of a plan and of what is said about it.
//!
//! The rules are those of the events and of the audit log ([`redact`]), so they have the same
//! limit: a password that looks like any other word cannot be told apart.
//!
//! The commands of a plan have to be stored as they are as long as the plan can still run: a
//! person may confirm it tomorrow, and after a restart its checks are made again. The store
//! hides them when the plan ends. What a command printed is never stored with a password.

use crate::store::PlanRow;
use okham_core::ipc::Json;
use okham_core::redact::{self, Hider, HIDDEN};

/// Fields that only have names in them. A name that was changed would lead nowhere.
fn is_name(key: &str) -> bool {
    key.ends_with("_id") || ["depends_on", "cwd", "handle", "code", "state"].contains(&key)
}

/// `json` with no password in any of its texts.
pub fn json(json: &Json) -> Json {
    match json {
        Json::String(text) => redact::text(text).into(),
        Json::Array(all) => Json::Array(all.iter().map(self::json).collect()),
        Json::Object(fields) => {
            let field = |(key, value): &(String, Json)| {
                let value = match value {
                    value if is_name(key) => value.clone(),
                    Json::Array(words) if key == "argv" => arguments(words),
                    value => self::json(value),
                };
                (key.clone(), value)
            };
            Json::Object(fields.iter().map(field).collect())
        }
        other => other.clone(),
    }
}

/// The word after `--password` is one, so these belong together.
pub fn arguments(words: &[Json]) -> Json {
    let mut hide = |_: &str| HIDDEN.to_string();
    let mut hider = Hider::new(&mut hide);
    let word = |word: &Json| match word {
        Json::String(word) => hider.arg(word).into(),
        other => other.clone(),
    };
    Json::Array(words.iter().map(word).collect())
}

/// A plan as it may be shown, also while it runs.
pub fn row(row: &PlanRow) -> PlanRow {
    PlanRow {
        plan: json(&row.plan),
        ..row.clone()
    }
}
