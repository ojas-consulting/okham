//! Reads a taint that another program wrote (ST-DAT.7).

use okham_core::ipc::{parse_json, Json};
use okham_core::taint::{Taint, TaintLabel, TaintLevel};

/// A whole `caps.taint.v1`, or the short form of a record: `{"level":"external"}`.
///
/// `level` can be a number or a name. If the parts disagree, the worst counts. `None` if
/// there is no level or something is unknown: nobody may take that for trusted.
pub fn parse_taint(text: &str) -> Option<Taint> {
    let json = parse_json(text).ok()?;
    let list = |key: &str| match json.get(key) {
        None => Some(Vec::new()),
        Some(Json::Array(items)) => items.iter().map(Json::as_str).collect(),
        Some(_) => None,
    };
    let mut levels = Vec::new();
    for value in [json.get("level"), json.get("taint")].into_iter().flatten() {
        levels.push(match value {
            Json::String(name) => TaintLevel::from_name(name)?,
            value => {
                let number = value.as_i64()?;
                let mut known = TaintLevel::ALL.into_iter();
                known.find(|level| i64::from(level.as_u8()) == number)?
            }
        });
    }
    if levels.is_empty() {
        return None;
    }
    for name in list("levels")? {
        levels.push(TaintLevel::from_name(name)?);
    }
    let mut taint = Taint::trusted_system();
    for level in levels {
        taint = taint.with_level(level);
    }
    for name in list("labels")? {
        taint = taint.with_label(TaintLabel::from_name(name)?);
    }
    let part = |key: &str| json.get(key).and_then(Json::as_str);
    if let Some(source) = part("source") {
        taint = taint.with_source(source);
    }
    if let Some(url) = part("url") {
        taint = taint.with_url(url);
    }
    if let Some(verdict) = part("verdict") {
        taint = taint.with_verdict(verdict);
    }
    if let Some(id) = json.get("origin_id") {
        taint = taint.with_origin_id(id.as_str()?);
    }
    Some(taint)
}
