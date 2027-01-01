//! Takes secrets out of an event, before it is rendered, signed or stored (ST-AUD.2).
//!
//! 1. What is in an object with a label such as `secret`: all of it.
//! 2. Fields with the name of a secret: their value.
//! 3. Texts: what has the form of a secret, what comes after a name such as `--password`, and
//!    long words that look like chance.
//!
//! Each of them becomes `[REDACTED:<rule>]`, and the record gets the hash of a salt and what
//! was there. Only who has both can tell whether it was a certain text. Stage 1 finds
//! everything. The others know what secrets usually look like, and are no promise.

use crate::canonical::{canonical, hex};
use crate::event::Event;
use crate::humanize::escape;
use crate::pattern::Pattern;
use crate::policy::Policy;
use crate::record::Redaction;
use okham_core::ids::{EventId, GrantId, PlanId, SnapshotId, StepId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_core::redact::{is_secret_name, Hider, HIDDEN};
use okham_core::seams::AuditEvent;
use okham_core::taint::TaintLevel;
use sha2::{Digest, Sha256};
use std::ops::Range;

/// How what stands for a secret begins. The rule and a `]` follow.
const START: &str = "[REDACTED:";

/// Shorter words are never looked at for chance.
const LONG: usize = 20;

/// Where the labels of an object are.
const LABELS: [&str; 4] = ["labels", "taint_labels", "taint", "taint_max"];

/// An event without its secrets.
#[derive(Debug, Clone, PartialEq)]
pub struct Redacted {
    pub(crate) event: Event,
    pub(crate) found: Vec<Redaction>,
}

impl Redacted {
    /// What the audit log says about itself. There are no secrets in that.
    pub(crate) fn own(event_type: &str, detail: Json) -> Self {
        let now = AuditEvent::on_host(event_type, detail);
        Self {
            event: Event {
                event_id: now.event_id,
                ts: now.ts.to_rfc3339(),
                mono_ns: now.ts.mono_ns(),
                event_type: now.event_type,
                task_id: None,
                plan_id: None,
                step_id: None,
                trace_id: None,
                detail: now.detail,
            },
            found: Vec::new(),
        }
    }
}

/// Takes secrets out of events.
pub struct Redactor {
    labels: Vec<String>,
    /// The path in small letters, its last part first, and the rule.
    paths: Vec<(Vec<String>, String)>,
    patterns: Vec<(String, Pattern)>,
    bits: f64,
    salt: Vec<u8>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redactor").finish_non_exhaustive()
    }
}

impl Redactor {
    /// Do what `policy` says. Who knows the `salt` can try whether a secret was a certain text.
    ///
    /// # Errors
    ///
    /// Fails for a pattern that is none.
    pub fn new(policy: &Policy, salt: &[u8]) -> Result<Self, String> {
        let path = |path: &String| {
            let parts = path.to_ascii_lowercase();
            let parts = parts.split('.').rev().map(str::to_string).collect();
            (parts, format!("key:{path}"))
        };
        let pattern = |rule: &crate::policy::Rule| {
            Ok::<_, String>((rule.id.clone(), Pattern::parse(&rule.pattern)?))
        };
        let patterns = policy.regex_rules.iter().map(pattern);
        Ok(Self {
            labels: policy.redact_taint_labels.clone(),
            paths: policy.key_paths.iter().map(path).collect(),
            patterns: patterns.collect::<Result<_, _>>()?,
            bits: policy.entropy_threshold_bits,
            salt: salt.to_vec(),
        })
    }

    /// The hash of the salt and `secret`.
    pub fn commitment(&self, secret: &str) -> String {
        let hash = Sha256::new().chain_update(&self.salt).chain_update(secret);
        hex(&hash.finalize())
    }

    /// `json` without its secrets, and what was taken out. `at` is where `json` is.
    pub fn redact(&self, at: &str, json: &Json) -> (Json, Vec<Redaction>) {
        let mut found = Found {
            redactor: self,
            all: Vec::new(),
        };
        let mut path = Vec::new();
        path.extend((!at.is_empty()).then(|| at.to_string()));
        let json = found.value(&mut path, json, None);
        (json, found.all)
    }

    /// The event without its secrets. Only this makes a [`Redacted`], so nothing can be
    /// rendered or stored that did not go through here.
    pub fn event(&self, mut event: Event) -> Redacted {
        let (detail, mut found) = self.redact("detail", &event.detail);
        event.detail = detail;
        if let Some(trace) = &event.trace_id {
            let (trace, more) = self.redact("trace_id", &trace.as_str().into());
            event.trace_id = trace.as_str().map(escape);
            found.extend(more);
        }
        for one in &mut found {
            one.path = escape(&one.path);
        }
        Redacted { event, found }
    }

    /// What would be left of `json`, and what would go.
    pub fn dry_run(&self, json: &Json) -> Json {
        let (redacted, found) = self.redact("", json);
        let found = found.iter().map(Redaction::to_json).collect();
        json_object([
            ("redacted", redacted),
            ("redactions_applied", Json::Array(found)),
        ])
    }

    /// Whether everything in this object goes.
    fn is_labelled(&self, fields: &[(String, Json)]) -> bool {
        let secret = |name: &str| {
            name == TaintLevel::RestrictedSecret.name() || self.labels.iter().any(|l| l == name)
        };
        fields.iter().any(|(key, value)| match value {
            _ if !LABELS.contains(&key.as_str()) => false,
            Json::String(name) => secret(name),
            Json::Array(names) => names.iter().filter_map(Json::as_str).any(secret),
            // `"taint": {"level": …, "labels": […]}`
            Json::Object(taint) => {
                self.is_labelled(taint)
                    || value.get("level").is_some_and(|level| {
                        level.as_i64() == Some(4) || level.as_str().is_some_and(secret)
                    })
            }
            _ => false,
        })
    }

    /// The rule for a field at `path`, whose last part is the name of it.
    fn rule_for(&self, path: &[String]) -> Option<&str> {
        let fits = |rule: &[String]| {
            let mut names = path.iter().rev().filter(|part| !part.starts_with('['));
            rule.iter().all(|wanted| {
                if wanted == "*" {
                    return true;
                }
                let name = names.next().map(|name| name.to_ascii_lowercase());
                name.is_some_and(|name| match wanted.strip_suffix('*') {
                    Some(start) => name.starts_with(start),
                    None => name == *wanted,
                })
            })
        };
        let rule = self.paths.iter().find(|(rule, _)| fits(rule));
        rule.map(|(_, name)| name.as_str())
    }

    /// Where the first `[REDACTED:…]` is that this could have written.
    fn marker_in(&self, text: &str) -> Option<Range<usize>> {
        let is_rule = |name: &str| {
            ["taint_label", "secret_name", "secret_word", "entropy"].contains(&name)
                || self.paths.iter().any(|(_, rule)| rule == name)
                || self.patterns.iter().any(|(rule, _)| rule == name)
        };
        text.match_indices(START).find_map(|(at, _)| {
            let rest = &text[at + START.len()..];
            let end = rest.find(']')?;
            is_rule(&rest[..end]).then(|| at..at + START.len() + end + 1)
        })
    }

    /// Where the first word is that looks like chance.
    fn chance_in(&self, text: &str) -> Option<Range<usize>> {
        let mut end = 0;
        for piece in text.split_inclusive(|character| !in_word(character)) {
            let at = end;
            end += piece.len();
            let word = piece.trim_end_matches(|character| !in_word(character));
            // Secrets in Base64 have few `/`, and places have many.
            let slashes = word.matches('/').count();
            if !word.starts_with('/') && slashes <= word.len() / 16 && self.is_chance(word) {
                return Some(at..at + word.len());
            }
            let mut start = at;
            for part in word.split('/') {
                if self.is_chance(part) {
                    return Some(start..start + part.len());
                }
                start += part.len() + 1;
            }
        }
        None
    }

    /// Whether `word` looks like chance: many different signs, in small and capital letters
    /// and digits. A hash has 16 different signs, so it stays below 4.5 bits.
    fn is_chance(&self, word: &str) -> bool {
        let has = |kind: fn(&u8) -> bool| word.bytes().any(|byte| kind(&byte));
        word.len() >= LONG
            && has(u8::is_ascii_digit)
            && has(u8::is_ascii_lowercase)
            && has(u8::is_ascii_uppercase)
            && entropy(word) >= self.bits
            && !ends_with_an_id(word)
    }
}

/// Bits for each character.
fn entropy(word: &str) -> f64 {
    let mut counts = [0_u32; 256];
    word.bytes().for_each(|byte| counts[usize::from(byte)] += 1);
    let all = word.len() as f64;
    let shares = counts.iter().filter(|count| **count > 0);
    let shares = shares.map(|count| f64::from(*count) / all);
    -shares.map(|share| share * share.log2()).sum::<f64>()
}

/// `live-taint-01MASGKYN2KCHMZJ5HKE0X9414`: the number is chance, and no secret.
fn ends_with_an_id(word: &str) -> bool {
    let (name, id) = word.rsplit_once(['-', '_']).unwrap_or(("", word));
    okham_core::ids::Ulid::parse(id).is_ok() && !name.bytes().any(|byte| byte.is_ascii_digit())
}

/// What says which event it is, and nothing about what is secret in it.
fn is_reference(text: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let is_hash = |hash: &str| hash.len() == 64 && crate::canonical::unhex::<32>(hash).is_some();
    let is_ulid = |text: &str| {
        let id = text.split_once('-').map(|(_, id)| id);
        id.is_some_and(|id| okham_core::ids::Ulid::parse(id).is_ok())
    };
    let text = text.strip_prefix("task:").unwrap_or(text);
    text.strip_prefix("uid:").is_some_and(is_number)
        || text.strip_prefix("sha256:").is_some_and(is_hash)
        || TaintLevel::from_name(text).is_some()
        || (is_ulid(text)
            && (TaskId::parse(text).is_ok()
                || PlanId::parse(text).is_ok()
                || StepId::parse(text).is_ok()
                || GrantId::parse(text).is_ok()
                || SnapshotId::parse(text).is_ok()
                || EventId::parse(text).is_ok()))
}

/// While a text is searched, `OPEN`, a number and `CLOSE` stand for each marker in it.
const OPEN: char = '\u{e000}';
const CLOSE: char = '\u{e001}';

/// Whether `text` is nothing but one such number.
fn is_held(text: &str) -> bool {
    let number = text.strip_prefix(OPEN);
    let number = number.and_then(|text| text.strip_suffix(CLOSE));
    number.is_some_and(|number| number.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Whether the word after `text` in a list is a secret, as after `--password`.
fn names_the_next(text: &str) -> bool {
    let mut hide = |_: &str| "hidden".to_string();
    let mut hider = Hider::new(&mut hide);
    hider.text(text);
    hider.arg("x") == "hidden"
}

/// Can be part of a word that looks like chance.
fn in_word(character: char) -> bool {
    character.is_ascii_alphanumeric() || "+/_-".contains(character)
}

struct Found<'a> {
    redactor: &'a Redactor,
    all: Vec<Redaction>,
}

impl Found<'_> {
    /// Write down that `secret` is gone, and say what stands there now.
    fn hide(&mut self, path: &[String], rule: &str, secret: &str) -> String {
        if secret.is_empty()
            || secret == HIDDEN
            || self.redactor.marker_in(secret) == Some(0..secret.len())
        {
            return secret.to_string();
        }
        let one = Redaction {
            path: join(path),
            rule_id: rule.to_string(),
            commitment_sha256: self.redactor.commitment(secret),
        };
        if !self.all.contains(&one) {
            self.all.push(one);
        }
        format!("[REDACTED:{rule}]")
    }

    /// `all` is the rule because of which every value in here goes.
    fn value(&mut self, path: &mut Vec<String>, json: &Json, all: Option<&str>) -> Json {
        match (json, all) {
            (Json::Null, _) => Json::Null,
            (Json::Object(fields), _) => self.object(path, fields, all),
            (Json::Array(items), Some(_)) => {
                let items = items.iter().enumerate().map(|(index, item)| {
                    path.push(format!("[{index}]"));
                    let item = self.value(path, item, all);
                    path.pop();
                    item
                });
                Json::Array(items.collect())
            }
            (Json::Array(items), None) => self.list(path, items),
            (Json::String(text), Some("taint_label")) if is_reference(text) => json.clone(),
            (Json::String(text), Some(rule)) => self.hide(path, rule, text).into(),
            // A name that sounds like a secret, such as `tokens`, can be a number.
            (_, Some("secret_name")) => json.clone(),
            (_, Some(rule)) => self.hide(path, rule, &canonical(json)).into(),
            (Json::String(text), None) => self.text(path, text).into(),
            (_, None) => json.clone(),
        }
    }

    fn object(
        &mut self,
        path: &mut Vec<String>,
        fields: &[(String, Json)],
        all: Option<&str>,
    ) -> Json {
        let labelled = self.redactor.is_labelled(fields);
        let all = if labelled { Some("taint_label") } else { all };
        let mut done: Vec<(String, Json)> = Vec::new();
        for (key, value) in fields {
            // The name can be a secret itself. It is a text like others then.
            let is_name = |key: &str| key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            let mut name = if labelled && !is_name(key) {
                self.hide(path, "taint_label", key)
            } else {
                self.text(path, key)
            };
            while done.iter().any(|(other, _)| *other == name) {
                name.push('+');
            }
            path.push(name.clone());
            let value = if labelled && LABELS.contains(&key.as_str()) {
                self.labels_only(path, value)
            } else {
                let redactor = self.redactor;
                let by_name = || is_secret_name(key).then_some("secret_name");
                let rule = all.filter(|rule| *rule != "secret_name");
                let rule = rule.or_else(|| redactor.rule_for(path)).or(all);
                self.value(path, value, rule.or_else(by_name))
            };
            path.pop();
            done.push((name, value));
        }
        Json::Object(done)
    }

    /// The labels of an object that is hidden. What is no label goes, too.
    fn labels_only(&mut self, path: &mut Vec<String>, json: &Json) -> Json {
        match json {
            Json::String(name) if self.redactor.labels.contains(name) => json.clone(),
            Json::Integer(0..=4) => json.clone(),
            Json::String(name) if name == "untrusted_text" => json.clone(),
            Json::Array(names) => {
                let names = names.iter().map(|name| self.labels_only(path, name));
                Json::Array(names.collect())
            }
            Json::Object(fields) => {
                let fields = fields.iter().map(|(key, value)| {
                    path.push(key.clone());
                    let value = self.labels_only(path, value);
                    path.pop();
                    (key.clone(), value)
                });
                Json::Object(fields.collect())
            }
            other => self.value(path, other, Some("taint_label")),
        }
    }

    /// A list can be a command, and then a word says what the next one is.
    fn list(&mut self, path: &mut Vec<String>, items: &[Json]) -> Json {
        let mut after_name = false;
        let items = items.iter().enumerate().map(|(index, item)| {
            path.push(format!("[{index}]"));
            let done = match item {
                Json::String(text) if std::mem::take(&mut after_name) => {
                    self.hide(path, "secret_word", text).into()
                }
                Json::String(text) => {
                    after_name = names_the_next(text);
                    self.value(path, item, None)
                }
                item => self.value(path, item, None),
            };
            path.pop();
            done
        });
        Json::Array(items.collect())
    }

    /// `text` without the secrets in it.
    fn text(&mut self, path: &[String], text: &str) -> String {
        let redactor = self.redactor;
        let mut held: Vec<String> = Vec::new();
        let mut hold = |marker: String| {
            held.push(marker);
            format!("{OPEN}{}{CLOSE}", held.len() - 1)
        };
        // What was taken out before stays as it is.
        let text = text.replace([OPEN, CLOSE], "\u{fffd}");
        let mut text = replace(
            &text,
            |text| redactor.marker_in(text),
            |text| hold(text.into()),
        );
        for (rule, pattern) in &redactor.patterns {
            let find = |text: &str| pattern.find(text);
            text = replace(&text, find, |secret| hold(self.hide(path, rule, secret)));
        }
        let mut hide = |secret: &str| match is_held(secret) || secret.is_empty() || secret == HIDDEN
        {
            true => secret.to_string(),
            false => hold(self.hide(path, "secret_word", secret)),
        };
        let text = Hider::new(&mut hide).text(&text);
        let find = |text: &str| redactor.chance_in(text);
        let mut text = replace(&text, find, |secret| {
            hold(self.hide(path, "entropy", secret))
        });
        for (index, marker) in held.iter().enumerate() {
            text = text.replace(&format!("{OPEN}{index}{CLOSE}"), marker);
        }
        text
    }
}

/// `text` with something else for each part that `find` finds.
fn replace(
    text: &str,
    find: impl Fn(&str) -> Option<Range<usize>>,
    mut with: impl FnMut(&str) -> String,
) -> String {
    let (mut done, mut rest) = (String::new(), text);
    while let Some(range) = find(rest) {
        done.push_str(&rest[..range.start]);
        done.push_str(&with(&rest[range.clone()]));
        rest = &rest[range.end..];
    }
    done + rest
}

/// `detail.list[1].x`
fn join(path: &[String]) -> String {
    let mut joined = String::new();
    for part in path {
        if !joined.is_empty() && !part.starts_with('[') {
            joined.push('.');
        }
        joined.push_str(part);
    }
    if joined.is_empty() {
        joined.push('.');
    }
    joined
}
