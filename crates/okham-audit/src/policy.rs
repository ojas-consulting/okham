//! `audit.policy.v1`: what is taken out, how long it is kept, and what happens when the log
//! cannot be written (ST-AUD.1).

use crate::fields::{line, number, Fields};
use crate::pattern::Pattern;
use okham_core::ipc::{json_object, parse_json, Json};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The tag of a policy.
pub const SCHEMA: &str = "audit.policy.v1";

/// A pattern to look for in texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What the record says when it was found.
    pub id: String,
    /// The pattern.
    pub pattern: String,
}

/// What the audit log does.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    /// Everything with one of these labels is taken out.
    pub redact_taint_labels: Vec<String>,
    /// Fields that are taken out, such as `*.password`.
    pub key_paths: Vec<String>,
    /// Texts that are taken out.
    pub regex_rules: Vec<Rule>,
    /// From how many bits for each character a long word counts as a secret.
    pub entropy_threshold_bits: f64,
    /// How many days records are kept.
    pub human_log_ttl_d: u64,
    /// How many days an original would be kept. There are none (ADR-90).
    pub raw_vault_ttl_d: u64,
    /// How large a file gets before the next one is started.
    pub segment_max_mb: u64,
    /// After how many days there is a new key.
    pub key_rotation_d: u64,
    /// How often the head of the chain is written down somewhere else.
    pub anchor_interval_s: u64,
}

/// What has a form of its own. `Hider` of `okham-core` knows more, by the names next to it.
const PATTERNS: [(&str, &str); 4] = [
    // Up to its end, or all that is left of a text that was cut.
    (
        "pem_key",
        "-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----([^-]|-[^-])*(-----END [A-Z ]*PRIVATE KEY( BLOCK)?-----)?",
    ),
    (
        "jwt",
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(\.[A-Za-z0-9_-]*)?",
    ),
    // As in `/etc/shadow`.
    (
        "crypt_hash",
        r"\$(1|2[abxy]?|5|6|7|y|gy|sm3|apr1|argon2(id|i|d))\$[^ :'\n]{8,}",
    ),
    (
        "cloud_key",
        r"\b(A(KIA|SIA|ROA|IDA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|(sk|rk)[-_][A-Za-z0-9_-]{16,})",
    ),
];

impl Default for Policy {
    fn default() -> Self {
        let texts = |texts: &[&str]| texts.iter().map(ToString::to_string).collect();
        Self {
            redact_taint_labels: texts(&["secret", "pii"]),
            key_paths: texts(&[
                "*.password",
                "*.token",
                "*.secret",
                "*.api_key",
                "headers.authorization",
            ]),
            regex_rules: PATTERNS
                .map(|(id, pattern)| Rule {
                    id: id.to_string(),
                    pattern: pattern.to_string(),
                })
                .to_vec(),
            entropy_threshold_bits: 4.5,
            human_log_ttl_d: 365,
            raw_vault_ttl_d: 30,
            segment_max_mb: 128,
            key_rotation_d: 30,
            anchor_interval_s: 3600,
        }
    }
}

/// What happens when an event cannot be written. The safe way is the only one.
const BACKPRESSURE: [(&str, &str); 2] = [
    ("mutation_and_security", "fail_closed"),
    ("read_telemetry", "drop_with_gap_marker"),
];

/// Where the policy of a machine is. Without the file, [`Policy::default`] holds.
pub const FILE: &str = "/etc/okham/audit/redaction.json";

impl Policy {
    /// Read the policy of a machine. If there is no file, the default holds.
    ///
    /// # Errors
    ///
    /// Fails if the file is wrong, or if others than its owner can change it.
    pub fn load(path: &Path) -> Result<Self, String> {
        let wrong = |what: &dyn std::fmt::Display| format!("{}: {what}", path.display());
        let text = match std::fs::read_to_string(path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            text => text.map_err(|error| wrong(&error))?,
        };
        let mode = std::fs::metadata(path)
            .map_err(|error| wrong(&error))?
            .mode();
        if mode & 0o022 != 0 {
            return Err(wrong(&"others can change it; use `chmod go-w`"));
        }
        let json = parse_json(&text).map_err(|error| wrong(&error))?;
        Self::from_json(&json).map_err(|error| wrong(&error))
    }

    /// Read a policy. Every field has to be there.
    ///
    /// # Errors
    ///
    /// Names the field that is wrong, missing, unknown or there twice.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let all = Fields::of("", json, &["schema", "redaction", "retention"])?;
        if all.get("schema").as_str() != Some(SCHEMA) {
            return Err(all.wrong("schema", &format!("has to be {SCHEMA}")));
        }
        let redaction = all.object(
            "redaction",
            &[
                "redact_taint_labels",
                "key_paths",
                "regex_rules",
                "entropy_threshold_bits",
                "encrypt_raw_vault",
            ],
        )?;
        if redaction.get("encrypt_raw_vault") != &Json::Bool(false) {
            let what = "has to be false: originals are not kept";
            return Err(redaction.wrong("encrypt_raw_vault", what));
        }
        let retention = all.object(
            "retention",
            &[
                "human_log_ttl_d",
                "raw_vault_ttl_d",
                "segment_max_mb",
                "key_rotation_d",
                "anchor_interval_s",
                "backpressure_mode",
            ],
        )?;
        let modes = BACKPRESSURE.map(|(class, _)| class);
        let mode = retention.object("backpressure_mode", &modes)?;
        for (class, only) in BACKPRESSURE {
            if mode.get(class).as_str() != Some(only) {
                return Err(mode.wrong(class, &format!("has to be {only}")));
            }
        }
        let text = |at: &str, json| line(json).map_err(|what| format!("{at} {what}"));
        let least_one = |key| retention.read(key, from_one);
        Ok(Self {
            redact_taint_labels: redaction.list("redact_taint_labels", text)?,
            key_paths: redaction.list("key_paths", text)?,
            regex_rules: redaction.list("regex_rules", |at, json| {
                let rule = Fields::of(at, json, &["id", "pattern"])?;
                let pattern = rule.read("pattern", line)?;
                let parsed =
                    Pattern::parse(&pattern).map_err(|what| rule.wrong("pattern", &what))?;
                if parsed.find("").is_some() {
                    return Err(rule.wrong("pattern", "fits everywhere"));
                }
                Ok(Rule {
                    id: rule.read("id", line)?,
                    pattern,
                })
            })?,
            entropy_threshold_bits: redaction.read("entropy_threshold_bits", bits)?,
            human_log_ttl_d: least_one("human_log_ttl_d")?,
            raw_vault_ttl_d: least_one("raw_vault_ttl_d")?,
            segment_max_mb: least_one("segment_max_mb")?,
            key_rotation_d: least_one("key_rotation_d")?,
            anchor_interval_s: least_one("anchor_interval_s")?,
        })
    }

    /// The policy as `audit.policy.v1`.
    pub fn to_json(&self) -> Json {
        let texts = |texts: &[String]| {
            let texts = texts.iter().map(|text| text.as_str().into());
            Json::Array(texts.collect())
        };
        let rules = self.regex_rules.iter().map(|rule| {
            json_object([
                ("id", rule.id.as_str().into()),
                ("pattern", rule.pattern.as_str().into()),
            ])
        });
        let number = |number: u64| Json::Integer(number.into());
        json_object([
            ("schema", SCHEMA.into()),
            (
                "redaction",
                json_object([
                    ("redact_taint_labels", texts(&self.redact_taint_labels)),
                    ("key_paths", texts(&self.key_paths)),
                    ("regex_rules", Json::Array(rules.collect())),
                    (
                        "entropy_threshold_bits",
                        Json::Number(self.entropy_threshold_bits),
                    ),
                    ("encrypt_raw_vault", false.into()),
                ]),
            ),
            (
                "retention",
                json_object([
                    ("human_log_ttl_d", number(self.human_log_ttl_d)),
                    ("raw_vault_ttl_d", number(self.raw_vault_ttl_d)),
                    ("segment_max_mb", number(self.segment_max_mb)),
                    ("key_rotation_d", number(self.key_rotation_d)),
                    ("anchor_interval_s", number(self.anchor_interval_s)),
                    (
                        "backpressure_mode",
                        json_object(BACKPRESSURE.map(|(class, mode)| (class, mode.into()))),
                    ),
                ]),
            ),
        ])
    }
}

fn from_one(json: &Json) -> Result<u64, &'static str> {
    match number(json) {
        Ok(number @ 1..=1_000_000) => Ok(number),
        _ => Err("has to be a whole number from 1 to 1000000"),
    }
}

/// A word of 64 different characters has 6 bits for each. Below 3, ordinary words count.
fn bits(json: &Json) -> Result<f64, &'static str> {
    let bits = match json {
        Json::Number(bits) => *bits,
        Json::Integer(bits) => *bits as f64,
        _ => return Err("has to be a number"),
    };
    if (3.0..=8.0).contains(&bits) {
        Ok(bits)
    } else {
        Err("has to be from 3 to 8")
    }
}
