//! ST-AUD.1 — the records of the audit log, and the one way to write them down.
//!
//! - Schemas match `DESIGN.md` §3.8.3 and validate sample records cleanly.
//! - Canonical serializer yields byte-identical output regardless of map insertion order.
//! - Hash/sign helper excludes `record_hash` and `sig_ed25519` during digest calculation.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use ed25519_dalek::{Signer, SigningKey, Verifier};
use okham_audit::canonical::{canonical, record_hash, signed_bytes};
use okham_audit::policy::Policy;
use okham_audit::record::{Draft, Record};
use okham_core::ipc::{json_object, parse_json, Json};
use okham_databus::registry::Registry;
use std::path::Path;

const RECORD: &str = "audit.record.v1";
const POLICY: &str = "audit.policy.v1";

/// The JSON block of `DESIGN.md` that has `marker`, with ids and hashes that are complete.
fn sample(marker: &str) -> Json {
    let design = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../DESIGN.md");
    let design = std::fs::read_to_string(design).unwrap();
    let mut blocks = design.split("```json\n").skip(1);
    let block = blocks.find(|block| block.split("```").next().unwrap().contains(marker));
    let block = block.unwrap().split("```").next().unwrap();
    let mut block = block.replace("01JD...", "01JD0000000000000000000000");
    for start in ["f4c9", "9a01", "c72e"] {
        let hash = format!("{start}{}", "0".repeat(60));
        block = block.replace(&format!("{start}..."), &hash);
    }
    parse_json(&block.replace("5be0...", &"ab".repeat(64))).unwrap()
}

fn with(json: &Json, key: &str, value: Json) -> Json {
    let Json::Object(mut fields) = json.clone() else {
        panic!("not an object")
    };
    fields.retain(|(name, _)| name != key);
    fields.push((key.to_string(), value));
    Json::Object(fields)
}

fn check(schema: &str, json: &Json) -> Result<(), String> {
    let schemas = Registry::load(None).unwrap();
    let result = schemas.get(schema).unwrap().check(json);
    result.map_err(|error| format!("{error:?}"))
}

fn record() -> Json {
    sample("\"schema\": \"audit.record.v1\"")
}

#[test]
fn the_samples_of_the_design_are_valid_and_come_back_the_same() {
    let json = record();
    assert_eq!(check(RECORD, &json), Ok(()));
    let read = Record::from_json(&json).unwrap();
    assert_eq!((read.seq, read.segment_epoch), (88412, 12));
    assert_eq!(canonical(&read.to_json()), canonical(&json));

    let json = sample("\"schema\": \"audit.policy.v1\"");
    assert_eq!(check(POLICY, &json), Ok(()));
    let policy = Policy::from_json(&json).unwrap();
    assert_eq!(canonical(&policy.to_json()), canonical(&json));
    // What holds without a file is what the design shows.
    assert_eq!(policy, Policy::default());
}

#[test]
fn a_record_is_written_in_one_way_only() {
    let parse = |text: &str| parse_json(text).unwrap();
    let one = parse(r#"{"b": {"y": 1, "x": [ {"q": 1, "p": 2} ]}, "a": "\u00e4\n", "ab": 1.50}"#);
    let two = parse(r#"{"ab":1.5,"a":"ä\u000a","b":{"x":[{"p":2,"q":1}],"y":1}}"#);
    assert_eq!(canonical(&one), canonical(&two));
    let said = r#"{"a":"ä\n","ab":1.5,"b":{"x":[{"p":2,"q":1}],"y":1}}"#;
    assert_eq!(canonical(&one), said);
    // Reading what was written changes nothing, for the whole record too.
    let text = canonical(&record());
    assert_eq!(canonical(&parse(&text)), text);
    assert!(!text.contains('\n'));
    // The order of a list means something.
    assert_ne!(canonical(&parse("[1,2]")), canonical(&parse("[2,1]")));
}

#[test]
fn the_hash_leaves_out_only_itself_and_the_signature() {
    let json = record();
    let hash = record_hash(&json);
    assert_eq!(hash.len(), 64);
    for key in ["record_hash", "sig_ed25519"] {
        assert_eq!(record_hash(&with(&json, key, "x".into())), hash);
    }
    let Json::Object(fields) = &json else {
        panic!("record")
    };
    for (key, _) in fields {
        if key != "record_hash" && key != "sig_ed25519" {
            assert_ne!(record_hash(&with(&json, key, "x".into())), hash, "{key}");
        }
    }
    // A field that nobody knows is not overlooked.
    assert_ne!(record_hash(&with(&json, "more", 1.into())), hash);
}

#[test]
fn a_signature_is_for_a_record_and_nothing_else() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let hash = record_hash(&record());
    let signature = key.sign(&signed_bytes(&hash));
    let public = key.verifying_key();
    assert!(public.verify(&signed_bytes(&hash), &signature).is_ok());
    // Who gets something else signed with this key has no record.
    assert!(public.verify(hash.as_bytes(), &signature).is_err());
    let other = record_hash(&with(&record(), "seq", 1.into()));
    assert!(public.verify(&signed_bytes(&other), &signature).is_err());
}

#[test]
fn a_wrong_record_is_refused_and_the_field_is_named() {
    let good = record();
    for (key, value) in [
        ("schema", "audit.record.v2".into()),
        ("audit_id", "ev-01JD0000000000000000000000".into()),
        ("seq", Json::from(-1)),
        ("segment_epoch", "x".into()),
        ("ts", "yesterday".into()),
        ("task_id", "p-1".into()),
        ("event_type", "".into()),
        ("summary_prose", "two\nlines".into()),
        ("summary_prose", "a \u{1b}[2J terminal".into()),
        ("summary_authoritative", false.into()),
        ("prev_hash", "9a01".into()),
        ("record_hash", "g".repeat(64).into()),
        ("sig_ed25519", "ab".into()),
        ("links", Json::Null),
        ("actor", "root".into()),
        ("redactions_applied", Json::Null),
        ("source", "planbusd\u{202e}".into()),
        ("more", 1.into()),
    ] {
        let wrong = with(&good, key, value.clone());
        let error = Record::from_json(&wrong).unwrap_err();
        assert!(error.contains(key), "{key} {value:?}: {error}");
        // A schema can say what kind of value belongs there, but not how a text looks.
        if value.as_str().is_none() {
            assert!(check(RECORD, &wrong).is_err(), "{key} {value:?}");
        }
    }
    // A program that takes the last of two would read something else than we do.
    let Json::Object(mut fields) = good else {
        panic!("record")
    };
    fields.push(("task_id".into(), Json::Null));
    let error = Record::from_json(&Json::Object(fields)).unwrap_err();
    assert!(error.contains("task_id"), "{error}");
}

#[test]
fn a_line_cannot_control_the_terminal_that_shows_it() {
    // Escape, C1 controls, text that runs backwards, and what ends a line for some programs.
    let bad = "\u{1b}]0;x\u{7}\u{7f}\u{9b}2J\u{202e}\u{2066}\u{200b}\u{2028}\u{feff}\r\n";
    let text = canonical(&json_object([(bad, bad.into())]));
    assert!(
        text.bytes().all(|byte| (b' '..=b'~').contains(&byte)),
        "{text}"
    );
    assert_eq!(
        parse_json(&text).unwrap().get(bad).unwrap().as_str(),
        Some(bad)
    );
}

#[test]
fn a_record_is_made_from_a_draft_its_place_and_a_key() {
    let read = Record::from_json(&record()).unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let draft: Draft = read.draft.clone();
    let sign = |bytes: &[u8]| Ok(key.sign(bytes).to_bytes());
    let made = Record::sealed(draft, 5, 2, &"0".repeat(64), "audit-key-1", &sign).unwrap();
    let json = made.to_json();
    assert_eq!(check(RECORD, &json), Ok(()));
    assert_eq!(made.record_hash, record_hash(&json));
    assert_eq!((made.seq, made.segment_epoch), (5, 2));
    assert!(made.is_signed_by(&key.verifying_key()));
    let other = SigningKey::from_bytes(&[8; 32]).verifying_key();
    assert!(!made.is_signed_by(&other));
}

#[test]
fn a_wrong_policy_is_refused_and_the_field_is_named() {
    let good = sample("\"schema\": \"audit.policy.v1\"");
    let part = |name: &str, key: &str, value: Json| {
        let inner = with(good.get(name).unwrap(), key, value);
        with(&good, name, inner)
    };
    for (wrong, about) in [
        (with(&good, "schema", "x".into()), "schema"),
        (with(&good, "more", 1.into()), "more"),
        (part("redaction", "key_paths", "x".into()), "key_paths"),
        (
            part("redaction", "entropy_threshold_bits", 0.into()),
            "entropy_threshold_bits",
        ),
        (
            part("retention", "segment_max_mb", 0.into()),
            "segment_max_mb",
        ),
        (
            part("retention", "human_log_ttl_d", Json::from(-1)),
            "human_log_ttl_d",
        ),
        (
            part(
                "retention",
                "backpressure_mode",
                json_object(
                    ["mutation_and_security", "read_telemetry"]
                        .map(|class| (class, "drop_with_gap_marker".into())),
                ),
            ),
            "mutation_and_security",
        ),
        (
            part("redaction", "encrypt_raw_vault", true.into()),
            "encrypt_raw_vault",
        ),
        (
            part("redaction", "regex_rules", Json::Array(vec!["x".into()])),
            "regex_rules",
        ),
    ] {
        let error = Policy::from_json(&wrong).unwrap_err();
        assert!(error.contains(about), "{about}: {error}");
    }
}
