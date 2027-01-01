//! ST-CORE.2d — `TryFrom`/`AsRef`/`Borrow` bridging, JSON hardening, and hex
//! length bounds.
//!
//! Acceptance criteria (STORIES.md):
//! - `EntityId<K>` implements `TryFrom<String>`, `TryFrom<&str>`, `AsRef<str>`
//!   and `Borrow<str>`, so maps keyed by ids can be looked up with `&str`.
//! - `from_json` rejects `""`, `null`, multi-token and non-JSON input with
//!   `IdError::NotAJsonString`/`BodyError`, and handles `\/` and `\uXXXX`.
//! - `validate_hex` enforces `MAX_HEX_LEN = 128` (TooLong above it) while
//!   keeping the 4+ lenient and 8+ canonical minimums.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ids::*;
use std::collections::{BTreeMap, HashMap};

#[test]
fn try_from_and_as_ref() {
    let text = TaskId::generate().to_string();
    let from_str = TaskId::try_from(text.as_str()).expect("TryFrom<&str>");
    let from_string = TaskId::try_from(text.clone()).expect("TryFrom<String>");
    assert_eq!(from_str, from_string);
    let as_ref: &str = from_str.as_ref();
    assert_eq!(as_ref, text);
    let back: String = from_string.into();
    assert_eq!(back, text);
    assert!(TaskId::try_from("p-123").is_err());
}

#[test]
fn maps_keyed_by_id_accept_str_lookups() {
    let id = TaskId::generate();
    let key = id.to_string();
    let mut hash = HashMap::new();
    hash.insert(id.clone(), 1);
    let mut tree = BTreeMap::new();
    tree.insert(id, 2);
    assert_eq!(hash.get(key.as_str()), Some(&1));
    assert_eq!(tree.get(key.as_str()), Some(&2));
}

#[test]
fn from_json_rejects_non_strings() {
    let generated = TaskId::generate();
    for input in [
        "",
        "null",
        "42",
        "t-01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "\"t-01\" \"t-02\"",
        "\"unterminated",
    ] {
        assert_eq!(
            TaskId::from_json(input),
            Err(IdError::NotAJsonString),
            "{input:?} must be rejected as not-a-JSON-string"
        );
    }
    // An empty JSON string *is* a string; it fails as an empty id.
    assert!(TaskId::from_json("\"\"").is_err());
    let quoted = format!("  \"{generated}\"\n");
    assert_eq!(TaskId::from_json(&quoted), Ok(generated));
}

#[test]
fn from_json_resolves_escapes() {
    let plain = ObjectHandleId::from_json("\"objstore://q/9f3a1b2c\"").unwrap();
    let slashes = ObjectHandleId::from_json("\"objstore:\\/\\/q\\/9f3a1b2c\"").unwrap();
    // \u0074 is 't'
    let unicode = TaskId::from_json("\"\\u0074-01ARZ3NDEKTSV4RRFFQ69G5FAV\"").unwrap();
    assert_eq!(plain, slashes);
    assert_eq!(unicode.to_string(), "t-01ARZ3NDEKTSV4RRFFQ69G5FAV");
    let ulid = Ulid::from_json("\"01ARZ3NDEKTSV4RRFFQ69G5FAV\"").unwrap();
    assert_eq!(ulid.to_string(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
    assert!(Ulid::from_json("null").is_err());
}

#[test]
fn hex_length_bounds() {
    assert_eq!(MAX_HEX_LEN, 128);
    let handle = |n: usize| format!("objstore://q/{}", "a".repeat(n));
    assert!(ObjectHandleId::parse(&handle(MAX_HEX_LEN)).is_ok());
    match ObjectHandleId::parse(&handle(MAX_HEX_LEN + 1)) {
        Err(IdError::InvalidBody {
            reason: BodyError::TooLong { max, got },
            ..
        }) => {
            assert_eq!(max, MAX_HEX_LEN);
            assert_eq!(got, MAX_HEX_LEN + 1);
        }
        other => panic!("129 hex chars must be TooLong, got {other:?}"),
    }
}
