//! ST-CORE.2b — `ObjectHandleId` same-millisecond uniqueness and hex
//! canonicalisation.
//!
//! Acceptance criteria (STORIES.md):
//! - `generate()` produces 16 lowercase hex chars from bits that change on
//!   every call.
//! - At least 64 handles generated in a tight same-millisecond loop have zero
//!   duplicates and all pass `parse_canonical`.
//! - `parse` accepts 4+ hex chars, `parse_canonical` requires 8+, and hex
//!   normalises to lowercase.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ids::*;
use std::collections::HashSet;

const PREFIX: &str = "objstore://q/";

#[test]
fn generated_handles_are_16_lowercase_hex() {
    for _ in 0..32 {
        let id = ObjectHandleId::generate();
        let body = id.body();
        assert_eq!(body.len(), GENERATED_HEX_LEN, "{id}");
        assert!(
            body.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "{id} is lowercase hex"
        );
    }
}

#[test]
fn tight_loop_handles_never_collide() {
    // 1,024 calls take well under a millisecond on any modern machine, so many
    // of them share a timestamp: uniqueness must come from the counter bits.
    let mut seen = HashSet::new();
    for _ in 0..1024 {
        let id = ObjectHandleId::generate();
        ObjectHandleId::parse_canonical(id.as_str()).expect("generated handle is canonical");
        assert!(seen.insert(id.to_string()), "duplicate handle {id}");
    }
}

#[test]
fn lenient_and_canonical_minimum_lengths() {
    assert!(
        ObjectHandleId::parse(&format!("{PREFIX}9f3a")).is_ok(),
        "4 hex chars parse"
    );
    assert!(
        ObjectHandleId::parse(&format!("{PREFIX}9f3")).is_err(),
        "3 hex chars rejected"
    );
    assert!(
        ObjectHandleId::parse_canonical(&format!("{PREFIX}9f3a")).is_err(),
        "canonical needs 8+"
    );
    assert!(ObjectHandleId::parse_canonical(&format!("{PREFIX}9f3a1b2c")).is_ok());
    assert_eq!(CANONICAL_MIN_HEX_LEN, 8);
}

#[test]
fn hex_normalises_to_lowercase() {
    let upper = ObjectHandleId::parse(&format!("{PREFIX}9F3A1B2C")).expect("uppercase parses");
    let lower = ObjectHandleId::parse(&format!("{PREFIX}9f3a1b2c")).expect("lowercase parses");
    assert_eq!(upper, lower);
    assert_eq!(upper.to_string(), format!("{PREFIX}9f3a1b2c"));
}
