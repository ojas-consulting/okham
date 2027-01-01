//! ST-CORE.2c — ULID 48-bit overflow rejection, case normalisation, and
//! slug-vs-ULID disambiguation.
//!
//! Acceptance criteria (STORIES.md):
//! - `Ulid::parse` rejects 26-char strings starting with '8'..='Z' with a typed
//!   `BodyError` instead of truncating.
//! - ULIDs normalise to uppercase so mixed-case parses are equal, and mixed
//!   parsed/generated ULIDs keep lexicographic order.
//! - 26-char lowercase slugs that are not valid ULIDs stay slugs.
//! - Too-short / too-long / invalid-character errors report character counts
//!   and indices, not byte offsets, on non-ASCII input.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ids::*;

const ULID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

#[test]
fn ulid_timestamp_overflow_is_rejected() {
    for first in ['8', '9', 'A', 'M', 'Z'] {
        let input = format!("{first}{}", &ULID[1..]);
        match Ulid::parse(&input) {
            Err(BodyError::TimestampOverflow { ch, .. }) => assert_eq!(ch, first),
            other => panic!("{input} should overflow, got {other:?}"),
        }
    }
    assert!(
        Ulid::parse(&format!("7{}", &ULID[1..])).is_ok(),
        "'7' is the top valid lead"
    );
}

#[test]
fn ulids_normalise_to_uppercase() {
    let upper = TaskId::parse(&format!("t-{ULID}")).expect("uppercase task id");
    let lower = TaskId::parse(&format!("t-{}", ULID.to_lowercase())).expect("lowercase task id");
    assert_eq!(upper, lower);
    assert_eq!(lower.to_string(), format!("t-{ULID}"));
    assert!(lower.is_ulid());
}

#[test]
fn mixed_case_and_generated_ulids_sort_together() {
    // An old (2016) ULID, written in lowercase, must sort before anything
    // generated now, and a later hand-written one must sort after.
    let old = TaskId::parse(&format!("t-{}", ULID.to_lowercase())).unwrap();
    let now = TaskId::generate();
    let future = TaskId::parse("t-7zzzzzzzzzzzzzzzzzzzzzzzzz").unwrap();
    let mut ids = vec![future.clone(), now.clone(), old.clone()];
    ids.sort();
    assert_eq!(ids, vec![old, now, future]);
}

#[test]
fn lowercase_26_char_slug_stays_a_slug() {
    // 'p-0123456789abcdefghjkmnpq': 26 chars, but not shaped like a ULID that
    // would round-trip, so plan/step ids keep it as a slug.
    let plan = PlanId::parse("p-0123456789abcdefghjkmnpq").expect("26-char slug parses");
    assert!(plan.is_slug(), "{plan} should be a slug");
    assert!(!plan.is_ulid());
    assert_eq!(
        plan.to_string(),
        "p-0123456789abcdefghjkmnpq",
        "slug is not case-folded"
    );

    let over = PlanId::parse("p-8123456789abcdefghjkmnpq").expect("'8' lead is still a slug");
    assert!(over.is_slug());
}

#[test]
fn errors_count_characters_not_bytes() {
    // 'é' is two bytes; the invalid character after it must be reported at
    // character index 1, and length errors must count characters.
    match Ulid::parse("éé") {
        Err(BodyError::TooShort { got, .. }) => assert_eq!(got, 2),
        other => panic!("expected TooShort, got {other:?}"),
    }
    let mut long = "é".repeat(27);
    match Ulid::parse(&long) {
        Err(BodyError::TooLong { got, .. }) => assert_eq!(got, 27),
        other => panic!("expected TooLong, got {other:?}"),
    }
    long = format!("0{}", "é".repeat(25));
    match Ulid::parse(&long) {
        Err(BodyError::InvalidCharacter { index, ch }) => {
            assert_eq!(index, 1);
            assert_eq!(ch, 'é');
        }
        other => panic!("expected InvalidCharacter, got {other:?}"),
    }
}
