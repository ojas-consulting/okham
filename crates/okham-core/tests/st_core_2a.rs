//! ST-CORE.2a — Canonical prefixed ID types, manual `EntityId` traits, and
//! clean baseline tests.
//!
//! Acceptance criteria (STORIES.md):
//! - Round-trip for all 11 entity prefixes (and `mem-` since ST-CTX.1) including the SPEC.md §8 examples
//!   (`p-123`, `s-01-install-nginx`, `objstore://q/9f3a`).
//! - `EntityId<K>` implements Debug, Clone, PartialEq, Eq, Hash, PartialOrd and
//!   Ord for `K: IdKindMarker` without extra supertrait bounds on the marker.
//! - Wrong-prefix, empty, or malformed IDs return typed `IdError`/`BodyError`.
//! - fmt/clippy/doc/build/test are clean: enforced by `scripts/check.sh`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ids::*;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Debug;
use std::hash::Hash;

fn round_trip<K: IdKindMarker>() {
    let id = EntityId::<K>::generate();
    let text = id.to_string();
    assert!(
        text.starts_with(id.kind().prefix()),
        "{text} starts with {}",
        id.kind().prefix()
    );
    let parsed = EntityId::<K>::parse(&text).expect("generated id parses");
    assert_eq!(parsed, id);
    assert_eq!(parsed.as_str(), text);
    let canonical = EntityId::<K>::parse_canonical(&text).expect("generated id is canonical");
    assert_eq!(canonical, id);
}

#[test]
fn all_twelve_kinds_round_trip() {
    assert_eq!(IdKind::ALL.len(), 12);
    round_trip::<Task>();
    round_trip::<Plan>();
    round_trip::<Step>();
    round_trip::<ObjectHandle>();
    round_trip::<Snapshot>();
    round_trip::<CloneEntity>();
    round_trip::<ContextBundle>();
    round_trip::<KvLease>();
    round_trip::<Memory>();
    round_trip::<Grant>();
    round_trip::<Event>();
    round_trip::<AuditRecord>();
}

#[test]
fn prefixes_are_distinct() {
    let prefixes: HashSet<_> = IdKind::ALL.iter().map(|k| k.prefix()).collect();
    assert_eq!(prefixes.len(), 12, "every kind has its own prefix");
}

#[test]
fn spec_section_8_examples_round_trip() {
    let plan = PlanId::parse("p-123").expect("p-123 is a valid plan id");
    assert_eq!(plan.to_string(), "p-123");
    assert!(plan.is_slug());

    let step = StepId::parse("s-01-install-nginx").expect("step slug parses");
    assert_eq!(step.to_string(), "s-01-install-nginx");

    let handle = ObjectHandleId::parse("objstore://q/9f3a").expect("handle parses");
    assert_eq!(handle.to_string(), "objstore://q/9f3a");
    assert!(handle.is_hex());
}

/// Compiles only if `EntityId<K>` has every trait the story names, for a
/// marker type that implements nothing but `IdKindMarker`.
fn assert_value_traits<T: Debug + Clone + PartialEq + Eq + Hash + PartialOrd + Ord>() {}

#[test]
fn entity_id_has_manual_value_traits() {
    // `Task` derives nothing itself; the bounds must come from EntityId's own
    // manual impls rather than from the marker.
    assert_value_traits::<TaskId>();
    assert_value_traits::<ObjectHandleId>();

    let a = TaskId::generate();
    let b = a.clone();
    assert_eq!(a, b);
    let mut set = BTreeSet::new();
    set.insert(a.clone());
    set.insert(b);
    assert_eq!(set.len(), 1);
    assert!(!format!("{a:?}").is_empty());
}

#[test]
fn typed_errors_for_bad_input() {
    assert_eq!(TaskId::parse(""), Err(IdError::Empty));

    let plan = PlanId::generate().to_string();
    match TaskId::parse(&plan) {
        Err(IdError::WrongPrefix { expected, found }) => {
            assert_eq!(expected, IdKind::Task);
            assert_eq!(found, IdKind::Plan);
        }
        other => panic!("plan id parsed as task: {other:?}"),
    }

    assert!(matches!(
        TaskId::parse("no-prefix-here"),
        Err(IdError::MissingPrefix { .. })
    ));
    assert!(matches!(
        ObjectHandleId::parse("objstore://q/xyz!"),
        Err(IdError::InvalidBody { .. })
    ));
}
