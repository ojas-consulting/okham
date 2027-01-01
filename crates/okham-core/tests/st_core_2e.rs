//! ST-CORE.2e — ID edge-case, concurrency, and invariant suite.
//!
//! Most of this story's suite lives in `src/ids.rs` unit tests (it needs
//! private generator state for MAX_RAND rollover and clock regression). This
//! file is the black-box half: it checks the same guarantees through the
//! public API only, so a refactor that keeps the unit tests but breaks the
//! contract still fails here.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ids::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[test]
fn concurrent_generation_is_monotonic_per_thread_and_globally_unique() {
    const THREADS: usize = 4;
    const PER_THREAD: usize = 1_000;
    let shared = Arc::new(UlidGenerator::new());
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                let own = UlidGenerator::new();
                let mut own_ids = Vec::with_capacity(PER_THREAD);
                let mut shared_ids = Vec::with_capacity(PER_THREAD);
                for _ in 0..PER_THREAD {
                    own_ids.push(own.next_id());
                    shared_ids.push(shared.next_id());
                }
                (own_ids, shared_ids)
            })
        })
        .collect();

    let mut all_shared = HashSet::new();
    for handle in handles {
        let (own_ids, shared_ids) = handle.join().expect("generator thread");
        assert!(
            own_ids.windows(2).all(|w| w[0] < w[1]),
            "one generator's ids strictly increase"
        );
        assert!(
            shared_ids.windows(2).all(|w| w[0] < w[1]),
            "ids one thread sees from a shared generator strictly increase"
        );
        for id in shared_ids {
            assert!(all_shared.insert(id), "duplicate ULID {id} across threads");
        }
    }
    assert_eq!(all_shared.len(), THREADS * PER_THREAD);
}

#[test]
fn seeded_generators_still_advance() {
    let a = UlidGenerator::with_entropy([0; 16]);
    let first = a.next_id();
    let second = a.next_id();
    assert!(first < second);
}

#[test]
fn slug_length_boundaries() {
    assert!(PlanId::parse("p-a").is_ok(), "1-char slug");
    let max = format!("p-{}", "a".repeat(SLUG_MAX_LEN));
    assert!(PlanId::parse(&max).is_ok(), "{SLUG_MAX_LEN}-char slug");
    let over = format!("p-{}", "a".repeat(SLUG_MAX_LEN + 1));
    assert!(
        PlanId::parse(&over).is_err(),
        "slug over the max is rejected"
    );
}

#[test]
fn slug_punctuation_rules() {
    for bad in [
        "p-.", "p-..", "p--abc", "p-abc-", "p-.abc", "p-abc.", "p-_abc", "p-abc_",
    ] {
        assert!(PlanId::parse(bad).is_err(), "{bad} must be rejected");
    }
    for good in ["p-a.b", "p-a_b", "p-a-b", "p-01-install-nginx"] {
        assert!(PlanId::parse(good).is_ok(), "{good} must be accepted");
    }
}

#[test]
fn surrounding_whitespace_is_rejected() {
    let id = TaskId::generate().to_string();
    for padded in [format!(" {id}"), format!("{id} "), format!("{id}\n")] {
        assert!(
            TaskId::parse(&padded).is_err(),
            "{padded:?} must be rejected"
        );
    }
}

#[test]
fn missing_prefix_echo_is_truncated() {
    let long = "x".repeat(500);
    match TaskId::parse(&long) {
        Err(IdError::MissingPrefix { got, .. }) => {
            assert!(
                got.chars().count() <= 70,
                "echoed input should be truncated near 64 chars, got {} chars",
                got.chars().count()
            );
        }
        other => panic!("expected MissingPrefix, got {other:?}"),
    }
}

#[test]
fn parse_canonical_accepts_generated_ids_of_every_kind() {
    fn check<K: IdKindMarker>() {
        let id = EntityId::<K>::generate();
        assert_eq!(
            EntityId::<K>::parse_canonical(id.as_str()).as_ref(),
            Ok(&id)
        );
    }
    check::<Task>();
    check::<Plan>();
    check::<Step>();
    check::<ObjectHandle>();
    check::<Snapshot>();
    check::<CloneEntity>();
    check::<ContextBundle>();
    check::<KvLease>();
    check::<Grant>();
    check::<Event>();
    check::<AuditRecord>();
}

#[test]
fn borrow_lookup_by_str() {
    let ids: Vec<_> = (0..16).map(|_| GrantId::generate()).collect();
    let map: HashMap<_, _> = ids.iter().cloned().zip(0..).collect();
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(map.get(id.as_str()), Some(&i));
    }
}
