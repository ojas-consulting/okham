//! ST-CORE.3 — Timestamp and schema-version tag helpers.
//!
//! Acceptance criteria (STORIES.md):
//! - Timestamps serialise as RFC 3339 UTC strings ending in `Z`, paired with
//!   an integer `mono_ns`.
//! - `SchemaTag::parse` accepts `planbus.plan.v1` and rejects malformed tags
//!   (missing version, uppercase, non-numeric major).
//! - The compatibility helper rejects a different major and allows same-major
//!   additive evolution.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::schema::*;

fn is_rfc3339_utc(text: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SS(.fraction)Z
    let b = text.as_bytes();
    let digits = |r: std::ops::Range<usize>| r.into_iter().all(|i| b[i].is_ascii_digit());
    b.len() >= 20
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19)
        && text.ends_with('Z')
        && (b[19] == b'Z' || (b[19] == b'.' && digits(20..b.len() - 1)))
}

#[test]
fn now_renders_rfc3339_utc_with_mono_ns() {
    let ts = Timestamp::now();
    let text = ts.to_rfc3339();
    assert!(is_rfc3339_utc(&text), "{text} is RFC 3339 UTC");
    assert!(ts.mono_ns() > 0);

    let json = ts.to_json();
    assert!(
        json.contains(&format!("\"{text}\"")),
        "{json} carries the wall clock"
    );
    assert!(
        json.contains(&format!("\"mono_ns\":{}", ts.mono_ns())),
        "{json} carries mono_ns as a bare integer"
    );
}

#[test]
fn known_instant_renders_exactly() {
    // 2026-12-19T00:00:00Z = 1_797_638_400 s since the epoch.
    let ts = Timestamp::from_parts(1_797_638_400 * 1_000_000_000 + 5, 7);
    assert_eq!(ts.to_rfc3339(), "2026-12-19T00:00:00.000000005Z");
    assert_eq!(ts.mono_ns(), 7);
    let epoch = Timestamp::from_parts(0, 0);
    assert_eq!(epoch.to_rfc3339(), "1970-01-01T00:00:00.000000000Z");
}

#[test]
fn mono_ns_never_goes_backwards() {
    let mut last = mono_ns();
    for _ in 0..1000 {
        let next = mono_ns();
        assert!(next >= last);
        last = next;
    }
}

#[test]
fn schema_tag_parse() {
    let tag = SchemaTag::parse("planbus.plan.v1").expect("planbus.plan.v1 parses");
    assert_eq!(tag.plane(), "planbus");
    assert_eq!(tag.entity(), "plan");
    assert_eq!(tag.major(), 1);
    assert_eq!(tag.as_str(), "planbus.plan.v1");

    for bad in [
        "",
        "planbus.plan",
        "Planbus.plan.v1",
        "planbus.Plan.v1",
        "planbus.plan.V1",
        "planbus.plan.vX",
        "planbus.plan.v",
        "planbus.plan.1",
        "planbus..v1",
    ] {
        assert!(SchemaTag::parse(bad).is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn compatibility_is_same_major_only() {
    let v1 = SchemaTag::parse("planbus.plan.v1").unwrap();
    let v1_again = SchemaTag::parse("planbus.plan.v1").unwrap();
    let v2 = SchemaTag::parse("planbus.plan.v2").unwrap();
    let other_entity = SchemaTag::parse("planbus.step.v1").unwrap();
    let other_plane = SchemaTag::parse("objstore.plan.v1").unwrap();

    assert!(v1.is_compatible_with(&v1_again));
    assert!(!v1.is_compatible_with(&v2));
    assert_eq!(
        v1.compatibility_with(&v2),
        Compatibility::MajorMismatch { ours: 1, theirs: 2 }
    );
    assert_eq!(
        v1.compatibility_with(&other_entity),
        Compatibility::EntityMismatch
    );
    assert_eq!(
        v1.compatibility_with(&other_plane),
        Compatibility::PlaneMismatch
    );
}

#[cfg(target_os = "linux")]
#[test]
fn mono_ns_agrees_between_processes() {
    // DESIGN.md §2.4.2 orders events from different daemons by it. A clock that
    // starts with each process is close to zero in a new one.
    const CHILD: &str = "OKHAM_TEST_PRINT_MONO_NS";
    if std::env::var_os(CHILD).is_some() {
        println!("mono_ns={}", mono_ns());
        return;
    }
    let _ = mono_ns();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let before = mono_ns();
    let output = std::process::Command::new(std::env::current_exe().expect("own path"))
        .args(["--exact", "mono_ns_agrees_between_processes", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("run this test again");
    let after = mono_ns();
    let output = String::from_utf8_lossy(&output.stdout).into_owned();
    let value = output.split("mono_ns=").nth(1).expect("printed");
    let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
    let child: u64 = digits.parse().expect("a number");
    assert!(
        before < child && child < after,
        "{before} < {child} < {after}"
    );
}
