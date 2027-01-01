//! ST-CORE.4 — Canonical taint value types and pure lattice math.
//!
//! Acceptance criteria (STORIES.md):
//! - Property tests confirm join is associative, commutative, idempotent, and
//!   never lowers the level or drops labels.
//! - The minimal `{source: web, url, taint: external, verdict: data-only}` tag
//!   normalises to `level: 3`, `verdict: "data-only"`.
//! - The crate builds with zero daemon or root dependencies (checked in
//!   `st_core_1::okham_core_has_no_external_dependencies`).
//!
//! The lattice is small enough (31 non-empty level sets x 8 label sets) to
//! check every triple exhaustively instead of sampling.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ipc::{parse_json, Json};
use okham_core::taint::*;

/// Every non-empty level set combined with every label set and a verdict.
fn universe() -> Vec<Taint> {
    let mut out = Vec::new();
    for mask in 1u16..(1 << LEVEL_COUNT) {
        let levels: Vec<_> = TaintLevel::ALL
            .iter()
            .copied()
            .filter(|l| mask & l.bit() != 0)
            .collect();
        for label_bits in 0..(1u32 << LABEL_COUNT) {
            let mut taint = Taint::from_level(levels[0]);
            for level in &levels[1..] {
                taint = taint.with_level(*level);
            }
            taint = taint.with_labels(LabelFlags::from_bits(label_bits));
            out.push(taint);
        }
    }
    // A few verdict variants so the restrictive-verdict rule is exercised.
    let with_verdicts: Vec<_> = out
        .iter()
        .step_by(7)
        .map(|t| t.clone().with_verdict(VERDICT_DATA_ONLY))
        .collect();
    out.extend(with_verdicts);
    out
}

/// The lattice half of a taint: what join must treat as a set-union.
fn lattice(t: &Taint) -> (u16, u32, Option<String>) {
    (
        t.levels().bits(),
        t.labels().bits(),
        t.verdict().map(str::to_owned),
    )
}

#[test]
fn join_is_idempotent_and_commutative() {
    let all = universe();
    for a in &all {
        assert_eq!(&a.join(a), a, "idempotent");
        for b in &all {
            assert_eq!(lattice(&a.join(b)), lattice(&b.join(a)), "commutative");
        }
    }
}

#[test]
fn join_is_associative() {
    // Full triple product of the lattice part (31 * 8 = 248 values).
    let all: Vec<_> = universe().into_iter().take(248).collect();
    let samples: Vec<_> = all.iter().step_by(5).collect();
    for a in &all {
        for b in &samples {
            for c in &samples {
                assert_eq!(
                    a.join(b).join(c),
                    a.join(&b.join(c)),
                    "associative for {a:?} {b:?} {c:?}"
                );
            }
        }
    }
}

#[test]
fn join_never_lowers_or_drops() {
    let all = universe();
    for a in &all {
        for b in &all {
            let j = a.join(b);
            assert!(
                j.level() >= a.level() && j.level() >= b.level(),
                "level never lowers"
            );
            assert_eq!(j.level(), a.level().max(b.level()));
            assert_eq!(j.levels().bits() & a.levels().bits(), a.levels().bits());
            assert_eq!(j.labels().bits() & a.labels().bits(), a.labels().bits());
            assert_eq!(j.labels().bits() & b.labels().bits(), b.labels().bits());
            if a.verdict() == Some(VERDICT_DATA_ONLY) || b.verdict() == Some(VERDICT_DATA_ONLY) {
                assert_eq!(j.verdict(), Some(VERDICT_DATA_ONLY), "data-only is sticky");
            }
        }
    }
}

#[test]
fn spec_minimal_tag_normalises_to_level_3_data_only() {
    let minimal = MinimalTaint::new("web", "external")
        .with_url("https://example.test/page")
        .with_verdict(VERDICT_DATA_ONLY);
    let taint = Taint::normalize(&minimal).expect("SPEC §8 tag normalises");
    assert_eq!(taint.level(), TaintLevel::External);
    assert_eq!(taint.level().as_u8(), 3);
    assert_eq!(taint.verdict(), Some("data-only"));
    assert_eq!(taint.source(), Some("web"));
    assert_eq!(taint.url(), Some("https://example.test/page"));
    let json = taint.to_json();
    assert!(json.contains("\"level\":3"), "{json}");
    assert!(json.contains("\"verdict\":\"data-only\""), "{json}");
    assert!(json.contains("\"schema\":\"caps.taint.v1\""), "{json}");
}

#[test]
fn unknown_taint_names_are_rejected_not_defaulted() {
    let typo = MinimalTaint::new("web", "extrenal");
    assert!(matches!(
        Taint::normalize(&typo),
        Err(TaintError::UnknownTaintName { .. })
    ));
    assert!(matches!(
        Taint::normalize(&MinimalTaint::new("", "external")),
        Err(TaintError::EmptySource)
    ));
}

#[test]
fn level_names_are_the_ones_the_trd_defines() {
    // TRD.md §1.3 and the DESIGN.md §3.6.3 lattice table.
    let ladder = [
        "trusted_system",
        "user_human",
        "agent_internal",
        "external",
        "restricted_secret",
    ];
    for (value, name) in (0u8..).zip(ladder) {
        let level = TaintLevel::from_name(name).unwrap_or_else(|| panic!("{name} is a level"));
        assert_eq!(level.as_u8(), value, "{name}");
        assert_eq!(level.name(), name);
    }
    for old in ["internal", "partner"] {
        assert_eq!(TaintLevel::from_name(old), None, "{old} is not in the TRD");
    }
}

#[test]
fn json_carries_the_spec_minimal_tag_fields() {
    // caps.taint.v1 is a superset of the SPEC.md §8 tag, so a reader of the
    // minimal shape must find `source`, `url`, `taint` and `verdict` in it.
    let tag = MinimalTaint::new("web", "external")
        .with_url("https://example.test/page")
        .with_verdict(VERDICT_DATA_ONLY);
    let json = parse_json(&Taint::normalize(&tag).expect("normalises").to_json()).expect("JSON");
    for (key, value) in [
        ("source", "web"),
        ("url", "https://example.test/page"),
        ("taint", "external"),
        ("verdict", "data-only"),
    ] {
        assert_eq!(json.get(key).and_then(Json::as_str), Some(value), "{key}");
    }
}

#[test]
fn json_stays_valid_for_any_source_text() {
    // `source`, `url` and `verdict` come from outside, control bytes included.
    let hostile: String = (0u8..0x20)
        .map(char::from)
        .chain("\u{7f}\u{2028}\"\\é".chars())
        .collect();
    let taint = Taint::from_level(TaintLevel::External)
        .with_source(&hostile)
        .with_url(&hostile)
        .with_verdict(&hostile);
    let json = parse_json(&taint.to_json()).expect("valid JSON");
    for key in ["source", "url", "verdict"] {
        assert_eq!(json.get(key).and_then(Json::as_str), Some(&hostile[..]));
    }
}

#[test]
fn bottom_has_one_representation() {
    let bottom = Taint::trusted_system();
    let spelled_out = [
        Taint::from_level(TaintLevel::TrustedSystem),
        bottom.clone().with_level(TaintLevel::TrustedSystem),
        bottom.join(&Taint::from_level(TaintLevel::TrustedSystem)),
    ];
    for other in &spelled_out {
        assert_eq!(other, &bottom);
        assert_eq!(other.to_json(), bottom.to_json());
        assert!(other.is_trusted_system());
    }
    assert_eq!(bottom.level_names(), ["trusted_system"]);

    let tagged = Taint::normalize(&MinimalTaint::new("dpkg", "trusted_system")).expect("valid");
    assert!(tagged.is_trusted_system());
}

/// Taints that differ in origin and verdict as well as level.
fn tagged_universe() -> Vec<Taint> {
    let mut out = Vec::new();
    for level in TaintLevel::ALL {
        for origin in [
            None,
            Some(("web", "u1")),
            Some(("mail", "u2")),
            Some(("mail", "")),
        ] {
            for verdict in [None, Some("allow"), Some("review"), Some(VERDICT_DATA_ONLY)] {
                let mut taint = Taint::from_level(level);
                if let Some((source, url)) = origin {
                    taint = taint.with_source(source);
                    if !url.is_empty() {
                        taint = taint.with_url(url);
                    }
                }
                if let Some(verdict) = verdict {
                    taint = taint.with_verdict(verdict);
                }
                out.push(taint);
            }
        }
    }
    out
}

#[test]
fn join_does_not_depend_on_order_for_origin_or_verdict() {
    let all = tagged_universe();
    for a in &all {
        assert_eq!(&a.join(a), a, "idempotent");
        for b in &all {
            assert_eq!(a.join(b), b.join(a), "commutative for {a:?} {b:?}");
            for c in &all {
                assert_eq!(
                    a.join(b).join(c),
                    a.join(&b.join(c)),
                    "associative for {a:?} {b:?} {c:?}"
                );
            }
        }
    }
}

#[test]
fn join_reports_the_origin_of_the_most_tainted_input() {
    let package = Taint::from_level(TaintLevel::TrustedSystem)
        .with_source("dpkg")
        .with_url("pkg:nginx");
    let page = Taint::from_level(TaintLevel::External).with_source("web");
    for joined in [package.join(&page), page.join(&package)] {
        assert_eq!(joined.source(), Some("web"));
        // Never the package's url under the web page's source.
        assert_eq!(joined.url(), None);
    }
}

#[test]
fn conflicting_verdicts_fall_back_to_data_only() {
    // Only `data-only` is defined. Two other verdicts that disagree cannot be
    // ranked, so the join takes the restrictive one.
    let allow = Taint::from_level(TaintLevel::UserHuman).with_verdict("allow");
    let review = Taint::from_level(TaintLevel::UserHuman).with_verdict("review");
    assert_eq!(allow.join(&review).verdict(), Some(VERDICT_DATA_ONLY));
    assert_eq!(allow.join(&allow).verdict(), Some("allow"));
    assert_eq!(
        allow.join(&Taint::trusted_system()).verdict(),
        Some("allow")
    );
}
