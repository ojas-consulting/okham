//! ST-CTX.1 — the records of the memory, and its four levels.
//!
//! - Schemas match `DESIGN.md` §3.5.3 and validate sample payloads cleanly.
//! - Lifecycle unit test verifies `raw` → `notes` → `index` → `window` retains intact
//!   `source_refs[]` and taint.
//! - Invalid tier transitions fail with typed validation error.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_core::taint::{Taint, TaintLabel, TaintLevel};
use okham_ctxmgr::item::{Item, Kind, Tier};
use okham_ctxmgr::lease::{Lease, LeaseState};
use okham_databus::error::Category;
use okham_databus::registry::Registry;
use std::path::Path;

/// The JSON block of `DESIGN.md` that has `marker`, with ids that are complete.
fn sample(marker: &str) -> Json {
    let design = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../DESIGN.md");
    let design = std::fs::read_to_string(design).unwrap();
    let mut blocks = design.split("```json\n").skip(1);
    let block = blocks.find(|block| block.split("```").next().unwrap().contains(marker));
    let block = block.unwrap().split("```").next().unwrap();
    let block = block.replace("01JD...", "01JD0000000000000000000000");
    parse_json(&block).unwrap()
}

/// `json` with one field changed.
fn with(json: &Json, key: &str, value: Json) -> Json {
    let Json::Object(mut fields) = json.clone() else {
        panic!("not an object")
    };
    fields.retain(|(name, _)| name != key);
    fields.push((key.to_string(), value));
    Json::Object(fields)
}

fn valid(schema: &str, json: &Json) -> bool {
    let schemas = Registry::load(None).unwrap();
    schemas.get(schema).unwrap().check(json).is_ok()
}

const ITEM: &str = "ctxmgr.item.v1";
const LEASE: &str = "ctxmgr.kv_lease.v1";
const BUNDLE: &str = "ctxmgr.bundle.v1";

fn item() -> Item {
    Item::from_json(&sample("\"schema\": \"ctxmgr.item.v1\"")).unwrap()
}

fn raw() -> Item {
    let raw = with(&item().to_json(), "tier", "raw".into());
    Item::from_json(&raw).unwrap()
}

#[test]
fn the_samples_of_the_design_are_valid_and_come_back_the_same() {
    let json = sample("\"schema\": \"ctxmgr.item.v1\"");
    assert!(valid(ITEM, &json));
    let item = Item::from_json(&json).unwrap();
    assert_eq!((item.tier, item.kind), (Tier::Notes, Kind::Fact));
    assert_eq!(item.taint.level(), TaintLevel::TrustedSystem);
    assert_eq!(item.taint.source(), Some("check-s01"));
    assert_eq!(to_json_string(&item.to_json()), to_json_string(&json));

    let json = sample("\"schema\": \"ctxmgr.kv_lease.v1\"");
    assert!(valid(LEASE, &json));
    let lease = Lease::from_json(&json).unwrap();
    assert_eq!((lease.state, lease.hit_count), (LeaseState::Held, 4));
    assert_eq!(to_json_string(&lease.to_json()), to_json_string(&json));

    assert!(valid(BUNDLE, &sample("\"schema\": \"ctxmgr.bundle.v1\"")));
}

#[test]
fn an_item_keeps_where_it_is_from_and_its_taint_on_every_level() {
    let mut item = raw();
    item.taint = Taint::from_level(TaintLevel::External)
        .with_source("https://example.invalid/page")
        .with_label(TaintLabel::UntrustedText);
    let (sources, epoch, taint) = (
        item.source_refs.clone(),
        item.snapshot_epoch.clone(),
        item.taint.clone(),
    );
    assert!(!sources.is_empty() && epoch.is_some());
    let ups = [Tier::Notes, Tier::Index, Tier::Window];
    let downs = [Tier::Index, Tier::Notes, Tier::Raw];
    for tier in ups.into_iter().chain(downs) {
        item = item.moved_to(tier).unwrap();
        assert_eq!(item.tier, tier);
        // Also through the record, because that is how it is kept.
        item = Item::from_json(&item.to_json()).unwrap();
        assert_eq!(
            (&item.source_refs, &item.snapshot_epoch, &item.taint),
            (&sources, &epoch, &taint)
        );
        assert!(valid(ITEM, &item.to_json()));
    }
}

#[test]
fn a_wrong_move_is_refused_and_says_why() {
    // Raw text is never copied into the window as it is, and staying is no move.
    for (from, to) in [
        (Tier::Raw, Tier::Window),
        (Tier::Window, Tier::Window),
        (Tier::Raw, Tier::Raw),
    ] {
        let mut item = item();
        item.tier = from;
        let error = item.moved_to(to).unwrap_err();
        assert_eq!(error.code, "CTX_TIER_INVALID");
        assert_eq!(error.category, Category::Validation);
        for name in [from.name(), to.name()] {
            assert!(error.message.contains(name), "{}", error.message);
        }
    }
    assert_eq!(Tier::from_name("bogus"), None);
    // On the lowest level there has to be something that has the original.
    let mut item = item();
    item.source_refs = vec!["file:/etc/hosts".to_string()];
    let error = item.moved_to(Tier::Raw).unwrap_err();
    assert!(error.message.contains("objstore://"), "{}", error.message);
}

#[test]
fn a_wrong_record_is_refused_and_the_field_is_named() {
    let good = item().to_json();
    let one = |text: &str| Json::Array(vec![text.into()]);
    for (key, value) in [
        ("schema", "ctxmgr.item.v2".into()),
        ("mem_id", "snap-01JD0000000000000000000000".into()),
        ("tier", "attic".into()),
        ("kind", "order".into()),
        ("task_id", "p-1".into()),
        ("content", "".into()),
        ("token_count", Json::from(-1)),
        ("source_refs", "file:/etc/hosts".into()),
        ("source_refs", one("just some words")),
        ("source_refs", one("file:/etc/hosts\nand a second line")),
        ("source_refs", one("package:")),
        ("snapshot_epoch", "yesterday".into()),
        ("taint", "external".into()),
        ("taint", Json::Object(vec![])),
        ("freshness", "maybe".into()),
        ("superseded_by", "x".into()),
        ("created_at", "yesterday".into()),
        ("created_at", "2026-12-19Z".into()),
        ("created_at", Json::Null),
        ("valid_until", "tomorrow".into()),
        ("extra", true.into()),
    ] {
        let wrong = with(&good, key, value.clone());
        let error = Item::from_json(&wrong).unwrap_err();
        assert!(error.contains(key), "{key} {value:?}: {error}");
    }
}

/// A label that this version does not know may mean more care than it can give.
#[test]
fn an_unknown_taint_is_refused_and_not_taken_for_trusted() {
    let parse = |text: &str| parse_json(text).unwrap();
    let good = item().to_json();
    for taint in [
        r#"{"level":"harmless"}"#,
        r#"{"origin_id":"x"}"#,
        r#"{"level":"external","labels":["new"]}"#,
        r#"{"level":"external","more":1}"#,
    ] {
        let wrong = with(&good, "taint", parse(taint));
        assert!(Item::from_json(&wrong).is_err(), "{taint}");
    }
}

#[test]
fn a_wrong_lease_is_refused() {
    let good = sample("\"schema\": \"ctxmgr.kv_lease.v1\"");
    for (key, value) in [
        ("lease_id", "mem-01JD0000000000000000000000".into()),
        ("prefix_hash", "".into()),
        ("priority", Json::from(-1)),
        ("ttl_s", "long".into()),
        ("tokens", "many".into()),
        ("request_fields", Json::Null),
        ("first_turn", "OK".into()),
        ("state", "somewhere".into()),
        ("last_used_at", Json::Null),
    ] {
        let error = Lease::from_json(&with(&good, key, value)).unwrap_err();
        assert!(error.contains(key), "{key}: {error}");
    }
}
