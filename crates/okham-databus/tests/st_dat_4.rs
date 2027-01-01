//! ST-DAT.4 — the core schemas accept what the design shows, and nothing broken.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ipc::{parse_json, Json};
use okham_databus::adapters;
use okham_databus::registry::Registry;

/// Every ```json example in DESIGN.md that carries this schema tag.
fn examples(tag: &str) -> Vec<Json> {
    let design = concat!(env!("CARGO_MANIFEST_DIR"), "/../../DESIGN.md");
    let text = std::fs::read_to_string(design)
        .expect("DESIGN.md")
        .replace("\r\n", "\n");
    text.split("```json\n")
        .skip(1)
        .filter_map(|rest| rest.split("```").next())
        .filter_map(|block| parse_json(block.trim()).ok())
        .filter(|json| json.get("schema").and_then(Json::as_str) == Some(tag))
        .collect()
}

const CORE: [&str; 5] = [
    "databus.record.v1",
    "databus.summary.v1",
    "databus.error.v1",
    "objstore.query_result.v1",
    "caps.taint.v1",
];

#[test]
fn the_examples_of_the_design_are_valid() {
    let registry = Registry::load(None).expect("registry");
    for tag in CORE {
        let examples = examples(tag);
        assert!(!examples.is_empty(), "DESIGN.md has no example of {tag}");
        for example in examples {
            assert_eq!(registry.get(tag).unwrap().check(&example), Ok(()), "{tag}");
        }
    }
}

#[test]
fn removing_a_required_field_or_changing_the_tag_is_noticed() {
    let registry = Registry::load(None).expect("registry");
    for tag in CORE {
        let schema = registry.get(tag).unwrap();
        let example = examples(tag).remove(0);
        let Json::Object(fields) = &example else {
            panic!("object")
        };
        let required = schema.required();
        assert!(
            required.contains(&"schema".to_string()),
            "{tag}: {required:?}"
        );
        for name in required {
            let without = fields
                .iter()
                .filter(|(key, _)| *key != name)
                .cloned()
                .collect();
            assert!(
                schema.check(&Json::Object(without)).is_err(),
                "{tag} without {name}"
            );
        }
        let mut wrong = fields.clone();
        for (key, value) in &mut wrong {
            if key == "schema" {
                *value = "databus.other.v1".into();
            }
        }
        assert!(schema.check(&Json::Object(wrong)).is_err(), "{tag}");
    }
}

#[test]
fn what_the_code_makes_is_valid() {
    use okham_core::taint::{Taint, TaintLevel};
    use okham_databus::error::{Category, ErrorEnvelope};
    let registry = Registry::load(None).expect("registry");
    let error = ErrorEnvelope::new("DATABUS_X", Category::Io, "m", "h").to_json();
    assert_eq!(
        registry.get("databus.error.v1").unwrap().check(&error),
        Ok(())
    );
    let taint = Taint::from_level(TaintLevel::External).to_json();
    let taint = parse_json(&taint).unwrap();
    assert_eq!(registry.get("caps.taint.v1").unwrap().check(&taint), Ok(()));
}

#[test]
fn every_schema_an_adapter_names_exists() {
    let registry = Registry::load(None).expect("registry");
    for id in adapters::SCHEMAS {
        assert!(registry.get(id).is_ok(), "{id}");
    }
}
