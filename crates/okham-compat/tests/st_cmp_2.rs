//! ST-CMP.2 — the registry of commands.
//!
//! Acceptance criteria (STORIES.md):
//! - The registry is valid against the schema `compat.entry.v1`.
//! - Every entry has a valid `semantic_status`.
//! - It matches the mapping in `DESIGN.md` §3.7.3.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_compat::registry::{Entry, Registry, Status, REGISTRY};
use okham_compat::SHIM_DIR;
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_databus::registry::Registry as Schemas;
use std::path::Path;

/// The file that a package puts at [`REGISTRY`].
fn text() -> String {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../share/compat/registry.json");
    std::fs::read_to_string(file).unwrap()
}

fn registry() -> Registry {
    Registry::parse(&text()).unwrap()
}

fn entry(name: &str) -> Entry {
    let registry = registry();
    let found = registry.get(name).cloned();
    found.unwrap_or_else(|| panic!("{name} is not there"))
}

/// The registry with one entry, `ls`, after `change`.
fn with(change: &[(&str, Json)]) -> Result<Registry, String> {
    let Ok(Json::Array(entries)) = parse_json(&text()) else {
        panic!("not a list")
    };
    let ls = entries
        .into_iter()
        .find(|e| e.get("name") == Some(&"ls".into()));
    let Some(Json::Object(mut fields)) = ls else {
        panic!("no ls")
    };
    for (key, value) in change {
        fields.retain(|(name, _)| name != key);
        fields.push(((*key).to_string(), value.clone()));
    }
    Registry::parse(&to_json_string(&Json::Array(vec![Json::Object(fields)])))
}

#[test]
fn every_entry_is_valid_against_the_schema() {
    assert_eq!(REGISTRY, "/etc/okham/compat/registry.json");
    let schemas = Schemas::load(None).unwrap();
    let Ok(Json::Array(entries)) = parse_json(&text()) else {
        panic!("not a list")
    };
    for entry in &entries {
        let line = to_json_string(entry) + "\n";
        let valid = schemas.validate("compat.entry.v1", &mut line.as_bytes());
        assert!(valid.is_ok(), "{line}{valid:?}");
    }
    assert_eq!(registry().entries().len(), entries.len());
}

#[test]
fn it_matches_the_mapping_of_the_design() {
    use Status::{DryRunDefault, Identical, RenamedAlias, StructuredDefault};
    let mapping: [(&[&str], Status); 4] = [
        (&["obj"], Identical),
        (
            &[
                "ls",
                "stat",
                "ps",
                "ss",
                "df",
                "find",
                "apt-get",
                "dpkg",
                "systemctl",
                "journalctl",
            ],
            StructuredDefault,
        ),
        (&["rm", "mv", "chmod", "chown"], DryRunDefault),
        (&["less", "more", "vi", "nano"], RenamedAlias),
    ];
    let mut names = 0;
    for (commands, status) in mapping {
        for name in commands {
            assert_eq!(entry(name).status, status, "{name}");
            names += 1;
        }
    }
    assert_eq!(
        registry().entries().len(),
        names,
        "nothing else is in there"
    );
}

#[test]
fn schemas_exist_and_only_wrapped_and_renamed_commands_have_a_shim() {
    let schemas = Schemas::load(None).unwrap();
    for entry in registry().entries() {
        let name = &entry.name;
        if let Some(schema) = &entry.databus_schema {
            assert!(schemas.get(schema).is_ok(), "{name}: {schema}");
        }
        let wrapped = entry.status == Status::StructuredDefault;
        let renamed = entry.status == Status::RenamedAlias;
        let shim = (wrapped || renamed).then(|| Path::new(SHIM_DIR).join(name));
        assert_eq!(entry.shim_path, shim, "{name}");
        assert_eq!(
            wrapped,
            entry.exit_code_compat && entry.databus_schema.is_some() && name != "obj"
        );
        assert!(!entry.notes.is_empty(), "{name}");
    }
}

#[test]
fn nobody_is_told_that_a_deletion_is_only_a_trial() {
    // Until there is a dry run (phase 3), the status alone would be a dangerous promise.
    for name in ["rm", "mv", "chmod", "chown"] {
        let notes = entry(name).notes;
        assert!(
            notes.contains("at once") && notes.contains("no dry run"),
            "{name}: {notes}"
        );
    }
}

#[test]
fn a_registry_with_a_mistake_is_refused() {
    assert!(with(&[]).is_ok());
    let shim = |path: &str| ("shim_path", path.into());
    let legacy = |path: &str| ("legacy_path", path.into());
    for (change, says) in [
        (("semantic_status", "harmless".into()), "semantic_status"),
        (("name", "../ls".into()), "name"),
        (("name", "".into()), "name"),
        (legacy("ls"), "legacy_path"),
        (legacy("/usr/bin/../../tmp/ls"), "legacy_path"),
        (legacy("/usr/local/okham/bin/ls"), "legacy_path"),
        (shim("/usr/bin/ls"), "shim_path"),
        (shim("/usr/local/okham/bin/cat"), "shim_path"),
        (("notes_for_agent", Json::Null), "notes_for_agent"),
        (("surprise", 1.into()), "surprise"),
    ] {
        let error = with(&[change.clone()]).err();
        let error = error.unwrap_or_else(|| panic!("{change:?} is accepted"));
        assert!(error.contains(says), "{change:?}: {error}");
    }
    let twice = text().trim_end().trim_end_matches(']').to_string();
    let first = &text()[text().find('{').unwrap()..];
    let twice = format!("{twice},{first}");
    assert!(Registry::parse(&twice).unwrap_err().contains("twice"));
    assert!(Registry::parse("{}").is_err() && Registry::parse("[").is_err());
}

#[test]
fn the_file_of_the_system_is_named_in_errors() {
    let error = Registry::load(Path::new("/nowhere/registry.json")).unwrap_err();
    assert!(error.contains("/nowhere/registry.json"), "{error}");
}
