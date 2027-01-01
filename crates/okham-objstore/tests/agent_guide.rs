//! `share/agent-guide.md` is a few lines for the instructions of an agent, and
//! `share/agent-reference.md` has all tables. Neither is given to an agent unless somebody
//! does that. They only help while they are true.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use std::collections::BTreeMap;

fn share(name: &str) -> String {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../share");
    std::fs::read_to_string(format!("{dir}/{name}")).expect(name)
}

/// `- files(path, name): ...` as a table and its columns.
fn tables(reference: &str) -> BTreeMap<String, Vec<String>> {
    let lines = reference.lines().filter_map(|line| line.strip_prefix("- "));
    let tables = lines.filter_map(|line| {
        let (name, rest) = line.split_once('(')?;
        let word = |name: &str| name.chars().all(|c| c.is_ascii_lowercase() || c == '_');
        let columns = rest.split_once(')')?.0;
        word(name).then(|| {
            let columns = columns.split(',').map(|column| column.trim().to_string());
            (name.to_string(), columns.collect())
        })
    });
    tables.collect()
}

#[test]
fn it_names_every_table_and_only_columns_that_exist() {
    let daemon = Daemon::start("guide");
    let told = tables(&share("agent-reference.md"));
    let (_, all) = daemon.obj(&["schema"]);
    let mut all: Vec<_> = list(&all, "tables")
        .iter()
        .map(|t| text(t, "name"))
        .collect();
    all.sort();
    assert_eq!(told.keys().cloned().collect::<Vec<_>>(), all);
    for (table, columns) in told {
        let (_, schema) = daemon.obj(&["schema", &table]);
        let real: Vec<_> = list(&schema, "columns")
            .iter()
            .map(|column| text(column, "name"))
            .collect();
        for column in columns {
            assert!(real.contains(&column), "{table} has no column {column}");
        }
    }
}

#[test]
fn it_names_every_command_for_agents_as_that_command_does() {
    let guide = share("agent-reference.md");
    let plan = include_str!("../../okham-planbus/src/cli.rs");
    let cap = include_str!("../../okham-caps/src/cli.rs");
    for (help, command) in [
        (plan, "plan submit --step='"),
        (plan, "plan dry-run"),
        (plan, "plan confirm PLAN"),
        (cap, "cap task run --manifest=FILE -- COMMAND"),
    ] {
        assert!(guide.contains(command), "the reference has no {command}");
        let known = command.trim_end_matches(" -- COMMAND");
        assert!(help.contains(known), "there is no {known}");
    }
}

#[test]
fn the_guide_is_a_few_lines_and_its_query_works() {
    let guide = share("agent-guide.md");
    // Every call of a model reads it again. The reference in its place cost more than it
    // saved, see testbed/with-and-without on the branch of the comparison.
    assert!(guide.len() < 700, "{}", guide.len());
    let query = guide
        .split("obj \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next());
    let daemon = Daemon::start("short-guide");
    let (code, answer) = daemon.obj(&[query.unwrap()]);
    assert_eq!(code, 0, "{answer:?}");
}

#[test]
fn both_are_installed_and_nothing_gives_them_to_an_agent() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let read = |file: &str| std::fs::read_to_string(format!("{root}/{file}")).unwrap();
    let installed = read("debian/okham-common.install");
    for file in ["share/agent-guide.md", "share/agent-reference.md"] {
        assert!(installed.contains(file), "{file}");
    }
    assert!(read("testbed/README.md").contains("Neither is on by default"));
}
