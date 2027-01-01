//! Notes put together on a real machine: `live_ctx_6 --ignored NAME --nocapture`, with the
//! directory in `NOTES` and whoever asks in `OWNER`. Not a part of any other run.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::fact;
use okham_core::ids::TaskId;
use okham_core::ipc::{to_json_string, Json};
use okham_core::taint::{Taint, TaintLevel};
use okham_ctxmgr::assemble::Need;
use okham_ctxmgr::compact::Compact;
use okham_ctxmgr::shelf::Objstore;
use okham_ctxmgr::store::Store;
use std::io::{stdin, BufRead};
use std::path::Path;
use std::time::Instant;

fn open() -> Store {
    let dir = std::env::var_os("NOTES").expect("NOTES");
    let mut store = Store::open(dir.as_ref()).unwrap();
    let socket = Path::new("/run/okham/objstore/objstore.sock");
    store.use_shelf(Box::new(Objstore::new(socket)), 1 << 30);
    store
}

fn owner() -> String {
    std::env::var("OWNER").unwrap_or_else(|_| "uid:0".to_string())
}

fn task() -> TaskId {
    TaskId::parse(&std::env::var("TASK").expect("TASK")).unwrap()
}

/// Each line of stdin: who says it, what it is about, the text, and maybe a short form.
#[test]
#[ignore = "for a test machine"]
fn load() {
    let mut store = open();
    for line in stdin().lock().lines().map(Result::unwrap) {
        let parts: Vec<&str> = line.split('\t').collect();
        let mut note = fact(parts[2]);
        note.task_id = Some(task());
        note.source_refs = vec![parts[1].to_string()];
        note.summary = parts.get(3).map(|short| (*short).to_string());
        match parts[0] {
            "system" => note.taint = Taint::trusted_system(),
            "outside" => note.taint = Taint::from_level(TaintLevel::External),
            _ => {}
        }
        store.put(&owner(), &note).unwrap();
    }
}

/// The older notes of the task become one. `WRITTEN`: with this summary.
#[test]
#[ignore = "for a test machine"]
fn compact() {
    let mut store = open();
    let mut what = Compact {
        task_id: Some(task()),
        target_tokens: std::env::var("TARGET").map_or(400, |target| target.parse().unwrap()),
        summary: std::env::var("WRITTEN").ok(),
        ..Compact::default()
    };
    // Everything, also from outside.
    if std::env::var_os("ALL").is_some() {
        let all = store.list(&owner(), Some(&task()), false).unwrap();
        what.ids = all.into_iter().rev().map(|item| item.mem_id).collect();
    }
    let start = Instant::now();
    match store.compact(&owner(), &what) {
        Ok(done) => println!(
            "compacted {} notes in {:?}, {} left, {} tokens saved, taint {}, handle {}",
            done.compacted.len(),
            start.elapsed(),
            done.left,
            done.saved_tokens,
            done.taint.level().name(),
            done.raw_handle.as_deref().unwrap_or("none")
        ),
        Err(error) => println!("refused {}: {}", error.code, error.message),
    }
}

/// What a bundle takes for each question of stdin (a tab, and what has to be in it).
#[test]
#[ignore = "for a test machine"]
fn ask() {
    let mut store = open();
    for line in stdin().lock().lines().map(Result::unwrap) {
        let (query, right) = line.split_once('\t').unwrap();
        let need = Need {
            query: (!query.is_empty()).then(|| query.to_string()),
            task_id: query.is_empty().then(task),
            budget_tokens: 4000,
            ..Need::default()
        };
        let bundle = store.assemble(&owner(), &need).unwrap();
        let text = to_json_string(&bundle);
        let Some(Json::Integer(used)) = bundle.get("used_tokens") else {
            panic!("{text}")
        };
        println!(
            "{} bytes, {used} tokens, answer {}: {}",
            text.len(),
            if text.contains(right) {
                "there"
            } else {
                "MISSING"
            },
            if query.is_empty() {
                "all of the task"
            } else {
                query
            }
        );
    }
}

/// Every note that there ever was, one JSON object on a line, by its first text.
#[test]
#[ignore = "for a test machine"]
fn originals() {
    let store = open();
    for item in store.list(&owner(), None, true).unwrap() {
        let item = store.original(&owner(), &item.mem_id).unwrap();
        println!("item {} {}", item.mem_id, item.content);
    }
}
