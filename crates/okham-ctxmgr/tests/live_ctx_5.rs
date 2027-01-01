//! Notes for a step on a real machine: `live_ctx_5 --ignored NAME --nocapture`, with the
//! directory in `NOTES`, whoever asks in `OWNER` and the packaged `objstored`. Not a part of
//! any other run.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::fact;
use okham_core::ipc::{to_json_string, Json};
use okham_core::taint::{Taint, TaintLevel};
use okham_ctxmgr::assemble::Need;
use okham_ctxmgr::item::Kind;
use okham_ctxmgr::shelf::Objstore;
use okham_ctxmgr::store::Store;
use okham_ctxmgr::tokens::estimate;
use std::io::{stdin, BufRead};
use std::path::Path;
use std::time::{Duration, Instant};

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

fn budget() -> u64 {
    std::env::var("BUDGET").map_or(400, |budget| budget.parse().unwrap())
}

/// One note for each line of stdin: who says it, what it is about, the text.
#[test]
#[ignore = "for a test machine"]
fn load() {
    let mut store = open();
    for line in stdin().lock().lines().map(Result::unwrap) {
        let mut parts = line.splitn(3, '\t');
        let mut next = || parts.next().unwrap();
        let (who, about, text) = (next(), next(), next());
        let mut note = fact(text);
        note.source_refs = vec![about.to_string()];
        match who {
            "rule" => note.kind = Kind::Constraint,
            "system" => note.taint = Taint::trusted_system(),
            "outside" => note.taint = Taint::from_level(TaintLevel::External),
            _ => {}
        }
        store.put(&owner(), &note).unwrap();
    }
}

/// Each line of stdin is a question, a tab, and what the right answer is about.
#[test]
#[ignore = "for a test machine"]
fn ask() {
    let mut store = open();
    for line in stdin().lock().lines().map(Result::unwrap) {
        let (query, right) = line.split_once('\t').unwrap();
        let need = Need {
            query: Some(query.to_string()),
            budget_tokens: budget(),
            ..Need::default()
        };
        let start = Instant::now();
        let bundle = store.assemble(&owner(), &need).unwrap();
        let time = start.elapsed();
        let text = to_json_string(&bundle);
        let number = |name: &str| match bundle.get(name) {
            Some(Json::Integer(number)) => *number,
            other => panic!("{name}: {other:?}"),
        };
        println!(
            "right answer {}, {} bytes, {} tokens, {} left out, {time:?}: {query}",
            if text.contains(right) {
                "there"
            } else {
                "MISSING"
            },
            text.len(),
            number("used_tokens"),
            number("dropped_count")
        );
        if std::env::var_os("SHOW").is_some() {
            println!("bundle {text}");
        }
    }
}

/// Each line of stdin is a question. It is asked with many budgets.
#[test]
#[ignore = "for a test machine"]
fn budgets() {
    let mut store = open();
    let (mut asked, mut over, mut fullest) = (0, 0, 0.0_f64);
    let mut times = Vec::new();
    for line in stdin().lock().lines().map(Result::unwrap) {
        for budget_tokens in (150..4000).step_by(271) {
            let need = Need {
                query: Some(line.clone()),
                budget_tokens,
                ..Need::default()
            };
            let start = Instant::now();
            let bundle = store.assemble(&owner(), &need).unwrap();
            times.push(start.elapsed());
            let used = estimate(&to_json_string(&bundle));
            asked += 1;
            over += u32::from(used > budget_tokens);
            fullest = fullest.max(used as f64 / budget_tokens as f64);
        }
    }
    times.sort();
    let last = times.last().copied().unwrap_or(Duration::ZERO);
    println!(
        "{asked} bundles, {over} over the budget, fullest {:.0} %, middle {:?}, slowest {last:?}",
        fullest * 100.0,
        times[times.len() / 2]
    );
}
