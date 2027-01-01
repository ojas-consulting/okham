//! The search on a real machine: `live_ctx_3 --ignored NAME --nocapture`, with the directory
//! in `NOTES`. Not a part of any other run.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::fact;
use okham_ctxmgr::search::Ask;
use okham_ctxmgr::store::Store;
use std::io::{stdin, BufRead};
use std::time::Instant;

fn open() -> Store {
    let start = Instant::now();
    let dir = std::env::var_os("NOTES").expect("NOTES");
    let store = Store::open(dir.as_ref()).unwrap();
    println!(
        "open {:?}, index made again: {:?}",
        start.elapsed(),
        store.rebuilt()
    );
    store
}

/// One note for each line of stdin: what it is about, a tab, the text.
#[test]
#[ignore = "for a test machine"]
fn load() {
    let mut store = open();
    for line in stdin().lock().lines() {
        let line = line.unwrap();
        let (source, text) = line.split_once('\t').unwrap();
        let mut note = fact(text);
        note.source_refs = vec![source.to_string()];
        store.put("uid:0", &note).unwrap();
    }
}

/// Each line of stdin is a question, a tab, and what the right answer is about.
#[test]
#[ignore = "for a test machine"]
fn ask() {
    let mut store = open();
    for line in stdin().lock().lines() {
        let line = line.unwrap();
        let (query, right) = line.split_once('\t').unwrap();
        let ask = Ask {
            limit: 5,
            ..Ask::new(query)
        };
        let start = Instant::now();
        let hits = store.search("uid:0", &ask).unwrap();
        let time = start.elapsed();
        let place = hits.iter().position(|hit| hit.source_refs[0] == right);
        let bytes: usize = hits
            .iter()
            .map(|hit| hit.content.len() + hit.source_refs[0].len())
            .sum();
        println!(
            "place {:?} of {}, {bytes} bytes, {time:?}: {query}",
            place.map(|p| p + 1),
            hits.len()
        );
    }
}
