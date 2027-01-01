//! The notes on a real machine: `live_ctx_2 --ignored NAME --nocapture`, with the directory
//! in `NOTES`. Not a part of any other run.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::fact;
use okham_core::ids::MemoryId;
use okham_ctxmgr::store::Store;
use std::io::{stdin, BufRead};
use std::path::PathBuf;
use std::time::Instant;

fn dir() -> PathBuf {
    std::env::var_os("NOTES").expect("NOTES").into()
}

/// Writes until something ends it. Every id that is printed was promised to somebody.
#[test]
#[ignore = "for a test machine"]
fn write_until_killed() {
    let mut store = Store::open(&dir()).unwrap();
    for number in 0.. {
        let put = store.put("uid:0", &fact(&format!("note number {number}")));
        match put {
            Ok(put) => println!("id {}", put.mem_id),
            Err(error) => {
                println!("stopped after {number}: {} {}", error.code, error.message);
                break;
            }
        }
    }
}

/// Every id on stdin has to be there.
#[test]
#[ignore = "for a test machine"]
fn all_are_there() {
    let store = Store::open(&dir()).unwrap();
    let ids: Vec<String> = stdin().lock().lines().map(Result::unwrap).collect();
    let ids = ids.iter().filter_map(|line| line.split("id ").nth(1));
    let mut count = 0;
    for id in ids {
        store.get("uid:0", &MemoryId::parse(id).unwrap()).unwrap();
        count += 1;
    }
    let all = store.list("uid:0", None, false).unwrap().len();
    println!("{count} promised, all there; {all} in the database");
}

/// How long it takes when there are many.
#[test]
#[ignore = "for a test machine"]
fn time_it() {
    let mut store = Store::open(&dir()).unwrap();
    let mut last = None;
    for goal in [100, 1000, 5000] {
        for number in store.list("uid:0", None, false).unwrap().len()..goal {
            let text = format!("service number {number} listens on port {number} of this host");
            last = Some(store.put("uid:0", &fact(&text)).unwrap().mem_id);
        }
        let start = Instant::now();
        for number in 0..20 {
            store
                .put("uid:0", &fact(&format!("one more {goal} {number}")))
                .unwrap();
        }
        let put = start.elapsed() / 20;
        let start = Instant::now();
        store.get("uid:0", last.as_ref().unwrap()).unwrap();
        println!("{goal} notes: put {put:?}, get {:?}", start.elapsed());
    }
}
