//! The archive on a real machine: `live_ctx_4 --ignored NAME --nocapture`, with the directory
//! in `NOTES` and the packaged `objstored`. Not a part of any other run.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::fact;
use okham_core::ids::MemoryId;
use okham_ctxmgr::shelf::Objstore;
use okham_ctxmgr::store::Store;
use std::io::{stdin, BufRead};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn open() -> (Store, PathBuf) {
    let dir = PathBuf::from(std::env::var_os("NOTES").expect("NOTES"));
    let mut store = Store::open(&dir).unwrap();
    let socket = Path::new("/run/okham/objstore/objstore.sock");
    let quota = std::env::var("QUOTA").map_or(2 << 20, |quota| quota.parse().unwrap());
    store.use_shelf(Box::new(Objstore::new(socket)), quota);
    (store, dir)
}

/// Every line of stdin becomes a note that no longer holds, again and again.
#[test]
#[ignore = "for a test machine"]
fn flood() {
    let (mut store, dir) = open();
    let lines: Vec<String> = stdin().lock().lines().map(Result::unwrap).collect();
    let goal: usize = std::env::var("COUNT").unwrap().parse().unwrap();
    let (start, mut slowest) = (Instant::now(), std::time::Duration::ZERO);
    let mut most = 0;
    for number in 0..goal {
        let text = format!("{number}: {}", lines[number % lines.len()]);
        let one = Instant::now();
        let id = match store.put("uid:0", &fact(&text)) {
            Ok(put) => put.mem_id,
            Err(error) => {
                println!("stopped after {number}: {} {}", error.code, error.message);
                return;
            }
        };
        slowest = slowest.max(one.elapsed());
        store.invalidate("uid:0", &id, "old").unwrap();
        println!("id {id} {number}");
        if number % 100 == 0 {
            let size = |name| std::fs::metadata(dir.join(name)).map_or(0, |file| file.len());
            let sizes = ["ctx.db", "ctx.db-wal", "index.db", "index.db-wal"].map(size);
            most = most.max(sizes.iter().sum());
        }
    }
    println!(
        "{goal} in {:?}, slowest {slowest:?}, most bytes {most}",
        start.elapsed()
    );
}

/// Every `id` of stdin has to be there with all of its text.
#[test]
#[ignore = "for a test machine"]
fn whole() {
    let (store, _) = open();
    let (mut count, mut archived) = (0, 0);
    let start = Instant::now();
    for line in stdin().lock().lines().map(Result::unwrap) {
        let Some(rest) = line.split("id ").nth(1) else {
            continue;
        };
        let (id, number) = rest.split_once(' ').unwrap();
        let id = MemoryId::parse(id).unwrap();
        let item = store.original("uid:0", &id).unwrap();
        assert!(item.content.starts_with(&format!("{number}: ")) && !item.content.contains('…'));
        archived += u32::from(store.get("uid:0", &id).unwrap().source_refs.len() == 1);
        count += 1;
    }
    println!(
        "{count} notes whole, {archived} of them from an archive, {:?}",
        start.elapsed()
    );
}
