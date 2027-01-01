//! ST-AUD.4 on a real machine: writes `AUD_COUNT` records into `AUD_DIR`, `AUD_BATCH` at a time.
//! Other programs then try to change them, and `kill -9` ends it in the middle.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::numbered;
use okham_audit::keys::{FileKey, Signer};
use okham_audit::segments::Segments;
use std::sync::Arc;
use std::time::Instant;

#[test]
#[ignore = "writes where it is told to"]
fn write_many_records() {
    let number = |name: &str| std::env::var(name).unwrap().parse::<i64>().unwrap();
    let dir = std::path::PathBuf::from(std::env::var("AUD_DIR").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let key: Arc<dyn Signer> = Arc::new(FileKey::open_or_create(&dir.join("keys")).unwrap());
    let mut log = Segments::open(&dir, key).unwrap();
    println!("notes: {:?}", log.notes());
    let (count, batch) = (number("AUD_COUNT"), number("AUD_BATCH"));
    let mut times = Vec::new();
    for start in 0..count / batch {
        let drafts = (0..batch).map(|n| numbered(start * batch + n)).collect();
        let started = Instant::now();
        let last = log.append(drafts).unwrap().pop().unwrap();
        times.push(started.elapsed().as_micros());
        // Whoever reads this was told that it is on the disk.
        std::fs::write(dir.join("told"), last.seq.to_string()).unwrap();
    }
    times.sort_unstable();
    let at = |share: usize| times[(times.len() - 1) * share / 100];
    println!(
        "{count} records, {batch} at a time: median {} µs, 95 % within {} µs, at most {} µs",
        at(50),
        at(95),
        at(100)
    );
}
