//! ST-RLB.13 on a system that has btrfs or ZFS at `/`: what the file system says about room.
//! It writes some 300 MB below `/srv` and removes them again.
//!
//! ```text
//! cargo test -p okham-rollback --test live_gc -- --ignored --test-threads=1
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/live.rs"]
mod live;

use live::{driver, host};
use okham_core::ids::SnapshotId;
use okham_rollback::driver::StorageDriver;
use okham_rollback::scope::Scopes;
use std::sync::Arc;

const MB: u64 = 1 << 20;

fn write(megabytes: u32) {
    host(&format!(
        "mkdir -p /srv/live-gc; head -c {megabytes}M /dev/urandom >/srv/live-gc/file; sync"
    ));
}

fn snapshot(driver: &Arc<dyn StorageDriver>) -> String {
    let scopes = Scopes::default();
    let id = SnapshotId::generate();
    driver.snapshot_create(&id, scopes.list()).unwrap()
}

fn free(driver: &Arc<dyn StorageDriver>) -> u64 {
    driver.settle().unwrap();
    driver.usage().unwrap().free
}

#[test]
#[ignore = "needs a test machine with btrfs or ZFS at /, and changes it"]
fn what_removing_snapshots_would_free_is_what_it_frees() {
    let driver = driver().expect("btrfs or ZFS at /");
    write(100);
    // Two of the same state: only both together free anything.
    let first = snapshot(&driver);
    let second = snapshot(&driver);
    write(50);
    let third = snapshot(&driver);
    write(1);
    let all = [first, second, third];
    let said = driver.would_free(&all).unwrap();
    let mut before = free(&driver);
    let start = before;
    for (reference, said) in all.iter().zip(&said) {
        driver.snapshot_delete(reference).unwrap();
        before = free(&driver);
        let did = before.saturating_sub(start);
        println!("said {said}, did {did}");
        // The file system keeps books about it as well.
        assert!(said.abs_diff(did) < 4 * MB, "said {said}, did {did}");
    }
    assert!(said[0] < 4 * MB, "{said:?}");
    assert!((100 * MB..104 * MB).contains(&said[1]), "{said:?}");
    assert!((150 * MB..156 * MB).contains(&said[2]), "{said:?}");
    assert!(before > start);
    host("rm -r /srv/live-gc");
}

#[test]
#[ignore = "needs a test machine with btrfs or ZFS at /, and changes it"]
fn what_is_set_aside_comes_back_although_there_is_a_snapshot() {
    let driver = driver().expect("btrfs or ZFS at /");
    driver.reserve(0).unwrap();
    let before = free(&driver);
    driver.reserve(200 * MB).unwrap();
    // To say it twice takes no more.
    driver.reserve(200 * MB).unwrap();
    let less = before.abs_diff(free(&driver));
    assert!(less.abs_diff(200 * MB) < 4 * MB, "{less}");
    let snapshot = snapshot(&driver);
    driver.reserve(0).unwrap();
    let less = before.abs_diff(free(&driver));
    assert!(less < 4 * MB, "{less}");
    driver.snapshot_delete(&snapshot).unwrap();
}
