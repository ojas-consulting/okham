//! ST-AUD.5 on a real machine: a disk that really gets full, in `AUD_DIR`, a small file system.
//! `AUD_FILL` is a file on it that takes the last room and is deleted again.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::event;
use okham_audit::intake::{Intake, Limits};
use okham_audit::keys::{FileKey, Signer};
use okham_audit::policy::Policy;
use okham_audit::redact::Redactor;
use okham_audit::segments::Segments;
use okham_core::ipc::json_object;
use std::sync::Arc;
use std::time::Instant;

#[test]
#[ignore = "fills a disk"]
fn a_disk_that_gets_full() {
    let dir = std::path::PathBuf::from(std::env::var("AUD_DIR").unwrap());
    let fill = std::path::PathBuf::from(std::env::var("AUD_FILL").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let key: Arc<dyn Signer> = Arc::new(FileKey::open_or_create(&dir.join("keys")).unwrap());
    let mut log = Segments::open(&dir, key).unwrap().with_max_bytes(300_000);
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let write = Box::new(move |drafts| log.append(drafts).map(drop));
    let intake = Arc::new(Intake::start(
        redactor,
        Limits::default(),
        write,
        Box::new(|| true),
    ));
    let note =
        |kind: &str, n: i64| intake.append(event(kind, json_object([("n", n.into())])), "test");
    let started = Instant::now();
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let intake = Arc::clone(&intake);
            std::thread::spawn(move || {
                (0..200)
                    .filter(|n| {
                        intake
                            .append(
                                event("step.started", json_object([("n", (*n).into())])),
                                "test",
                            )
                            .is_ok()
                    })
                    .count()
            })
        })
        .collect();
    let good: usize = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .sum();
    println!(
        "{good} changes by 16 at once: {} µs each",
        started.elapsed().as_micros() / 3_200
    );

    let full = std::process::Command::new("dd")
        .args(["if=/dev/zero", "bs=1000"])
        .arg(format!("of={}", fill.display()))
        .output()
        .unwrap();
    println!(
        "dd: {}",
        String::from_utf8_lossy(&full.stderr)
            .lines()
            .next()
            .unwrap()
    );
    let (mut good, mut bad, mut why) = (0, 0, String::new());
    for n in 0..200 {
        match note("step.started", n) {
            Ok(()) => good += 1,
            Err(error) => (bad, why) = (bad + 1, error.message),
        }
        note("query.asked", n).unwrap();
    }
    intake.settle();
    println!(
        "full: {good} changes written, {bad} refused: {why} {:?}",
        intake.state()
    );
    std::fs::remove_file(&fill).unwrap();
    note("step.started", 1).unwrap();
    println!("room again: {:?}", intake.state());
    assert!(bad > 0);
}
