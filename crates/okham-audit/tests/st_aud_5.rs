//! ST-AUD.5 — a new file when one is full, and what happens when nothing can be written.
//!
//! - Forced multi-epoch rotation preserves unbroken chain verification across segment
//!   boundaries.
//! - Simulated full-disk/queue-saturated error blocks mutation/grant appends fail-closed while
//!   telemetry emits explicit gap counter.
//! - Config exposes `human_log_ttl_d`, `raw_vault_ttl_d`, and `key_rotation_d`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{event, lines, numbered, record, Dir};
use okham_audit::intake::{is_telemetry, Intake, Limits};
use okham_audit::keys::{FileKey, Signer};
use okham_audit::policy::Policy;
use okham_audit::record::Draft;
use okham_audit::redact::Redactor;
use okham_audit::segments::Segments;
use okham_core::ipc::{json_object, Json};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn log(dir: &Dir, max_bytes: u64) -> Segments {
    let key: Arc<dyn Signer> = Arc::new(FileKey::open_or_create(&dir.0.join("keys")).unwrap());
    Segments::open(&dir.0, key)
        .unwrap()
        .with_max_bytes(max_bytes)
}

fn files(dir: &Dir) -> u64 {
    let names = std::fs::read_dir(&dir.0).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    names.filter(|name| name.starts_with("audit.seg.")).count() as u64
}

fn redactor() -> Redactor {
    Redactor::new(&Policy::default(), b"salt").unwrap()
}

#[test]
fn the_chain_goes_through_all_files() {
    let dir = Dir::new("aud5-rotate");
    let mut segments = log(&dir, 6_000);
    for number in 0..30 {
        segments.append(vec![numbered(number)]).unwrap();
    }
    // A restart does not change that, also right after a file was closed.
    let mut segments = log(&dir, 6_000);
    for number in 30..40 {
        segments.append(vec![numbered(number)]).unwrap();
    }
    let files = files(&dir);
    assert!(files > 5, "{files}");
    let (mut prev, mut seq, mut numbers) = ("0".repeat(64), 0, Vec::new());
    for epoch in 1..=files {
        let lines = lines(&dir.0, epoch);
        let size: usize = lines.iter().map(|line| line.len() + 1).sum();
        assert!(size <= 6_000 + 1_200, "{epoch}: {size}");
        for (index, line) in lines.iter().enumerate() {
            let record = record(line);
            seq += 1;
            assert_eq!((record.segment_epoch, record.seq), (epoch, seq));
            assert_eq!(record.prev_hash, prev);
            prev = record.record_hash.clone();
            let kind = record.draft.event_type.as_str();
            assert_eq!(kind == "audit.opened", index == 0, "{line}");
            let is_last = index + 1 == lines.len() && epoch < files;
            assert_eq!(kind == "audit.sealed", is_last, "{line}");
            if is_last {
                let records = record.draft.detail.get("records").and_then(Json::as_i64);
                assert_eq!(records, Some(index as i64));
            }
            numbers.extend(record.draft.detail.get("n").and_then(Json::as_i64));
        }
    }
    assert_eq!(numbers, (0..40).collect::<Vec<_>>());
}

#[test]
fn old_files_go_and_the_log_says_which() {
    let dir = Dir::new("aud5-old");
    let mut segments = log(&dir, 3_000);
    for number in 0..12 {
        segments.append(vec![numbered(number)]).unwrap();
    }
    let before = files(&dir);
    assert!(before >= 4);
    let mut segments = segments.with_max_bytes(1 << 20);
    // Nothing is old enough.
    assert_eq!(segments.expire(Duration::from_secs(3600)).unwrap(), 0);
    let last = record(lines(&dir.0, before - 1).last().unwrap());
    let gone = segments.expire(Duration::ZERO).unwrap();
    assert_eq!(gone, before - 1);
    // The file that is written now stays, and says what was there.
    let kept = lines(&dir.0, before);
    let expired = record(kept.last().unwrap());
    assert_eq!(expired.draft.event_type, "audit.expired");
    let detail = &expired.draft.detail;
    assert_eq!(
        detail.get("last_epoch").and_then(Json::as_i64),
        Some(before as i64 - 1)
    );
    assert_eq!(
        detail.get("last_hash").and_then(Json::as_str),
        Some(last.record_hash.as_str())
    );
    assert_eq!(record(&kept[0]).prev_hash, last.record_hash);
    assert_eq!(segments.expire(Duration::ZERO).unwrap(), 0);
}

#[test]
fn who_changes_something_waits_and_is_refused_if_it_is_not_on_the_disk() {
    let dir = Dir::new("aud5-full");
    let log_dir = Dir(dir.0.join("log"));
    std::fs::create_dir(&log_dir.0).unwrap();
    let mut segments = log(&log_dir, 1 << 20);
    let write = move |drafts: Vec<Draft>| segments.append(drafts).map(drop);
    let intake = Intake::start(
        redactor(),
        Limits::default(),
        Box::new(write),
        Box::new(|| true),
    );
    intake
        .append(
            event("grant.approved", json_object([("n", 1.into())])),
            "capsd",
        )
        .unwrap();
    assert_eq!(lines(&log_dir.0, 1).len(), 2);

    // The disk is gone.
    let aside = dir.0.join("aside");
    std::fs::rename(&log_dir.0, &aside).unwrap();
    std::fs::write(&log_dir.0, "").unwrap();
    let error = intake
        .append(event("step.started", Json::Null), "planbusd")
        .unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.retryable),
        ("AUDIT_UNAVAILABLE", true)
    );
    // What only was read goes on, and is counted.
    for _ in 0..3 {
        intake
            .append(event("query.asked", Json::Null), "objstored")
            .unwrap();
    }
    intake.settle();
    let state = intake.state();
    assert_eq!((state.failed, state.missing), (1, 3));

    std::fs::remove_file(&log_dir.0).unwrap();
    std::fs::rename(&aside, &log_dir.0).unwrap();
    intake
        .append(event("step.started", Json::Null), "planbusd")
        .unwrap();
    let lines = lines(&log_dir.0, 1);
    let gap = record(&lines[lines.len() - 2]);
    assert_eq!(gap.draft.event_type, "audit.gap_detected");
    assert_eq!(
        gap.draft.summary_prose,
        "Events of objstored are missing here, 3 of them. What they were is not known."
    );
    assert_eq!(intake.state().missing, 0);
}

/// A disk that takes as long as the test wants.
fn slow() -> (
    Box<okham_audit::intake::Write>,
    std::sync::mpsc::Sender<()>,
    Arc<Mutex<Vec<Draft>>>,
) {
    let (go, wait): (_, Receiver<()>) = channel();
    let written: Arc<Mutex<Vec<Draft>>> = Arc::default();
    let to = Arc::clone(&written);
    let write = move |drafts: Vec<Draft>| {
        let _ = wait.recv();
        to.lock().unwrap().extend(drafts);
        Ok(())
    };
    (Box::new(write), go, written)
}

#[test]
fn a_full_queue_holds_nobody_up_for_long() {
    let (write, go, written) = slow();
    let limits = Limits {
        queue: 20,
        wait: Duration::from_secs(2),
        ..Limits::default()
    };
    let intake = Arc::new(Intake::start(redactor(), limits, write, Box::new(|| true)));
    // If this test fails, the disk has to go on before `intake` waits for it.
    let go = go;
    // The disk is busy with one event before the others come.
    intake
        .append(event("query.asked", Json::Null), "objstored")
        .unwrap();
    while intake.state().queued > 0 {
        std::thread::yield_now();
    }
    // A reader never waits. When the queue is nearly full, what it asks is only counted.
    let started = Instant::now();
    for _ in 0..50 {
        intake
            .append(event("query.asked", Json::Null), "objstored")
            .unwrap();
    }
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert!(intake.state().missing >= 30, "{:?}", intake.state());
    // There still is room for a change, and it fails when nothing is written in time.
    let error = intake
        .append(event("step.started", Json::Null), "planbusd")
        .unwrap_err();
    assert_eq!(error.code, "AUDIT_UNAVAILABLE");
    assert!(started.elapsed() < Duration::from_secs(10));
    drop(go);
    intake.settle();
    intake
        .append(event("step.started", Json::Null), "planbusd")
        .unwrap();
    let written = written.lock().unwrap();
    let count = |kind: &str| {
        written
            .iter()
            .filter(|draft| draft.event_type == kind)
            .count() as i64
    };
    let missing: i64 = written
        .iter()
        .filter(|draft| draft.event_type == "audit.gap_detected")
        .map(|draft| draft.detail.get("missing").and_then(Json::as_i64).unwrap())
        .sum();
    assert_eq!(count("query.asked") + missing, 51);
}

#[test]
fn before_the_disk_is_full_only_changes_are_written() {
    let written: Arc<Mutex<Vec<Draft>>> = Arc::default();
    let to = Arc::clone(&written);
    let write = move |drafts: Vec<Draft>| {
        to.lock().unwrap().extend(drafts);
        Ok(())
    };
    let intake = Intake::start(
        redactor(),
        Limits::default(),
        Box::new(write),
        Box::new(|| false),
    );
    intake
        .append(event("query.asked", Json::Null), "objstored")
        .unwrap();
    intake
        .append(event("grant.denied", Json::Null), "capsd")
        .unwrap();
    intake.settle();
    let kinds: Vec<_> = written
        .lock()
        .unwrap()
        .iter()
        .map(|draft| draft.event_type.clone())
        .collect();
    assert_eq!(kinds, ["grant.denied"]);
    assert_eq!(intake.state().missing, 1);
}

#[test]
fn many_at_once_share_one_write() {
    let (write, go, written) = slow();
    let intake = Arc::new(Intake::start(
        redactor(),
        Limits::default(),
        write,
        Box::new(|| true),
    ));
    let threads: Vec<_> = (0..40)
        .map(|_| {
            let intake = Arc::clone(&intake);
            std::thread::spawn(move || intake.append(event("step.started", Json::Null), "planbusd"))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    // One write is under way with the first, and all others go in the next.
    go.send(()).unwrap();
    go.send(()).unwrap();
    for thread in threads {
        thread.join().unwrap().unwrap();
    }
    assert_eq!(written.lock().unwrap().len(), 40);
}

#[test]
fn what_nobody_knows_counts_as_a_change() {
    assert!(is_telemetry("query.asked"));
    for kind in [
        "grant.approved",
        "step.started",
        "taint.blocked",
        "query.refused",
        "new.thing",
    ] {
        assert!(!is_telemetry(kind), "{kind}");
    }
    let policy = Policy::default();
    assert_eq!(
        (
            policy.human_log_ttl_d,
            policy.raw_vault_ttl_d,
            policy.key_rotation_d
        ),
        (365, 30, 30)
    );
}
