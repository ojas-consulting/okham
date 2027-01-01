//! ST-AUD.9 — check the audit log, and write its end down somewhere else.
//!
//! - Clean multi-epoch log reports `VERIFIED` with head hash and record count.
//! - Flipping 1 byte, deleting 1 line, or reordering 2 lines fails naming the exact `seq` and
//!   `segment_epoch`.
//! - Anchor export writes valid signed checkpoint verified against historical chain head.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{lines, numbered, record, Dir};
use okham_audit::anchor::Anchor;
use okham_audit::keys::{FileKey, Signer};
use okham_audit::segments::Segments;
use okham_audit::verify::{verify, Options, Report};
use okham_core::ipc::to_json_string;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn open(dir: &Path) -> Segments {
    let key: Arc<dyn Signer> = Arc::new(FileKey::open_or_create(&dir.join("keys")).unwrap());
    Segments::open(dir, key).unwrap().with_max_bytes(6_000)
}

/// A log of several files, and its open end.
fn log(name: &str, records: i64) -> (Dir, Segments) {
    let dir = Dir::new(name);
    let mut log = open(&dir.0);
    for number in 0..records {
        log.append(vec![numbered(number)]).unwrap();
    }
    (dir, log)
}

fn check(dir: &Path) -> Report {
    verify(dir, &Options::default()).unwrap()
}

/// Change a file as root can.
fn change(dir: &Path, epoch: u64, change: impl FnOnce(&mut Vec<String>)) {
    let mut all = lines(dir, epoch);
    change(&mut all);
    write(dir, epoch, &(all.join("\n") + "\n"));
}

fn write(dir: &Path, epoch: u64, text: &str) {
    let path = dir.join(format!("audit.seg.{epoch}.jsonl"));
    // As a new file, because the old one can be one that only grows.
    let _ = std::process::Command::new("chattr")
        .arg("-a")
        .arg(&path)
        .output();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, text).unwrap();
}

/// `(segment_epoch, seq)` of what is wrong.
fn place(report: &Report) -> (u64, u64) {
    let problem = report.problem.as_ref().expect("something is wrong");
    (problem.epoch, problem.seq)
}

#[test]
fn a_clean_log_is_verified() {
    let (dir, segments) = log("aud9-clean", 30);
    drop(segments);
    // Also after a restart, and after a crash in the middle of a line.
    let mut segments = open(&dir.0);
    segments.append(vec![numbered(30)]).unwrap();
    let head = segments.anchor().unwrap();
    let files = (1..)
        .take_while(|n| dir.0.join(format!("audit.seg.{n}.jsonl")).exists())
        .count() as u64;
    assert!(files > 3);
    let report = check(&dir.0);
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert_eq!(report.status(), "VERIFIED");
    let last = lines(&dir.0, files)
        .last()
        .map(|line| record(line))
        .unwrap();
    let found = report.head.clone().unwrap();
    assert_eq!((found.seq, &found.hash), (last.seq, &last.record_hash));
    assert_eq!((head.seq, &head.record_hash), (last.seq, &last.record_hash));
    assert_eq!(report.records, last.seq);
    assert_eq!(report.warnings, Vec::<String>::new());

    let path = dir.0.join(format!("audit.seg.{files}.jsonl"));
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("{\"audit_id\":\"cut o");
    write(&dir.0, files, &text);
    assert_eq!(place(&check(&dir.0)), (files, last.seq + 1));
    open(&dir.0).append(vec![numbered(31)]).unwrap();
    let report = check(&dir.0);
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert!(
        report.warnings[0].contains("cut off"),
        "{:?}",
        report.warnings
    );
}

#[test]
fn every_change_is_found_at_its_place() {
    let (dir, segments) = log("aud9-changed", 30);
    drop(segments);
    let originals: Vec<_> = (1..4).map(|epoch| lines(&dir.0, epoch)).collect();
    let at = |epoch: u64, index: usize| record(&originals[epoch as usize - 1][index]).seq;
    let restore = |epoch: u64| {
        write(
            &dir.0,
            epoch,
            &(originals[epoch as usize - 1].join("\n") + "\n"),
        );
    };
    assert!(check(&dir.0).problem.is_none());
    for epoch in [1, 2, 3] {
        let last = originals[epoch as usize - 1].len() - 1;
        for index in [0, 2, last] {
            let expected = (epoch, at(epoch, index));
            // Another letter in the middle.
            change(&dir.0, epoch, |all| {
                let middle = all[index].len() / 2;
                let new = if all[index].as_bytes()[middle] == b'0' {
                    "1"
                } else {
                    "0"
                };
                all[index].replace_range(middle..middle + 1, new);
            });
            assert_eq!(place(&check(&dir.0)), expected, "changed {index}");
            restore(epoch);
            // One is gone.
            change(&dir.0, epoch, |all| drop(all.remove(index)));
            let report = check(&dir.0);
            // Whether it was the last one of a file shows in the next file.
            let seq = report.problem.as_ref().unwrap().seq;
            assert_eq!(seq, expected.1, "removed {index} of {epoch}");
            restore(epoch);
            if index < last {
                change(&dir.0, epoch, |all| all.swap(index, index + 1));
                assert_eq!(place(&check(&dir.0)), expected, "swapped {index}");
                restore(epoch);
            }
            // Something between two records.
            change(&dir.0, epoch, |all| all.insert(index, "{}".to_string()));
            assert_eq!(place(&check(&dir.0)), expected, "inserted {index}");
            restore(epoch);
        }
    }
    let path = dir.0.join("audit.seg.2.jsonl");
    let _ = std::process::Command::new("chattr")
        .arg("-a")
        .arg(&path)
        .output();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(place(&check(&dir.0)), (2, at(2, 0)));
}

/// Who has the key of today can write a new log, but not one that begins as the old one.
#[test]
fn a_record_that_was_signed_with_another_key_is_found() {
    let (dir, segments) = log("aud9-key", 3);
    drop(segments);
    let (other, segments) = log("aud9-key2", 3);
    drop(segments);
    let foreign = lines(&other.0, 1);
    change(&dir.0, 1, |all| all[2] = foreign[2].clone());
    assert_eq!(place(&check(&dir.0)), (1, 3));
}

#[test]
fn what_the_end_was_is_kept_elsewhere() {
    let (dir, mut segments) = log("aud9-anchor", 10);
    let early = segments.anchor().unwrap();
    for number in 10..20 {
        segments.append(vec![numbered(number)]).unwrap();
    }
    let late = segments.anchor().unwrap();
    drop(segments);
    // As in the journal, with other text around it.
    let line = |anchor: &Anchor| {
        let json = to_json_string(&anchor.to_json());
        format!("Dec 28 host audit-ingestd[1]: the log ends here: {json}\n")
    };
    let text = format!("some line\n{}{}", line(&early), line(&late));
    let anchors = Anchor::read_all(&text).unwrap();
    assert_eq!(anchors, [early.clone(), late.clone()]);
    let with = |dir: &Path, anchors: &[Anchor]| {
        let options = Options {
            anchors: anchors.to_vec(),
            ..Options::default()
        };
        verify(dir, &options).unwrap()
    };
    let report = with(&dir.0, &anchors);
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert_eq!(report.anchors, 2);

    // Without the anchor nobody sees that the end was cut off.
    let newest = late.segment_epoch;
    let all = lines(&dir.0, newest);
    if all.len() > 1 {
        change(&dir.0, newest, |all| drop(all.pop()));
        assert!(check(&dir.0).problem.is_none());
        let report = with(&dir.0, &anchors);
        assert_eq!(place(&report), (newest, late.seq));
        assert!(report.problem.unwrap().what.contains("cut off"));
    }
    // Nor that the whole log is another one, with a good key.
    let (other, segments) = log("aud9-anchor2", 30);
    drop(segments);
    assert!(check(&other.0).problem.is_none());
    assert_eq!(place(&with(&other.0, &anchors)).1, early.seq);

    // A forged anchor is none.
    let forged = line(&late).replace(&late.record_hash, &early.record_hash);
    let why = Anchor::read_all(&forged).unwrap_err();
    assert!(why.contains("signature"), "{why}");
    assert!(Anchor::read_all("nothing")
        .unwrap_err()
        .contains("no anchor"));
}

#[test]
fn files_that_the_policy_has_deleted_are_no_problem() {
    let (dir, mut segments) = log("aud9-expired", 30);
    std::thread::sleep(Duration::from_millis(20));
    let gone = segments.expire(Duration::from_millis(1)).unwrap();
    assert!(gone > 2);
    let report = check(&dir.0);
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert!(report.first_seq > 1);
    // Once more, by somebody else.
    let path = dir.0.join(format!("audit.seg.{}.jsonl", gone + 1));
    segments.append((0..12).map(numbered).collect()).unwrap();
    segments.append(vec![numbered(1)]).unwrap();
    drop(segments);
    let _ = std::process::Command::new("chattr")
        .arg("-a")
        .arg(&path)
        .output();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(place(&check(&dir.0)).0, gone + 1);
}

#[test]
fn only_the_newer_part_can_be_checked() {
    let (dir, segments) = log("aud9-from", 30);
    drop(segments);
    let from = record(&lines(&dir.0, 3)[1]).seq;
    change(&dir.0, 1, |all| drop(all.remove(1)));
    assert!(check(&dir.0).problem.is_some());
    let options = Options {
        from_seq: from,
        ..Options::default()
    };
    let report = verify(&dir.0, &options).unwrap();
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert_eq!(report.first_seq, from - 1);
}

/// A log without its key goes on with a new one. That is no change of the log, and has to be
/// said nevertheless.
#[test]
fn a_new_key_that_the_old_one_has_not_named_is_a_warning() {
    let (dir, segments) = log("aud9-lost", 2);
    drop(segments);
    std::fs::rename(dir.0.join("keys"), dir.0.join("away")).unwrap();
    open(&dir.0).append(vec![numbered(3)]).unwrap();
    let report = check(&dir.0);
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert!(
        report.warnings[0].contains("audit-key-"),
        "{:?}",
        report.warnings
    );
}

#[test]
fn an_empty_log_is_not_verified() {
    let dir = Dir::new("aud9-empty");
    let report = check(&dir.0);
    assert_eq!((report.status(), report.records), ("FAILED", 0));
}
