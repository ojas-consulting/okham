//! ST-AUD.4 — signed records in files that only grow.
//!
//! - Every written record links `prev_hash` to prior `record_hash` and validates with the
//!   public Ed25519 key.
//! - `chattr +a` helper sets append-only flag cleanly on supported filesystems (logs clear
//!   note if tmpfs in tests).
//! - Unprivileged task cannot unlink or truncate active segment files.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{lines, numbered, record, Dir};
use okham_audit::canonical::{canonical, record_hash};
use okham_audit::keys::{FileKey, Signer};
use okham_audit::segments::{append_only, same_volume, Segments};
use okham_core::ipc::Json;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

fn key(dir: &Dir) -> Arc<dyn Signer> {
    let keys = dir.0.join("keys");
    Arc::new(FileKey::open_or_create(&keys).unwrap())
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn every_record_is_signed_and_names_the_one_before() {
    let dir = Dir::new("aud4-chain");
    let key = key(&dir);
    let mut log = Segments::open(&dir.0, key.clone()).unwrap();
    let mut made = Vec::new();
    for number in 0..5 {
        made.extend(log.append(vec![numbered(number)]).unwrap());
    }
    made.extend(log.append((5..9).map(numbered).collect()).unwrap());
    let lines = lines(&dir.0, 1);
    // The first one says who signs from here on.
    let first = record(&lines[0]);
    assert_eq!(first.draft.event_type, "audit.opened");
    let public = first.draft.detail.get("public_key").and_then(Json::as_str);
    assert_eq!(public, Some(key.public_hex().as_str()));
    assert_eq!(
        (first.seq, first.prev_hash.as_str()),
        (1, "0".repeat(64).as_str())
    );

    let mut prev = first.record_hash.clone();
    assert_eq!(lines.len(), 10);
    for (line, made) in lines[1..].iter().zip(&made) {
        let read = record(line);
        assert_eq!(&read, made);
        assert_eq!(canonical(&read.to_json()), *line);
        assert_eq!(read.prev_hash, prev);
        assert_eq!(read.record_hash, record_hash(&read.to_json()));
        assert!(read.is_signed_by(&key.public()));
        prev = read.record_hash;
    }
    let seqs: Vec<u64> = lines.iter().map(|line| record(line).seq).collect();
    assert_eq!(seqs, (1..=10).collect::<Vec<_>>());
}

#[test]
fn after_a_restart_the_chain_goes_on() {
    let dir = Dir::new("aud4-again");
    let key = key(&dir);
    let last = {
        let mut log = Segments::open(&dir.0, key.clone()).unwrap();
        log.append(vec![numbered(1)]).unwrap().remove(0)
    };
    // The key is the same one, too.
    let again = self::key(&dir);
    assert_eq!(
        (again.key_id(), again.public_hex()),
        (key.key_id(), key.public_hex())
    );
    let mut log = Segments::open(&dir.0, again).unwrap();
    let next = log.append(vec![numbered(2)]).unwrap().remove(0);
    assert_eq!((next.prev_hash, next.seq), (last.record_hash, last.seq + 1));
    assert_eq!(lines(&dir.0, 1).len(), 3);
}

#[test]
fn a_line_that_was_cut_off_is_named_and_not_hidden() {
    let dir = Dir::new("aud4-torn");
    let key = key(&dir);
    let last = {
        let mut log = Segments::open(&dir.0, key.clone()).unwrap();
        log.append(vec![numbered(1)]).unwrap().remove(0)
    };
    let mut file = std::fs::OpenOptions::new();
    let mut file = file
        .append(true)
        .open(dir.0.join("audit.seg.1.jsonl"))
        .unwrap();
    file.write_all(b"{\"actor\":{\"id\":\"ha").unwrap();
    let mut log = Segments::open(&dir.0, key).unwrap();
    let next = log.append(vec![numbered(2)]).unwrap().remove(0);
    // What is there cannot be taken away, so a new file begins and says what is at the end
    // of the old one.
    assert_eq!(lines(&dir.0, 1).len(), 3);
    let opened = record(&lines(&dir.0, 2)[0]);
    assert_eq!(opened.draft.event_type, "audit.opened");
    assert_eq!(
        (opened.prev_hash, opened.seq),
        (last.record_hash, last.seq + 1)
    );
    let torn = opened.draft.detail.get("cut_off").unwrap();
    assert_eq!(torn.get("bytes").and_then(Json::as_i64), Some(18));
    assert_eq!(
        torn.get("sha256").and_then(Json::as_str).map(str::len),
        Some(64)
    );
    assert!(
        opened.draft.summary_prose.contains("18 bytes"),
        "{}",
        opened.draft.summary_prose
    );
    assert_eq!((next.segment_epoch, next.seq), (2, last.seq + 2));
}

#[test]
fn others_cannot_read_the_key_or_touch_the_log() {
    let dir = Dir::new("aud4-modes");
    let key = key(&dir);
    let mut log = Segments::open(&dir.0, key.clone()).unwrap();
    log.append(vec![numbered(1)]).unwrap();
    let id = key.key_id();
    assert_eq!(mode(&dir.0.join("keys")), 0o700);
    assert_eq!(mode(&dir.0.join(format!("keys/{id}.key"))), 0o400);
    assert_eq!(mode(&dir.0.join("audit.seg.1.jsonl")), 0o640);
    assert_eq!(mode(&dir.0), 0o750);
    assert!(!format!("{key:?}")
        .contains(&std::fs::read_to_string(dir.0.join(format!("keys/{id}.key"))).unwrap()));

    // A key that others can read may be known to anybody.
    let path = dir.0.join(format!("keys/{id}.key"));
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o444)).unwrap();
    let error = FileKey::open_or_create(&dir.0.join("keys")).unwrap_err();
    assert!(error.contains("others can read"), "{error}");
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o400)).unwrap();

    // Nor is anything written through a link that somebody left there.
    let other = Dir::new("aud4-link");
    std::os::unix::fs::symlink("/etc/passwd", other.0.join("audit.seg.1.jsonl")).unwrap();
    assert!(Segments::open(&other.0, key.clone()).is_err());
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&other.0, &link).unwrap();
    assert!(Segments::open(&link, key).unwrap_err().contains("link"));
}

#[test]
fn a_log_can_only_grow_where_the_file_system_knows_that() {
    let dir = Dir::new("aud4-append");
    let path = dir.0.join("x");
    let file = std::fs::File::create(&path).unwrap();
    // Without root, or on a tmpfs, there is a sentence for the journal and no error.
    match append_only(&file) {
        Ok(()) => {
            let truncated = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path);
            assert!(truncated.is_err());
            assert!(std::fs::remove_file(&path).is_err());
            assert!(std::fs::OpenOptions::new().append(true).open(&path).is_ok());
        }
        Err(note) => assert!(note.contains("not append-only"), "{note}"),
    }
}

#[test]
fn a_log_in_a_volume_that_an_undo_swaps_is_found() {
    let dir = Dir::new("aud4-volume");
    let below = dir.0.join("audit");
    std::fs::create_dir(&below).unwrap();
    let scope = dir.0.join("etc");
    std::fs::create_dir(&scope).unwrap();
    assert_eq!(
        same_volume(&below, &["/proc".into(), scope.clone()]),
        Some(scope)
    );
    assert_eq!(
        same_volume(&below, &["/proc".into(), "/no/such".into()]),
        None
    );
}

#[test]
fn what_somebody_took_away_or_put_there_is_named() {
    let dir = Dir::new("aud4-taken");
    let key = key(&dir);
    let mut log = Segments::open(&dir.0, key.clone()).unwrap();
    log.append((1..5).map(numbered).collect()).unwrap();
    // While the daemon runs, it knows what it wrote.
    let path = dir.0.join("audit.seg.1.jsonl");
    let old = lines(&dir.0, 1);
    let _ = std::process::Command::new("chattr")
        .arg("-a")
        .arg(&path)
        .output();
    std::fs::write(&path, format!("{}\n{}\n", old[0], old[1])).unwrap();
    let next = log.append(vec![numbered(5)]).unwrap().remove(0);
    let opened = record(&lines(&dir.0, 2)[0]);
    assert_eq!(
        opened.draft.detail.get("missing_records"),
        Some(&Json::from(3))
    );
    assert!(opened
        .draft
        .summary_prose
        .contains("3 records before it are missing"));
    assert_eq!((opened.seq, next.seq), (6, 7));
    assert_eq!(opened.prev_hash, record(&old[4]).record_hash);

    // Whole lines that are no records do not come from a crash.
    let path = dir.0.join("audit.seg.2.jsonl");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    writeln!(file, "{}", old[1]).unwrap();
    let next = log.append(vec![numbered(6)]).unwrap().remove(0);
    let opened = record(&lines(&dir.0, 3)[0]);
    let damaged = opened.draft.detail.get("damaged").unwrap();
    assert_eq!(
        damaged.get("bytes").and_then(Json::as_i64),
        Some(old[1].len() as i64 + 1)
    );
    assert!(opened.draft.detail.get("cut_off").is_none());
    assert!(opened
        .draft
        .summary_prose
        .contains("Nothing of the audit log leaves such a thing"));
    assert_eq!(next.seq, 9);
}

#[test]
fn a_foreign_key_ends_nothing_and_is_seen() {
    // Somebody took the key away: the log goes on, and says that the key is a new one.
    let dir = Dir::new("aud4-newkey");
    let first = key(&dir);
    let mut log = Segments::open(&dir.0, first.clone()).unwrap();
    log.append(vec![numbered(1)]).unwrap();
    drop(log);
    std::fs::remove_dir_all(dir.0.join("keys")).unwrap();
    let second = key(&dir);
    assert_ne!(first.key_id(), second.key_id());
    let mut log = Segments::open(&dir.0, second.clone()).unwrap();
    let made = log.append(vec![numbered(2)]).unwrap().remove(0);
    let opened = record(&lines(&dir.0, 2)[0]);
    assert_eq!(
        opened.draft.detail.get("key_lost"),
        Some(&Json::from(first.key_id()))
    );
    assert!(
        opened.draft.summary_prose.contains("lost"),
        "{}",
        opened.draft.summary_prose
    );
    assert!(opened.is_signed_by(&second.public()) && made.is_signed_by(&second.public()));
}
