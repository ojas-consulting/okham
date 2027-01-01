//! ST-CORE.10 — Phase 1–2 unsigned local JSONL `AuditSink`.
//!
//! Acceptance criteria (STORIES.md):
//! - Concurrent appends produce intact, parseable JSONL lines carrying
//!   `event_id`, `ts`, `task_id` and `schema`.
//! - Files are created with mode `0640`, and symlink targets are rejected.
//! - Swapping sinks behind `Box<dyn AuditSink>` changes nothing for the caller.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(unix)]

use okham_core::audit_sink::LocalJsonlAuditSink;
use okham_core::ids::{EventId, TaskId};
use okham_core::ipc::{parse_json, Json};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink};
use std::collections::HashSet;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MIB: u64 = 1024 * 1024;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("okham-st-core-10-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn event(detail: &str) -> AuditEvent {
    AuditEvent::new(
        &TaskId::generate(),
        "step.succeeded",
        Json::String(detail.to_string()),
    )
}

fn records(path: &Path) -> Vec<Json> {
    let text = std::fs::read_to_string(path).expect("read log");
    assert!(text.is_empty() || text.ends_with('\n'), "ends in a newline");
    text.lines()
        .map(|line| parse_json(line).unwrap_or_else(|e| panic!("bad line {line:?}: {e}")))
        .collect()
}

fn details(path: &Path) -> Vec<String> {
    records(path)
        .iter()
        .filter_map(|r| r.get("detail").and_then(Json::as_str))
        .map(str::to_string)
        .collect()
}

#[test]
fn concurrent_appends_stay_intact() {
    let path = temp_dir("concurrent").join("events.jsonl");
    let sink: Arc<dyn AuditSink> =
        Arc::new(LocalJsonlAuditSink::open(&path, 64 * MIB).expect("open"));
    let writers: Vec<_> = (0..8)
        .map(|_| {
            let sink = Arc::clone(&sink);
            std::thread::spawn(move || {
                for _ in 0..25 {
                    // Long, and with a newline that must not split the record.
                    sink.append(&event(&"line\n".repeat(400))).expect("stored");
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("writer");
    }

    let records = records(&path);
    assert_eq!(records.len(), 200);
    let mut ids = HashSet::new();
    for record in &records {
        let text = |key: &str| {
            record
                .get(key)
                .and_then(Json::as_str)
                .unwrap_or_else(|| panic!("{key} missing"))
        };
        assert_eq!(text("schema"), "audit.event.v1");
        assert!(text("ts").ends_with('Z'));
        let mono_ns = record.get("mono_ns").and_then(Json::as_i64);
        assert!(mono_ns.is_some_and(|ns| ns > 0));
        TaskId::parse_canonical(text("task_id")).expect("task id");
        EventId::parse_canonical(text("event_id")).expect("event id");
        ids.insert(text("event_id").to_string());
    }
    assert_eq!(ids.len(), 200, "no event stored twice");
}

#[test]
fn log_file_mode_is_0640() {
    let dir = temp_dir("mode");
    let mode = |path: &Path| std::fs::metadata(path).expect("stat").permissions().mode() & 0o7777;

    let fresh = dir.join("fresh.jsonl");
    LocalJsonlAuditSink::open(&fresh, MIB).expect("open");
    assert_eq!(mode(&fresh), 0o640);

    // A log that somebody made world-readable is closed again.
    let loose = dir.join("loose.jsonl");
    std::fs::write(&loose, "").expect("write");
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    LocalJsonlAuditSink::open(&loose, MIB).expect("open");
    assert_eq!(mode(&loose), 0o640);
}

#[test]
fn symlinks_and_other_non_files_are_rejected() {
    let dir = temp_dir("symlink");
    let victim = dir.join("victim");
    std::fs::write(&victim, "keep me").expect("write");
    let link = dir.join("link.jsonl");
    symlink(&victim, &link).expect("symlink");
    assert!(LocalJsonlAuditSink::open(&link, MIB).is_err());
    assert_eq!(std::fs::read_to_string(&victim).expect("read"), "keep me");

    // Creating through a dangling link would let its owner choose the file.
    let elsewhere = dir.join("elsewhere");
    let dangling = dir.join("dangling.jsonl");
    symlink(&elsewhere, &dangling).expect("symlink");
    assert!(LocalJsonlAuditSink::open(&dangling, MIB).is_err());
    assert!(!elsewhere.exists());

    assert!(LocalJsonlAuditSink::open(&dir, MIB).is_err(), "a directory");
}

#[test]
fn reopening_continues_the_same_log() {
    let path = temp_dir("reopen").join("events.jsonl");
    for detail in ["first", "second"] {
        let sink = LocalJsonlAuditSink::open(&path, MIB).expect("open");
        sink.append(&event(detail)).expect("stored");
    }
    assert_eq!(details(&path), ["first", "second"]);
}

#[test]
fn a_torn_last_line_does_not_swallow_the_next_event() {
    // What a power cut in the middle of a write leaves behind.
    let path = temp_dir("torn").join("events.jsonl");
    let mut file = std::fs::File::create(&path).expect("create");
    file.write_all(b"{\"schema\":\"audit.ev").expect("write");
    drop(file);

    let sink = LocalJsonlAuditSink::open(&path, MIB).expect("open");
    sink.append(&event("after")).expect("stored");
    let text = std::fs::read_to_string(&path).expect("read");
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], "{\"schema\":\"audit.ev", "the torn part is kept");
    assert!(parse_json(lines[1]).is_ok());
}

#[test]
fn rotation_keeps_every_event_and_respects_the_cap() {
    let dir = temp_dir("rotate");
    let path = dir.join("events.jsonl");
    let cap = 2_000;
    let expected: Vec<_> = (0..40).map(|n| format!("event {n}")).collect();
    for half in expected.chunks(20) {
        // Reopened halfway: numbering must go on, not start over and overwrite.
        let sink = LocalJsonlAuditSink::open(&path, cap).expect("open");
        for detail in half {
            sink.append(&event(detail)).expect("stored");
        }
    }

    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|file| *file != path)
        .collect();
    files.sort();
    assert!(files.len() > 2, "rotated more than once: {files:?}");
    files.push(path);
    let mut found = Vec::new();
    for file in &files {
        let stat = std::fs::metadata(file).expect("stat");
        assert!(stat.len() <= cap, "{file:?} has {} bytes", stat.len());
        assert_eq!(stat.permissions().mode() & 0o7777, 0o640, "{file:?}");
        found.extend(details(file));
    }
    assert_eq!(found, expected, "all events, in order");
}

#[test]
fn rotation_numbers_are_not_reused_after_compression() {
    let dir = temp_dir("gzip");
    let path = dir.join("events.jsonl");
    std::fs::write(dir.join("events.jsonl.000007.gz"), "archived").expect("write");
    let sink = LocalJsonlAuditSink::open(&path, 1).expect("open");
    sink.append(&event("a")).expect("stored");
    sink.append(&event("b")).expect("stored");
    assert_eq!(details(&dir.join("events.jsonl.000008")), ["a"]);
    assert_eq!(details(&path), ["b"]);
}

#[test]
fn an_event_larger_than_the_cap_is_still_stored() {
    let path = temp_dir("large").join("events.jsonl");
    let sink = LocalJsonlAuditSink::open(&path, 100).expect("open");
    let large = "x".repeat(500);
    sink.append(&event(&large)).expect("stored");
    assert_eq!(details(&path), [large]);
}

#[test]
fn append_fails_when_the_log_was_swapped_out() {
    // Writing on to a deleted file would report success and store nothing.
    let path = temp_dir("swapped").join("events.jsonl");
    let sink = LocalJsonlAuditSink::open(&path, MIB).expect("open");
    sink.append(&event("before")).expect("stored");
    std::fs::remove_file(&path).expect("delete");
    assert!(sink.append(&event("lost")).is_err());
}

/// Stands in for a plane. It knows only the trait.
fn finish_step(sink: &dyn AuditSink) -> bool {
    sink.append(&event("done")).is_ok()
}

#[test]
fn sinks_swap_without_caller_changes() {
    let path = temp_dir("swap").join("events.jsonl");
    let sinks: [Box<dyn AuditSink>; 2] = [
        Box::new(InMemoryAuditSink::default()),
        Box::new(LocalJsonlAuditSink::open(&path, MIB).expect("open")),
    ];
    for sink in &sinks {
        assert!(finish_step(sink.as_ref()));
    }
    assert_eq!(details(&path), ["done"]);
}
