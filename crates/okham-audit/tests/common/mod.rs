//! What several tests need.

#![allow(dead_code)] // no test needs all of it

use okham_audit::event::Event;
use okham_audit::humanize::draft;
use okham_audit::policy::Policy;
use okham_audit::record::{Draft, Record};
use okham_audit::redact::Redactor;
use okham_core::ipc::{json_object, parse_json, Json};
use okham_core::seams::AuditEvent;
use std::path::{Path, PathBuf};

/// A directory that is gone at the end.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("okham-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::process::Command::new("chattr")
            .args(["-R", "-a"])
            .arg(&self.0)
            .output();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn event(event_type: &str, detail: Json) -> Event {
    Event::from_json(&AuditEvent::on_host(event_type, detail).to_json()).unwrap()
}

/// A draft that is the only one with this number.
pub fn numbered(number: i64) -> Draft {
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let event = event("test.happened", json_object([("n", number.into())]));
    draft(redactor.event(event), "test")
}

/// All lines of a segment.
pub fn lines(dir: &Path, epoch: u64) -> Vec<String> {
    let text = std::fs::read_to_string(dir.join(format!("audit.seg.{epoch}.jsonl"))).unwrap();
    text.lines().map(str::to_string).collect()
}

pub fn record(line: &str) -> Record {
    Record::from_json(&parse_json(line).unwrap()).unwrap()
}
