//! What `cap` writes to the audit log: which task ran what, whom it talked to, and how it
//! ended.
//!
//! Every `cap` appends to the same file and none of them starts a new one, because that
//! would be from under the others. How long to keep it is for `logrotate` or the operator.

use okham_core::audit_client;
use okham_core::audit_trail::AuditTrail;
use okham_core::ids::TaskId;
use okham_core::ipc::Json;
use okham_core::seams::AuditEvent;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

/// Where the file is. Only root can read it.
pub const DIR: &str = "/var/log/okham/caps";

/// The audit log for one task.
#[derive(Debug)]
pub struct Log {
    trail: AuditTrail,
    task: TaskId,
}

/// Write down something that root does outside of all tasks.
///
/// # Errors
///
/// Fails when the file in `dir` cannot be written.
pub fn on_host(dir: &Path, what: &str, detail: Json) -> Result<(), String> {
    let failed = |error: String| format!("The audit log cannot be written: {error}.");
    let trail = open(dir).map_err(|error| failed(error.to_string()))?;
    let written = trail.record("host", &AuditEvent::on_host(what, detail));
    written.map_err(|error| failed(error.to_string()))
}

fn open(dir: &Path) -> io::Result<AuditTrail> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    let sink = audit_client::open(&dir.join("audit.jsonl"), u64::MAX)?;
    Ok(AuditTrail::new(sink))
}

impl Log {
    /// Open the log in `dir`, and make the directory if there is none.
    ///
    /// # Errors
    ///
    /// Fails when nothing can be written there.
    pub fn open(dir: &Path, task: &TaskId) -> io::Result<Self> {
        Ok(Self {
            trail: open(dir)?,
            task: task.clone(),
        })
    }

    /// Write one event. The error says that it may be missing.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be written.
    pub fn write(&self, what: &str, detail: Json) -> Result<(), String> {
        // The start and the end always have a place, however much is between them.
        let kind = what.split('.').next().unwrap_or(what);
        let event = AuditEvent::new(&self.task, what, detail);
        self.trail
            .record(kind, &event)
            .map_err(|error| format!("The audit log cannot be written: {error}."))
    }

    /// Like [`Log::write`], for what has happened already and cannot be held back.
    pub fn note(&self, what: &str, detail: Json) {
        if let Err(error) = self.write(what, detail) {
            eprintln!("cap: {error}");
        }
    }
}
