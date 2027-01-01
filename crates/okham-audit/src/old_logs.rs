//! The logs that the daemons wrote before there was `audit-ingestd` (ST-AUD.8).
//!
//! They are plain files, and nothing took the secrets out of them. An upgrade leaves them where
//! they are and says so. `audit-admin old-logs` shows them, takes the secrets out, or removes
//! the files.

use crate::event::Event;
use crate::redact::Redactor;
use crate::segments::open_regular;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Where every daemon has a directory.
pub const LOGS: &str = "/var/log/okham";

/// One file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldLog {
    /// Where it is.
    pub path: PathBuf,
    /// Its size in bytes.
    pub bytes: u64,
    /// How many lines it has.
    pub lines: u64,
    /// In how many of them something looks like a secret.
    pub secrets: u64,
    /// Whether everybody on this machine can read it.
    pub others_read: bool,
}

/// All old logs below `logs`, in order. Links are left alone.
///
/// # Errors
///
/// Fails if a directory or a file cannot be read.
pub fn find(logs: &Path, redactor: &Redactor) -> Result<Vec<OldLog>, String> {
    let mut found = Vec::new();
    for dir in entries(logs)? {
        if !std::fs::symlink_metadata(&dir).is_ok_and(|about| about.is_dir()) {
            continue;
        }
        let shared = std::fs::metadata(&dir).is_ok_and(|about| about.mode() & 0o001 != 0);
        for path in entries(&dir)? {
            let name = path.file_name().and_then(|name| name.to_str());
            let name = name.unwrap_or_default();
            let old = ["audit.jsonl", "refused.jsonl"]
                .iter()
                .any(|old| name.strip_prefix(old).is_some_and(is_number));
            let about = std::fs::symlink_metadata(&path).ok();
            let Some(about) = about.filter(|about| old && about.is_file()) else {
                continue;
            };
            let mut log = OldLog {
                bytes: about.len(),
                lines: 0,
                secrets: 0,
                others_read: shared && about.mode() & 0o004 != 0,
                path,
            };
            each_line(&log.path, |line| {
                log.lines += 1;
                log.secrets += u64::from(clean(line, redactor).1);
                Ok(())
            })?;
            found.push(log);
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(found)
}

/// Write `path` again without what looks like a secret. Then only its owner and group can read
/// it. The old file is there until the new one is complete.
///
/// # Errors
///
/// Fails if it cannot be read or written. The old file is as it was then.
pub fn redact(path: &Path, redactor: &Redactor) -> Result<(), String> {
    let new = path.with_file_name("redacting.new");
    let wrong = |error: std::io::Error| format!("{}: {error}", new.display());
    match std::fs::remove_file(&new) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(wrong(error)),
        _ => {}
    }
    let write = || {
        let about = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        let mut options = OpenOptions::new();
        let file = options.write(true).create_new(true).mode(0o640).open(&new);
        let file = file.map_err(wrong)?;
        let mut out = BufWriter::new(&file);
        each_line(path, |line| {
            out.write_all((clean(line, redactor).0 + "\n").as_bytes())
        })?;
        out.flush().map_err(wrong)?;
        fchown(&file, Some(about.uid()), Some(about.gid())).map_err(wrong)?;
        file.sync_all().map_err(wrong)?;
        std::fs::rename(&new, path).map_err(wrong)
    };
    let written = write();
    if written.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    written?;
    let dir = path.parent().unwrap_or(Path::new("/"));
    let synced = File::open(dir).and_then(|dir| dir.sync_all());
    synced.map_err(|error| format!("{}: {error}", dir.display()))
}

fn entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let wrong = |error: std::io::Error| format!("{}: {error}", dir.display());
    let entries = std::fs::read_dir(dir).map_err(wrong)?;
    entries
        .map(|entry| entry.map(|entry| entry.path()).map_err(wrong))
        .collect()
}

/// What comes after the name of a file that was closed: nothing, or `.7`.
fn is_number(rest: &str) -> bool {
    let number = rest.strip_prefix('.');
    rest.is_empty()
        || number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn each_line(
    path: &Path,
    mut each: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<(), String> {
    let mut read = || {
        let mut file = BufReader::new(open_regular(path)?);
        let mut line = Vec::new();
        while file.read_until(b'\n', &mut line)? > 0 {
            each(line.strip_suffix(b"\n").unwrap_or(&line))?;
            line.clear();
        }
        Ok(())
    };
    read().map_err(|error: std::io::Error| format!("{}: {error}", path.display()))
}

/// The line without its secrets, and whether it had some. Of a line that makes no sense only
/// the length is left: nobody can tell what is in it.
fn clean(line: &[u8], redactor: &Redactor) -> (String, bool) {
    let json = std::str::from_utf8(line)
        .ok()
        .and_then(|line| parse_json(line).ok());
    let Some(mut json) = json else {
        let bytes = Json::Integer(line.len() as i128);
        return (
            to_json_string(&json_object([("removed_line_of_bytes", bytes)])),
            true,
        );
    };
    let same = |found: usize| {
        let line = String::from_utf8_lossy(line).into_owned();
        (found == 0).then_some((line, false))
    };
    // The fields of an event around its detail are no secrets, such as its id.
    if Event::from_json(&json).is_ok() {
        if let Json::Object(fields) = &mut json {
            let mut count = 0;
            for (name, value) in fields {
                if ["detail", "trace_id"].contains(&name.as_str()) {
                    let (cleaned, found) = redactor.redact(name, value);
                    (*value, count) = (cleaned, count + found.len());
                }
            }
            return same(count).unwrap_or_else(|| (to_json_string(&json), true));
        }
    }
    let (cleaned, found) = redactor.redact("", &json);
    same(found.len()).unwrap_or_else(|| (to_json_string(&cleaned), true))
}
