//! The files of the audit log: `audit.seg.<epoch>.jsonl` (ST-AUD.4).
//!
//! Each record has the hash of the one before it, so nothing can be changed, taken out or
//! swapped without breaking the chain. The files only grow. So a line that was cut off, by a
//! crash or a full disk, stays where it is: a new file begins, and its first record says
//! how much of the old one is no record. Nothing is ever repaired in silence.

use crate::anchor::Anchor;
use crate::canonical::{canonical, hex, record_hash};
use crate::humanize::draft;
use crate::keys::{FileKey, Signer};
use crate::record::{Draft, Record};
use crate::redact::Redacted;
use okham_core::ipc::{json_object, parse_json, Json};
use okham_core::schema::Timestamp;
use rustix::fs::{FallocateFlags, IFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The daemon writes, its group reads.
const FILE_MODE: u32 = 0o640;
const DIR_MODE: u32 = 0o750;

/// Who reports what the audit log says about itself.
pub const SELF: &str = "audit-ingestd";
/// A record that names a new key, signed with the old one.
pub const ROTATED: &str = "audit.key_rotated";

/// So much of the disk stays reserved behind the end of the open file. If the disk is full, the
/// records of a clean-up get in there, some 8,000 of them.
pub const RESERVE: u64 = 8 << 20;
/// The reserve is made larger in steps of this.
const STEP: u64 = 1 << 20;

/// Whether the disk has room for a new file.
type Room = dyn Fn() -> bool + Send;

/// The record that closes a file.
const SEALED: &str = "audit.sealed";

/// The audit log, open for writing. Only one may be open at a time.
pub struct Segments {
    dir: PathBuf,
    signer: Arc<dyn Signer>,
    active: Option<Active>,
    head: Head,
    max_bytes: u64,
    room: Box<Room>,
    notes: Vec<String>,
}

impl std::fmt::Debug for Segments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Segments")
            .field("dir", &self.dir)
            .field("head", &self.head)
            .finish_non_exhaustive()
    }
}

/// The file that is written.
#[derive(Debug)]
struct Active {
    file: File,
    size: u64,
    /// The number of its first record.
    first: u64,
    /// The disk has room for the file up to here.
    reserved: u64,
}

/// The key that this record names, if it is of the daemon itself.
pub(crate) fn next_key(record: &Record) -> Option<&str> {
    let draft = &record.draft;
    // A program could report such an event, too, but nobody else is this source.
    let ours = draft.source == SELF && draft.event_type == ROTATED;
    draft.detail.get("next_key_id").filter(|_| ours)?.as_str()
}

/// Open the log in `dir` with the key in `keys`. If there is a new key next to the one that has
/// signed the log until now, the old one names it in its last record, and is deleted.
///
/// This can be cut off at any time, and the next start goes on with it.
///
/// # Errors
///
/// Fails as [`Segments::open`] and [`FileKey::open_or_create`] do.
pub fn open_rotated(dir: &Path, keys: &Path) -> Result<Segments, String> {
    std::fs::create_dir_all(dir).map_err(|error| at(dir, &error))?;
    let mut old = FileKey::all(keys)?;
    let Some(new) = old.pop() else {
        return Segments::open(dir, Arc::new(FileKey::create(keys)?));
    };
    let new = Arc::new(new);
    if !old.is_empty() {
        let mut log = Segments::look_at(dir, new.clone());
        let last = log.look()?.head;
        let signed = old
            .iter()
            .position(|key| last.key_id.as_deref() == Some(key.key_id()));
        if let Some(signed) = signed.filter(|_| last.next_key.as_deref() != Some(new.key_id())) {
            let key = Arc::new(old.remove(signed));
            log = Segments::open(dir, key.clone())?;
            let detail = json_object([
                ("next_key_id", new.key_id().into()),
                ("next_public_key", new.public_hex().into()),
            ]);
            log.append(vec![draft(Redacted::own(ROTATED, detail), SELF)])?;
            drop(log);
            old.extend(Arc::into_inner(key));
        }
    }
    let log = Segments::open(dir, new)?;
    // The new one has signed. Whoever gets the old one now cannot use it any more.
    for key in old {
        key.forget(keys)?;
    }
    Ok(log)
}

/// The last record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    epoch: u64,
    seq: u64,
    hash: String,
    key_id: Option<String>,
    /// It closes its file.
    seals: bool,
    /// It names the key that comes after its own.
    next_key: Option<String>,
}

impl Head {
    fn start() -> Self {
        Self {
            epoch: 0,
            seq: 0,
            hash: "0".repeat(64),
            key_id: None,
            seals: false,
            next_key: None,
        }
    }

    fn of(record: &Record) -> Self {
        Self {
            epoch: record.segment_epoch,
            seq: record.seq,
            hash: record.record_hash.clone(),
            key_id: Some(record.key_id.clone()),
            seals: record.draft.event_type == SEALED,
            next_key: next_key(record).map(str::to_string),
        }
    }
}

/// What the files on the disk say.
struct Found {
    /// The newest file, if there is any.
    epoch: Option<u64>,
    /// The last record, in whatever file it is.
    head: Head,
    /// What comes after it.
    rest: Vec<u8>,
}

impl Segments {
    /// Open the log in `dir`, or begin one.
    ///
    /// # Errors
    ///
    /// Fails if the directory or a file in it is a link, or cannot be written.
    pub fn open(dir: &Path, signer: Arc<dyn Signer>) -> Result<Self, String> {
        match DirBuilder::new().mode(DIR_MODE).recursive(true).create(dir) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            made => made.map_err(|error| at(dir, &error))?,
        }
        let real = std::fs::symlink_metadata(dir).map_err(|error| at(dir, &error))?;
        if !real.is_dir() {
            return Err(at(dir, &"is a link or no directory"));
        }
        std::fs::set_permissions(dir, Permissions::from_mode(DIR_MODE))
            .map_err(|error| at(dir, &error))?;
        let mut log = Self::look_at(dir, signer);
        log.go_on()?;
        Ok(log)
    }

    /// The log in `dir`, with nothing found or written yet.
    fn look_at(dir: &Path, signer: Arc<dyn Signer>) -> Self {
        let volume = dir.to_path_buf();
        Self {
            room: Box::new(move || free(&volume) > 2 * RESERVE),
            dir: dir.to_path_buf(),
            signer,
            active: None,
            head: Head::start(),
            max_bytes: 128 << 20,
            notes: Vec::new(),
        }
    }

    /// Close a file before it gets larger than this. One write can still be larger.
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Ask this whether there is room for a new file.
    pub fn with_room(mut self, room: Box<Room>) -> Self {
        self.room = room;
        self
    }

    /// Write these down, in this order. When this returns they are on the disk.
    ///
    /// # Errors
    ///
    /// Fails if they could not be written. Some of them can be in the log nevertheless.
    pub fn append(&mut self, drafts: Vec<Draft>) -> Result<Vec<Record>, String> {
        let there = self
            .active
            .as_ref()
            .map(|active| active.is_at(&self.path(self.head.epoch)));
        if there != Some(true) {
            self.go_on()?;
        }
        let (mut text, mut records) = self.seal_all(drafts.clone())?;
        let used = self.active.as_ref().map_or(0, |active| active.size);
        let is_large = used + text.len() as u64 > self.max_bytes;
        // The reserve is in this file, so it goes on until there is room for the next one.
        if is_large && self.has_records() && (self.room)() {
            self.next_file()?;
            (text, records) = self.seal_all(drafts)?;
        }
        self.write(&text)?;
        self.head = records.last().map_or(self.head.clone(), Head::of);
        Ok(records)
    }

    /// Whether there is more in the file than the record that begins it.
    fn has_records(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| self.head.seq > active.first)
    }

    /// Close the file, and begin the next one.
    fn next_file(&mut self) -> Result<(), String> {
        let first = self.active.as_ref().map_or(0, |active| active.first);
        let records = Json::Integer((self.head.seq + 1 - first).into());
        let detail = json_object([("records", records)]);
        let (text, records) = self.seal_all(vec![draft(Redacted::own(SEALED, detail), SELF)])?;
        self.write(&text)?;
        self.head = records.last().map_or(self.head.clone(), Head::of);
        if let Some(active) = self.active.take() {
            active.give_back();
        }
        self.go_on()
    }

    /// Delete closed files that are older than `age`, and write down which. Without the
    /// record that says so, a missing file means that somebody took it away.
    ///
    /// # Errors
    ///
    /// Fails if that record cannot be written. Nothing is deleted then.
    pub fn expire(&mut self, age: Duration) -> Result<u64, String> {
        let is_old = |epoch: &u64| {
            let changed = std::fs::metadata(self.path(*epoch)).and_then(|file| file.modified());
            let old = changed.ok().and_then(|changed| changed.elapsed().ok());
            *epoch < self.head.epoch && old.is_some_and(|old| old >= age)
        };
        let epochs = epochs(&self.dir)?;
        let old: Vec<u64> = epochs.into_iter().take_while(is_old).collect();
        let (Some(first), Some(last)) = (old.first(), old.last()) else {
            return Ok(0);
        };
        let (record, _) = self.last_record(*last)?;
        let record = record.ok_or_else(|| at(&self.path(*last), &"has no record"))?;
        let detail = json_object([
            ("first_epoch", Json::Integer((*first).into())),
            ("last_epoch", Json::Integer((*last).into())),
            ("last_seq", Json::Integer(record.seq.into())),
            ("last_hash", record.record_hash.as_str().into()),
        ]);
        self.append(vec![draft(Redacted::own("audit.expired", detail), SELF)])?;
        for epoch in &old {
            let path = self.path(*epoch);
            let gone = File::open(&path).and_then(|file| {
                // Without the flag there is nothing to take away.
                let flags = rustix::fs::ioctl_getflags(&file);
                let _ = flags
                    .and_then(|flags| rustix::fs::ioctl_setflags(&file, flags - IFlags::APPEND));
                std::fs::remove_file(&path)
            });
            gone.map_err(|error| at(&path, &error))?;
        }
        Ok(old.len() as u64)
    }

    /// Each of these with its place in the log, and all of them as lines.
    fn seal_all(&self, drafts: Vec<Draft>) -> Result<(String, Vec<Record>), String> {
        let (mut head, mut text, mut records) = (self.head.clone(), String::new(), Vec::new());
        for draft in drafts {
            let record = self.seal(draft, &head)?;
            head = Head::of(&record);
            text.push_str(&canonical(&record.to_json()));
            text.push('\n');
            records.push(record);
        }
        Ok((text, records))
    }

    fn write(&mut self, text: &str) -> Result<(), String> {
        let Some(active) = &mut self.active else {
            return Err("there is no file to write to".to_string());
        };
        // First the room, so that no line is ever cut off because the disk is full.
        active.make_room(text.len() as u64)?;
        let written = active.file.write_all(text.as_bytes());
        if let Err(error) = written.and_then(|()| active.file.sync_data()) {
            // How much of it is there? The next one looks.
            self.active = None;
            return Err(at(&self.path(self.head.epoch), &error));
        }
        active.size += text.len() as u64;
        Ok(())
    }

    /// The end of the log, signed, to be kept somewhere else.
    ///
    /// # Errors
    ///
    /// Fails if the key cannot be used.
    pub fn anchor(&self) -> Result<Anchor, String> {
        let head = &self.head;
        let now = Timestamp::now().to_rfc3339();
        Anchor::sign(now, head.seq, head.epoch, &head.hash, &*self.signer)
    }

    /// What an administrator should know, such as that a file could be cut. Each is said once.
    pub fn notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn seal(&self, draft: Draft, head: &Head) -> Result<Record, String> {
        let sign = |bytes: &[u8]| self.signer.sign(bytes);
        let (seq, key) = (head.seq + 1, self.signer.key_id());
        Record::sealed(draft, seq, head.epoch, &head.hash, key, &sign)
    }

    fn path(&self, epoch: u64) -> PathBuf {
        path_of(&self.dir, epoch)
    }

    /// Find the end of the log, and go on there or in a new file.
    fn go_on(&mut self) -> Result<(), String> {
        let found = self.look()?;
        let known = self.head != Head::start();
        // Records that this wrote and cannot find were taken away.
        let missing = known && found.head.seq < self.head.seq;
        let mut head = if missing {
            self.head.clone()
        } else {
            found.head.clone()
        };
        let same_key = head.key_id.as_deref() == Some(self.signer.key_id());
        let same_file = found.epoch == Some(found.head.epoch);
        if same_key && same_file && !missing && !head.seals && found.rest.is_empty() {
            let path = self.path(head.epoch);
            let file = OpenOptions::new().append(true).open(&path);
            let file = file.map_err(|error| at(&path, &error))?;
            // Whoever has moved the log took the flag away.
            self.only_grows(&file, &path);
            let first = self.first_seq(head.epoch)?;
            self.active = Some(Active::new(file, &path, first)?);
            self.head = head;
            return Ok(());
        }
        let mut detail = vec![
            ("key_id".to_string(), self.signer.key_id().into()),
            ("public_key".to_string(), self.signer.public_hex().into()),
        ];
        // A write that was cut off is one line without its end.
        let cut_off = same_file && !missing && !found.rest.contains(&b'\n');
        if !found.rest.is_empty() {
            let rest = json_object([
                ("epoch", Json::Integer(found.epoch.unwrap_or(0).into())),
                ("bytes", Json::Integer(found.rest.len() as i128)),
                ("sha256", hex(&Sha256::digest(&found.rest)).into()),
            ]);
            let name = if cut_off { "cut_off" } else { "damaged" };
            detail.push((name.to_string(), rest));
        }
        if missing {
            let missing = Json::Integer((head.seq - found.head.seq).into());
            detail.push(("missing_records".to_string(), missing));
        }
        if let (false, Some(lost)) = (same_key, &head.key_id) {
            let is_named = head.next_key.as_deref() == Some(self.signer.key_id());
            let name = if is_named { "key_before" } else { "key_lost" };
            detail.push((name.to_string(), lost.as_str().into()));
        }
        head.epoch = head.epoch.max(found.epoch.unwrap_or(0)) + 1;
        self.begin(&head, Json::Object(detail))
    }

    /// Begin the file `head.epoch`, with a record that says why.
    fn begin(&mut self, head: &Head, detail: Json) -> Result<(), String> {
        let first = draft(Redacted::own("audit.opened", detail), SELF);
        let first = self.seal(first, head)?;
        let line = canonical(&first.to_json()) + "\n";
        // It gets its name when its first record is on the disk, so none is ever empty.
        let (new, path) = (self.dir.join("audit.new"), self.path(head.epoch));
        let begin = || {
            match std::fs::remove_file(&new) {
                Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            let mut options = OpenOptions::new();
            let mut file = options
                .append(true)
                .create_new(true)
                .mode(FILE_MODE)
                .open(&new)?;
            file.set_permissions(Permissions::from_mode(FILE_MODE))?;
            file.write_all(line.as_bytes())?;
            file.sync_all()?;
            // This fails if there is such a file already, unlike `rename`.
            std::fs::hard_link(&new, &path)?;
            std::fs::remove_file(&new)?;
            File::open(&self.dir)?.sync_all()?;
            Ok(file)
        };
        let file = begin().map_err(|error| at(&path, &error))?;
        self.only_grows(&file, &path);
        self.active = Some(Active::new(file, &path, first.seq)?);
        self.head = Head::of(&first);
        Ok(())
    }

    fn only_grows(&mut self, file: &File, path: &Path) {
        if let Err(note) = append_only(file) {
            let note = at(path, &note);
            if !self.notes.contains(&note) {
                self.notes.push(note);
            }
        }
    }

    /// The last record of the newest file that has one, and what comes after it.
    fn look(&self) -> Result<Found, String> {
        let mut epochs = epochs(&self.dir)?;
        let newest = epochs.last().copied();
        let mut rest = Vec::new();
        while let Some(epoch) = epochs.pop() {
            let (record, mut after) = self.last_record(epoch)?;
            after.append(&mut rest);
            rest = after;
            if let Some(record) = record {
                return Ok(Found {
                    epoch: newest,
                    head: Head::of(&record),
                    rest,
                });
            }
        }
        Ok(Found {
            epoch: newest,
            head: Head::start(),
            rest,
        })
    }

    /// The number of the first record in a file.
    fn first_seq(&self, epoch: u64) -> Result<u64, String> {
        let path = self.path(epoch);
        let mut line = Vec::new();
        let read =
            open_regular(&path).and_then(|file| BufReader::new(file).read_until(b'\n', &mut line));
        read.map_err(|error| at(&path, &error))?;
        line.pop();
        let first = self.good(&line, epoch).map(|record| record.seq);
        first.ok_or_else(|| at(&path, &"does not begin with a record"))
    }

    fn last_record(&self, epoch: u64) -> Result<(Option<Record>, Vec<u8>), String> {
        let path = self.path(epoch);
        let wrong = |error| at(&path, &error);
        let mut file = open_regular(&path).map_err(wrong)?;
        let size = file.metadata().map_err(wrong)?.len();
        let mut part = 64 << 10;
        loop {
            let from = size.saturating_sub(part);
            let mut bytes = Vec::new();
            file.seek(SeekFrom::Start(from)).map_err(wrong)?;
            (&mut file)
                .take(size - from)
                .read_to_end(&mut bytes)
                .map_err(wrong)?;
            // Each end of a line, from the last one on.
            let mut end = bytes.len();
            while let Some(line_end) = bytes[..end].iter().rposition(|byte| *byte == b'\n') {
                let start = bytes[..line_end].iter().rposition(|byte| *byte == b'\n');
                if start.is_none() && from > 0 {
                    break;
                }
                let line = &bytes[start.map_or(0, |start| start + 1)..line_end];
                if let Some(record) = self.good(line, epoch) {
                    return Ok((Some(record), bytes[line_end + 1..].to_vec()));
                }
                end = line_end;
            }
            if from == 0 {
                return Ok((None, bytes));
            }
            part *= 4;
        }
    }

    /// The record in `line`, if it is one of this file, and of our key if it says so.
    fn good(&self, line: &[u8], epoch: u64) -> Option<Record> {
        let line = std::str::from_utf8(line).ok()?;
        let json = parse_json(line).ok()?;
        let record = Record::from_json(&json).ok()?;
        let ours = record.key_id == self.signer.key_id();
        let good = record.segment_epoch == epoch
            && canonical(&json) == line
            && record_hash(&json) == record.record_hash
            && (!ours || record.is_signed_by(&self.signer.public()));
        good.then_some(record)
    }
}

impl Active {
    fn new(file: File, path: &Path, first: u64) -> Result<Self, String> {
        let size = file.metadata().map_err(|error| at(path, &error))?.len();
        let mut active = Self {
            file,
            size,
            first,
            reserved: 0,
        };
        if active.is_at(path) {
            // Without it the log works, too, as long as the disk does.
            let _ = active.make_room(0);
            Ok(active)
        } else {
            Err(at(path, &"was replaced"))
        }
    }

    /// Have room on the disk for so many bytes more, and for the reserve behind them. If the
    /// disk is full, that is taken from the reserve.
    fn make_room(&mut self, bytes: u64) -> Result<(), String> {
        let end = self.size + bytes;
        if self.reserved >= end + RESERVE {
            return Ok(());
        }
        let reserve = |bytes: u64| {
            // The file does not look any larger.
            rustix::fs::fallocate(&self.file, FallocateFlags::KEEP_SIZE, self.size, bytes)
        };
        match reserve(bytes + RESERVE + STEP) {
            Ok(()) => self.reserved = end + RESERVE + STEP,
            Err(Errno::NOSPC | Errno::DQUOT) if self.reserved >= end => {}
            Err(Errno::NOSPC | Errno::DQUOT) => match reserve(bytes.max(1)) {
                Ok(()) => self.reserved = end,
                Err(_) => return Err(FULL.to_string()),
            },
            // This file system cannot do it, such as ZFS.
            Err(_) => self.reserved = u64::MAX,
        }
        Ok(())
    }

    /// Nothing more gets into this file, so its reserve is free.
    fn give_back(self) {
        // Of a file that only grows nothing can be cut off, also not what is behind its end.
        let flags = rustix::fs::ioctl_getflags(&self.file);
        let had = flags.is_ok_and(|flags| {
            flags.contains(IFlags::APPEND)
                && rustix::fs::ioctl_setflags(&self.file, flags - IFlags::APPEND).is_ok()
        });
        if self.file.metadata().is_ok_and(|now| now.len() == self.size) {
            let _ = self.file.set_len(self.size);
        }
        if had {
            let _ = append_only(&self.file);
        }
    }

    /// Whether `path` still is this file, and nobody else has written to it or cut it.
    fn is_at(&self, path: &Path) -> bool {
        let named = std::fs::symlink_metadata(path);
        let open = self.file.metadata();
        let (Ok(named), Ok(open)) = (named, open) else {
            return false;
        };
        (named.dev(), named.ino()) == (open.dev(), open.ino()) && open.len() == self.size
    }
}

/// What an event cannot be written for if there is nothing left at all.
pub const FULL: &str = "the disk is full, and the reserve of the audit log is used up";

/// How much of the disk of `dir` is free for this user, in bytes.
pub fn free(dir: &Path) -> u64 {
    rustix::fs::statvfs(dir).map_or(0, |disk| disk.f_bavail.saturating_mul(disk.f_frsize))
}

fn at(path: &Path, what: &dyn std::fmt::Display) -> String {
    format!("{}: {what}", path.display())
}

/// Open a file for reading. Links and pipes are refused.
pub(crate) fn open_regular(path: &Path) -> std::io::Result<File> {
    if std::fs::symlink_metadata(path)?.is_file() {
        File::open(path)
    } else {
        Err(std::io::Error::other("is a link or no file"))
    }
}

/// The file with this number.
pub(crate) fn path_of(dir: &Path, epoch: u64) -> PathBuf {
    dir.join(format!("audit.seg.{epoch}.jsonl"))
}

/// The numbers of the files in `dir`, in order.
pub(crate) fn epochs(dir: &Path) -> Result<Vec<u64>, String> {
    let mut epochs = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|error| at(dir, &error))? {
        let name = entry.map_err(|error| at(dir, &error))?.file_name();
        let name = name.to_str().unwrap_or("");
        let number = name
            .strip_prefix("audit.seg.")
            .and_then(|name| name.strip_suffix(".jsonl"));
        // `007` would be a second name for 7.
        let number = number.and_then(|number| Some((number, number.parse::<u64>().ok()?)));
        epochs.extend(
            number
                .filter(|(text, number)| *text == number.to_string())
                .map(|(_, n)| n),
        );
    }
    epochs.sort_unstable();
    Ok(epochs)
}

/// From now on `file` can only grow, also for root, until root takes the flag away
/// (`chattr -a`).
///
/// # Errors
///
/// Says why it can still be cut: it needs `CAP_LINUX_IMMUTABLE`, and a file system that
/// knows the flag.
pub fn append_only(file: &File) -> Result<(), String> {
    let set = rustix::fs::ioctl_getflags(file)
        .and_then(|flags| rustix::fs::ioctl_setflags(file, flags | IFlags::APPEND));
    set.map_err(|error| format!("is not append-only ({error}). Changes show nevertheless"))
}

/// Which of `scopes` is in the same volume as `dir`. If an undo puts a whole volume back,
/// the log would go back with it.
pub fn same_volume(dir: &Path, scopes: &[PathBuf]) -> Option<PathBuf> {
    let volume = |path: &Path| std::fs::metadata(path).ok().map(|file| file.dev());
    let ours = volume(dir)?;
    scopes
        .iter()
        .find(|scope| volume(scope) == Some(ours))
        .cloned()
}
