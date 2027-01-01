//! Results that are too long to show (ST-OBJ.10, ST-OBJ.11), and how they are cleaned up
//! (ST-OBJ.12).
//!
//! A handle is two files: `<id>.jsonl.gz` with one row per line, and `<id>.json` that
//! describes it. The second is written last and in one step, so a handle is either
//! complete or not there. Compression is done by Debian's `gzip`, which is on every
//! system; the design says zstd, which would be one more library to trust.
//!
//! The change time of the description says when a handle was last used. If there is no room
//! for a new result, those that were not used for longest are removed, but never a pinned
//! one. Only files that are named like a handle are ever removed.

use okham_caps::peer::foreign;
use okham_core::ids::ObjectHandleId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::redact;
use okham_core::schema::Timestamp;
use okham_databus::error::{Category, ErrorEnvelope};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// How the rows are stored.
pub const FORMAT: &str = "jsonl.gz";

const PREFIX: &str = "objstore://q/";
const ROWS: &str = ".jsonl.gz";
const META: &str = ".json";
const PART: &str = ".part";

/// One owner can use this part of the quota, so that there is room for others.
const SHARES: u64 = 4;
/// One owner can have this many, because every new one looks at all of them.
const MAX_HANDLES_PER_OWNER: usize = 1000;
/// Look at the space on the disk after this many bytes of rows.
const BYTES_BETWEEN_CHECKS: u64 = 1024 * 1024;
/// Longer descriptions of where a result came from are cut.
const MAX_SOURCE: usize = 4 * 1024;
/// Nobody can use more columns than this, and every one is in the description.
const MAX_COLUMNS: usize = 10_000;

/// Ids of handles are hexadecimal numbers of this length.
const ID_DIGITS: usize = 16;
/// The quota if nothing else is said is this part of the disk,
const DISK_PARTS: u64 = 20;
/// but not more than this.
const LARGEST_DEFAULT: u64 = 4 << 30;

/// What is known about a stored result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// `objstore://q/<id>`.
    pub handle: String,
    /// Who may use it: `task:<id>` or `uid:<number>`.
    pub owner: String,
    /// The query or command that it came from.
    pub source: String,
    /// The name of its taint level.
    pub taint: String,
    /// Every key that occurs in a row, in the order they appeared.
    pub columns: Vec<String>,
    /// Number of rows.
    pub rows: u64,
    /// Size of the rows as text.
    pub bytes: u64,
    /// Size on the disk.
    pub bytes_stored: u64,
    /// Seconds since 1970.
    pub expires: u64,
    /// Then it does not expire and is not removed to make room.
    pub pinned: bool,
}

impl Meta {
    /// When it expires, as RFC 3339. A pinned one does not.
    pub fn expires_at(&self) -> Option<String> {
        let text =
            Timestamp::from_parts(self.expires.saturating_mul(1_000_000_000), 0).to_rfc3339();
        (!self.pinned).then(|| format!("{}Z", &text[..19]))
    }

    fn is_over(&self) -> bool {
        !self.pinned && self.expires < now()
    }

    fn to_json(&self) -> Json {
        json_object([
            ("handle", self.handle.as_str().into()),
            ("owner", self.owner.as_str().into()),
            ("source", self.source.as_str().into()),
            ("taint", self.taint.as_str().into()),
            ("columns", self.columns.clone().into()),
            ("rows", self.rows.into()),
            ("bytes", self.bytes.into()),
            ("bytes_stored", self.bytes_stored.into()),
            ("expires", self.expires.into()),
            ("pinned", self.pinned.into()),
        ])
    }

    fn from_json(json: &Json) -> Option<Self> {
        let text = |key: &str| Some(json.get(key)?.as_str()?.to_string());
        let number = |key: &str| u64::try_from(json.get(key)?.as_i64()?).ok();
        let Some(Json::Array(columns)) = json.get("columns") else {
            return None;
        };
        Some(Self {
            handle: text("handle")?,
            owner: text("owner")?,
            source: text("source")?,
            taint: text("taint")?,
            columns: columns
                .iter()
                .filter_map(|c| c.as_str().map(str::to_string))
                .collect(),
            rows: number("rows")?,
            bytes: number("bytes")?,
            bytes_stored: number("bytes_stored")?,
            expires: number("expires")?,
            // Older descriptions do not have it.
            pinned: json.get("pinned") == Some(&true.into()),
        })
    }
}

fn now() -> u64 {
    Timestamp::now().wall_ns() / 1_000_000_000
}

fn failed(what: &str, error: &io::Error) -> ErrorEnvelope {
    let hint = "Look at the free space and the permissions of the state directory of objstored.";
    let message = format!("The result could not be {what}: {error}.");
    ErrorEnvelope::new("OBJ_STORE_FAILED", Category::Io, &message, hint).exit(1)
}

fn no_room(message: &str, hint: &str) -> ErrorEnvelope {
    let code = "OBJ_HANDLE_QUOTA_EXCEEDED";
    ErrorEnvelope::new(code, Category::Budget, message, hint).exit(1)
}

fn full() -> ErrorEnvelope {
    no_room(
        "There is no room for this result, also not without the older ones.",
        "Ask for less. `obj handle list` shows pinned handles, which `obj handle drop` removes.",
    )
}

fn disk_full() -> ErrorEnvelope {
    no_room(
        "The disk is too full to store this result.",
        "Ask for less, so that the answer is short enough to show. More room needs free space \
         on the disk of objstored, or a smaller --handle-free.",
    )
}

/// The size of the disk that `path` is on, and what is free for programs without rights.
fn disk(path: &Path) -> io::Result<(u64, u64)> {
    let disk = rustix::fs::statvfs(path)?;
    let bytes = |blocks: u64| blocks.saturating_mul(disk.f_frsize);
    Ok((bytes(disk.f_blocks), bytes(disk.f_bavail)))
}

/// How much results may take if nothing else is said: 5 % of the disk, at most 4 GiB.
///
/// # Errors
///
/// Fails when `state_dir` does not exist.
pub fn default_quota(state_dir: &Path) -> io::Result<u64> {
    Ok((disk(state_dir)?.0 / DISK_PARTS).min(LARGEST_DEFAULT))
}

/// The id of the handle that the file `name` belongs to. `None` for every other file.
fn id_of<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    let id = name.strip_suffix(suffix)?;
    let digit = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    (id.len() == ID_DIGITS && id.bytes().all(digit)).then_some(id)
}

/// The start of `source`.
fn cut(source: &str) -> String {
    if source.len() <= MAX_SOURCE {
        return source.to_string();
    }
    let mut end = MAX_SOURCE;
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &source[..end])
}

/// What a file takes on the disk: at least one block, however short it is.
fn space(meta: &fs::Metadata) -> u64 {
    meta.len().max(meta.blocks() * 512)
}

/// What everything in `dir` takes, also results that are not complete yet.
fn used(dir: &Path) -> u64 {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let metas = entries.filter_map(|entry| entry.metadata().ok());
    metas.map(|meta| space(&meta)).sum()
}

/// A complete result in the store.
struct Entry {
    meta: Meta,
    /// When it was used last, in nanoseconds since 1970.
    used: i128,
    space: u64,
}

/// Every stored result.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
    ttl: Duration,
    quota: u64,
    /// Percent of the disk that stay free.
    keep_free: u64,
    /// Held while results are removed or their description changes.
    changes: Arc<Mutex<()>>,
}

impl Store {
    /// Use `<state_dir>/handles`. Removes what an earlier run left half done.
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be made or read.
    pub fn open(state_dir: &Path, ttl: Duration, quota: u64) -> io::Result<Self> {
        let dir = state_dir.join("handles");
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let store = Self {
            dir,
            ttl,
            quota,
            keep_free: 0,
            changes: Arc::default(),
        };
        for entry in fs::read_dir(&store.dir)?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let alone = id_of(&name, ROWS).is_some_and(|id| !store.file(id, META).exists());
            if alone || id_of(&name, PART).is_some() {
                fs::remove_file(entry.path())?;
            }
        }
        store.clean();
        Ok(store)
    }

    /// Take nothing more when less than this part of the disk is free.
    pub fn keep_free(mut self, percent: u64) -> Self {
        self.keep_free = percent;
        self
    }

    /// Only for reading what is in `dir`, which another process looks after.
    pub(crate) fn for_reading(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            ttl: Duration::ZERO,
            quota: 0,
            keep_free: 0,
            changes: Arc::default(),
        }
    }

    /// Where the results are.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    fn file(&self, id: &str, suffix: &str) -> PathBuf {
        self.dir.join(format!("{id}{suffix}"))
    }

    fn all(&self) -> Vec<Entry> {
        let entries = fs::read_dir(&self.dir).into_iter().flatten().flatten();
        let read = |entry: fs::DirEntry| {
            let name = entry.file_name();
            let id = id_of(name.to_str()?, META)?;
            let meta = Meta::from_json(&parse_json(&fs::read_to_string(entry.path()).ok()?).ok()?)?;
            let file = entry.metadata().ok()?;
            let rows = fs::metadata(self.file(id, ROWS)).map_or(0, |rows| space(&rows));
            (meta.handle.strip_prefix(PREFIX) == Some(id)).then(|| Entry {
                meta,
                used: i128::from(file.mtime()) * 1_000_000_000 + i128::from(file.mtime_nsec()),
                space: space(&file) + rows,
            })
        };
        entries.filter_map(read).collect()
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.changes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn remove(&self, meta: &Meta) {
        let id = meta.handle.strip_prefix(PREFIX).unwrap_or("");
        // The description first: without it the handle does not exist any more.
        let _ = fs::remove_file(self.file(id, META));
        let _ = fs::remove_file(self.file(id, ROWS));
    }

    /// Remove what has expired. Gives back what is left.
    pub fn clean(&self) -> Vec<Meta> {
        let left = self.remove_old(&self.lock());
        left.into_iter().map(|entry| entry.meta).collect()
    }

    fn remove_old(&self, _: &MutexGuard<'_, ()>) -> Vec<Entry> {
        let (old, rest) = self
            .all()
            .into_iter()
            .partition::<Vec<_>, _>(|entry| entry.meta.is_over());
        old.iter().for_each(|entry| self.remove(&entry.meta));
        rest
    }

    /// Remove results until there is room for one more of `owner`, of which `draft` bytes are
    /// already there. Removes nothing if that would not be enough.
    fn make_room(&self, owner: &str, draft: u64) -> Result<(), ErrorEnvelope> {
        let lock = self.lock();
        let mut entries = self.remove_old(&lock);
        entries.sort_by_key(|entry| entry.used);
        let own = entries.iter().filter(|entry| entry.meta.owner == owner);
        let too_many = (own.clone().count() + 1).saturating_sub(MAX_HANDLES_PER_OWNER);
        let own = own.map(|entry| entry.space).sum::<u64>() + draft;
        let (size, free) = disk(&self.dir).map_err(|error| failed("stored", &error))?;
        let floor = u64::try_from(u128::from(size) * u128::from(self.keep_free) / 100);

        // One more byte has to fit.
        let of_own = (own + 1).saturating_sub(self.quota / SHARES);
        let of_all = (used(&self.dir) + 1).saturating_sub(self.quota);
        let of_disk = floor.unwrap_or(u64::MAX).saturating_sub(free);

        let mut freed = 0;
        let mut remove = Vec::new();
        entries.retain(|entry| {
            let needed = freed < of_own || remove.len() < too_many;
            let take = needed && entry.meta.owner == owner && !entry.meta.pinned;
            if take {
                freed += entry.space;
                remove.push(entry.meta.clone());
            }
            !take
        });
        if freed < of_own || remove.len() < too_many {
            return Err(full());
        }
        for entry in entries.iter().filter(|entry| !entry.meta.pinned) {
            if freed >= of_all.max(of_disk) {
                break;
            }
            freed += entry.space;
            remove.push(entry.meta.clone());
        }
        if freed < of_disk {
            return Err(disk_full());
        }
        if freed < of_all {
            return Err(full());
        }
        remove.iter().for_each(|meta| self.remove(meta));
        Ok(())
    }

    /// Start a new result. Removes older ones if there is no room.
    ///
    /// # Errors
    ///
    /// Fails when there is no room without them either, or when it cannot be written.
    pub fn create(&self, owner: &str, source: &str, taint: &str) -> Result<Draft, ErrorEnvelope> {
        self.make_room(owner, 0)?;
        let handle = ObjectHandleId::generate();
        let id = handle.body().to_string();
        let part = self.file(&id, PART);
        let start = || -> io::Result<(Child, BufWriter<ChildStdin>)> {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&part)?;
            let mut gzip = Command::new("gzip")
                .args(["-1", "-c"])
                .stdin(Stdio::piped())
                .stdout(file)
                .stderr(Stdio::null())
                .spawn()?;
            let input = gzip.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
            Ok((gzip, BufWriter::new(input)))
        };
        let (gzip, input) = start().map_err(|error| {
            let _ = fs::remove_file(&part);
            failed("stored", &error)
        })?;
        Ok(Draft {
            gzip,
            input: Some(input),
            part,
            store: self.clone(),
            checked: 0,
            rows_file: self.file(&id, ROWS),
            meta_file: self.file(&id, META),
            meta: Meta {
                handle: handle.as_str().to_string(),
                owner: owner.to_string(),
                // First hide, then cut, or half a secret could stay.
                source: cut(&redact::text(source)),
                taint: taint.to_string(),
                columns: Vec::new(),
                rows: 0,
                bytes: 0,
                bytes_stored: 0,
                expires: now() + self.ttl.as_secs(),
                pinned: false,
            },
        })
    }

    /// Describe a handle, which counts as using it. Nobody can guess one, so it is no secret
    /// that it exists.
    ///
    /// # Errors
    ///
    /// Fails when it is not a handle, does not exist, has expired or is not theirs.
    pub fn meta(&self, handle: &str, owner: &str) -> Result<Meta, ErrorEnvelope> {
        let parsed = ObjectHandleId::parse(handle).map_err(|_| {
            ErrorEnvelope::new(
                "OBJ_HANDLE_INVALID",
                Category::Validation,
                "This is not a handle.",
                "A handle looks like objstore://q/9f3a5c0011223344 and comes with a result.",
            )
            .exit(2)
        })?;
        let text = fs::read_to_string(self.file(parsed.body(), META)).ok();
        let meta = text.and_then(|text| Meta::from_json(&parse_json(&text).ok()?));
        let meta = meta.filter(|meta| !meta.is_over()).ok_or_else(|| {
            ErrorEnvelope::new(
                "OBJ_NOT_FOUND",
                Category::NotFound,
                "There is no such handle.",
                "Handles expire after some hours, or earlier if newer results need the room. \
                 Run the query or command again.",
            )
            .exit(1)
        })?;
        if meta.owner != owner {
            return Err(foreign("handle"));
        }
        // UTIME_NOW is the same for everything within some milliseconds.
        let now = Timestamp::now().wall_ns();
        let now = rustix::fs::Timespec {
            tv_sec: i64::try_from(now / 1_000_000_000).unwrap_or(i64::MAX),
            tv_nsec: i64::try_from(now % 1_000_000_000).unwrap_or(0),
        };
        let times = rustix::fs::Timestamps {
            last_access: now,
            last_modification: now,
        };
        // Without this it only looks older than it is.
        let _ = rustix::fs::utimensat(
            rustix::fs::CWD,
            self.file(parsed.body(), META),
            &times,
            rustix::fs::AtFlags::empty(),
        );
        Ok(meta)
    }

    /// The handles of `owner`, pinned ones first and then the last used.
    pub fn list(&self, owner: &str) -> Vec<Meta> {
        let mut own = self.remove_old(&self.lock());
        own.retain(|entry| entry.meta.owner == owner);
        own.sort_by_key(|entry| (!entry.meta.pinned, -entry.used));
        own.into_iter().map(|entry| entry.meta).collect()
    }

    /// Keep a handle until it is dropped, or let it expire again after the usual time.
    ///
    /// # Errors
    ///
    /// Fails like [`Store::meta`], and when the description cannot be written.
    pub fn pin(&self, handle: &str, owner: &str, pinned: bool) -> Result<Meta, ErrorEnvelope> {
        let _lock = self.lock();
        let mut meta = self.meta(handle, owner)?;
        if meta.pinned && !pinned {
            meta.expires = now() + self.ttl.as_secs();
        }
        meta.pinned = pinned;
        let id = meta.handle.strip_prefix(PREFIX).unwrap_or("");
        let part = self.file(id, PART);
        describe(&meta, &part, &self.file(id, META)).map_err(|error| {
            let _ = fs::remove_file(&part);
            failed("changed", &error)
        })?;
        Ok(meta)
    }

    /// Read a handle from the start.
    ///
    /// # Errors
    ///
    /// Fails like [`Store::meta`], and when the file cannot be read.
    pub fn rows(&self, handle: &str, owner: &str) -> Result<(Meta, Rows), ErrorEnvelope> {
        let meta = self.meta(handle, owner)?;
        let id = meta.handle.strip_prefix(PREFIX).unwrap_or("");
        let rows = Rows::open(&self.file(id, ROWS)).map_err(|error| failed("read", &error))?;
        Ok((meta, rows))
    }

    /// Remove a handle.
    ///
    /// # Errors
    ///
    /// Fails like [`Store::meta`].
    pub fn drop_handle(&self, handle: &str, owner: &str) -> Result<(), ErrorEnvelope> {
        let _lock = self.lock();
        let meta = self.meta(handle, owner)?;
        self.remove(&meta);
        Ok(())
    }
}

/// Write the description of a result, in one step.
fn describe(meta: &Meta, part: &Path, file: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    let options = options.write(true).create_new(true).mode(0o600);
    let mut text = options.open(part)?;
    text.write_all(to_json_string(&meta.to_json()).as_bytes())?;
    text.sync_all()?;
    fs::rename(part, file)
}

/// A result that is being written. Dropping it without [`Draft::commit`] removes it.
#[derive(Debug)]
pub struct Draft {
    gzip: Child,
    input: Option<BufWriter<ChildStdin>>,
    part: PathBuf,
    store: Store,
    /// The size of the rows when the space was last looked at.
    checked: u64,
    rows_file: PathBuf,
    meta_file: PathBuf,
    meta: Meta,
}

impl Draft {
    /// The handle it will have.
    pub fn handle(&self) -> &str {
        &self.meta.handle
    }

    /// Who is writing it.
    pub fn owner(&self) -> &str {
        &self.meta.owner
    }

    /// Set the taint level, which may only be known at the end.
    pub fn set_taint(&mut self, taint: &str) {
        self.meta.taint = taint.to_string();
    }

    /// Add one row, which has to be an object.
    ///
    /// # Errors
    ///
    /// Fails when it cannot be written, or when there is no more room.
    pub fn add(&mut self, row: &Json) -> Result<(), ErrorEnvelope> {
        if let Json::Object(fields) = row {
            for (key, _) in fields {
                if !self.meta.columns.contains(key) {
                    if self.meta.columns.len() >= MAX_COLUMNS {
                        let reason = io::Error::other("it has too many columns");
                        return Err(failed("stored", &reason));
                    }
                    self.meta.columns.push(key.clone());
                }
            }
        }
        let mut line = to_json_string(row);
        line.push('\n');
        self.meta.rows += 1;
        self.meta.bytes += line.len() as u64;
        if self.meta.bytes - self.checked >= BYTES_BETWEEN_CHECKS {
            self.checked = self.meta.bytes;
            let own = fs::metadata(&self.part).map_or(0, |meta| space(&meta));
            self.store.make_room(&self.meta.owner, own)?;
        }
        let input = self.input.as_mut();
        let written = input.map(|input| input.write_all(line.as_bytes()));
        written
            .unwrap_or(Ok(()))
            .map_err(|error| failed("stored", &error))
    }

    /// Make it available.
    ///
    /// # Errors
    ///
    /// Fails when it cannot be written completely. Then nothing is left of it.
    pub fn commit(mut self) -> Result<Meta, ErrorEnvelope> {
        self.finish().map_err(|error| failed("stored", &error))?;
        Ok(self.meta.clone())
    }

    fn finish(&mut self) -> io::Result<()> {
        if let Some(mut input) = self.input.take() {
            input.flush()?;
        }
        if !self.gzip.wait()?.success() {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let file = File::open(&self.part)?;
        file.sync_all()?;
        self.meta.bytes_stored = file.metadata()?.len();
        fs::rename(&self.part, &self.rows_file)?;
        // `self.part` is free again and is removed by `drop` if this fails.
        describe(&self.meta, &self.part, &self.meta_file).map_err(|error| {
            let _ = fs::remove_file(&self.rows_file);
            error
        })
    }
}

impl Drop for Draft {
    fn drop(&mut self) {
        // After a commit gzip has ended and the file has moved: all of this does nothing.
        self.input = None;
        let _ = self.gzip.kill();
        let _ = self.gzip.wait();
        let _ = fs::remove_file(&self.part);
    }
}

/// The rows of a handle, one by one.
#[derive(Debug)]
pub struct Rows {
    gzip: Child,
    lines: io::Lines<BufReader<ChildStdout>>,
}

impl Rows {
    fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let mut gzip = Command::new("gzip")
            .args(["-d", "-c"])
            .stdin(file)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let output = gzip.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Self {
            gzip,
            lines: BufReader::new(output).lines(),
        })
    }

    /// Pass over some rows without looking at them.
    pub fn skip_rows(&mut self, count: u64) {
        for _ in 0..count {
            if self.lines.next().is_none() {
                return;
            }
        }
    }
}

impl Iterator for Rows {
    type Item = Json;

    fn next(&mut self) -> Option<Json> {
        parse_json(&self.lines.next()?.ok()?).ok()
    }
}

impl Drop for Rows {
    fn drop(&mut self) {
        let _ = self.gzip.kill();
        let _ = self.gzip.wait();
    }
}
