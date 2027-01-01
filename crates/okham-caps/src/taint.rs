//! How far a file can be trusted (ST-CAP.8, ST-CAP.9, `DESIGN.md` ADR-20).
//!
//! A tag in the extended attribute [`ATTRIBUTE`] of a file says where its content is from.
//! Every user can read it, and the kernel lets only `CAP_SYS_ADMIN` change or remove it, so
//! no task can. A tag never gets lower.
//!
//! Most files have none. Then [`Judge`] trusts what only root could have put there, in a
//! directory that belongs to a Debian package. Everything else is `external`, and so is
//! what cannot be found out.

use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_core::taint::{LabelFlags, LevelMask, Taint, TaintLabel, TaintLevel, SCHEMA_TAG};
use okham_databus::error::{Category, ErrorEnvelope};
use rustix::fs::{fgetxattr, flock, fsetxattr, FlockOperation, OFlags, XattrFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::fs::{Metadata, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Where the tag is. `trusted.*` would be as safe, but only root could read it, and
/// `objstored` is not root.
pub const ATTRIBUTE: &str = "security.okham.taint";

/// The owner of a file can write this one, with the name of a level in it. So it can only
/// warn.
pub const CLAIM: &str = "user.okham.taint";

/// The longest tag. `ext4` has room for about 4 KiB of all attributes of a file.
pub const MAX_TAG: usize = 2048;

// ---------------------------------------------------------------------------
// The tag
// ---------------------------------------------------------------------------

/// What is in the attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// The level, the labels and the origin.
    pub taint: Taint,
    /// Which content it is about. A tag below `external` is worth nothing without it.
    pub digest: Option<String>,
}

impl Tag {
    /// `caps.taint.v1`.
    pub fn to_json(&self) -> String {
        let text = self.taint.to_json();
        match (&self.digest, parse_json(&text)) {
            (Some(digest), Ok(Json::Object(mut fields))) => {
                fields.push(("digest_sha256".to_string(), digest.as_str().into()));
                to_json_string(&Json::Object(fields))
            }
            _ => text,
        }
    }

    /// What cannot be understood is `external`.
    pub fn parse(bytes: &[u8]) -> Self {
        let text = std::str::from_utf8(bytes).ok();
        let tag = text.and_then(|text| Self::from_json(&parse_json(text).ok()?));
        tag.unwrap_or_else(|| Self {
            taint: Taint::from_level(TaintLevel::External),
            digest: None,
        })
    }

    fn from_json(json: &Json) -> Option<Self> {
        let text = |key: &str| json.get(key).and_then(Json::as_str);
        if text("schema")? != SCHEMA_TAG {
            return None;
        }
        let list = |key: &str| match json.get(key)? {
            Json::Array(items) => items.iter().map(Json::as_str).collect::<Option<Vec<_>>>(),
            _ => None,
        };
        let mut taint = Taint::trusted_system();
        for level in list("levels")? {
            taint = taint.with_level(TaintLevel::from_name(level)?);
        }
        for label in list("labels")? {
            taint = taint.with_label(TaintLabel::from_name(label)?);
        }
        if taint.level() != TaintLevel::from_name(text("taint")?)? {
            return None;
        }
        if let Some(source) = text("source") {
            taint = taint.with_source(source);
        }
        if let Some(url) = text("url") {
            taint = taint.with_url(url);
        }
        if let Some(verdict) = text("verdict") {
            taint = taint.with_verdict(verdict);
        }
        let digest = text("digest_sha256").map(str::to_string);
        Some(Self { taint, digest })
    }
}

fn refused(message: &str, hint: &str) -> ErrorEnvelope {
    ErrorEnvelope::new("CAP_TAINT_REFUSED", Category::Security, message, hint).exit(1)
}

/// Writes tags and reads them.
#[derive(Debug, Clone)]
pub struct Tagger {
    attribute: String,
}

impl Default for Tagger {
    fn default() -> Self {
        Self::with_attribute(ATTRIBUTE)
    }
}

impl Tagger {
    /// With the tags in another attribute. For tests without root.
    pub fn with_attribute(name: &str) -> Self {
        Self {
            attribute: name.to_string(),
        }
    }

    /// Join `taint` to the tag of a file or directory. Gives back what the tag says now,
    /// which is never less than before.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be opened or cannot keep a tag, for a link, and for trust in
    /// anything but a plain file.
    pub fn tag(&self, path: &Path, taint: &Taint) -> Result<Taint, ErrorEnvelope> {
        let failed = |error: std::io::Error| {
            let message = format!("{} cannot be tagged: {error}.", path.display());
            let hint = "Tags need root and a file system with extended attributes. A file \
                        without a tag counts as external, unless it is part of the system.";
            refused(&message, hint)
        };
        let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let mut options = OpenOptions::new();
        let options = options.read(true).custom_flags(flags.bits() as i32);
        let mut file = options.open(path).map_err(failed)?;
        // Two at once must not both read the old tag, or one of them would be lost.
        flock(&file, FlockOperation::LockExclusive).map_err(|e| failed(e.into()))?;
        let mut buffer = [0; MAX_TAG];
        let old = found(
            fgetxattr(&file, self.attribute.as_str(), &mut buffer),
            &buffer,
        );
        let taint = match old.map_err(|error| failed(error.into()))? {
            Some(old) => old.taint.join(taint),
            None => taint.clone(),
        };
        let digest = if taint.is_at_least(TaintLevel::External) {
            None
        } else if file.metadata().map_err(failed)?.is_file() {
            Some(digest(&mut file).map_err(failed)?)
        } else {
            return Err(refused(
                "Only a plain file can be tagged below external.",
                "Such a tag is about the content of one file. Tag the files instead.",
            ));
        };
        let taint = Tag { taint, digest };
        let text = taint.to_json();
        if text.len() > MAX_TAG {
            return Err(refused(
                &format!("The tag would be longer than {MAX_TAG} bytes."),
                "Give a shorter source, URL or verdict. Until then the file counts as external, \
                 unless it is part of the system.",
            ));
        }
        fsetxattr(
            &file,
            self.attribute.as_str(),
            text.as_bytes(),
            XattrFlags::empty(),
        )
        .map_err(|error| failed(error.into()))?;
        Ok(taint.taint)
    }

    /// The tag of a file, if it has one. A link is not followed.
    ///
    /// # Errors
    ///
    /// Fails when that cannot be found out.
    pub fn read(&self, path: &Path) -> std::io::Result<Option<Tag>> {
        let mut buffer = [0; MAX_TAG];
        let length = rustix::fs::lgetxattr(path, self.attribute.as_str(), &mut buffer);
        Ok(found(length, &buffer)?)
    }
}

fn found(length: Result<usize, Errno>, buffer: &[u8]) -> Result<Option<Tag>, Errno> {
    match length {
        Ok(length) => Ok(Some(Tag::parse(buffer.get(..length).unwrap_or_default()))),
        Err(Errno::NODATA) => Ok(None),
        // Whatever it says, it is too long to be from here.
        Err(Errno::RANGE) => Ok(Some(Tag::parse(b""))),
        Err(error) => Err(error),
    }
}

/// The SHA-256 of a plain file.
pub(crate) fn digest_of(path: &Path) -> std::io::Result<String> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut options = OpenOptions::new();
    let options = options.read(true).custom_flags(flags.bits() as i32);
    digest(&mut options.open(path)?)
}

fn digest(file: &mut std::fs::File) -> std::io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer)? {
            0 => break,
            length => hash.update(&buffer[..length]),
        }
    }
    let mut hex = String::new();
    for byte in hash.finalize() {
        // Writing to a string cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

// ---------------------------------------------------------------------------
// The fast way
// ---------------------------------------------------------------------------

/// A taint without its origin, in six bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Mark {
    levels: LevelMask,
    labels: LabelFlags,
}

impl Mark {
    /// From both bitmasks.
    pub const fn new(levels: LevelMask, labels: LabelFlags) -> Self {
        Self { levels, labels }
    }

    /// What a full taint says, without where it is from.
    pub fn of(taint: &Taint) -> Self {
        Self::new(taint.levels(), taint.labels())
    }

    /// The highest level in it.
    pub fn level(self) -> TaintLevel {
        self.levels.max_level().unwrap_or(TaintLevel::TrustedSystem)
    }

    /// Its labels.
    pub const fn labels(self) -> LabelFlags {
        self.labels
    }

    /// Both together. Nothing in either of them gets lost.
    pub const fn join(self, other: Self) -> Self {
        Self::new(
            self.levels.join(other.levels),
            self.labels.join(other.labels),
        )
    }
}

impl From<TaintLevel> for Mark {
    fn from(level: TaintLevel) -> Self {
        Self::new(LevelMask::from_level(level), LabelFlags::EMPTY)
    }
}

/// Which file it is, and in which state. Every change of the content or of an attribute
/// gives it another `ctime`, and no program can set that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub struct Identity {
    pub dev: u64,
    pub ino: u64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

impl From<&Metadata> for Identity {
    fn from(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

/// Files whose content was compared with their tag. The oldest entry makes room for a new
/// one.
#[derive(Debug)]
pub struct Cache {
    most: usize,
    entries: HashMap<Identity, (String, Mark)>,
    order: VecDeque<Identity>,
}

impl Cache {
    /// For at most this many files.
    pub fn new(most: usize) -> Self {
        Self {
            most: most.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// The mark of a file in this state with this content. An entry for other content is
    /// removed.
    pub fn get(&mut self, file: &Identity, sha256: &str) -> Option<Mark> {
        let (digest, mark) = self.entries.get(file)?;
        if digest == sha256 {
            return Some(*mark);
        }
        self.entries.remove(file);
        self.order.retain(|other| other != file);
        None
    }

    /// Remember it.
    pub fn put(&mut self, file: Identity, sha256: &str, mark: Mark) {
        let old = self.entries.insert(file, (sha256.to_string(), mark));
        if old.is_none() {
            self.order.push_back(file);
        }
        while self.order.len() > self.most {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }
}

/// Gives the length of what it wrote into the buffer.
pub type Attribute<'a> = dyn Fn(&str, &mut [u8]) -> Result<usize, Errno> + 'a;

/// A file that [`Judge`] looks at. Who asks knows how to get at it.
#[allow(missing_debug_implementations)]
pub struct File<'a> {
    /// Its full path.
    pub path: &'a Path,
    /// Of the file itself, not of what a link points to.
    pub meta: &'a Metadata,
    /// Read an extended attribute of it, like `lgetxattr`.
    pub attribute: &'a Attribute<'a>,
    /// The SHA-256 of its content in hex, if it can be read. Rarely needed.
    pub digest: &'a dyn Fn() -> Option<String>,
}

/// What [`Judge`] says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// How far it can be trusted.
    pub mark: Mark,
    /// Whether it says so itself, with a tag or a warning of its owner.
    pub tagged: bool,
    /// Where the tag says that it is from.
    pub origin: Option<String>,
}

impl Verdict {
    /// Nothing could be found out.
    pub fn unknown() -> Self {
        Self {
            mark: TaintLevel::External.into(),
            tagged: false,
            origin: None,
        }
    }
}

/// Says how far files can be trusted, and remembers what took long to find out. Meant for
/// one query, because it also remembers directories.
#[derive(Debug)]
pub struct Judge {
    cache: Cache,
    /// Whether only root can change what is in a directory.
    guarded: HashMap<PathBuf, bool>,
}

impl Default for Judge {
    fn default() -> Self {
        Self {
            cache: Cache::new(4096),
            guarded: HashMap::new(),
        }
    }
}

/// Where root keeps what it got elsewhere.
const DOWNLOADS: &str = "/root";

/// Whether nobody but root can change it. The mode of a link means nothing.
fn only_root(meta: &Metadata) -> bool {
    meta.uid() == 0 && (meta.is_symlink() || meta.mode() & 0o022 == 0)
}

impl Judge {
    /// How far the name, the attributes and the content of `file` can be trusted. `packaged`
    /// says whether a directory belongs to a Debian package. It is only asked if that makes a
    /// difference.
    pub fn judge(&mut self, file: &File<'_>, packaged: &dyn Fn(&Path) -> bool) -> Verdict {
        let mut buffer = [0; MAX_TAG];
        let tag = found((file.attribute)(ATTRIBUTE, &mut buffer), &buffer);
        let mark = match &tag {
            Ok(Some(tag)) if tag.taint.is_at_least(TaintLevel::External) => Mark::of(&tag.taint),
            Ok(Some(tag)) if self.is_vouched(file, tag) => Mark::of(&tag.taint),
            Ok(None) if self.is_system(file, packaged) => Mark::default(),
            _ => TaintLevel::External.into(),
        };
        let claim = claim(file);
        let tag = tag.ok().flatten().map(|tag| tag.taint);
        let origin = |taint: &Taint| taint.url().or(taint.source()).map(str::to_string);
        Verdict {
            mark: claim.map_or(mark, |level| mark.join(level.into())),
            tagged: tag.is_some() || claim.is_some(),
            origin: tag.as_ref().and_then(origin),
        }
    }

    /// Whether the content is still what the tag is about, and stays that.
    fn is_vouched(&mut self, file: &File<'_>, tag: &Tag) -> bool {
        let Some(wanted) = &tag.digest else {
            return false;
        };
        if !file.meta.is_file() || !self.is_guarded(file) {
            return false;
        }
        let (identity, mark) = (Identity::from(file.meta), Mark::of(&tag.taint));
        if self.cache.get(&identity, wanted) == Some(mark) {
            return true;
        }
        let same = (file.digest)().as_ref() == Some(wanted);
        if same {
            self.cache.put(identity, wanted, mark);
        }
        same
    }

    fn is_system(&mut self, file: &File<'_>, packaged: &dyn Fn(&Path) -> bool) -> bool {
        // `/` is in no other directory.
        let dir = file.path.parent().unwrap_or(file.path);
        !file.path.starts_with(DOWNLOADS) && self.is_guarded(file) && packaged(dir)
    }

    fn is_guarded(&mut self, file: &File<'_>) -> bool {
        let dir = file.path.parent();
        only_root(file.meta) && dir.map_or(true, |dir| self.is_dir_guarded(dir))
    }

    /// Up to `/`, because who can change a directory can put another one in its place.
    fn is_dir_guarded(&mut self, dir: &Path) -> bool {
        if let Some(known) = self.guarded.get(dir) {
            return *known;
        }
        // Not a link: it could lead to where others can write.
        let meta = std::fs::symlink_metadata(dir);
        let guarded = meta.is_ok_and(|meta| meta.is_dir() && only_root(&meta))
            && dir.has_root()
            && dir
                .parent()
                .map_or(true, |parent| self.is_dir_guarded(parent));
        self.guarded.insert(dir.to_path_buf(), guarded);
        guarded
    }
}

/// What the owner says about a file, if that is a warning.
fn claim(file: &File<'_>) -> Option<TaintLevel> {
    let mut buffer = [0; 64];
    let length = (file.attribute)(CLAIM, &mut buffer).ok()?;
    let level = TaintLevel::from_name(std::str::from_utf8(buffer.get(..length)?).ok()?);
    level.filter(|level| *level >= TaintLevel::External)
}
