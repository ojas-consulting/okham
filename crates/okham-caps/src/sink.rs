//! Whether something may be done with data from outside (ST-CAP.10, `taint.check_sink`).
//!
//! A sink is where text becomes an action: the command of a plan, a new program, code, a change
//! of the configuration. What came from outside may not get there, unless a person allowed
//! exactly this action. What cannot be found out counts as from outside.

use crate::taint::{digest_of, Attribute, File, Judge, Tag, ATTRIBUTE, MAX_TAG};
use crate::token::hex;
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::taint::{Taint, TaintLevel, SCHEMA_TAG};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Where text becomes an action.
pub const SINKS: [&str; 4] = ["planbus.step.cmd", "execve", "eval", "config"];

/// In front of what is hashed, so that the digest of an action is nothing else.
const CONTEXT: &[u8] = b"okham caps.action.v1\n";

/// The most that a person has to read. A longer action cannot be allowed.
pub const MAX_ACTION: usize = 16 * 1024;

/// The most that the files which an action names can have together, to be looked through.
const MAX_FILES: u64 = 64 * 1024 * 1024;

/// In a directory such as `/tmp` no more files are looked at. With more it counts as from a task.
const MAX_ENTRIES: usize = 10_000;

/// So many directories are remembered from one command, for the names that come after them.
const MAX_PLACES: usize = 8;

/// Reads an attribute of the file itself, not of what a link points to.
pub type Lookup = dyn Fn(&Path, &str, &mut [u8]) -> Result<usize, Errno> + Send + Sync;

/// What somebody wants to do, in full. A grant is for exactly one.
#[derive(Debug, Clone, PartialEq)]
pub struct Action(Json);

impl Action {
    /// `what` has everything that makes a difference, such as the command, the directory and
    /// the step. `None` if the sink is not known or `what` is no object.
    pub fn new(sink: &str, owner: &str, what: &Json) -> Option<Self> {
        let known = SINKS.contains(&sink) && !owner.is_empty();
        let known = known && matches!(what, Json::Object(fields) if !fields.is_empty());
        let all = [
            ("sink", sink.into()),
            ("owner", owner.into()),
            ("what", what.clone()),
        ];
        known.then(|| Self(json_object(all)))
    }

    /// The one that [`Action::json`] gave, on the side of the person.
    pub(crate) fn from_shown(json: &Json) -> Self {
        Self(json.clone())
    }

    /// Add what is in the files that it names now. A person allows `sh run.sh` because of what
    /// `run.sh` does, so it has to be the same later. What only root can change is left out.
    #[must_use]
    pub fn with_files(self) -> Self {
        let mut files = BTreeMap::new();
        let mut left = MAX_FILES;
        for file in self.files() {
            let Ok(file) = std::fs::canonicalize(file) else {
                continue;
            };
            let about = std::fs::metadata(&file).ok().filter(Metadata::is_file);
            let Some(about) = about else { continue };
            if about.uid() == 0 && about.mode() & 0o022 == 0 {
                continue;
            }
            let rest = left.checked_sub(about.len());
            left = rest.unwrap_or(left);
            let digest = rest.and_then(|_| digest_of(&file).ok());
            files.insert(file.to_string_lossy().into_owned(), digest.into());
        }
        let Json::Object(mut fields) = self.0 else {
            return self;
        };
        fields.push((
            "files".to_string(),
            Json::Object(files.into_iter().collect()),
        ));
        Self(Json::Object(fields))
    }

    /// Whether a person can read all of it.
    pub fn is_readable(&self) -> bool {
        to_json_string(&self.0).len() <= MAX_ACTION
    }

    /// A file of [`Action::with_files`] that is too long or that could not be read.
    pub fn unknown_file(&self) -> Option<&str> {
        let Some(Json::Object(files)) = self.0.get("files") else {
            return None;
        };
        let mut files = files.iter();
        let unknown = files.find(|(_, digest)| digest.is_null());
        unknown.map(|(file, _)| file.as_str())
    }

    /// The whole action.
    pub fn json(&self) -> &Json {
        &self.0
    }

    /// Changes with every letter of it.
    pub fn digest(&self) -> String {
        let hash = Sha256::new()
            .chain_update(CONTEXT)
            .chain_update(to_json_string(&self.0));
        format!("sha256:{}", hex(&hash.finalize()))
    }

    /// The files that the action names, as far as that can be seen.
    fn files(&self) -> BTreeSet<PathBuf> {
        let what = self.0.get("what");
        let cwd = what.and_then(|what| what.get("cwd")?.as_str());
        let cwd = Path::new(cwd.unwrap_or("/"));
        let mut files = BTreeSet::new();
        let mut texts = Vec::from_iter(what);
        while let Some(next) = texts.pop() {
            match next {
                Json::Array(items) => texts.extend(items),
                Json::Object(fields) => texts.extend(fields.iter().map(|(_, value)| value)),
                Json::String(text) => {
                    // As one word, and as a shell would take it apart.
                    let apart = |c: char| c.is_whitespace() || "'\"`;|&<>()=,:".contains(c);
                    // After `cd out` a name can be one in `out`.
                    let mut places: Vec<PathBuf> = Vec::new();
                    for word in text.split(apart).chain([text.as_str()]) {
                        if word.is_empty() || word.len() >= 4096 || word.contains('\0') {
                            continue;
                        }
                        let below = places.iter().map(|place| place.join(word));
                        let is_path = word.contains(['/', '*', '?', '[']);
                        let below = below.filter(|path| is_path || path.symlink_metadata().is_ok());
                        for path in below.chain([cwd.join(word)]).collect::<Vec<_>>() {
                            if places.len() < MAX_PLACES && !places.contains(&path) && path.is_dir()
                            {
                                places.push(path.clone());
                            }
                            files.insert(path);
                        }
                    }
                }
                _ => {}
            }
        }
        files
    }
}

/// How far a command can be trusted that was made from these inputs.
///
/// `inputs` is what the caller says about it, which can only make things worse:
/// `caps.taint.v1` objects, names of levels and paths of files. Files that the action names count
/// as well, if they have a tag or a task could have written them.
///
/// # Errors
///
/// Fails with the reason when a file cannot be looked at. Then nobody knows.
pub fn taint(action: &Action, inputs: &[Json], lookup: &Lookup) -> Result<Taint, String> {
    let mut all = Taint::trusted_system();
    for input in inputs {
        all = all.join(&match input {
            Json::Object(_) if input.get("schema") == Some(&SCHEMA_TAG.into()) => {
                Tag::parse(to_json_string(input).as_bytes()).taint
            }
            Json::String(name) => match TaintLevel::from_name(name) {
                Some(level) => Taint::from_level(level),
                None => named(name, lookup),
            },
            _ => Taint::from_level(TaintLevel::External),
        });
    }
    for file in action.files() {
        // The name itself, and what is behind the links.
        let real = std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
        if let Some(path) = of_a_task([&file, &real]) {
            let from = format!("{}, which a task could have written", path.display());
            all = all.join(&Taint::from_level(TaintLevel::External).with_source(&from));
        }
        for path in BTreeSet::from([file, real]) {
            let mut buffer = [0; MAX_TAG];
            match lookup(&path, ATTRIBUTE, &mut buffer) {
                Ok(length) => {
                    let tag = Tag::parse(buffer.get(..length).unwrap_or_default());
                    all = all.join(&tag.taint);
                }
                Err(Errno::RANGE) => all = all.join(&Taint::from_level(TaintLevel::External)),
                // There is no tag, or no such file: most words are none.
                Err(Errno::NODATA | Errno::NOTSUP | Errno::NOENT) => {}
                Err(Errno::NOTDIR | Errno::NAMETOOLONG | Errno::LOOP) => {}
                Err(error) => return Err(format!("{}: {error}", path.display())),
            }
        }
    }
    Ok(all)
}

/// The users that `systemd` makes for a while (`DynamicUser=`, systemd.exec(5)). A sandbox runs
/// as one of them.
const SANDBOXES: std::ops::RangeInclusive<u32> = 61184..=65519;

/// Whether a sandboxed task could have written this, going by its owner and its mode. Nobody
/// sees what a task has read, so that counts as from outside.
pub fn is_from_a_task(uid: u32, gid: u32, mode: u32) -> bool {
    let kind = mode & 0o170_000;
    // In a directory with the sticky bit, such as `/tmp`, nobody replaces what is not theirs.
    let open = kind == 0o100_000 || (kind == 0o040_000 && mode & 0o1000 == 0);
    SANDBOXES.contains(&uid) || SANDBOXES.contains(&gid) || (open && mode & 0o002 != 0)
}

/// The first of these that a task could have written.
fn of_a_task(files: [&Path; 2]) -> Option<PathBuf> {
    let about = |path: &Path| std::fs::symlink_metadata(path).ok();
    files.into_iter().find_map(|file| {
        // What is not there may be a pattern such as `out/*.sh`. Then the directory counts.
        let mut there = file
            .ancestors()
            .filter_map(|path| Some((path, about(path)?)));
        let (path, meta) = there.next()?;
        if is_from_a_task(meta.uid(), meta.gid(), meta.mode()) {
            return Some(path.to_path_buf());
        }
        // Everybody has files there, or nobody knows which ones are meant. So look at them.
        let below = file.strip_prefix(path).ok()?.to_string_lossy();
        let open = meta.mode() & 0o002 != 0 || below.contains(['*', '?', '[']);
        if !meta.is_dir() || !open {
            return None;
        }
        let entries = std::fs::read_dir(path).ok()?.flatten().enumerate();
        let mut entries = entries.map(|(n, entry)| (n, entry.path()));
        let theirs = entries.find(|(n, path)| {
            let about = about(path);
            *n == MAX_ENTRIES || about.is_some_and(|m| is_from_a_task(m.uid(), m.gid(), m.mode()))
        });
        theirs.map(|(_, path)| path)
    })
}

/// What a name says that somebody gave for an input. Without a tag that holds it is `external`.
fn named(name: &str, lookup: &Lookup) -> Taint {
    let external = Taint::from_level(TaintLevel::External).with_url(name);
    let path = Path::new(name.strip_prefix("file:").unwrap_or(name));
    if !path.is_absolute() {
        return external;
    }
    let attribute: &Attribute<'_> = &|name, buffer| lookup(path, name, buffer);
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return external;
    };
    let mut judge = Judge::default();
    let verdict = judge.judge(
        &File {
            path,
            meta: &meta,
            attribute,
            digest: &|| digest_of(path).ok(),
        },
        &|_| false,
    );
    let mut taint = Taint::from_level(verdict.mark.level()).with_labels(verdict.mark.labels());
    if taint.is_at_least(TaintLevel::External) {
        taint = taint.with_url(verdict.origin.as_deref().unwrap_or(name));
    }
    taint
}
