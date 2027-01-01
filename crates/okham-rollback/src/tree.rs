//! Compares the files of two states (ST-RLB.7).
//!
//! btrfs and ZFS keep the inode number and the change time of a file in a snapshot. Where both
//! are the same, nobody has touched the file and it is not read. Every other file is compared
//! with all that it has: type, owner, mode, times, content and attributes.

use crate::driver::Change;
use crate::scope::is_excluded;
use rustix::fs::{lgetxattr, llistxattr};
use rustix::io::Errno;
use std::collections::BTreeSet;
use std::ffi::{CStr, OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Instant;

/// How the directories begin in which an undo prepares its files.
pub(crate) const STAGE: &str = ".okham-undo-";

/// Where one scope is in the two states. It need not be there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// Its name in the system.
    pub scope: PathBuf,
    /// The earlier state.
    pub old: PathBuf,
    /// The later one.
    pub new: PathBuf,
}

/// The file at `path`, if there is one.
pub(crate) fn look(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(file) => Ok(Some(file)),
        // The second means that what was a directory is none any more.
        Err(error) if matches!(error.kind(), ErrorKind::NotFound) => Ok(None),
        Err(error) if error.raw_os_error() == Some(Errno::NOTDIR.raw_os_error()) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The file `below` a directory, if every directory on the way is one and no link.
pub(crate) fn look_below(base: &Path, below: &Path) -> io::Result<Option<Metadata>> {
    let on_the_way = below
        .ancestors()
        .skip(1)
        .filter(|dir| !dir.as_os_str().is_empty());
    for dir in on_the_way {
        if !look(&base.join(dir))?.is_some_and(|dir| dir.is_dir()) {
            return Ok(None);
        }
    }
    look(&at(base, below))
}

/// The names in a directory. None, if it has gone in the meantime.
pub(crate) fn names(dir: &Path) -> io::Result<BTreeSet<OsString>> {
    match fs::read_dir(dir) {
        Ok(entries) => entries.map(|entry| Ok(entry?.file_name())).collect(),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(error) => Err(error),
    }
}

fn same_content(old: &Path, new: &Path) -> io::Result<bool> {
    let (mut old, mut new) = (File::open(old)?, File::open(new)?);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    loop {
        a.clear();
        b.clear();
        let piece = 128 * 1024;
        Read::by_ref(&mut old).take(piece).read_to_end(&mut a)?;
        Read::by_ref(&mut new).take(piece).read_to_end(&mut b)?;
        if a != b {
            return Ok(false);
        }
        if a.is_empty() {
            return Ok(true);
        }
    }
}

/// Ask for something whose length is not known, until it fits.
fn whole(ask: impl Fn(&mut [u8]) -> rustix::io::Result<usize>) -> rustix::io::Result<Vec<u8>> {
    let mut bytes = vec![0; 1024];
    loop {
        match ask(&mut bytes) {
            Ok(length) => {
                bytes.truncate(length);
                return Ok(bytes);
            }
            // The kernel allows 64 KiB.
            Err(Errno::RANGE) if bytes.len() < 1 << 17 => bytes.resize(bytes.len() * 4, 0),
            Err(error) => return Err(error),
        }
    }
}

/// Access lists and capabilities are attributes too.
pub(crate) fn attributes(path: &Path) -> io::Result<BTreeSet<(Vec<u8>, Vec<u8>)>> {
    let names = match whole(|bytes| llistxattr(path, bytes)) {
        Err(Errno::NOTSUP) => return Ok(BTreeSet::new()),
        names => names?,
    };
    let mut all = BTreeSet::new();
    for name in names.split_inclusive(|byte| *byte == 0) {
        let Ok(key) = CStr::from_bytes_with_nul(name) else {
            continue;
        };
        let value = whole(|bytes| lgetxattr(path, key, bytes))?;
        all.insert((name.to_vec(), value));
    }
    Ok(all)
}

/// Whether nothing is different, apart from what is in a directory.
pub(crate) fn same(old: (&Path, &Metadata), new: (&Path, &Metadata)) -> io::Result<bool> {
    let ((old_path, old), (new_path, new)) = (old, new);
    let changed = |file: &Metadata| (file.ino(), file.ctime(), file.ctime_nsec());
    if changed(old) == changed(new) {
        return Ok(true);
    }
    let access = |file: &Metadata| (file.mode(), file.uid(), file.gid(), file.rdev());
    if access(old) != access(new) {
        return Ok(false);
    }
    if !old.is_dir() {
        let written = |file: &Metadata| (file.len(), file.mtime(), file.mtime_nsec());
        if written(old) != written(new) {
            return Ok(false);
        }
    }
    if old.is_symlink() && fs::read_link(old_path)? != fs::read_link(new_path)? {
        return Ok(false);
    }
    if old.is_file() && !same_content(old_path, new_path)? {
        return Ok(false);
    }
    Ok(attributes(old_path)? == attributes(new_path)?)
}

/// The type of a file, as a number.
pub(crate) fn kind(file: &Metadata) -> u8 {
    let kind = file.file_type();
    let kinds = [
        kind.is_file(),
        kind.is_dir(),
        kind.is_symlink(),
        kind.is_fifo(),
        kind.is_socket(),
        kind.is_char_device(),
        kind.is_block_device(),
    ];
    kinds.iter().take_while(|is| !**is).count() as u8
}

/// How deep to look.
#[derive(Clone, Copy, PartialEq)]
enum Depth {
    /// Also what is in a directory that both have.
    All,
    /// That only if it is not the same directory any more.
    One,
}

struct Walk<'a> {
    pair: &'a Pair,
    /// The volumes that the scope is in. What is in another one is not compared.
    volumes: (Option<u64>, Option<u64>),
    /// Not these, and nothing in them.
    skip: &'a dyn Fn(&Path) -> bool,
    /// When to give up.
    until: Option<Instant>,
    /// Directories that somebody else can do, if there is somebody.
    later: Option<Vec<Job>>,
    found: Found,
}

/// A directory that is still to be compared.
struct Job {
    pair: usize,
    below: PathBuf,
    old: Option<Metadata>,
    new: Option<Metadata>,
}

/// What is different.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// The files.
    pub changes: Vec<Change>,
    /// Directories that have another time, because a name in them came or went. That is no
    /// change by itself.
    pub times: Vec<PathBuf>,
}

pub(crate) fn at(base: &Path, below: &Path) -> PathBuf {
    if below.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(below)
    }
}

impl<'a> Walk<'a> {
    fn new(pair: &'a Pair, skip: &'a dyn Fn(&Path) -> bool) -> io::Result<Self> {
        let volume = |path: &Path| Ok::<_, io::Error>(look(path)?.map(|file| file.dev()));
        Ok(Self {
            volumes: (volume(&pair.old)?, volume(&pair.new)?),
            pair,
            skip,
            until: None,
            later: None,
            found: Found::default(),
        })
    }

    /// Compare what is `below` the scope.
    fn compare(&mut self, below: &Path, depth: Depth) -> io::Result<()> {
        let old = look_below(&self.pair.old, below)?;
        let new = look_below(&self.pair.new, below)?;
        self.compare_these(below, depth, old, new)
    }

    fn compare_these(
        &mut self,
        below: &Path,
        depth: Depth,
        old: Option<Metadata>,
        new: Option<Metadata>,
    ) -> io::Result<()> {
        let path = at(&self.pair.scope, below);
        let name = path.file_name().map(OsStr::as_bytes).unwrap_or_default();
        if name.starts_with(STAGE.as_bytes()) || (self.skip)(&path) {
            return Ok(());
        }
        if self.until.is_some_and(|until| Instant::now() > until) {
            return Err(ErrorKind::TimedOut.into());
        }
        let (old_path, new_path) = (at(&self.pair.old, below), at(&self.pair.new, below));
        let foreign = |file: &Option<Metadata>, volume: Option<u64>| {
            file.as_ref().is_some_and(|file| Some(file.dev()) != volume)
        };
        let foreign = foreign(&old, self.volumes.0) || foreign(&new, self.volumes.1);
        let is_dir = |file: &Option<Metadata>| file.as_ref().is_some_and(Metadata::is_dir);
        let (old_dir, new_dir) = (is_dir(&old), is_dir(&new));
        let mut inside = old_dir || new_dir;
        match (&old, &new) {
            (None, None) => return Ok(()),
            (None, Some(_)) => self.found.changes.push(Change::Added(path)),
            (Some(_), None) => self.found.changes.push(Change::Deleted(path)),
            // Something is mounted there.
            (Some(_), Some(_)) if foreign => return Ok(()),
            (Some(old), Some(new)) if kind(old) != kind(new) => {
                self.found
                    .changes
                    .extend([Change::Deleted(path.clone()), Change::Added(path)]);
            }
            (Some(old), Some(new)) => {
                let time = |file: &Metadata| (file.mtime(), file.mtime_nsec());
                if old.is_dir() && time(old) != time(new) {
                    self.found.times.push(path.clone());
                }
                match same((&old_path, old), (&new_path, new)) {
                    Ok(true) => {}
                    Ok(false) => self.found.changes.push(Change::Modified(path)),
                    // It has just gone.
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        self.found.changes.push(Change::Deleted(path));
                    }
                    Err(error) => return Err(error),
                }
                inside &= depth == Depth::All || old.ino() != new.ino();
            }
        }
        if !inside || foreign {
            return Ok(());
        }
        let list = |is_dir: bool, path: &Path| {
            if is_dir {
                names(path)
            } else {
                Ok(BTreeSet::new())
            }
        };
        let mut all = list(old_dir, &old_path)?;
        // A name that came or went would have changed the directory.
        let touched = |file: &Option<Metadata>| {
            let file = file.as_ref()?;
            Some((file.ino(), file.ctime(), file.ctime_nsec()))
        };
        if touched(&old) != touched(&new) {
            all.extend(list(new_dir, &new_path)?);
        }
        for name in all {
            let below = below.join(name);
            // What is in a link is not in here.
            let old = if old_dir {
                look(&at(&self.pair.old, &below))?
            } else {
                None
            };
            let new = if new_dir {
                look(&at(&self.pair.new, &below))?
            } else {
                None
            };
            match &mut self.later {
                Some(later) if is_dir(&old) || is_dir(&new) => later.push(Job {
                    pair: 0,
                    below,
                    old,
                    new,
                }),
                _ => self.compare_these(&below, Depth::All, old, new)?,
            }
        }
        Ok(())
    }
}

pub(crate) fn path(change: &Change) -> &Path {
    match change {
        Change::Added(path) | Change::Modified(path) | Change::Deleted(path) => path,
    }
}

/// In the order of the names. What has gone is before what came in its place.
fn sorted(mut found: Vec<Change>) -> Vec<Change> {
    let order = |change: &Change| {
        let kind = match change {
            Change::Deleted(_) => 0,
            Change::Modified(_) => 1,
            Change::Added(_) => 2,
        };
        (path(change).to_path_buf(), kind)
    };
    found.sort_by_cached_key(order);
    found.dedup();
    found
}

fn failed(pair: &Pair, error: &io::Error) -> String {
    format!("{} cannot be compared: {error}", pair.scope.display())
}

fn finished(mut found: Found) -> Found {
    found.changes = sorted(found.changes);
    found.times.sort();
    found.times.dedup();
    found
}

/// Compare all files. Changes outside of the scopes, of [`crate::scope::EXCLUDED`], and in
/// other file systems below a scope are left out.
///
/// # Errors
///
/// Fails when something cannot be read, because then a change could be missing.
pub fn compare(pairs: &[Pair]) -> Result<Found, String> {
    compare_without(pairs, &is_excluded)
}

/// The same with everything in the pairs, for copies that nobody else writes to.
///
/// # Errors
///
/// As [`compare`].
pub fn compare_whole(pairs: &[Pair]) -> Result<Found, String> {
    compare_without(pairs, &|_| false)
}

/// Whether a file is left out, with all that is in it.
type Skip<'a> = &'a (dyn Fn(&Path) -> bool + Sync);

fn compare_without(pairs: &[Pair], skip: Skip<'_>) -> Result<Found, String> {
    let mut jobs = Vec::new();
    for (number, pair) in pairs.iter().enumerate() {
        let look = |path: &Path| look(path).map_err(|error| failed(pair, &error));
        jobs.push(Job {
            pair: number,
            below: PathBuf::new(),
            old: look(&pair.old)?,
            new: look(&pair.new)?,
        });
    }
    let queue = Mutex::new(Queue { jobs, busy: 0 });
    let (more, count) = (Condvar::new(), std::thread::available_parallelism());
    let count = count.map_or(1, |count| count.get().min(THREADS));
    let results: Vec<_> = std::thread::scope(|scope| {
        let work = || work(pairs, skip, &queue, &more);
        let threads: Vec<_> = (0..count).map(|_| scope.spawn(work)).collect();
        let died = |_| Err("a thread died".to_string());
        let threads = threads.into_iter();
        threads
            .map(|thread| thread.join().unwrap_or_else(died))
            .collect()
    });
    let mut all = Found::default();
    for found in results {
        let found = found?;
        all.changes.extend(found.changes);
        all.times.extend(found.times);
    }
    Ok(finished(all))
}

/// How many directories are compared at the same time.
const THREADS: usize = 4;

struct Queue {
    jobs: Vec<Job>,
    /// How many threads are at one, and may find more.
    busy: usize,
}

/// Compare one directory after the other, until there is none.
fn work(
    pairs: &[Pair],
    skip: Skip<'_>,
    queue: &Mutex<Queue>,
    more: &Condvar,
) -> Result<Found, String> {
    let lock = || queue.lock().unwrap_or_else(PoisonError::into_inner);
    let mut walks = Vec::new();
    for pair in pairs {
        let mut walk = Walk::new(pair, skip).map_err(|error| failed(pair, &error))?;
        walk.later = Some(Vec::new());
        walks.push(walk);
    }
    let mut result = Ok(());
    let mut state = lock();
    loop {
        let Some(job) = state.jobs.pop() else {
            if state.busy == 0 {
                break;
            }
            state = more.wait(state).unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        state.busy += 1;
        drop(state);
        let walk = &mut walks[job.pair];
        let done = walk.compare_these(&job.below, Depth::All, job.old, job.new);
        let found = walk.later.iter_mut().flat_map(std::mem::take);
        let found = found.map(|found| Job {
            pair: job.pair,
            ..found
        });
        let found: Vec<Job> = found.collect();
        state = lock();
        state.busy -= 1;
        state.jobs.extend(found);
        if let Err(error) = done {
            result = Err(failed(&pairs[job.pair], &error));
            state.jobs.clear();
            break;
        }
        more.notify_all();
    }
    drop(state);
    more.notify_all();
    result?;
    let mut all = Found::default();
    for walk in walks {
        all.changes.extend(walk.found.changes);
        all.times.extend(walk.found.times);
    }
    Ok(all)
}

/// Compare one pair without what `skip` names. Gives up after `until`.
///
/// # Errors
///
/// As [`compare`], and when it takes too long.
pub fn compare_around(
    pair: &Pair,
    skip: &dyn Fn(&Path) -> bool,
    until: Instant,
) -> Result<Found, String> {
    let skip = |path: &Path| is_excluded(path) || skip(path);
    let mut walk = Walk::new(pair, &skip).map_err(|error| failed(pair, &error))?;
    walk.until = Some(until);
    let done = walk.compare(Path::new(""), Depth::All);
    done.map_err(|error| failed(pair, &error))?;
    Ok(finished(walk.found))
}

/// The same as [`compare`], from what the file system says. That can name files that are the
/// same again, and of a directory that was moved it names only the directory.
///
/// Gives `None` if one of the files has several names. The file system says only one of them,
/// so all files have to be compared.
///
/// # Errors
///
/// As [`compare`].
pub fn refine(pairs: &[Pair], said: &[Change]) -> Result<Option<Found>, String> {
    refine_without(pairs, said, &is_excluded)
}

/// The same with everything in the pairs, as [`compare_whole`].
///
/// # Errors
///
/// As [`compare`].
pub fn refine_whole(pairs: &[Pair], said: &[Change]) -> Result<Option<Found>, String> {
    refine_without(pairs, said, &|_| false)
}

fn refine_without(
    pairs: &[Pair],
    said: &[Change],
    skip: Skip<'_>,
) -> Result<Option<Found>, String> {
    let mut found = Found::default();
    for pair in pairs {
        let mut walk = Walk::new(pair, skip).map_err(|error| failed(pair, &error))?;
        for change in said {
            let named = path(change);
            // A directory around the scope was moved, or made anew.
            let around = pair.scope.starts_with(named) && pair.scope != named;
            let below = match named.strip_prefix(&pair.scope) {
                Ok(below) => below,
                Err(_) if around => Path::new(""),
                Err(_) => continue,
            };
            let several = |base: &Path| {
                let file = look_below(base, below);
                file.map(|file| file.is_some_and(|file| !file.is_dir() && file.nlink() > 1))
            };
            let checked = several(&pair.old).and_then(|old| Ok(old || several(&pair.new)?));
            if checked.map_err(|error| failed(pair, &error))? {
                return Ok(None);
            }
            let done = walk.compare(below, Depth::One);
            done.map_err(|error| failed(pair, &error))?;
        }
        found.changes.append(&mut walk.found.changes);
        found.times.append(&mut walk.found.times);
    }
    Ok(Some(finished(found)))
}
