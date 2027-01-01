//! Changes files of the running system back, all of them or none (ST-RLB.8, `DESIGN.md`
//! ADR-58).
//!
//! First every file that comes back is written next to where it belongs, on the same file
//! system. Until then nothing has changed, and a full disk shows here. Then each one gets its
//! place with a rename. What was there goes where the new one was, so that all of it can be put
//! back when one of them fails.
//!
//! Somebody else may own the directories. So no link in a path is followed, and what a rename
//! took away is looked at once more: if it is not what was expected, it goes back.

use crate::driver::Change;
use crate::runner::{Name, Runner};
use crate::tree::{attributes, kind, look, look_below, names, path, same, Found, STAGE};
use rustix::fs::{
    chownat, lremovexattr, lsetxattr, mkdirat, mknodat, open, openat2, syncfs, unlinkat, utimensat,
    AtFlags, FileType, Gid, Mode, OFlags, RenameFlags, ResolveFlags, Timespec, Timestamps, Uid,
    XattrFlags, CWD,
};
use rustix::io::Errno;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Where one scope is in the state that is left and in the one that is wanted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Its name in the system.
    pub scope: PathBuf,
    /// The state after the step.
    pub from: PathBuf,
    /// The state before it.
    pub to: PathBuf,
}

/// Why nothing has changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// Somebody else has changed these since.
    Changed(Vec<PathBuf>),
    /// The kernel does not let go of this one.
    Busy(PathBuf),
    /// Something else.
    Failed(String),
    /// Some files are changed and others are not. It has to be done again.
    Half(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// There is nothing.
    Put,
    /// There is something else.
    Swap,
    /// It goes, and nothing comes.
    Take,
    /// The same for a directory, which has to be empty by then.
    TakeDir,
    /// A directory stays and gets other properties.
    Alike,
}

struct Item {
    path: PathBuf,
    place: usize,
    how: How,
    was: Option<Metadata>,
}

/// What to do about files that are not as the step left them.
#[derive(Debug, Clone, Copy)]
pub struct Rules<'a> {
    /// Leave out what somebody else has changed, and say so.
    pub keep: bool,
    /// But not these. Then nothing is changed at all.
    pub must: &'a [PathBuf],
    /// Go on with an undo that a crash interrupted.
    pub finish: bool,
    /// The disk was full. Then the kernel cannot write the times of a file, and a snapshot has
    /// older ones than the running system. A file that was changed last before this moment, in
    /// seconds and nanoseconds, is in the snapshot all the same.
    pub was_full: Option<(i64, i64)>,
}

/// Files that are ready to take their places.
pub struct Ready<'a> {
    machine: &'a dyn Runner,
    system: System,
    places: &'a [Place],
    items: Vec<Item>,
    /// For each place, where its files were prepared.
    stages: Vec<Option<OwnedFd>>,
    /// Every directory whose time has to be set at the end.
    times: BTreeSet<PathBuf>,
    /// Files that somebody else has changed and that stay as they are.
    pub kept: Vec<PathBuf>,
    rules: Rules<'a>,
}

/// The running system.
struct System(OwnedFd);

/// An open directory as a path. Its name can change meanwhile.
fn name_of(dir: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

impl System {
    fn open(root: &Path) -> io::Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        Ok(Self(open(root, flags, Mode::empty())?))
    }

    /// A directory that no link leads to.
    fn dir(&self, path: &Path) -> io::Result<OwnedFd> {
        let below = path.strip_prefix("/").unwrap_or(path);
        let below = if below.as_os_str().is_empty() {
            Path::new(".")
        } else {
            below
        };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        Ok(openat2(&self.0, below, flags, Mode::empty(), resolve)?)
    }

    /// The directory that a file is in, and its name there.
    fn parent<'p>(&self, path: &'p Path) -> io::Result<(OwnedFd, &'p OsStr)> {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(ErrorKind::InvalidInput.into());
        };
        Ok((self.dir(dir)?, name))
    }
}

fn is(error: &io::Error, errno: Errno) -> bool {
    error.raw_os_error() == Some(errno.raw_os_error())
}

/// Whether a directory on the way is not there or is something else.
fn is_no_dir(error: &io::Error) -> bool {
    let errors = [Errno::NOENT, Errno::LOOP, Errno::NOTDIR];
    errors.into_iter().any(|errno| is(error, errno))
}

fn failed(path: &Path, error: &io::Error) -> Stop {
    Stop::Failed(format!("{}: {error}", path.display()))
}

fn inside(place: &Place, side: &Path, path: &Path) -> PathBuf {
    crate::tree::at(
        side,
        path.strip_prefix(&place.scope).unwrap_or(Path::new("")),
    )
}

/// Whether this is the file that was looked at before. A rename changes its change time.
fn is_still(was: &Metadata, now: &Metadata) -> bool {
    let id = |file: &Metadata| {
        let time = (file.mtime(), file.mtime_nsec());
        let access = (file.mode(), file.uid(), file.gid());
        (file.ino(), file.len(), time, access)
    };
    if was.is_dir() && now.is_dir() {
        // Its time and size changed when its files went.
        return was.ino() == now.ino();
    }
    id(was) == id(now)
}

/// Give a file the owner, mode and attributes of another one. `copy` and `clear` set its time.
fn make_alike(model: &Path, like: &Metadata, path: &Path) -> io::Result<()> {
    let now = fs::symlink_metadata(path)?;
    if (now.uid(), now.gid()) != (like.uid(), like.gid()) {
        let (uid, gid) = (Uid::from_raw(like.uid()), Gid::from_raw(like.gid()));
        chownat(CWD, path, Some(uid), Some(gid), AtFlags::SYMLINK_NOFOLLOW)?;
    }
    if !like.is_symlink() {
        // After the owner, because a new owner takes some bits away.
        fs::set_permissions(path, Permissions::from_mode(like.mode() & 0o7777))?;
    }
    let (old, new) = (attributes(path)?, attributes(model)?);
    let bare = |name: &[u8]| OsStr::from_bytes(name.strip_suffix(b"\0").unwrap_or(name)).to_owned();
    for (name, _) in &old {
        if !new.iter().any(|(other, _)| other == name) {
            lremovexattr(path, bare(name))?;
        }
    }
    for (name, value) in new.difference(&old) {
        lsetxattr(path, bare(name), value, XattrFlags::empty())?;
    }
    Ok(())
}

fn set_time(path: &Path, like: &Metadata) -> io::Result<()> {
    let time = |seconds, nanos| Timespec {
        tv_sec: seconds,
        tv_nsec: nanos,
    };
    let times = Timestamps {
        last_access: time(like.atime(), like.atime_nsec()),
        last_modification: time(like.mtime(), like.mtime_nsec()),
    };
    Ok(utimensat(CWD, path, &times, AtFlags::SYMLINK_NOFOLLOW)?)
}

/// Write a copy of a file. `path` does not exist yet. A directory comes without its files.
fn copy(model: &Path, like: &Metadata, path: &Path) -> io::Result<()> {
    if like.is_dir() {
        fs::create_dir(path)?;
    } else if like.is_symlink() {
        symlink(fs::read_link(model)?, path)?;
    } else if like.is_file() {
        let mut from = File::open(model)?;
        let mut to = File::options();
        let mut to = to.write(true).create_new(true).open(path)?;
        // This shares the blocks where the file system can.
        io::copy(&mut from, &mut to)?;
    } else {
        let kind = FileType::from_raw_mode(like.mode());
        mknodat(CWD, path, kind, Mode::empty(), like.rdev())?;
    }
    make_alike(model, like, path)?;
    set_time(path, like)
}

/// The directory for the files of one scope. The scope itself may have to come or go.
fn stage_parent<'p>(system: &System, place: &'p Place) -> &'p Path {
    let stays = place.to.is_dir() && system.dir(&place.scope).is_ok();
    if stays {
        &place.scope
    } else {
        place.scope.parent().unwrap_or(&place.scope)
    }
}

/// Get everything ready. `name` is the name of this undo.
///
/// # Errors
///
/// Nothing has changed, but [`clear`] may have something to do.
pub fn prepare<'a>(
    machine: &'a dyn Runner,
    root: &Path,
    places: &'a [Place],
    found: &Found,
    name: &str,
    rules: Rules<'a>,
) -> Result<Ready<'a>, Stop> {
    let system = System::open(root).map_err(|error| failed(root, &error))?;
    let mut ready = Ready {
        machine,
        system,
        places,
        items: Vec::new(),
        stages: places.iter().map(|_| None).collect(),
        times: found.times.iter().cloned().collect(),
        kept: Vec::new(),
        rules,
    };
    let Rules {
        keep, must, finish, ..
    } = rules;
    let paths: BTreeSet<&Path> = found.changes.iter().map(path).collect();
    for path in paths {
        ready
            .examine(path, finish)
            .map_err(|error| failed(path, &error))?;
    }
    ready.kept.sort();
    if keep {
        let important: Vec<_> = ready
            .kept
            .iter()
            .filter(|kept| must.contains(kept))
            .collect();
        if !important.is_empty() {
            return Err(Stop::Changed(important.into_iter().cloned().collect()));
        }
    } else if !ready.kept.is_empty() {
        return Err(Stop::Changed(std::mem::take(&mut ready.kept)));
    }
    ready.copy_all(name)?;
    Ok(ready)
}

impl Ready<'_> {
    /// Find out what has to happen with one file.
    fn examine(&mut self, path: &Path, finish: bool) -> io::Result<()> {
        let mut places = self.places.iter();
        let Some(number) = places.position(|place| path.starts_with(&place.scope)) else {
            return Ok(());
        };
        let place = &self.places[number];
        let (from, to) = (
            inside(place, &place.from, path),
            inside(place, &place.to, path),
        );
        let below = path.strip_prefix(&place.scope).unwrap_or(Path::new(""));
        let old = look_below(&place.from, below)?;
        let new = look_below(&place.to, below)?;
        let parent = match self.system.parent(path) {
            Ok(parent) => Some(parent),
            // The directory went, too, or there is a file or a link now.
            Err(error) if is_no_dir(&error) => None,
            Err(error) => return Err(error),
        };
        let live = parent.as_ref().map(|(dir, name)| name_of(dir).join(name));
        let was = match &live {
            Some(live) => look(live)?,
            None => None,
        };
        let live = live.unwrap_or_default();
        let is_like = |side: &Path, other: &Option<Metadata>| match (other, &was) {
            (None, None) => Ok(true),
            (Some(a), Some(b)) if kind(a) == kind(b) => same((side, a), (&live, b)),
            _ => Ok(false),
        };
        let is_unwritten = || {
            let alike = |file: &Metadata| (file.mode(), file.uid(), file.gid(), file.len());
            match (self.rules.was_full, &old, &was) {
                (Some(moment), Some(old), Some(was)) => {
                    let last = (was.ctime(), was.ctime_nsec());
                    was.is_file() && alike(old) == alike(was) && last < moment
                }
                _ => false,
            }
        };
        let both_dirs = |other: &Option<Metadata>| {
            let is_dir = |file: &Option<Metadata>| file.as_ref().is_some_and(Metadata::is_dir);
            is_dir(other) && is_dir(&was)
        };
        let how = match (&was, &new) {
            _ if is_like(&to, &new)? => return self.times_of(path, both_dirs(&new)),
            // A crash can come between the owner and the mode of a directory.
            _ if !(is_like(&from, &old)? || finish && both_dirs(&old) || is_unwritten()) => {
                self.kept.push(path.to_path_buf());
                return Ok(());
            }
            (None, _) => How::Put,
            (Some(was), Some(new)) if was.is_dir() && new.is_dir() => How::Alike,
            (Some(was), None) if was.is_dir() => How::TakeDir,
            (Some(_), None) => How::Take,
            (Some(_), Some(_)) => How::Swap,
        };
        if both_dirs(&old) && how != How::Alike {
            // The directory goes. What the step did not put into it belongs to somebody.
            let known = names(&from)?;
            for name in names(&live)? {
                if !known.contains(&name) {
                    self.kept.push(path.join(name));
                }
            }
        }
        self.times_of(path, new.is_some_and(|new| new.is_dir()))?;
        self.items.push(Item {
            path: path.to_path_buf(),
            place: number,
            how,
            was,
        });
        Ok(())
    }

    fn times_of(&mut self, path: &Path, is_dir: bool) -> io::Result<()> {
        self.times.extend(path.parent().map(Path::to_path_buf));
        if is_dir {
            self.times.insert(path.to_path_buf());
        }
        Ok(())
    }

    fn copy_all(&mut self, name: &str) -> Result<(), Stop> {
        // The files that are one file with several names, and where the copy is.
        let mut linked: HashMap<(u64, u64), PathBuf> = HashMap::new();
        for (n, item) in self.items.iter().enumerate() {
            let place = &self.places[item.place];
            if self.stages[item.place].is_none() {
                let parent = stage_parent(&self.system, place);
                self.times.insert(parent.to_path_buf());
                let made = make_stage(&self.system, parent, name);
                self.stages[item.place] = Some(made.map_err(|error| failed(parent, &error))?);
            }
            let Some(stage) = self.stages[item.place].as_ref().map(name_of) else {
                continue;
            };
            if !matches!(item.how, How::Put | How::Swap) {
                continue;
            }
            let model = inside(place, &place.to, &item.path);
            let copied = || {
                let like = fs::symlink_metadata(&model)?;
                let copy_to = stage.join(n.to_string());
                let id = (like.dev(), like.ino());
                match linked.get(&id) {
                    Some(first) => fs::hard_link(first, &copy_to)?,
                    None => copy(&model, &like, &copy_to)?,
                }
                if like.nlink() > 1 && !like.is_dir() {
                    linked.entry(id).or_insert(copy_to);
                }
                Ok(())
            };
            let mut copied = copied;
            copied().map_err(|error: io::Error| failed(&item.path, &error))?;
        }
        self.sync()
    }

    /// Everything that was written so far is on the disk when this returns.
    fn sync(&self) -> Result<(), Stop> {
        for (stage, place) in self.stages.iter().zip(self.places) {
            if let Some(stage) = stage {
                syncfs(stage).map_err(|error| failed(&place.scope, &error.into()))?;
            }
        }
        Ok(())
    }

    /// Put every file in its place. The machine may stop at any time in it: to do all of it
    /// again finishes it.
    ///
    /// # Errors
    ///
    /// Everything was put back.
    pub fn swap(&mut self) -> Result<(), Stop> {
        // First what comes, a directory before its files. Then what goes, the files first.
        // Between them nothing is missing that both states have. Directories that stay are last.
        let goes = |item: &Item| match item.how {
            How::Take | How::TakeDir => true,
            // A directory has to be empty before a file comes in its place.
            How::Swap => item.was.as_ref().is_some_and(Metadata::is_dir),
            How::Put | How::Alike => false,
        };
        let (going, coming): (Vec<usize>, Vec<usize>) =
            (0..self.items.len()).partition(|n| goes(&self.items[*n]));
        let mut done = Vec::new();
        let (alike, coming): (Vec<usize>, Vec<usize>) = coming
            .into_iter()
            .partition(|n| self.items[*n].how == How::Alike);
        let order = coming.into_iter().chain(going.into_iter().rev());
        for n in order.chain(alike) {
            let error = match self.one(n) {
                Ok(true) => {
                    done.push(n);
                    continue;
                }
                Ok(false) if self.rules.keep && !self.rules.must.contains(&self.items[n].path) => {
                    self.kept.push(self.items[n].path.clone());
                    continue;
                }
                Ok(false) => Stop::Changed(vec![self.items[n].path.clone()]),
                Err(error) if is(&error, Errno::BUSY) => Stop::Busy(self.items[n].path.clone()),
                Err(error) => failed(&self.items[n].path, &error),
            };
            for n in done.into_iter().rev() {
                if let Err(second) = self.back(n) {
                    let path = self.items[n].path.display();
                    let why = format!("{error:?}, and {path} could not be put back: {second}");
                    return Err(Stop::Half(why));
                }
            }
            return Err(error);
        }
        self.kept.sort();
        Ok(())
    }

    fn stage(&self, n: usize) -> io::Result<&OwnedFd> {
        let stage = self.stages[self.items[n].place].as_ref();
        stage.ok_or_else(|| ErrorKind::NotFound.into())
    }

    /// Says no if somebody has changed the file in the last moment. Then it stays.
    fn one(&self, n: usize) -> io::Result<bool> {
        let item = &self.items[n];
        let place = &self.places[item.place];
        let (stage, number) = (self.stage(n)?, OsString::from(n.to_string()));
        let (dir, name) = match self.system.parent(&item.path) {
            Ok(parent) => parent,
            // It was a directory before.
            Err(error) if is_no_dir(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        let (here, there): (Name<'_>, Name<'_>) = ((dir.as_fd(), name), (stage.as_fd(), &number));
        let how = match item.how {
            How::Alike => {
                let model = inside(place, &place.to, &item.path);
                let below = self.system.dir(&item.path)?;
                make_alike(
                    &model,
                    &fs::symlink_metadata(&model)?,
                    &name_of(&below).join("."),
                )?;
                return Ok(true);
            }
            How::TakeDir => {
                return match unlinkat(&dir, name, AtFlags::REMOVEDIR) {
                    Ok(()) => Ok(true),
                    Err(Errno::NOTEMPTY | Errno::NOTDIR | Errno::NOENT) => Ok(false),
                    Err(error) => Err(error.into()),
                }
            }
            How::Put => match self.machine.rename(there, here, RenameFlags::NOREPLACE) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => return Ok(false),
                done => return done.map(|()| true),
            },
            How::Take => self.machine.rename(here, there, RenameFlags::NOREPLACE),
            How::Swap => self.machine.rename(there, here, RenameFlags::EXCHANGE),
        };
        match how {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            how => how?,
        }
        let taken = name_of(stage).join(&number);
        let now = fs::symlink_metadata(&taken)?;
        let expected = item.was.as_ref().is_some_and(|was| is_still(was, &now));
        if expected && (!now.is_dir() || names(&taken)?.is_empty()) {
            return Ok(true);
        }
        self.back(n)?;
        Ok(false)
    }

    /// Take back what [`Ready::one`] did.
    fn back(&self, n: usize) -> io::Result<()> {
        let item = &self.items[n];
        let place = &self.places[item.place];
        let (stage, number) = (self.stage(n)?, OsString::from(n.to_string()));
        let (dir, name) = self.system.parent(&item.path)?;
        let (here, there): (Name<'_>, Name<'_>) = ((dir.as_fd(), name), (stage.as_fd(), &number));
        let model = inside(place, &place.from, &item.path);
        match item.how {
            How::Put => self.machine.rename(here, there, RenameFlags::NOREPLACE),
            How::Take => self.machine.rename(there, here, RenameFlags::NOREPLACE),
            How::Swap => self.machine.rename(there, here, RenameFlags::EXCHANGE),
            How::TakeDir => {
                mkdirat(&dir, name, Mode::RWXU)?;
                let path = name_of(&dir).join(name);
                make_alike(&model, &fs::symlink_metadata(&model)?, &path)
            }
            How::Alike => {
                let below = self.system.dir(&item.path)?;
                make_alike(
                    &model,
                    &fs::symlink_metadata(&model)?,
                    &name_of(&below).join("."),
                )
            }
        }
    }

    /// Remove what is not needed any more. With `done` the directories get the times of the
    /// state that was wanted, otherwise of the one that was there.
    ///
    /// # Errors
    ///
    /// The files are in their places all the same.
    pub fn finish(mut self, root: &Path, name: &str, done: bool) -> Result<(), Stop> {
        // It removes them by their names.
        self.stages.iter_mut().for_each(|stage| *stage = None);
        let cleared = clear(self.machine, root, self.places, name, &self.times, done);
        cleared.map_err(|stop| match stop {
            Stop::Failed(why) => Stop::Half(why),
            stop => stop,
        })
    }
}

fn make_stage(system: &System, parent: &Path, name: &str) -> io::Result<OwnedFd> {
    let dir = system.dir(parent)?;
    let name = format!("{STAGE}{name}");
    match mkdirat(&dir, &name, Mode::RWXU) {
        // Two scopes can have the same parent.
        Err(Errno::EXIST) => {
            let mut number = 0;
            loop {
                number += 1;
                match mkdirat(&dir, format!("{name}-{number}"), Mode::RWXU) {
                    Err(Errno::EXIST) if number < 100 => {}
                    Err(error) => return Err(error.into()),
                    Ok(()) => return system.dir(&parent.join(format!("{name}-{number}"))),
                }
            }
        }
        Err(error) => Err(error.into()),
        Ok(()) => system.dir(&parent.join(name)),
    }
}

/// Remove what an undo with this name left, and set the times of the directories that have
/// the same names in them as in the wanted state.
///
/// # Errors
///
/// Names what cannot be removed.
pub fn clear(
    machine: &dyn Runner,
    root: &Path,
    places: &[Place],
    name: &str,
    times: &BTreeSet<PathBuf>,
    done: bool,
) -> Result<(), Stop> {
    let system = System::open(root).map_err(|error| failed(root, &error))?;
    let around = |place: &'_ Place| {
        [
            Some(place.scope.clone()),
            place.scope.parent().map(Path::to_path_buf),
        ]
    };
    let parents: BTreeSet<PathBuf> = places.iter().flat_map(around).flatten().collect();
    let own = format!("{STAGE}{name}");
    let mut dirs = times.clone();
    for parent in &parents {
        let Ok(dir) = system.dir(parent) else {
            continue;
        };
        let here = name_of(&dir);
        for entry in names(&here).map_err(|error| failed(parent, &error))? {
            if entry.as_bytes().starts_with(own.as_bytes()) {
                dirs.insert(parent.clone());
                let removed = fs::remove_dir_all(here.join(&entry));
                removed.map_err(|error| failed(&parent.join(&entry), &error))?;
            }
        }
    }
    for path in dirs.iter().rev() {
        let Some(place) = places.iter().find(|place| path.starts_with(&place.scope)) else {
            continue;
        };
        let model = inside(place, if done { &place.to } else { &place.from }, path);
        let (Ok(dir), Ok(Some(like))) = (system.dir(path), look(&model)) else {
            continue;
        };
        let here = name_of(&dir).join(".");
        if like.is_dir() && names(&here).ok() == names(&model).ok() {
            set_time(&here, &like).map_err(|error| failed(path, &error))?;
        }
    }
    // A scope can be a file system of its own, and so can the directory that it is in.
    let mut synced = BTreeSet::new();
    for path in &parents {
        let Ok(dir) = system.dir(path) else {
            continue;
        };
        let device = fs::metadata(name_of(&dir)).map(|dir| dir.dev());
        if synced.insert(device.map_err(|error| failed(path, &error))?) {
            let done = machine.sync(dir.as_fd());
            done.map_err(|error| failed(path, &error))?;
        }
    }
    Ok(())
}

/// Which of these files are not as they were wanted.
///
/// # Errors
///
/// Fails when one of them cannot be read.
pub fn check(root: &Path, places: &[Place], found: &Found) -> Result<Vec<PathBuf>, Stop> {
    let system = System::open(root).map_err(|error| failed(root, &error))?;
    let mut wrong = Vec::new();
    let paths: BTreeSet<&Path> = found.changes.iter().map(path).collect();
    for path in paths {
        let Some(place) = places.iter().find(|place| path.starts_with(&place.scope)) else {
            continue;
        };
        let compare = || {
            let model = inside(place, &place.to, path);
            let below = path.strip_prefix(&place.scope).unwrap_or(Path::new(""));
            let new = look_below(&place.to, below)?;
            let (dir, name) = match system.parent(path) {
                Ok(parent) => parent,
                Err(error) if is_no_dir(&error) => return Ok(new.is_none()),
                Err(error) => return Err(error),
            };
            let live = name_of(&dir).join(name);
            match (look(&live)?, new) {
                (None, None) => Ok(true),
                (Some(a), Some(b)) if kind(&a) == kind(&b) => same((&live, &a), (&model, &b)),
                _ => Ok(false),
            }
        };
        if !compare().map_err(|error| failed(path, &error))? {
            wrong.push(path.to_path_buf());
        }
    }
    Ok(wrong)
}

/// Without everything in these directories.
pub fn without(found: &mut Found, dirs: &[PathBuf]) {
    let stays = |path: &Path| !dirs.iter().any(|dir| path.starts_with(dir));
    found.changes.retain(|change: &Change| stays(path(change)));
    found.times.retain(|dir| stays(dir));
}
