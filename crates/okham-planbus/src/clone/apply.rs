//! Makes what a clone changed real, without running anything again (ST-PLN.12).
//!
//! [`promote`] first looks for every reason not to do it, and has changed nothing if it finds
//! one. Then it writes down that it has begun and moves the files of the clone to where they
//! belong, each in one step. If the machine stops in the middle, the same call goes on from
//! there: what was moved already is not in the clone any more.
//!
//! The result is only right if the commands would do the same now. So nothing on the system
//! may have changed since the clone was made, apart from places that no command reads.

use super::inside::{attributes, is_real, mounts, moved, opaque, Done, Mount, Told, OWN_NAMES};
use rustix::fs::{
    fchmod, fchown, fremovexattr, fsetxattr, lremovexattr, openat, renameat, statat, syncfs,
    unlinkat, AtFlags, Dir, FileType, Gid, Mode, OFlags, Stat, Uid, XattrFlags, CWD,
};
use rustix::io::Errno;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

/// In the directory of a clone: made with it. What changed on the host later is newer.
pub(super) const BEGAN: &str = "began";
/// What a command left where a clone keeps nothing.
pub(super) const ASIDE: &str = "aside";
/// Here from the moment when the first file may have been moved.
pub(super) const APPLYING: &str = "applying";
/// Here instead of [`APPLYING`] when all of them were.
pub(super) const APPLIED: &str = "applied";

/// The exit code for a clone that cannot be used any more, because something has changed.
pub(super) const STALE: i32 = 3;
/// The exit code for a clone that never could be used.
pub(super) const UNFIT: i32 = 4;
/// The exit code when not all of it could be done.
pub(super) const PARTLY: i32 = 5;

/// Changes here all the time, and no command depends on it.
const QUIET: [&str; 9] = [
    "/lost+found",
    "/var/log",
    "/var/lib/okham",
    "/var/lib/systemd",
    "/var/lib/lastlog",
    "/var/lib/dhcp",
    "/var/lib/dhcpcd",
    "/var/lib/NetworkManager",
    "/var/lib/private",
];
/// The same in the directory of every user.
const QUIET_AT_HOME: [&str; 8] = [
    ".bash_history",
    ".cache",
    ".claude",
    ".claude.json",
    ".lesshst",
    ".python_history",
    ".viminfo",
    ".zsh_history",
];
/// Everybody puts files here, such as the next plan. Only those that were here before the
/// first command count: no other could be read, unless a command reads all of them.
const TMP: [&str; 2] = ["/tmp", "/var/tmp"];
/// In the directory of a clone: what was in [`TMP`], with a zero byte after each path.
const IN_TMP: &str = "tmp";
/// systemd makes some of these for every service that has a `/tmp` of its own.
const QUIET_IN_TMP: &str = "systemd-private-";

/// Files here are of no use until something that runs is told about them.
const RUNNING: [&str; 13] = [
    "/boot",
    "/etc/init.d",
    "/etc/modprobe.d",
    "/etc/modules-load.d",
    "/etc/sysctl.d",
    "/etc/systemd",
    "/etc/udev",
    "/usr/lib/modules",
    "/usr/lib/modules-load.d",
    "/usr/lib/sysctl.d",
    "/usr/lib/systemd/system",
    "/usr/lib/udev",
    "/usr/share/dbus-1/system-services",
];

type Time = (i64, i64);

/// Whether something that runs has to be told about a file before it is of any use.
pub fn has_to_be_told(path: &Path) -> bool {
    RUNNING.iter().any(|dir| path.starts_with(dir))
}

fn in_tmp(path: &Path) -> bool {
    path.parent()
        .is_some_and(|dir| TMP.iter().any(|tmp| Path::new(tmp) == dir))
}

/// Write down what is in [`TMP`], before the first command in the clone in `dir`.
pub(super) fn note_tmp(dir: &Path) -> io::Result<()> {
    let mut all = Vec::new();
    for tmp in TMP {
        for entry in fs::read_dir(tmp).into_iter().flatten() {
            all.extend_from_slice(entry?.path().as_os_str().as_bytes());
            all.push(0);
        }
    }
    match File::options()
        .write(true)
        .create_new(true)
        .open(dir.join(IN_TMP))
    {
        Ok(mut file) => file.write_all(&all),
        // This is not the first command.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// Why a clone was not promoted.
enum Not {
    Stale(String),
    Unfit(String),
    Partly(String),
}

fn unfit(why: String) -> Not {
    Not::Unfit(why)
}

/// Move everything that is different in the clone in `dir` to the live system. Nothing in
/// `ignored` counts as a change of the system. Gives back an exit code.
pub fn promote(dir: &Path, ignored: &[String]) -> i32 {
    answer(go(dir, ignored, true))
}

/// The same without moving anything.
pub fn examine(dir: &Path, ignored: &[String]) -> i32 {
    answer(go(dir, ignored, false))
}

fn answer(result: Result<(), Not>) -> i32 {
    let (code, why) = match result {
        Ok(()) => return 0,
        Err(Not::Stale(why)) => (STALE, why),
        Err(Not::Unfit(why)) => (UNFIT, why),
        Err(Not::Partly(why)) => (PARTLY, why),
    };
    eprintln!("{why}");
    code
}

fn go(dir: &Path, ignored: &[String], move_it: bool) -> Result<(), Not> {
    let ignored: Vec<PathBuf> = ignored.iter().map(PathBuf::from).collect();
    if dir.join(APPLIED).exists() {
        return Ok(());
    }
    let home = dir
        .parent()
        .ok_or_else(|| unfit("wrong arguments".to_string()))?;
    let mounts = mounts(home).map_err(unfit)?;
    if !dir.join(APPLYING).exists() {
        look(dir, home, &mounts, &ignored)?;
        if !move_it {
            return Ok(());
        }
        let begin = || {
            // The content first: a file that is moved has to be whole after a crash.
            let clone = File::open(dir)?;
            syncfs(&clone)?;
            File::create(dir.join(APPLYING))?.sync_all()?;
            clone.sync_all()
        };
        begin().map_err(|error: io::Error| unfit(format!("the clone: {error}")))?;
    }
    for Mount { at, .. } in &mounts {
        let upper = dir.join("upper").join(super::inside::encode(at));
        if upper.is_dir() {
            let host = open(CWD, at.as_os_str());
            let host = host.map_err(|error| Not::Partly(format!("{}: {error}", at.display())))?;
            merge(&upper, &host, at).map_err(Not::Partly)?;
        }
    }
    let end = fs::rename(dir.join(APPLYING), dir.join(APPLIED));
    end.map_err(|error| Not::Partly(format!("the clone: {error}")))
}

/// A directory, and never what a link points to.
fn open(dir: impl std::os::fd::AsFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(dir, name, flags, Mode::empty())
}

fn find(dir: &OwnedFd, name: &OsStr) -> io::Result<Option<Stat>> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn is_dir(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
}

fn names(dir: &OwnedFd) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let name = entry?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name));
        }
    }
    Ok(names)
}

/// This is how overlayfs says that something is gone.
fn is_whiteout(meta: &Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == 0
}

// First: is there a reason not to do it?

struct Look {
    since: Time,
    /// The files that others will replace.
    replaced: BTreeSet<(u64, u64)>,
}

fn look(dir: &Path, home: &Path, mounts: &[Mount], ignored: &[PathBuf]) -> Result<(), Not> {
    if let Ok(what) = fs::read_to_string(dir.join(ASIDE)) {
        if !what.is_empty() {
            let why = format!("it changed {what}, and a copy of the system does not keep that");
            return Err(unfit(why));
        }
    }
    let began = fs::symlink_metadata(dir.join(BEGAN)).told("the clone");
    let began = began.map_err(unfit)?;
    let mut look = Look {
        since: (began.ctime(), began.ctime_nsec()),
        replaced: BTreeSet::new(),
    };
    for Mount { at, .. } in mounts {
        let upper = dir.join("upper").join(super::inside::encode(at));
        let Ok(place) = fs::symlink_metadata(&upper) else {
            continue;
        };
        let empty = fs::read_dir(&upper).map(|mut all| all.next().is_none());
        if empty.unwrap_or(true) {
            continue;
        }
        let host = open(CWD, at.as_os_str());
        let host = host.map_err(|error| unfit(format!("{}: {error}", at.display())))?;
        let there = fs::symlink_metadata(at).map(|meta| meta.dev()).unwrap_or(0);
        if there != place.dev() {
            // A file could only be copied there, and that can stop half way.
            let why = format!("it changed {}, which is another file system", at.display());
            return Err(unfit(why));
        }
        look.compare(&upper, &host, at)?;
    }
    look.nobody_writes()?;
    // The first command in the clone writes that down.
    let known = match fs::read(dir.join(IN_TMP)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(unfit("nothing has run in this clone yet".to_string()));
        }
        known => known.told("the clone").map_err(unfit)?,
    };
    let known: BTreeSet<PathBuf> = known
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| PathBuf::from(OsStr::from_bytes(path)))
        .collect();
    let others: Vec<&Path> = mounts.iter().map(|mount| mount.at.as_path()).collect();
    let all = Scan {
        since: look.since,
        home,
        others: &others,
        ignored,
        known: &known,
    };
    let gone = |path: &&PathBuf| !all.quiet(path) && fs::symlink_metadata(path).is_err();
    if let Some(path) = known.iter().find(gone) {
        return Err(changed(path));
    }
    let real = is_real().map_err(unfit)?;
    for Mount { at, .. } in mounts {
        // In the tests it is made new for every command.
        if !real && at == Path::new("/") {
            continue;
        }
        all.walk(at)?;
    }
    Ok(())
}

impl Look {
    fn new_since(&self, stat: &Stat) -> bool {
        #[allow(clippy::useless_conversion)] // not on every architecture
        let time = (
            i64::from(stat.st_ctime),
            i64::try_from(stat.st_ctime_nsec).unwrap_or(0),
        );
        time >= self.since
    }

    fn compare(&mut self, upper: &Path, host: &OwnedFd, path: &Path) -> Result<(), Not> {
        let failed = |error: io::Error| unfit(format!("{}: {error}", path.display()));
        for entry in fs::read_dir(upper).map_err(failed)? {
            let name = entry.map_err(failed)?.file_name();
            let (from, to) = (upper.join(&name), path.join(&name));
            let now = fs::symlink_metadata(&from).map_err(failed)?;
            let was = find(host, &name).map_err(failed)?;
            if !is_whiteout(&now) && has_to_be_told(&to) && !now.is_dir() {
                let why = format!("a running system has to be told about {}", to.display());
                return Err(unfit(why));
            }
            match was {
                Some(was) if is_dir(&was) && now.is_dir() && !opaque(&from) => {
                    let host = open(host, &name).map_err(|error| failed(error.into()))?;
                    self.compare(&from, &host, &to)?;
                }
                Some(was) => {
                    if self.new_since(&was) {
                        return Err(changed(&to));
                    }
                    if is_dir(&was) {
                        let host = open(host, &name).map_err(|error| failed(error.into()))?;
                        self.goes(&host, was.st_dev, &to)?;
                    } else if !is_whiteout(&now) {
                        if was.st_nlink > 1 {
                            let why = format!("{} has another name, too", to.display());
                            return Err(unfit(why));
                        }
                        self.replaced.insert((was.st_dev, was.st_ino));
                    }
                }
                None if now.is_dir() => told_about(&from, &to)?,
                None => {}
            }
        }
        Ok(())
    }

    /// A directory of the host that will be gone.
    fn goes(&self, host: &OwnedFd, device: u64, path: &Path) -> Result<(), Not> {
        let failed = |error: io::Error| unfit(format!("{}: {error}", path.display()));
        for name in names(host).map_err(failed)? {
            let to = path.join(&name);
            let Some(was) = find(host, &name).map_err(failed)? else {
                continue;
            };
            if was.st_dev != device {
                return Err(unfit(format!("{} is another file system", to.display())));
            }
            if self.new_since(&was) {
                return Err(changed(&to));
            }
            if is_dir(&was) {
                let host = open(host, &name).map_err(|error| failed(error.into()))?;
                self.goes(&host, device, &to)?;
            }
        }
        Ok(())
    }

    /// Whoever has a file open for writing would go on with the old one.
    fn nobody_writes(&self) -> Result<(), Not> {
        if self.replaced.is_empty() {
            return Ok(());
        }
        for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
            for file in fs::read_dir(process.path().join("fd"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let Ok(meta) = fs::metadata(file.path()) else {
                    continue;
                };
                if !self.replaced.contains(&(meta.dev(), meta.ino())) {
                    continue;
                }
                let info = process.path().join("fdinfo").join(file.file_name());
                let info = fs::read_to_string(info).unwrap_or_default();
                let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
                let flags = flags.and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok());
                // Read only is 0.
                if flags.map_or(true, |flags| flags & 3 != 0) {
                    let name = fs::read_link(file.path()).unwrap_or_default();
                    let why = format!("a program is writing to {}", name.display());
                    return Err(unfit(why));
                }
            }
        }
        Ok(())
    }
}

fn changed(path: &Path) -> Not {
    Not::Stale(format!("{} has changed since then", path.display()))
}

/// Looks at every file of the host.
struct Scan<'a> {
    since: Time,
    /// Where the clones are.
    home: &'a Path,
    others: &'a [&'a Path],
    ignored: &'a [PathBuf],
    /// What was in [`TMP`] before.
    known: &'a BTreeSet<PathBuf>,
}

impl Scan<'_> {
    fn quiet(&self, path: &Path) -> bool {
        let name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
        let Some(dir) = path.parent() else {
            return false;
        };
        let at_home = dir == Path::new("/root") || dir.parent() == Some(Path::new("/home"));
        path == self.home
            || self.ignored.iter().any(|ignored| ignored == path)
            || QUIET.iter().any(|quiet| Path::new(quiet) == path)
            || at_home && QUIET_AT_HOME.contains(&name)
            || in_tmp(path) && (name.starts_with(QUIET_IN_TMP) || !self.known.contains(path))
    }

    /// A directory changes with the names in it. If one of those does not count, nor does it.
    fn holds_quiet(&self, path: &Path) -> bool {
        let inside = |other: &Path| other.parent() == Some(path);
        TMP.iter().any(|tmp| Path::new(tmp) == path)
            || path == Path::new("/root")
            || path.parent() == Some(Path::new("/home"))
            || inside(self.home)
            || self.ignored.iter().any(|ignored| inside(ignored))
            || QUIET.iter().any(|quiet| inside(Path::new(quiet)))
    }

    fn walk(&self, path: &Path) -> Result<(), Not> {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return Ok(());
        };
        let new = (meta.ctime(), meta.ctime_nsec()) >= self.since;
        if new && !(meta.is_dir() && self.holds_quiet(path)) {
            return Err(changed(path));
        }
        if !meta.is_dir() {
            return Ok(());
        }
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            let path = entry.path();
            let other = self.others.contains(&path.as_path())
                || OWN_NAMES.iter().any(|own| Path::new(own) == path);
            if !other && !self.quiet(&path) {
                self.walk(&path)?;
            }
        }
        Ok(())
    }
}

// Then: do it.

/// Bring `upper` into the directory `host`. The files of the clone are only ours, so their
/// paths can be used. Those of the host may belong to somebody who changes them meanwhile.
fn merge(upper: &Path, host: &OwnedFd, path: &Path) -> Done<()> {
    for entry in fs::read_dir(upper).told(path.display())? {
        let name = entry.told(path.display())?.file_name();
        let (from, to) = (upper.join(&name), path.join(&name));
        let now = fs::symlink_metadata(&from).told(to.display())?;
        let was = find(host, &name).told(to.display())?;
        let was_dir = was.as_ref().is_some_and(is_dir);
        if is_whiteout(&now) {
            if was.is_some() {
                remove(host, &name, was_dir).told(to.display())?;
            }
            continue;
        }
        if now.is_dir() && was_dir && !opaque(&from) {
            let below = open(host, &name).told(to.display())?;
            merge(&from, &below, &to)?;
            alike(&from, &now, &below).told(to.display())?;
            continue;
        }
        clean(&from, &now).told(to.display())?;
        if was_dir || (now.is_dir() && was.is_some()) {
            remove(host, &name, was_dir).told(to.display())?;
        }
        renameat(CWD, &from, host, &name).told(to.display())?;
    }
    Ok(())
}

/// Give a directory of the host the owner, mode and attributes that it has in the clone.
fn alike(from: &Path, now: &Metadata, host: &OwnedFd) -> io::Result<()> {
    let was = File::from(host.try_clone()?).metadata()?;
    if moved(now, &was) {
        if is_real().unwrap_or(true) {
            let (uid, gid) = (Uid::from_raw(now.uid()), Gid::from_raw(now.gid()));
            fchown(host, Some(uid), Some(gid))?;
        }
        fchmod(host, Mode::from_raw_mode(now.mode() & 0o7777))?;
    }
    let old = attributes(Path::new(&format!(
        "/proc/self/fd/{}/.",
        std::os::fd::AsRawFd::as_raw_fd(host)
    )))?;
    let new = attributes(from)?;
    for (name, _) in old.difference(&new) {
        if !new.iter().any(|(other, _)| other == name) {
            fremovexattr(host, name)?;
        }
    }
    for (name, value) in new.difference(&old) {
        fsetxattr(host, name, value, XattrFlags::empty())?;
    }
    Ok(())
}

/// Take away what overlayfs has written for itself.
fn clean(path: &Path, meta: &Metadata) -> io::Result<()> {
    for name in super::inside::own_attributes(path)? {
        lremovexattr(path, &name)?;
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if is_whiteout(&meta) {
                fs::remove_file(&path)?;
            } else {
                clean(&path, &meta)?;
            }
        }
    }
    Ok(())
}

fn remove(dir: &OwnedFd, name: &OsStr, is_dir: bool) -> io::Result<()> {
    if !is_dir {
        return Ok(unlinkat(dir, name, AtFlags::empty())?);
    }
    let inside = open(dir, name)?;
    for name in names(&inside)? {
        let stat = find(&inside, &name)?;
        remove(&inside, &name, stat.as_ref().is_some_and(self::is_dir))?;
    }
    Ok(unlinkat(dir, name, AtFlags::REMOVEDIR)?)
}

/// Note what a command left in the file systems that are only in memory. `file` was opened
/// before the clone was entered.
pub(super) struct Aside {
    file: File,
    before: BTreeSet<(PathBuf, u64, Time)>,
}

impl Aside {
    pub(super) fn new(file: File) -> Self {
        Self {
            file,
            before: volatile(),
        }
    }

    pub(super) fn look(mut self) {
        let now = volatile();
        if let Some((path, ..)) = now.symmetric_difference(&self.before).next() {
            let _ = io::Write::write_all(&mut self.file, path.as_os_str().as_bytes());
        }
    }
}

fn volatile() -> BTreeSet<(PathBuf, u64, Time)> {
    fn walk(dir: &Path, found: &mut BTreeSet<(PathBuf, u64, Time)>) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            // Whoever had a lock is gone.
            if path == Path::new("/run/lock") {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.is_dir() {
                    walk(&path, found);
                }
                let time = (meta.mtime(), meta.mtime_nsec());
                found.insert((path, meta.ino(), time));
            }
        }
    }
    let mut found = BTreeSet::new();
    for dir in ["/run", "/dev/shm"] {
        walk(Path::new(dir), &mut found);
    }
    found
}

/// Look into a directory that the host does not have.
fn told_about(upper: &Path, path: &Path) -> Result<(), Not> {
    let inside = |dir: &&str| Path::new(dir).starts_with(path) || path.starts_with(dir);
    if !RUNNING.iter().any(inside) {
        return Ok(());
    }
    for entry in fs::read_dir(upper).into_iter().flatten().flatten() {
        let to = path.join(entry.file_name());
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            told_about(&entry.path(), &to)?;
        } else if has_to_be_told(&to) {
            let why = format!("a running system has to be told about {}", to.display());
            return Err(unfit(why));
        }
    }
    Ok(())
}
