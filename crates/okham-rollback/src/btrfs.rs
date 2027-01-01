//! The driver for btrfs (ST-RLB.3).
//!
//! Everything is in the directory `@okham` at the top of the file system, which only root
//! can enter:
//!
//! ```text
//! @okham/snaps/snap-…/%2F        a read-only snapshot of the volume at /
//! @okham/snaps/snap-…/%2Fsrv     and one of that at /srv, if it is a volume of its own
//! @okham/clones/clone-…/%2F      the same, but it can be written to
//! @okham/reserve/room            what is set aside, in a subvolume that is in no snapshot
//! ```
//!
//! btrfs can only keep whole subvolumes, one after the other. A subvolume that is in another
//! one is not in a snapshot of that: [`StorageDriver::uncovered`] names those.
//!
//! A clone takes the place of the system by changing names with it, which is one system call.
//! What is mounted stays what it was, so that counts from the next boot.

use crate::driver::{Backend, Change, DriverError, Restored, StorageDriver, Usage};
use crate::mounts::{self, over, Mount};
use crate::runner::Runner;
use crate::scope::Scopes;
use crate::volume::{self, decode, encode, holder, join, Volume};
use okham_core::ids::{CloneId, SnapshotId};
use rustix::fs::{fallocate, renameat_with, statvfs, syncfs, FallocateFlags, RenameFlags, CWD};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const SNAPS: &str = "@okham/snaps";
const CLONES: &str = "@okham/clones";
/// A subvolume of its own, so that no snapshot can have it.
const RESERVE: &str = "@okham/reserve";
/// The inode of the first directory of every subvolume.
const FIRST_INODE: u64 = 256;

type Result<T> = std::result::Result<T, DriverError>;

/// The arguments for the programs.
pub mod command {
    use super::{is_clone, is_snapshot};
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    fn with(words: &[&str], paths: &[&OsStr]) -> Vec<OsString> {
        let words = words.iter().map(OsString::from);
        words.chain(paths.iter().map(OsString::from)).collect()
    }

    fn with_all(words: &[&str], paths: &[PathBuf]) -> Vec<OsString> {
        let paths: Vec<&OsStr> = paths.iter().map(|path| path.as_os_str()).collect();
        with(words, &paths)
    }

    /// Keep a subvolume as it is.
    pub fn snapshot(from: &Path, to: &Path) -> Vec<OsString> {
        let words = ["-q", "subvolume", "snapshot", "-r", "--"];
        with(&words, &[from.as_os_str(), to.as_os_str()])
    }

    /// Copy a subvolume.
    pub fn clone(from: &Path, to: &Path) -> Vec<OsString> {
        let words = ["-q", "subvolume", "snapshot", "--"];
        with(&words, &[from.as_os_str(), to.as_os_str()])
    }

    /// Remove subvolumes and those in them. They do not come back after a power loss.
    pub fn delete(paths: &[PathBuf]) -> Vec<OsString> {
        let words = [
            "-q",
            "subvolume",
            "delete",
            "--commit-after",
            "--recursive",
            "--",
        ];
        with_all(&words, paths)
    }

    /// All subvolumes of a file system that is mounted from its top.
    pub fn list(pool: &Path) -> Vec<OsString> {
        with(&["subvolume", "list", "--"], &[pool.as_os_str()])
    }

    /// A new subvolume.
    pub fn create(path: &Path) -> Vec<OsString> {
        with(&["-q", "subvolume", "create", "--"], &[path.as_os_str()])
    }

    /// Wait until the room of all removed subvolumes is free.
    pub fn settle(pool: &Path) -> Vec<OsString> {
        with(&["-q", "subvolume", "sync", "--"], &[pool.as_os_str()])
    }

    /// Every extent of a subvolume, with its place on the disk.
    pub fn extents(path: &Path) -> Vec<OsString> {
        with(
            &["subvolume", "find-new", "--"],
            &[path.as_os_str(), "0".as_ref()],
        )
    }

    /// What removing each of them would free.
    pub fn sizes(paths: &[PathBuf]) -> Vec<OsString> {
        with_all(&["filesystem", "du", "-s", "--raw", "--"], paths)
    }

    /// Mount a file system from its top, for `mount`.
    pub fn mount(device: &OsStr, at: &Path) -> Vec<OsString> {
        let options = "subvolid=5,nodev,nosuid,noatime";
        let words = ["-t", "btrfs", "-o", options, "--"];
        with(&words, &[device, at.as_os_str()])
    }

    /// Whether this can be something that the driver gave back.
    pub fn is_reference(text: &str) -> bool {
        is_snapshot(text) || is_clone(text)
    }
}

fn named(text: &str, dir: &str) -> Option<String> {
    let name = text.strip_prefix(dir)?.strip_prefix('/')?;
    Some(name.to_string())
}

fn is_snapshot(text: &str) -> bool {
    named(text, SNAPS).is_some_and(|name| SnapshotId::parse(&name).is_ok())
}

fn is_clone(text: &str) -> bool {
    named(text, CLONES).is_some_and(|name| CloneId::parse(&name).is_ok())
}

/// Snapshots and clones of the system on one btrfs.
pub struct Btrfs {
    runner: Arc<dyn Runner>,
    root: PathBuf,
    /// The file system, mounted from its top.
    pool: PathBuf,
    /// Its number in the table of mounts.
    device: String,
    scopes: Scopes,
}

impl Btrfs {
    /// The btrfs that `root` is on. It is mounted at `pool` as well, if it is not yet.
    ///
    /// # Errors
    ///
    /// [`DriverError::Unsupported`] if `root` is on something else.
    pub fn open(runner: Arc<dyn Runner>, root: &Path, pool: &Path, scopes: Scopes) -> Result<Self> {
        let mounts = mounts()?;
        let system = over(&mounts, root).filter(|mount| mount.kind == "btrfs");
        let system = system.ok_or_else(|| {
            DriverError::Unsupported(format!("{} is not on btrfs", root.display()))
        })?;
        let driver = Self {
            runner,
            root: root.to_path_buf(),
            pool: pool.to_path_buf(),
            device: system.device.clone(),
            scopes,
        };
        let is_top = |mount: &&Mount| mount.at == pool && mount.root == Path::new("/");
        let top = over(&mounts, pool).filter(is_top);
        if top.map(|mount| &mount.device) != Some(&system.device) {
            make_dir(pool, true)?;
            driver.run("mount", command::mount(&system.source, pool))?;
        }
        for dir in [SNAPS, CLONES] {
            make_dir(&pool.join(dir), true)?;
        }
        Ok(driver)
    }

    fn run(&self, program: &str, args: Vec<OsString>) -> Result<Vec<u8>> {
        let output = self.runner.run(program, &args);
        let output = output.map_err(|error| failed(program, &error))?;
        if output.ok {
            return Ok(output.out);
        }
        let why = output.err;
        Err(match why {
            why if why.contains("No space left on device") => DriverError::Full(why),
            why if why.contains("Device or resource busy") => DriverError::Busy(why),
            why => DriverError::Failed(format!("{program}: {why}")),
        })
    }

    /// The subvolumes of the system that `scopes` are in.
    fn volumes(&self, scopes: &[PathBuf]) -> Result<Vec<Volume>> {
        let volumes = volume::of(&self.root, &mounts()?, scopes)?;
        for volume in &volumes {
            let at = volume.at.display();
            if volume.mount.device != self.device {
                let why = format!("{at} is on another file system than /");
                return Err(DriverError::Unsupported(why));
            }
            let first = fs::metadata(self.system(&volume.at));
            let first = first.map_err(|error| failed(&at, &error))?;
            if first.ino() != FIRST_INODE {
                let why = format!("{at} is only a part of a subvolume");
                return Err(DriverError::Unsupported(why));
            }
        }
        Ok(volumes)
    }

    fn system(&self, path: &Path) -> PathBuf {
        join(&self.root, path.strip_prefix("/").unwrap_or(path))
    }

    /// The directory of a snapshot or a clone, and the volumes that it has.
    fn parts(&self, reference: &str) -> Result<(PathBuf, Vec<PathBuf>)> {
        let missing = || DriverError::NotFound(reference.to_string());
        if !command::is_reference(reference) {
            return Err(missing());
        }
        let dir = self.pool.join(reference);
        let entries = match fs::read_dir(&dir) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Err(missing()),
            entries => entries.map_err(|error| failed(reference, &error))?,
        };
        let names = entries.map(|entry| entry.map(|entry| decode(&entry.file_name())));
        let names: std::io::Result<Vec<PathBuf>> = names.collect();
        Ok((dir, names.map_err(|error| failed(reference, &error))?))
    }

    /// Copy the volumes `(from, at)` to a new directory.
    fn copy(
        &self,
        reference: &str,
        volumes: &[(PathBuf, PathBuf)],
        command: fn(&Path, &Path) -> Vec<OsString>,
    ) -> Result<String> {
        let dir = self.pool.join(reference);
        make_dir(&dir, false)?;
        for (from, at) in volumes {
            if let Err(error) = self.run("btrfs", command(from, &dir.join(encode(at)))) {
                let _ = self.remove(reference);
                return Err(error);
            }
        }
        Ok(reference.to_string())
    }

    fn remove(&self, reference: &str) -> Result<()> {
        let (dir, volumes) = self.parts(reference)?;
        let used = Path::new("/").join(reference);
        let mounts = mounts::of_all().map_err(|error| failed("the mounts", &error))?;
        let mut mounts = mounts.iter();
        if mounts.any(|mount| mount.device == self.device && mount.root.starts_with(&used)) {
            return Err(DriverError::Busy(reference.to_string()));
        }
        if !volumes.is_empty() {
            let paths: Vec<PathBuf> = volumes.iter().map(|at| dir.join(encode(at))).collect();
            self.run("btrfs", command::delete(&paths))?;
        }
        // The subvolumes are gone for good by now. Without this their directory could come back
        // after a power cut, and nobody would know about it any more.
        let above = dir.parent().unwrap_or(&self.pool);
        fs::remove_dir(&dir)
            .and_then(|()| File::open(above)?.sync_all())
            .map_err(|error| failed(reference, &error))
    }

    /// The subvolumes inside others of the system, as paths in it.
    fn nested(&self, volumes: &[Volume]) -> Result<Vec<PathBuf>> {
        let list = self.run("btrfs", command::list(&self.pool))?;
        let list = String::from_utf8_lossy(&list).into_owned();
        let mut nested = Vec::new();
        for line in list.lines() {
            let path = line.split_once(" path ").map(|(_, path)| Path::new(path));
            let path = path.ok_or_else(|| {
                DriverError::Failed(format!("btrfs gave a line that makes no sense: {line}"))
            })?;
            for volume in volumes {
                let inside = volume.inside.strip_prefix("/").unwrap_or(&volume.inside);
                match path.strip_prefix(inside) {
                    Ok(rest) if !rest.as_os_str().is_empty() && !path.starts_with("@okham") => {
                        nested.push(volume.at.join(rest));
                    }
                    _ => {}
                }
            }
        }
        Ok(nested)
    }
}

impl StorageDriver for Btrfs {
    fn backend(&self) -> Backend {
        Backend::Btrfs
    }

    fn reference(&self, id: &SnapshotId) -> String {
        format!("{SNAPS}/{id}")
    }

    fn clone_reference(&self, id: &CloneId) -> String {
        format!("{CLONES}/{id}")
    }

    fn snapshot_create(&self, id: &SnapshotId, scopes: &[PathBuf]) -> Result<String> {
        let volumes = self.volumes(scopes)?.into_iter();
        let volumes: Vec<_> = volumes
            .map(|volume| (self.system(&volume.at), volume.at))
            .collect();
        self.copy(&self.reference(id), &volumes, command::snapshot)
    }

    fn path_in(&self, reference: &str, path: &Path) -> Result<PathBuf> {
        let (dir, volumes) = self.parts(reference)?;
        let volume = holder(&volumes, path)
            .ok_or_else(|| DriverError::NotFound(format!("{} in {reference}", path.display())))?;
        let rest = path.strip_prefix(volume).unwrap_or(path);
        Ok(join(&dir.join(encode(volume)), rest))
    }

    fn live(&self, path: &Path) -> PathBuf {
        self.system(path)
    }

    fn uncovered(&self, scopes: &[PathBuf]) -> Result<Vec<PathBuf>> {
        let volumes = self.volumes(scopes)?;
        let nested = self.nested(&volumes)?;
        let kept: Vec<PathBuf> = volumes.into_iter().map(|volume| volume.at).collect();
        let more = nested;
        Ok(volume::uncovered(
            &self.root,
            &mounts()?,
            scopes,
            &kept,
            more,
        ))
    }

    fn snapshot_delete(&self, reference: &str) -> Result<()> {
        match is_snapshot(reference) {
            true => self.remove(reference),
            false => Err(DriverError::NotFound(reference.to_string())),
        }
    }

    fn snapshot_diff(&self, _: &str, _: Option<&str>) -> Result<Vec<Change>> {
        let why = "btrfs does not say what changed";
        Err(DriverError::Unsupported(why.to_string()))
    }

    fn clone_create(&self, id: &CloneId, base: Option<&str>) -> Result<String> {
        let volumes: Vec<_> = match base {
            None => {
                let volumes = self.volumes(self.scopes.list())?.into_iter();
                let pair = |volume: Volume| (self.system(&volume.at), volume.at);
                volumes.map(pair).collect()
            }
            Some(base) => {
                let (dir, volumes) = self.parts(base)?;
                let pair = |at: PathBuf| (dir.join(encode(&at)), at);
                volumes.into_iter().map(pair).collect()
            }
        };
        self.copy(&self.clone_reference(id), &volumes, command::clone)
    }

    fn clone_volumes(&self, reference: &str) -> Result<Vec<(PathBuf, PathBuf)>> {
        let (dir, volumes) = self.parts(reference)?;
        let pair = |at: PathBuf| (at.clone(), dir.join(encode(&at)));
        Ok(volumes.into_iter().map(pair).collect())
    }

    /// If one of several volumes cannot be replaced, those before it get their place back.
    fn clone_promote(&self, reference: &str, scopes: &[PathBuf]) -> Result<Restored> {
        if !is_clone(reference) {
            return Err(DriverError::NotFound(reference.to_string()));
        }
        let (dir, parts) = self.parts(reference)?;
        let volumes = self.volumes(scopes)?;
        for volume in &volumes {
            let at = volume.at.display();
            if !parts.contains(&volume.at) {
                return Err(DriverError::NotFound(format!("{at} in {reference}")));
            }
            if volume.inside == Path::new("/") {
                let why = format!("{at} is the top of the file system, which has no name");
                return Err(DriverError::Unsupported(why));
            }
        }
        // They stay in what is replaced.
        for nested in self.nested(&volumes)? {
            let entries = fs::read_dir(self.system(&nested));
            let mut entries = entries.map_err(|error| failed(nested.display(), &error))?;
            if entries.next().is_some() {
                let nested = nested.display();
                let why = format!("{nested} is a subvolume of its own and would be left behind");
                return Err(DriverError::Unsupported(why));
            }
        }
        let swap = |volume: &Volume| {
            let inside = volume.inside.strip_prefix("/").unwrap_or(&volume.inside);
            let live = self.pool.join(inside);
            let clone = dir.join(encode(&volume.at));
            renameat_with(CWD, &clone, CWD, &live, RenameFlags::EXCHANGE)
        };
        let number = |volume: &Volume| fs::metadata(self.system(&volume.at)).map(|dir| dir.dev());
        let mut reboot_required = false;
        for (n, volume) in volumes.iter().enumerate() {
            let before = number(volume).ok();
            if let Err(error) = swap(volume) {
                for volume in &volumes[..n] {
                    let _ = swap(volume);
                }
                return Err(failed(volume.at.display(), &error.into()));
            }
            // A mount stays with what it shows, whatever that is called now.
            reboot_required |= number(volume).ok() == before;
        }
        Ok(Restored {
            reboot_required,
            replaced: Some(reference.to_string()),
        })
    }

    /// What only the clone has. The room is free a moment later.
    fn clone_destroy(&self, reference: &str) -> Result<u64> {
        if !is_clone(reference) {
            return Err(DriverError::NotFound(reference.to_string()));
        }
        let (dir, volumes) = self.parts(reference)?;
        let paths: Vec<PathBuf> = volumes.iter().map(|at| dir.join(encode(at))).collect();
        let sizes = match paths.is_empty() {
            true => Vec::new(),
            false => self.run("btrfs", command::sizes(&paths))?,
        };
        self.remove(reference)?;
        // The second column. The first line is a heading.
        let sizes = String::from_utf8_lossy(&sizes).into_owned();
        let second = |line: &str| line.split_whitespace().nth(1)?.parse::<u64>().ok();
        Ok(sizes.lines().filter_map(second).sum())
    }

    /// `btrfs filesystem du` looks at every file, half a second for 58,000.
    fn clone_remove(&self, reference: &str) -> Result<Option<u64>> {
        match is_clone(reference) {
            true => self.remove(reference).map(|()| None),
            false => Err(DriverError::NotFound(reference.to_string())),
        }
    }

    /// What `df` says, which is right for RAID too.
    fn usage(&self) -> Result<Usage> {
        let pool = statvfs(&self.pool);
        let pool = pool.map_err(|error| failed("the pool", &error.into()))?;
        Ok(Usage {
            total: pool.f_blocks * pool.f_frsize,
            free: pool.f_bavail * pool.f_frsize,
        })
    }

    /// An extent is freed with the last subvolume that has it. What a snapshot has and another
    /// one that stays, those between them have as well, so of those that stay only the next ones
    /// matter. After an undo that is not always so, and then a little less is freed.
    fn would_free(&self, references: &[String]) -> Result<Vec<u64>> {
        let mut go = Vec::new();
        for reference in references {
            let (dir, volumes) = self.parts(reference)?;
            let volumes = volumes.iter().map(|at| dir.join(encode(at)));
            go.push(volumes.collect::<Vec<PathBuf>>());
        }
        let list = self.run("btrfs", command::list(&self.pool))?;
        let list = String::from_utf8_lossy(&list).into_owned();
        let paths = list.lines().filter_map(|line| line.split_once(" path "));
        let mut stay: Vec<PathBuf> = paths.map(|(_, path)| self.pool.join(path)).collect();
        stay.push(self.pool.clone());
        let gone: BTreeSet<PathBuf> = go.iter().flatten().cloned().collect();
        let snaps = self.pool.join(SNAPS);
        let near = near(stay.iter().filter(|path| path.starts_with(&snaps)), &gone);
        stay.retain(|path| match path.starts_with(&snaps) {
            true => near.contains(path),
            false => !gone.contains(path),
        });
        // The later they go, the later the extents that they have. Those of the others stay.
        let last = go.len();
        go.push(stay);
        let mut extents: HashMap<u64, (u64, usize)> = HashMap::new();
        for (n, paths) in go.iter().enumerate() {
            for path in paths {
                let text = self.run("btrfs", command::extents(path))?;
                for (start, len) in self::extents(&text)? {
                    let extent = extents.entry(start).or_default();
                    *extent = (extent.0.max(len), n);
                }
            }
        }
        let mut free = vec![0; last];
        for (len, n) in extents.into_values().filter(|(_, n)| *n < last) {
            free[n] += len;
        }
        let mut sum = 0;
        let each = free.into_iter().map(|bytes| {
            sum += bytes;
            sum
        });
        Ok(each.collect())
    }

    fn settle(&self) -> Result<()> {
        self.run("btrfs", command::settle(&self.pool))?;
        // The subvolumes are gone then, but their room counts as free only after a commit.
        let pool = File::open(&self.pool).map_err(|error| failed("the pool", &error))?;
        syncfs(pool).map_err(|errno| failed("the pool", &errno.into()))
    }

    fn reserve(&self, bytes: u64) -> Result<()> {
        let dir = self.pool.join(RESERVE);
        let room = dir.join("room");
        let error = |error: std::io::Error| failed("the reserve", &error);
        if bytes == 0 {
            return match OpenOptions::new().write(true).truncate(true).open(&room) {
                Err(gone) if gone.kind() == ErrorKind::NotFound => Ok(()),
                // Only what is written down as free can be used.
                file => syncfs(file.map_err(error)?).map_err(|errno| error(errno.into())),
            };
        }
        if !dir.exists() {
            self.run("btrfs", command::create(&dir))?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&room);
        let file = file.map_err(error)?;
        if file.metadata().map_err(error)?.len() == bytes {
            return Ok(());
        }
        file.set_len(0).map_err(error)?;
        let done = fallocate(&file, FallocateFlags::empty(), 0, bytes);
        done.map_err(|errno| {
            let _ = file.set_len(0);
            error(errno.into())
        })
    }
}

/// The snapshots right before and after those in `gone`, of the same volume.
fn near<'a>(
    snapshots: impl Iterator<Item = &'a PathBuf>,
    gone: &BTreeSet<PathBuf>,
) -> BTreeSet<PathBuf> {
    // The names of snapshots are in the order of time.
    let mut all: Vec<&PathBuf> = snapshots.collect();
    all.sort_by_key(|path| (path.file_name(), *path));
    let mut near = BTreeSet::new();
    for two in all
        .windows(2)
        .filter(|two| two[0].file_name() == two[1].file_name())
    {
        match (gone.contains(two[0]), gone.contains(two[1])) {
            (true, false) => near.insert(two[1].clone()),
            (false, true) => near.insert(two[0].clone()),
            _ => false,
        };
    }
    near
}

/// Read what `btrfs subvolume find-new` says: where on the disk each extent begins, and how much
/// of it this file reaches. Small files are not in extents of their own.
///
/// # Errors
///
/// Fails when a line makes no sense.
pub fn extents(text: &[u8]) -> Result<Vec<(u64, u64)>> {
    let mut extents = Vec::new();
    // A name can be anything, but it is the last.
    for line in text.split(|byte| *byte == b'\n') {
        let line = String::from_utf8_lossy(line);
        if line.is_empty() || line.starts_with("transid marker was") {
            continue;
        }
        let words: Vec<&str> = line.split(' ').take(16).collect();
        let number = |n: usize| words.get(n).and_then(|word| word.parse::<u64>().ok());
        // inode 1 file offset 0 len 4096 disk start 8192 offset 0 gen 10 flags NONE name
        let found = (number(6), number(9), number(11));
        let (Some(len), Some(start), Some(offset), Some(&"inode")) =
            (found.0, found.1, found.2, words.first())
        else {
            let why = format!("btrfs gave a line that makes no sense: {line}");
            return Err(DriverError::Failed(why));
        };
        // Without a place it is a hole, or in the tree itself.
        if start > 0 {
            extents.push((start, offset.saturating_add(len)));
        }
    }
    Ok(extents)
}

fn mounts() -> Result<Vec<Mount>> {
    mounts::of("self").map_err(|error| failed("the mounts", &error))
}

fn failed(what: impl std::fmt::Display, error: &std::io::Error) -> DriverError {
    match error.kind() {
        ErrorKind::StorageFull => DriverError::Full(what.to_string()),
        _ => DriverError::Failed(format!("{what}: {error}")),
    }
}

/// Only root can enter it. With `all` it may be there already.
fn make_dir(path: &Path, all: bool) -> Result<()> {
    let made = DirBuilder::new().recursive(all).mode(0o700).create(path);
    made.map_err(|error| failed(path.display(), &error))
}
