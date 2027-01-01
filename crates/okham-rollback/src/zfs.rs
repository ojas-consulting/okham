//! The driver for ZFS (ST-RLB.4).
//!
//! A snapshot is one of all datasets that the scopes are in, at one moment. It has the name
//! `snap-…` in each of them, and that is the reference. A clone is a dataset with others:
//!
//! ```text
//! rpool/okham/clone-…/0      the dataset at /
//! rpool/okham/clone-…/1      and that at /srv, if it is one of its own
//! ```
//!
//! The property `okham:at` says which directory of the system each of them belongs to.
//!
//! `zfs rollback` would remove every later snapshot, and what was changed since. So this
//! driver does not use it: a clone gets the name of the dataset, and the dataset that of the
//! clone. Nothing is lost then.

use crate::driver::{Backend, Change, DriverError, Look, Restored, StorageDriver, Usage};
use crate::mounts::{self, over, Mount};
use crate::runner::Runner;
use crate::scope::Scopes;
use crate::volume::{self, encode, holder, join, Volume};
use okham_core::ids::{CloneId, SnapshotId};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs::DirBuilder;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

/// How many seconds `zfs diff` may take. Without a change it needs 40 ms, whatever the number of
/// files. But in a system of 70,000 files it needed 4 ms for every change, and to compare all
/// of them took half a second (ADR-57).
const PATIENCE: &str = "0.3";

type Result<T> = std::result::Result<T, DriverError>;

/// The arguments for the programs.
pub mod command {
    use okham_core::ids::{CloneId, SnapshotId};
    use std::ffi::OsString;
    use std::path::Path;

    fn with(words: &[&str], names: &[&str]) -> Vec<OsString> {
        words.iter().chain(names).map(OsString::from).collect()
    }

    /// `okham:at`, as it is given to a command.
    fn at(path: &Path) -> OsString {
        let mut property = OsString::from("okham:at=");
        property.push(path);
        property
    }

    /// Keep all these datasets as they are at one moment.
    pub fn snapshot(sets: &[String], id: &str) -> Vec<OsString> {
        let mut args = with(&["snapshot", "--"], &[]);
        args.extend(sets.iter().map(|set| format!("{set}@{id}").into()));
        args
    }

    /// Say which directory a dataset or a snapshot belongs to.
    pub fn set_at(set: &str, path: &Path) -> Vec<OsString> {
        vec!["set".into(), at(path), set.into()]
    }

    /// Copy a snapshot. Nothing mounts the copy by itself.
    pub fn clone(snapshot: &str, to: &str, path: &Path) -> Vec<OsString> {
        let words = [
            "clone",
            "-o",
            "canmount=noauto",
            "-o",
            "mountpoint=legacy",
            "-o",
        ];
        let mut args = with(&words, &[]);
        args.push(at(path));
        args.extend(with(&["--"], &[snapshot, to]));
        args
    }

    /// A dataset that has only others in it.
    pub fn container(set: &str) -> Vec<OsString> {
        let words = [
            "create",
            "-o",
            "canmount=off",
            "-o",
            "mountpoint=none",
            "--",
        ];
        with(&words, &[set])
    }

    /// Turn a clone and what it comes from around. `zfs promote` does not know `--`.
    pub fn promote(set: &str) -> Vec<OsString> {
        with(&["promote"], &[set])
    }

    /// Give a dataset another name. What is mounted stays so.
    pub fn rename(from: &str, to: &str) -> Vec<OsString> {
        with(&["rename", "-u", "--"], &[from, to])
    }

    /// Where a dataset is mounted from the next boot on.
    pub fn mounted(set: &str, mountpoint: &str, canmount: &str) -> Vec<OsString> {
        let mountpoint = format!("mountpoint={mountpoint}");
        let canmount = format!("canmount={canmount}");
        with(&["set", "-u"], &[&mountpoint, &canmount, set])
    }

    /// Remove one dataset or snapshot, and nothing else.
    pub fn destroy(set: &str) -> Vec<OsString> {
        with(&["destroy", "--"], &[set])
    }

    /// Remove a snapshot as soon as its last clone is gone.
    pub fn expire(snapshot: &str) -> Vec<OsString> {
        with(&["destroy", "-d", "--"], &[snapshot])
    }

    /// What removing these snapshots of one dataset would free. It removes nothing.
    pub fn sizes(set: &str, snapshots: &[&str]) -> Vec<OsString> {
        let snapshots = format!("{set}@{}", snapshots.join(","));
        with(&["destroy", "-n", "-p", "-v", "--"], &[&snapshots])
    }

    /// Set room aside that only this dataset can use, and not those in it.
    pub fn reserve(set: &str, bytes: u64) -> Vec<OsString> {
        with(&["set", &format!("refreservation={bytes}"), set], &[])
    }

    /// Write down everything that has happened, for `zpool`. `sync` only writes the log.
    pub fn sync(pool: &str) -> Vec<OsString> {
        with(&["sync", "--"], &[pool])
    }

    /// Wait until the room of what was removed is free, for `zpool`.
    pub fn settle(pool: &str) -> Vec<OsString> {
        with(&["wait", "-t", "free", "--"], &[pool])
    }

    /// What changed between two states.
    pub fn diff(from: &str, to: &str) -> Vec<OsString> {
        with(&["diff", "-H", "--"], &[from, to])
    }

    /// Mount a clone or a snapshot, for `mount`.
    pub fn mount(set: &str, at: &Path) -> Vec<OsString> {
        let mut args = with(&["-t", "zfs", "-o", "nosuid,nodev,noatime", "--"], &[set]);
        args.push(at.into());
        args
    }

    /// Whether this can be something that the driver gave back.
    pub fn is_reference(text: &str) -> bool {
        is_snapshot(text) || is_clone(text)
    }

    pub(super) fn is_snapshot(text: &str) -> bool {
        SnapshotId::parse(text).is_ok()
    }

    pub(super) fn is_clone(text: &str) -> bool {
        CloneId::parse(text).is_ok()
    }
}

/// One dataset of a snapshot or a clone.
#[derive(Debug, Clone)]
struct Part {
    /// The directory in the system that it belongs to.
    at: PathBuf,
    /// Its name. For a snapshot it has an `@`.
    set: String,
}

/// Snapshots and clones of the system on one pool.
pub struct Zfs {
    runner: Arc<dyn Runner>,
    root: PathBuf,
    /// Snapshots and clones are mounted here when somebody looks into them.
    dir: PathBuf,
    pool: String,
    scopes: Scopes,
    /// One at a time. With the parts of the snapshots that were made or looked at, because ZFS
    /// needs longer to find them with every snapshot that there is.
    mounting: Mutex<HashMap<String, Vec<Part>>>,
    looking: RwLock<()>,
}

impl Zfs {
    /// The pool that `root` is on. Snapshots and clones are mounted below `dir`.
    ///
    /// # Errors
    ///
    /// [`DriverError::Unsupported`] if `root` is on something else.
    pub fn open(runner: Arc<dyn Runner>, root: &Path, dir: &Path, scopes: Scopes) -> Result<Self> {
        let mounts = mounts()?;
        let system = over(&mounts, root).filter(|mount| mount.kind == "zfs");
        let system = system
            .ok_or_else(|| DriverError::Unsupported(format!("{} is not on ZFS", root.display())))?;
        let set = system.source.to_string_lossy();
        let driver = Self {
            runner,
            root: root.to_path_buf(),
            dir: dir.to_path_buf(),
            pool: set.split('/').next().unwrap_or_default().to_string(),
            scopes,
            mounting: Mutex::default(),
            looking: RwLock::default(),
        };
        let container = driver.container();
        let there = driver.list(&["-r", "-d", "1"], "filesystem", &driver.pool)?;
        if !there.iter().any(|part| part.set == container) {
            driver.zfs(command::container(&container))?;
        }
        Ok(driver)
    }

    fn container(&self) -> String {
        format!("{}/okham", self.pool)
    }

    fn run(&self, program: &str, args: Vec<OsString>) -> Result<Vec<u8>> {
        let output = self.runner.run(program, &args);
        let output = output.map_err(|error| failed(program, &error))?;
        if output.ok {
            return Ok(output.out);
        }
        let why = output.err;
        let has = |words: &[&str]| words.iter().any(|words| why.contains(words));
        Err(if has(&["out of space", "No space left on device"]) {
            DriverError::Full(why)
        } else if has(&["is busy", "has children", "has dependent clones"]) {
            DriverError::Busy(why)
        } else {
            DriverError::Failed(format!("{program}: {why}"))
        })
    }

    fn zfs(&self, args: Vec<OsString>) -> Result<Vec<u8>> {
        self.run("zfs", args)
    }

    /// The datasets or snapshots in `set`.
    fn list(&self, depth: &[&str], kind: &str, set: &str) -> Result<Vec<Part>> {
        let words = ["-H", "-t", kind, "-o", "name,okham:at", "--", set];
        let args = ["list"].iter().chain(depth).chain(&words);
        let list = self.zfs(args.map(OsString::from).collect())?;
        Ok(read_parts(&list))
    }

    /// The datasets of the system that `scopes` are in.
    fn volumes(&self, scopes: &[PathBuf]) -> Result<Vec<Part>> {
        let part = |volume: Volume| {
            let at = volume.at.display();
            let set = volume.mount.source.to_string_lossy().into_owned();
            let pool = set.split('/').next();
            if volume.mount.kind != "zfs" || pool != Some(&self.pool) {
                let why = format!("{at} is on another file system than /");
                return Err(DriverError::Unsupported(why));
            }
            if volume.inside != Path::new("/") {
                let why = format!("{at} is only a part of a dataset");
                return Err(DriverError::Unsupported(why));
            }
            Ok(Part { at: volume.at, set })
        };
        let volumes = volume::of(&self.root, &mounts()?, scopes)?;
        volumes.into_iter().map(part).collect()
    }

    fn system(&self, path: &Path) -> PathBuf {
        join(&self.root, path.strip_prefix("/").unwrap_or(path))
    }

    /// What a snapshot or a clone consists of.
    fn parts(&self, reference: &str) -> Result<Vec<Part>> {
        let missing = || DriverError::NotFound(reference.to_string());
        let mut parts;
        if command::is_snapshot(reference) {
            parts = self.snapshot_parts(reference)?;
            if parts.is_empty() {
                return Err(missing());
            }
        } else if command::is_clone(reference) {
            let clone = format!("{}/{reference}", self.container());
            let clones = self.list(&["-r", "-d", "1"], "filesystem", &self.container())?;
            if !clones.iter().any(|part| part.set == clone) {
                return Err(missing());
            }
            parts = self.list(&["-r", "-d", "1"], "filesystem", &clone)?;
            parts.retain(|part| part.set != clone);
        } else {
            return Err(missing());
        }
        Ok(parts)
    }

    /// A dataset can have got another name since, and its snapshots with it. So each dataset
    /// is asked for this one. To list all snapshots takes longer with every one that there is:
    /// 73 ms with 750 of them, and this 10 ms.
    fn snapshot_parts(&self, id: &str) -> Result<Vec<Part>> {
        let sets = self.list(&["-r"], "filesystem", &self.pool)?;
        let words = ["list", "-H", "-t", "snapshot", "-o", "name,okham:at", "--"];
        let mut args: Vec<OsString> = words.iter().map(OsString::from).collect();
        args.extend(sets.iter().map(|part| format!("{}@{id}", part.set).into()));
        let output = self.runner.run("zfs", &args);
        let output = output.map_err(|error| failed("zfs", &error))?;
        // It names those that do not have it, and fails.
        let missing = |line: &str| line.ends_with("dataset does not exist");
        if !output.ok && (output.err.is_empty() || !output.err.lines().all(missing)) {
            return Err(DriverError::Failed(format!("zfs: {}", output.err)));
        }
        Ok(read_parts(&output.out))
    }

    /// The same, if each directory of the system has one part only.
    fn whole(&self, reference: &str) -> Result<Vec<Part>> {
        let parts = self.parts(reference)?;
        for (n, part) in parts.iter().enumerate() {
            if parts[..n].iter().any(|other| other.at == part.at) {
                let why = format!("{reference} was not finished and cannot be used");
                return Err(DriverError::Failed(why));
            }
        }
        Ok(parts)
    }

    /// Unmount what this driver mounted, if `which` says so.
    fn unmount(&self, which: impl Fn(&Mount) -> bool) -> Result<()> {
        let _guard = self.mounting.lock().unwrap_or_else(PoisonError::into_inner);
        let mounts = mounts()?.into_iter();
        let own = mounts.filter(|mount| mount.at.starts_with(&self.dir) && which(mount));
        let own: Vec<PathBuf> = own.map(|mount| mount.at).collect();
        if own.is_empty() {
            return Ok(());
        }
        let args = [OsString::from("--")].into_iter();
        let args = args.chain(own.iter().map(OsString::from)).collect();
        self.run("umount", args)?;
        for at in &own {
            // The directory of the snapshot goes with its last part.
            let _ = std::fs::remove_dir(at);
            let _ = at.parent().map(std::fs::remove_dir);
        }
        Ok(())
    }

    fn unmount_all_of(&self, reference: &str) -> Result<()> {
        let dir = self.dir.join(reference);
        self.unmount(|mount| mount.at.starts_with(&dir))?;
        let mut known = self.mounting.lock().unwrap_or_else(PoisonError::into_inner);
        known.remove(reference);
        Ok(())
    }

    /// `zfs destroy` unmounts a dataset that somebody uses, and removes it.
    fn is_unused(&self, part: &Part) -> Result<()> {
        let mounts = mounts::of_all().map_err(|error| failed("the mounts", &error))?;
        match mounts.iter().any(|mount| *mount.source == *part.set) {
            true => Err(DriverError::Busy(format!("{} is mounted", part.set))),
            false => Ok(()),
        }
    }

    fn remove_clone(&self, reference: &str) -> Result<()> {
        let parts = self.parts(reference)?;
        self.unmount_all_of(reference)?;
        for part in &parts {
            self.is_unused(part)?;
        }
        for part in &parts {
            self.zfs(command::destroy(&part.set))?;
        }
        let clone = format!("{}/{reference}", self.container());
        self.zfs(command::destroy(&clone)).map(|_| ())
    }

    fn copy(&self, reference: &str, base: Option<&str>) -> Result<()> {
        let mut parts = match base {
            None => self.volumes(self.scopes.list())?,
            Some(base) => self.whole(base)?,
        };
        let own = base.map_or(true, command::is_clone);
        if own {
            let sets: Vec<String> = parts.iter().map(|part| part.set.clone()).collect();
            self.zfs(command::snapshot(&sets, reference))?;
            for part in &mut parts {
                part.set = format!("{}@{reference}", part.set);
            }
        }
        let clone = format!("{}/{reference}", self.container());
        let copy = || -> Result<()> {
            self.zfs(command::container(&clone))?;
            for (n, part) in parts.iter().enumerate() {
                self.zfs(command::clone(&part.set, &format!("{clone}/{n}"), &part.at))?;
            }
            for part in parts.iter().filter(|_| own) {
                self.zfs(command::expire(&part.set))?;
            }
            Ok(())
        };
        copy().map_err(|error| {
            let _ = self.remove_clone(reference);
            for part in parts.iter().filter(|_| own) {
                let _ = self.zfs(command::destroy(&part.set));
            }
            error
        })
    }

    /// Run commands. If one fails, the others are taken back.
    fn all_or_nothing(&self, steps: Vec<(Vec<OsString>, Vec<OsString>)>) -> Result<()> {
        let mut back = Vec::new();
        for (step, undo) in steps {
            if let Err(error) = self.zfs(step) {
                for undo in back.into_iter().rev() {
                    let _ = self.zfs(undo);
                }
                return Err(error);
            }
            back.push(undo);
        }
        Ok(())
    }

    /// `mountpoint` and `canmount`.
    fn mounted(&self, set: &str) -> Result<(String, String)> {
        let words = ["get", "-H", "-p", "-o", "value", "mountpoint,canmount", set];
        let values = self.zfs(words.iter().map(OsString::from).collect())?;
        let values = String::from_utf8_lossy(&values).into_owned();
        let mut values = values.lines().map(str::to_string);
        match (values.next(), values.next()) {
            (Some(mountpoint), Some(canmount)) => Ok((mountpoint, canmount)),
            _ => Err(DriverError::Failed(format!("{set} has no mountpoint"))),
        }
    }
}

impl StorageDriver for Zfs {
    fn backend(&self) -> Backend {
        Backend::Zfs
    }

    fn reference(&self, id: &SnapshotId) -> String {
        id.to_string()
    }

    fn snapshot_create(&self, id: &SnapshotId, scopes: &[PathBuf]) -> Result<String> {
        let volumes = self.volumes(scopes)?;
        let sets: Vec<String> = volumes.iter().map(|part| part.set.clone()).collect();
        self.zfs(command::snapshot(&sets, id.as_str()))?;
        // Without the property it is the one at `/`. This is another command for each other.
        for part in volumes.iter().filter(|part| part.at != Path::new("/")) {
            let set = format!("{}@{id}", part.set);
            if let Err(error) = self.zfs(command::set_at(&set, &part.at)) {
                let _ = self.snapshot_delete(id.as_str());
                return Err(error);
            }
        }
        let made = |part: Part| Part {
            set: format!("{}@{id}", part.set),
            at: part.at,
        };
        let parts = volumes.into_iter().map(made).collect();
        let mut known = self.mounting.lock().unwrap_or_else(PoisonError::into_inner);
        known.insert(id.to_string(), parts);
        Ok(id.to_string())
    }

    fn path_in(&self, reference: &str, path: &Path) -> Result<PathBuf> {
        let mut known = self.mounting.lock().unwrap_or_else(PoisonError::into_inner);
        let enter = |parts: &[Part]| {
            let volumes: Vec<PathBuf> = parts.iter().map(|part| part.at.clone()).collect();
            let volume = holder(&volumes, path);
            let part = parts.iter().find(|part| Some(&part.at) == volume);
            let missing = || DriverError::NotFound(format!("{} in {reference}", path.display()));
            let part = part.ok_or_else(missing)?;
            let dir = self.dir.join(reference).join(encode(&part.at));
            let mounts = mounts()?;
            // The last one is the one that is seen.
            let mount = mounts.iter().rev().find(|mount| mount.at == dir);
            if !mount.is_some_and(|mount| *mount.source == *part.set) {
                let made = DirBuilder::new().recursive(true).mode(0o700).create(&dir);
                made.map_err(|error| failed(dir.display(), &error))?;
                self.run("mount", command::mount(&part.set, &dir))?;
            }
            Ok(join(&dir, path.strip_prefix(&part.at).unwrap_or(path)))
        };
        // A dataset can have got another name since.
        if let Some(Ok(path)) = known.get(reference).map(|parts| enter(parts)) {
            return Ok(path);
        }
        let parts = self.whole(reference)?;
        let entered = enter(&parts)?;
        if command::is_snapshot(reference) {
            known.insert(reference.to_string(), parts);
        }
        Ok(entered)
    }

    fn look(&self) -> Look<'_> {
        let look = self.looking.read().unwrap_or_else(PoisonError::into_inner);
        Look(Some(look))
    }

    /// Whatever is mounted, systemd has a unit for it. After 200 steps that were undone there
    /// were 500, and everything took half as long again.
    fn put_away(&self) {
        if let Ok(_nobody) = self.looking.try_write() {
            let is_snapshot = |mount: &Mount| {
                let set = mount.source.to_string_lossy();
                let id = set.split_once('@').map(|(_, id)| id);
                id.is_some_and(command::is_snapshot)
            };
            // What somebody uses all the same stays, and is tried again the next time.
            let _ = self.unmount(is_snapshot);
        }
    }

    fn live(&self, path: &Path) -> PathBuf {
        self.system(path)
    }

    fn uncovered(&self, scopes: &[PathBuf]) -> Result<Vec<PathBuf>> {
        let volumes = self.volumes(scopes)?;
        let kept: Vec<PathBuf> = volumes.into_iter().map(|volume| volume.at).collect();
        let more = Vec::new();
        Ok(volume::uncovered(
            &self.root,
            &mounts()?,
            scopes,
            &kept,
            more,
        ))
    }

    fn snapshot_delete(&self, reference: &str) -> Result<()> {
        if !command::is_snapshot(reference) {
            return Err(DriverError::NotFound(reference.to_string()));
        }
        let parts = self.parts(reference)?;
        self.unmount_all_of(reference)?;
        for part in &parts {
            self.zfs(command::destroy(&part.set))?;
        }
        Ok(())
    }

    fn snapshot_diff(&self, reference: &str, later: Option<&str>) -> Result<Vec<Change>> {
        let mut found = Vec::new();
        let clone = later.filter(|later| command::is_clone(later));
        let later = match later {
            Some(later) => self.whole(later)?,
            None => self.volumes(self.scopes.list())?,
        };
        for part in self.whole(reference)? {
            let to = later.iter().find(|to| to.at == part.at).ok_or_else(|| {
                DriverError::NotFound(format!("{} in the later state", part.at.display()))
            })?;
            let mut args = vec![OsString::from(PATIENCE), "zfs".into()];
            args.extend(command::diff(&part.set, &to.set));
            let text = self.run("timeout", args);
            // It has to be mounted, the same dataset, and done in time. Comparing the files
            // always works.
            let text = text.map_err(|error| DriverError::Unsupported(error.to_string()))?;
            // ZFS names files by where the dataset is mounted.
            let mounted = match clone {
                Some(clone) => self.path_in(clone, &part.at)?,
                None => self.system(&part.at),
            };
            found.extend(changes(&text, &mounted, &part.at)?);
        }
        Ok(found)
    }

    fn clone_create(&self, id: &CloneId, base: Option<&str>) -> Result<String> {
        self.copy(id.as_str(), base)?;
        Ok(id.to_string())
    }

    fn clone_volumes(&self, reference: &str) -> Result<Vec<(PathBuf, PathBuf)>> {
        let parts = self.whole(reference)?.into_iter();
        let pair = |part: Part| Ok((part.at.clone(), self.path_in(reference, &part.at)?));
        parts.map(pair).collect()
    }

    /// A power loss in the middle can leave a dataset without its name. So this refuses `/`
    /// of a real system, which would not start then.
    fn clone_promote(&self, reference: &str, scopes: &[PathBuf]) -> Result<Restored> {
        if !command::is_clone(reference) {
            return Err(DriverError::NotFound(reference.to_string()));
        }
        let parts = self.whole(reference)?;
        let mut steps = Vec::new();
        let mut replaced = Vec::new();
        for live in self.volumes(scopes)? {
            let at = live.at.display();
            let clone = parts.iter().find(|part| part.at == live.at);
            let clone =
                clone.ok_or_else(|| DriverError::NotFound(format!("{at} in {reference}")))?;
            if self.system(&live.at) == Path::new("/") {
                let why = "ZFS cannot give / to another dataset in one step";
                return Err(DriverError::Unsupported(why.to_string()));
            }
            let inside = self.list(&["-r", "-d", "1"], "filesystem,volume", &live.set)?;
            if let Some(other) = inside.iter().find(|other| other.set != live.set) {
                let why = format!("{} is in {at} and would be left behind", other.set);
                return Err(DriverError::Unsupported(why));
            }
            let (mountpoint, canmount) = self.mounted(&live.set)?;
            let (live, clone) = (&live.set, &clone.set);
            let new = format!("{clone}-new");
            let rename =
                |from: &str, to: &str| (command::rename(from, to), command::rename(to, from));
            let as_system = |set: &str| command::mounted(set, &mountpoint, &canmount);
            let as_clone = |set: &str| command::mounted(set, "legacy", "noauto");
            steps.extend([
                (command::promote(clone), command::promote(live)),
                rename(clone, &new),
                rename(live, clone),
                rename(&new, live),
                (as_system(live), as_clone(live)),
                (as_clone(clone), as_system(clone)),
            ]);
            replaced.push(live.clone());
        }
        self.unmount_all_of(reference)?;
        // `zfs promote` moves the snapshots, and cannot while one of them is mounted.
        let is_moved = |mount: &Mount| {
            let set = mount.source.to_string_lossy();
            set.split_once('@')
                .is_some_and(|(set, _)| replaced.iter().any(|live| live == set))
        };
        self.unmount(is_moved)?;
        self.all_or_nothing(steps)?;
        for part in &parts {
            // Only what was replaced lost its property.
            let _ = self.zfs(command::set_at(&part.set, &part.at));
        }
        Ok(Restored {
            reboot_required: true,
            replaced: Some(reference.to_string()),
        })
    }

    fn clone_destroy(&self, reference: &str) -> Result<u64> {
        if !command::is_clone(reference) {
            return Err(DriverError::NotFound(reference.to_string()));
        }
        self.parts(reference)?;
        let clone = format!("{}/{reference}", self.container());
        let used = self.numbers("used", &clone)?;
        self.remove_clone(reference)?;
        Ok(used.first().copied().unwrap_or(0))
    }

    fn usage(&self) -> Result<Usage> {
        match self.numbers("used,available", &self.pool)?[..] {
            [used, free] => Ok(Usage {
                total: used + free,
                free,
            }),
            _ => Err(DriverError::Failed(
                "ZFS does not say how full it is".into(),
            )),
        }
    }

    /// ZFS knows it, for each dataset.
    fn would_free(&self, references: &[String]) -> Result<Vec<u64>> {
        // Otherwise it does not know yet what was changed last.
        self.run("zpool", command::sync(&self.pool))?;
        let all = self.list(&["-r"], "snapshot", &self.pool)?;
        let mut sets: BTreeMap<&str, (Vec<&str>, u64)> = BTreeMap::new();
        let mut free = Vec::new();
        for reference in references {
            for (set, name) in all.iter().filter_map(|part| part.set.split_once('@')) {
                if name != reference {
                    continue;
                }
                let (names, bytes) = sets.entry(set).or_default();
                names.push(name);
                let said = self.zfs(command::sizes(set, names))?;
                *bytes = reclaimed(&said).ok_or_else(|| {
                    DriverError::Failed("ZFS does not say how large a snapshot is".to_string())
                })?;
            }
            free.push(sets.values().map(|(_, bytes)| bytes).sum());
        }
        Ok(free)
    }

    fn settle(&self) -> Result<()> {
        self.run("zpool", command::settle(&self.pool))?;
        self.run("zpool", command::sync(&self.pool)).map(|_| ())
    }

    /// The dataset that all clones are in. What is set aside for it is not for them.
    fn reserve(&self, bytes: u64) -> Result<()> {
        self.zfs(command::reserve(&self.container(), bytes))
            .map(|_| ())
    }
}

/// Read lines with the name of a dataset or a snapshot, and its directory.
fn read_parts(list: &[u8]) -> Vec<Part> {
    let part = |line: &str| {
        let (set, at) = line.split_once('\t')?;
        Some(Part {
            at: if at == "-" { "/" } else { at }.into(),
            set: set.to_string(),
        })
    };
    let list = String::from_utf8_lossy(list);
    list.lines().filter_map(part).collect()
}

/// Read what `zfs destroy -npv` says: how many bytes that would free.
pub fn reclaimed(text: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(text);
    let mut lines = text.lines();
    lines.find_map(|line| line.strip_prefix("reclaim\t")?.parse().ok())
}

impl Zfs {
    /// Properties of a dataset that are numbers.
    fn numbers(&self, properties: &str, set: &str) -> Result<Vec<u64>> {
        let words = ["list", "-H", "-p", "-d", "0", "-o", properties, "--", set];
        let numbers = self.zfs(words.iter().map(OsString::from).collect())?;
        let numbers = String::from_utf8_lossy(&numbers).into_owned();
        let number = |text: &str| text.parse().ok();
        Ok(numbers.split_whitespace().filter_map(number).collect())
    }
}

/// Read what `zfs diff -H` says about a dataset that is mounted at `mounted` and belongs to
/// the directory `at`.
///
/// # Errors
///
/// Fails with a line that makes no sense, because then something could be missing.
pub fn changes(text: &[u8], mounted: &Path, at: &Path) -> Result<Vec<Change>> {
    let mut found = Vec::new();
    for line in text
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let wrong = || {
            let line = String::from_utf8_lossy(line);
            DriverError::Failed(format!("zfs gave a line that makes no sense: {line}"))
        };
        let mut fields = line.split(|byte| *byte == b'\t');
        let kind = fields.next();
        let mut path = || {
            let path = PathBuf::from(unescape(fields.next()?));
            Some(join(at, path.strip_prefix(mounted).ok()?))
        };
        let first = path().ok_or_else(wrong)?;
        match kind {
            Some(b"M") => found.push(Change::Modified(first)),
            Some(b"+") => found.push(Change::Added(first)),
            Some(b"-") => found.push(Change::Deleted(first)),
            Some(b"R") => {
                let second = path().ok_or_else(wrong)?;
                found.extend([Change::Deleted(first), Change::Added(second)]);
            }
            _ => return Err(wrong()),
        }
    }
    Ok(found)
}

/// ZFS writes a space as `\0040`.
fn unescape(field: &[u8]) -> OsString {
    let mut bytes = Vec::new();
    let mut rest = field;
    while let Some((&first, after)) = rest.split_first() {
        let code = (first == b'\\').then(|| after.get(..4)).flatten();
        let code = code.and_then(|digits| std::str::from_utf8(digits).ok());
        let code = code.and_then(|digits| u8::from_str_radix(digits, 8).ok());
        bytes.push(code.unwrap_or(first));
        rest = if code.is_some() { &after[4..] } else { after };
    }
    OsString::from_vec(bytes)
}

fn mounts() -> Result<Vec<Mount>> {
    mounts::of("self").map_err(|error| failed("the mounts", &error))
}

fn failed(what: impl std::fmt::Display, error: &std::io::Error) -> DriverError {
    DriverError::Failed(format!("{what}: {error}"))
}
