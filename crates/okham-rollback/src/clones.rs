//! Copies of the system to try something in (ST-RLB.10, `DESIGN.md` ADR-60).
//!
//! What isolates a clone are the units of ST-PLN.5: no network, no other processes, mounts of
//! its own, and few capabilities. This module gives them real copies made by btrfs or ZFS. So
//! a clone can begin with an older state, and what others change meanwhile is not in it.
//!
//! What is mounted and in no scope, `/home` for example, is not copied. As in ST-PLN.5 the
//! clone reads it, and writes to a layer above it. So are subvolumes inside others.

use crate::diff::{packages, store, Diff, Open, DPKG};
use crate::driver::{Change, DriverError, StorageDriver};
use crate::members;
use crate::policy::RESERVE_PCT;
use crate::scope::Scopes;
use crate::tree::{compare_whole, path, refine_whole, Found, Pair};
use okham_core::ids::{CloneId, ObjectHandleId, SnapshotId};
use okham_core::ipc::{json_object, Json};
use okham_core::seams::{
    CloneBackend, CloneCommand, CloneDiff, CloneInfo, CloneRequest, ExecOutcome, SeamError,
};
use okham_databus::wrap::Spill;
use okham_planbus::clone::{aside, OverlayClones, Volume, Volumes};
use okham_planbus::runner::Runner;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The file in the directory of a clone with the snapshot that it began with.
const BASE: &str = "base";
/// The same, if the snapshot is only there for the clone.
const OWN_BASE: &str = "own-base";

/// How long something may still use a clone after its last command. The kernel takes the mounts
/// of a unit away a moment after the unit has ended.
const PATIENCE: Duration = Duration::from_secs(3);

type Result<T> = std::result::Result<T, SeamError>;

/// Gives a place for the list of what a command changed.
pub type Shelf = Arc<dyn Fn(&str) -> std::result::Result<Box<dyn Spill>, String> + Send + Sync>;

fn failed(error: DriverError) -> SeamError {
    match error {
        DriverError::Unsupported(why) => SeamError::Unsupported(why),
        error => SeamError::Unavailable(error.to_string()),
    }
}

/// Copies that the file system makes.
struct Copies {
    driver: Arc<dyn StorageDriver>,
    scopes: Scopes,
    /// How many bytes the files have that a clone changed.
    changed: Mutex<HashMap<CloneId, u64>>,
}

impl Copies {
    fn changed(&self) -> MutexGuard<'_, HashMap<CloneId, u64>> {
        self.changed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The snapshot that the clone in `dir` began with, and whether it is there only for the clone.
/// There is none if the clone was not finished, or if it is no copy.
fn base_in(dir: &Path) -> Result<Option<(SnapshotId, bool)>> {
    for (name, is_own) in [(OWN_BASE, true), (BASE, false)] {
        let text = match fs::read_to_string(dir.join(name)) {
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            text => text.map_err(|error| SeamError::Unavailable(error.to_string()))?,
        };
        // Written halfway means that there was no snapshot yet.
        return Ok(SnapshotId::parse(&text).ok().map(|id| (id, is_own)));
    }
    Ok(None)
}

/// The snapshots that the clones below `home` began with.
pub(crate) fn bases(home: &Path) -> Result<Vec<SnapshotId>> {
    let failed = |error: std::io::Error| SeamError::Unavailable(error.to_string());
    let entries = match fs::read_dir(home) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(failed)?,
    };
    let mut bases = Vec::new();
    for entry in entries {
        let base = base_in(&entry.map_err(failed)?.path())?;
        bases.extend(base.map(|(id, _)| id));
    }
    Ok(bases)
}

/// The volumes of a clone next to those of its base, and all that is different in them.
pub(crate) fn changes(
    driver: &dyn StorageDriver,
    base: &str,
    clone: &CloneId,
) -> Result<(Vec<Pair>, Found)> {
    let reference = driver.clone_reference(clone);
    let _look = driver.look();
    let mut pairs = Vec::new();
    for (scope, new) in driver.clone_volumes(&reference).map_err(failed)? {
        let old = driver.path_in(base, &scope).map_err(failed)?;
        pairs.push(Pair { scope, old, new });
    }
    // Whatever the file system cannot say, a comparison of all files can.
    let said = driver.snapshot_diff(base, Some(&reference)).ok();
    let refined = said.map(|said| refine_whole(&pairs, &said)).transpose();
    let found = match refined.map_err(SeamError::Unavailable)?.flatten() {
        Some(found) => found,
        None => compare_whole(&pairs).map_err(SeamError::Unavailable)?,
    };
    Ok((pairs, found))
}

/// A clone in which nothing can run meanwhile, and which nobody can destroy.
#[derive(Debug, Clone)]
pub struct Held {
    /// Which one.
    pub clone: CloneId,
    /// The directory with notes about it.
    pub dir: PathBuf,
    /// The snapshot that it began with.
    pub base: SnapshotId,
    /// What is different where it has no copy, but a layer.
    pub layers: CloneDiff,
    /// Something in `/run` or `/dev/shm` that a command changed for itself.
    pub aside: Option<String>,
}

impl Held {
    /// What has to be known to finish a promotion after a crash.
    pub fn to_json(&self) -> Json {
        json_object([
            ("clone", self.clone.as_str().into()),
            ("base", self.base.as_str().into()),
            ("dir", self.dir.to_string_lossy().as_ref().into()),
        ])
    }

    pub(crate) fn from_json(json: &Json) -> std::result::Result<Self, String> {
        members(json, &["clone", "base", "dir"])?;
        let text = |key: &str| json.get(key).and_then(Json::as_str).unwrap_or("");
        let clone = CloneId::parse(text("clone")).map_err(|error| error.to_string())?;
        let base = SnapshotId::parse(text("base")).map_err(|error| error.to_string())?;
        Ok(Self {
            clone,
            dir: text("dir").into(),
            base,
            layers: CloneDiff::default(),
            aside: None,
        })
    }
}

/// Try again for a while if something is in use.
pub(crate) fn patiently<T>(
    mut remove: impl FnMut() -> std::result::Result<T, DriverError>,
) -> std::result::Result<T, DriverError> {
    let since = Instant::now();
    loop {
        match remove() {
            Err(DriverError::Busy(_)) if since.elapsed() < PATIENCE => {
                std::thread::sleep(Duration::from_millis(20));
            }
            removed => return removed,
        }
    }
}

/// Nothing to remove is fine.
fn gone<T: Default>(result: std::result::Result<T, DriverError>) -> Result<T> {
    match result {
        Err(DriverError::NotFound(_)) => Ok(T::default()),
        result => result.map_err(failed),
    }
}

impl Volumes for Copies {
    fn make(&self, dir: &Path, clone: &CloneId, base: Option<&SnapshotId>) -> Result<Vec<Volume>> {
        let usage = self.driver.usage().map_err(failed)?;
        if usage.used_pct() >= RESERVE_PCT {
            let why = format!("RLB_POOL_FULL: the disk is {} % full", usage.used_pct());
            return Err(SeamError::Unavailable(why));
        }
        // A clone of the system needs a snapshot too. Otherwise nobody could say later what
        // the clone changed, and what others did.
        let own = SnapshotId::generate();
        let (name, id) = base.map_or((OWN_BASE, &own), |base| (BASE, base));
        let noted = fs::write(dir.join(name), id.as_str());
        noted.map_err(|error| SeamError::Unavailable(error.to_string()))?;
        let driver = &self.driver;
        let reference = match base {
            Some(base) => driver.reference(base),
            None => driver
                .snapshot_create(id, self.scopes.list())
                .map_err(failed)?,
        };
        let made = driver.clone_create(clone, Some(&reference));
        let made = made.map_err(|error| match error {
            DriverError::NotFound(what) => {
                SeamError::InvalidRequest(format!("there is no snapshot {what}"))
            }
            error => failed(error),
        })?;
        let volumes = driver.clone_volumes(&made).map_err(failed)?;
        let places: Vec<PathBuf> = volumes.iter().map(|(at, _)| at.clone()).collect();
        let copy = |(at, copy)| Volume {
            at,
            copy: Some(copy),
        };
        let layer = |at| Volume { at, copy: None };
        let others = driver.uncovered(&places).map_err(failed)?;
        let copies = volumes.into_iter().map(copy);
        Ok(copies.chain(others.into_iter().map(layer)).collect())
    }

    fn diff(&self, dir: &Path, clone: &CloneId) -> Result<CloneDiff> {
        let missing = || SeamError::Unavailable("the clone is damaged".to_string());
        let (base, _) = base_in(dir)?.ok_or_else(missing)?;
        let base = self.driver.reference(&base);
        let (pairs, found) = changes(&*self.driver, &base, clone)?;
        let mut diff = CloneDiff::default();
        let mut bytes = 0;
        for change in found.changes {
            let (list, path) = match change {
                Change::Added(path) => (&mut diff.added, path),
                Change::Modified(path) => (&mut diff.modified, path),
                Change::Deleted(path) => {
                    diff.removed.push(path);
                    continue;
                }
            };
            // One volume can be inside another.
            let around = pairs.iter().filter(|pair| path.starts_with(&pair.scope));
            let pair = around.max_by_key(|pair| pair.scope.as_os_str().len());
            let pair = pair.ok_or_else(missing)?;
            let below = path.strip_prefix(&pair.scope).unwrap_or(&path);
            let file = fs::symlink_metadata(pair.new.join(below));
            let file = file.map_err(|error| SeamError::Unavailable(error.to_string()))?;
            if !file.is_dir() {
                bytes += file.blocks() * 512;
                let time = file.ctime() * 1_000_000_000 + file.ctime_nsec();
                diff.versions.insert(path.clone(), time);
            }
            list.push(path);
        }
        self.changed().insert(clone.clone(), bytes);
        Ok(diff)
    }

    fn remove(&self, dir: &Path, clone: &CloneId) -> Result<u64> {
        let changed = self.changed().get(clone).copied();
        let reference = self.driver.clone_reference(clone);
        let freed = gone(patiently(|| self.driver.clone_remove(&reference)))?;
        // Where a file was changed only in part this is too much.
        let freed = freed.or(changed).unwrap_or(0);
        if let Some((base, true)) = base_in(dir)? {
            let base = self.driver.reference(&base);
            gone(patiently(|| self.driver.snapshot_delete(&base)))?;
        }
        self.changed().remove(clone);
        Ok(freed)
    }
}

fn files(diff: &CloneDiff) -> Vec<Change> {
    let added = diff.added.iter().cloned().map(Change::Added);
    let modified = diff.modified.iter().cloned().map(Change::Modified);
    let deleted = diff.removed.iter().cloned().map(Change::Deleted);
    added.chain(modified).chain(deleted).collect()
}

/// Clones with what every command in them changed.
pub struct Clones {
    clones: OverlayClones,
    shelf: Shelf,
    /// What is different in a clone since its last command.
    known: Mutex<HashMap<CloneId, CloneDiff>>,
}

impl Clones {
    /// Use `home` for clones, and remove what is left of earlier ones. The volumes of the scopes
    /// are copied. Without a driver, on ext4 for example, there are only layers above the system.
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be used, or when an earlier clone is still there.
    pub fn open(
        home: &Path,
        runner: Arc<dyn Runner>,
        program: &Path,
        driver: Option<(Arc<dyn StorageDriver>, Scopes)>,
        shelf: Shelf,
    ) -> Result<Self> {
        let volumes = driver.map(|(driver, scopes)| {
            Arc::new(Copies {
                driver,
                scopes,
                changed: Mutex::default(),
            }) as Arc<dyn Volumes>
        });
        Ok(Self {
            clones: OverlayClones::open_with(home, runner, program, volumes)?,
            shelf,
            known: Mutex::default(),
        })
    }

    /// Changes of these files and directories do not make a clone out of date.
    pub fn ignoring(mut self, paths: Vec<PathBuf>) -> Self {
        self.clones = self.clones.ignoring(paths);
        self
    }

    /// How many clones there are.
    pub fn count(&self) -> usize {
        self.clones.count()
    }

    /// Whether what a clone was tried in is still as it was (ADR-47).
    ///
    /// # Errors
    ///
    /// Says what has changed.
    pub fn examine(&self, clone: &CloneId) -> Result<()> {
        self.clones.examine(clone)
    }

    /// Make a clone real that changed something only where it has layers.
    ///
    /// # Errors
    ///
    /// As [`CloneBackend::promote`].
    pub fn promote_layers(&self, clone: &CloneId) -> Result<()> {
        self.clones.promote_layers(clone)
    }

    /// Destroy the clones whose time is over. Gives back how many that were.
    pub fn reap(&self) -> usize {
        self.clones.reap()
    }

    /// Do something with a clone that nobody else can use or destroy in the meantime.
    ///
    /// # Errors
    ///
    /// Fails when there is no such clone, when it has no copies, or when it is damaged.
    pub fn hold<T>(&self, clone: &CloneId, with: impl FnOnce(&Held) -> T) -> Result<T> {
        self.clones.hold(clone, |dir, layers| {
            let why = "this clone is only a layer above the system, and has no copies";
            let none = || SeamError::Unsupported(why.to_string());
            let (base, _) = base_in(dir)?.ok_or_else(none)?;
            Ok(with(&Held {
                clone: clone.clone(),
                dir: dir.to_path_buf(),
                base,
                layers,
                aside: aside(dir),
            }))
        })
    }

    fn known(&self) -> MutexGuard<'_, HashMap<CloneId, CloneDiff>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is different in a clone, to be said briefly, and the snapshot that it began with.
    /// A layer above the system began with none.
    ///
    /// # Errors
    ///
    /// As [`CloneBackend::diff`].
    pub fn compared(
        &self,
        clone: &CloneId,
        driver: &dyn StorageDriver,
    ) -> Result<(Option<SnapshotId>, Diff)> {
        let files = files(&self.diff(clone)?);
        let status = Path::new(DPKG).join("status");
        let has_packages = files.iter().any(|change| path(change) == status);
        let base = self.clones.hold(clone, |dir, _| base_in(dir))?;
        let base = base.map(|(base, _)| base);
        let packages = match &base {
            Some(base) if has_packages => {
                let _look = driver.look();
                let dpkg =
                    |reference: &str| driver.path_in(reference, Path::new(DPKG)).map_err(failed);
                let old = dpkg(&driver.reference(base))?;
                let found = packages(&old, &dpkg(&driver.clone_reference(clone))?);
                found.map_err(SeamError::Unavailable)?
            }
            _ => Vec::new(),
        };
        let diff = Diff {
            files,
            packages,
            ..Diff::default()
        };
        Ok((base, diff))
    }

    /// Store other rows about a clone or an action.
    pub(crate) fn store(&self, rows: Vec<Json>) -> std::result::Result<String, String> {
        let mut spill = (self.shelf)("rollback.preview")?;
        spill.add(rows)?;
        Ok(spill.finish()?.handle)
    }

    /// Store the list of files. Gives nothing if there is none.
    fn keep(&self, diff: &CloneDiff) -> std::result::Result<Option<ObjectHandleId>, String> {
        let files = files(diff);
        if files.is_empty() {
            return Ok(None);
        }
        let open: Open<'_> = &|name| (self.shelf)(name);
        let stored = store(&files, Vec::new(), open)?;
        let handle = ObjectHandleId::parse(&stored.handle);
        handle.map(Some).map_err(|error| error.to_string())
    }
}

impl CloneBackend for Clones {
    fn create(&self, request: &CloneRequest) -> Result<Vec<CloneInfo>> {
        self.clones.create(request)
    }

    /// The command has run, whatever becomes of the list. So a list that cannot be made or
    /// stored is no error: there is no handle then, and [`CloneBackend::diff`] says why.
    fn exec(&self, clone: &CloneId, command: &CloneCommand) -> Result<ExecOutcome> {
        self.known().remove(clone);
        let mut outcome = self.clones.exec(clone, command)?;
        if let Ok(mut diff) = self.diff(clone) {
            diff.handle = self.keep(&diff).unwrap_or(None);
            outcome.diff.clone_from(&diff.handle);
            self.known().insert(clone.clone(), diff);
        }
        Ok(outcome)
    }

    fn diff(&self, clone: &CloneId) -> Result<CloneDiff> {
        if let Some(diff) = self.known().get(clone) {
            return Ok(diff.clone());
        }
        let diff = self.clones.diff(clone)?;
        self.known().insert(clone.clone(), diff.clone());
        Ok(diff)
    }

    fn promote(&self, clone: &CloneId, scope: &Path) -> Result<Option<SnapshotId>> {
        self.clones.promote(clone, scope)
    }

    fn promotable(&self, clone: &CloneId) -> Result<()> {
        self.clones.promotable(clone)
    }

    fn promoted(&self, clone: &CloneId) -> Result<bool> {
        self.clones.promoted(clone)
    }

    fn destroy(&self, clone: &CloneId) -> Result<u64> {
        let freed = self.clones.destroy(clone)?;
        self.known().remove(clone);
        Ok(freed)
    }
}
