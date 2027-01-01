//! The driver for every other file system, ext4 for example (ST-RLB.5).
//!
//! It keeps no older state, so nothing can be undone, and it says so. What there is are the
//! clones of `planbusd` (ST-PLN.5): copies to try something in, to see what it would change.

use crate::driver::{Backend, Change, DriverError, Restored, StorageDriver, Usage};
use okham_core::ids::{CloneId, SnapshotId, TaskId};
use okham_core::seams::{CloneBackend, CloneRequest, NetMode, SeamError};
use rustix::fs::statvfs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// For a clone that nobody removes.
const LONGEST: Duration = Duration::from_secs(86_400);

type Result<T> = std::result::Result<T, DriverError>;

/// Clones without snapshots.
pub struct Overlay {
    clones: Arc<dyn CloneBackend>,
    home: PathBuf,
}

pub(crate) fn no_undo() -> DriverError {
    let why = "it keeps no older state, so there is no undo. A clone can show what a command \
               would change before it really runs. Undo needs / on btrfs or ZFS";
    DriverError::Unsupported(why.to_string())
}

fn failed(error: SeamError) -> DriverError {
    match error {
        SeamError::UnknownClone(id) => DriverError::NotFound(id.to_string()),
        SeamError::Unsupported(why) => DriverError::Unsupported(why),
        error => DriverError::Failed(error.to_string()),
    }
}

fn clone(reference: &str) -> Result<CloneId> {
    CloneId::parse(reference).map_err(|_| DriverError::NotFound(reference.to_string()))
}

impl Overlay {
    /// Use these clones, which lie in `home`.
    pub fn new(clones: Arc<dyn CloneBackend>, home: &Path) -> Self {
        Self {
            clones,
            home: home.to_path_buf(),
        }
    }
}

impl StorageDriver for Overlay {
    fn backend(&self) -> Backend {
        Backend::Overlayfs
    }

    fn reference(&self, id: &SnapshotId) -> String {
        id.to_string()
    }

    fn snapshot_create(&self, _: &SnapshotId, _: &[PathBuf]) -> Result<String> {
        Err(no_undo())
    }

    fn path_in(&self, reference: &str, _: &Path) -> Result<PathBuf> {
        clone(reference)?;
        let why = "only a command that runs in a clone sees its files";
        Err(DriverError::Unsupported(why.to_string()))
    }

    /// Everything.
    fn uncovered(&self, scopes: &[PathBuf]) -> Result<Vec<PathBuf>> {
        Ok(scopes.to_vec())
    }

    fn snapshot_restore(&self, _: &str, _: &[PathBuf]) -> Result<Restored> {
        Err(no_undo())
    }

    fn snapshot_delete(&self, reference: &str) -> Result<()> {
        Err(DriverError::NotFound(reference.to_string()))
    }

    /// What is different in a clone.
    fn snapshot_diff(&self, reference: &str, later: Option<&str>) -> Result<Vec<Change>> {
        if later.is_some() {
            return Err(no_undo());
        }
        let diff = self.clones.diff(&clone(reference)?).map_err(failed)?;
        let added = diff.added.into_iter().map(Change::Added);
        let modified = diff.modified.into_iter().map(Change::Modified);
        let deleted = diff.removed.into_iter().map(Change::Deleted);
        Ok(added.chain(modified).chain(deleted).collect())
    }

    /// The clone gets a name of its own. It is the reference.
    fn clone_create(&self, _: &CloneId, base: Option<&str>) -> Result<String> {
        if base.is_some() {
            return Err(no_undo());
        }
        let request = CloneRequest {
            base: None,
            count: 1,
            net: NetMode::None,
            ttl: LONGEST,
            task_id: TaskId::generate(),
        };
        let clones = self.clones.create(&request).map_err(failed)?;
        let clone = clones.into_iter().next();
        let clone = clone.ok_or_else(|| DriverError::Failed("there is no clone".to_string()))?;
        Ok(clone.clone_id.to_string())
    }

    /// Everything that is different in the clone, file by file. It counts at once, and
    /// nothing keeps what was there before.
    fn clone_promote(&self, reference: &str, _: &[PathBuf]) -> Result<Restored> {
        let clone = clone(reference)?;
        self.clones
            .promote(&clone, Path::new("/"))
            .map_err(failed)?;
        Ok(Restored {
            reboot_required: false,
            replaced: None,
        })
    }

    fn clone_destroy(&self, reference: &str) -> Result<u64> {
        self.clones.destroy(&clone(reference)?).map_err(failed)
    }

    /// The disk that the clones are on.
    fn usage(&self) -> Result<Usage> {
        let disk = statvfs(&self.home);
        let disk = disk.map_err(|error| DriverError::Failed(format!("the disk: {error}")))?;
        Ok(Usage {
            total: disk.f_blocks * disk.f_frsize,
            free: disk.f_bavail * disk.f_frsize,
        })
    }
}
