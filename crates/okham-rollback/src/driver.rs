//! What a file system has to be able to do (ST-RLB.1, `DESIGN.md` ADR-03).
//!
//! A driver knows how snapshots are made and where they are. It does not know tasks or
//! plans, and it decides nothing about what may be undone.

use okham_core::ids::{CloneId, SnapshotId};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::RwLockReadGuard;

/// The file systems that there is a driver for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Subvolumes.
    Btrfs,
    /// Datasets.
    Zfs,
    /// Any other file system, with changes in a directory above it.
    Overlayfs,
}

impl Backend {
    /// Every backend.
    pub const ALL: [Backend; 3] = [Backend::Btrfs, Backend::Zfs, Backend::Overlayfs];

    /// The name in records.
    pub const fn name(self) -> &'static str {
        match self {
            Backend::Btrfs => "btrfs",
            Backend::Zfs => "zfs",
            Backend::Overlayfs => "overlayfs",
        }
    }

    /// The backend with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|backend| backend.name() == name)
    }

    /// Whether it has only copies to try something in. It keeps no older state of the system
    /// then, so nothing can be undone with it.
    pub const fn is_degraded(self) -> bool {
        matches!(self, Backend::Overlayfs)
    }
}

/// How full the pool is, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// All of it.
    pub total: u64,
    /// What can still be written.
    pub free: u64,
}

impl Usage {
    /// The same after so many bytes were freed.
    pub fn with(self, freed: u64) -> Self {
        let free = self.free.saturating_add(freed).min(self.total);
        Self { free, ..self }
    }

    /// The used part, rounded up. A pool that does not say how large it is counts as full.
    pub fn used_pct(self) -> u8 {
        let used = u128::from(self.total.saturating_sub(self.free)) * 100;
        let total = u128::from(self.total);
        let pct = if total == 0 {
            100
        } else {
            used.div_ceil(total)
        };
        u8::try_from(pct).unwrap_or(100)
    }
}

/// What became of one file between two states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Only the later state has it.
    Added(PathBuf),
    /// Its content, owner, mode or attributes are different.
    Modified(PathBuf),
    /// Only the earlier state has it.
    Deleted(PathBuf),
}

/// After a snapshot or a clone became the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// It counts from the next boot. Until then nothing has changed, and what is written in
    /// the meantime is not in it.
    pub reboot_required: bool,
    /// What was the system before, as a clone. It is in use until then.
    pub replaced: Option<String>,
}

/// Why a driver did not do something. Then nothing has changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
    /// There is no such snapshot or clone.
    NotFound(String),
    /// Something still uses it.
    Busy(String),
    /// There is no room.
    Full(String),
    /// This file system cannot do that.
    Unsupported(String),
    /// The program or the system call failed.
    Failed(String),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DriverError::NotFound(what) => write!(f, "{what}: there is no such snapshot or clone"),
            DriverError::Busy(what) => write!(f, "{what}: is in use"),
            DriverError::Full(what) => write!(f, "{what}: there is no room"),
            DriverError::Unsupported(what) => write!(f, "this file system cannot do that: {what}"),
            DriverError::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for DriverError {}

/// Somebody looks into snapshots while this is there. See [`StorageDriver::look`].
#[derive(Debug, Default)]
pub struct Look<'a>(pub Option<RwLockReadGuard<'a, ()>>);

/// Snapshots and clones on one file system.
///
/// `reference` is what `*_create` gave back. Only the driver knows what it means.
pub trait StorageDriver: Send + Sync {
    /// Which one it is.
    fn backend(&self) -> Backend;

    /// Whether nothing can be undone with it.
    fn is_degraded(&self) -> bool {
        self.backend().is_degraded()
    }

    /// Keep the state of now. `scopes` are the directories that matter; it may keep more.
    ///
    /// # Errors
    ///
    /// Leaves nothing behind.
    fn snapshot_create(&self, id: &SnapshotId, scopes: &[PathBuf]) -> Result<String, DriverError>;

    /// What [`StorageDriver::snapshot_create`] calls a snapshot, whether it is there or not.
    fn reference(&self, id: &SnapshotId) -> String;

    /// What [`StorageDriver::clone_create`] calls a clone, whether it is there or not.
    fn clone_reference(&self, id: &CloneId) -> String {
        id.to_string()
    }

    /// Where a snapshot or a clone has the file that is at `path` in the system. There need
    /// not be one.
    ///
    /// # Errors
    ///
    /// Fails when there is no such snapshot, or when it does not have this part of the system.
    fn path_in(&self, reference: &str, path: &Path) -> Result<PathBuf, DriverError>;

    /// While somebody has this, what [`StorageDriver::path_in`] gave stays. Whoever may call
    /// [`StorageDriver::put_away`] does not need it.
    fn look(&self) -> Look<'_> {
        Look::default()
    }

    /// Nobody needs what [`StorageDriver::path_in`] gave for snapshots any more. If somebody
    /// has a [`Look`], this can wait for the next time.
    fn put_away(&self) {}

    /// Where the file at `path` in the system is now. That is `path`, except in tests.
    fn live(&self, path: &Path) -> PathBuf {
        path.to_path_buf()
    }

    /// What is below `scopes` and in no snapshot of them: other file systems, and volumes of
    /// their own. Changes there cannot be seen or undone.
    ///
    /// # Errors
    ///
    /// Fails when nobody can say.
    fn uncovered(&self, scopes: &[PathBuf]) -> Result<Vec<PathBuf>, DriverError>;

    /// Make the volumes that `scopes` are in what they were in the snapshot. That takes back
    /// everything in them, whoever did it. The snapshot stays.
    ///
    /// # Errors
    ///
    /// Changes nothing. [`DriverError::Unsupported`] always, if the driver is degraded.
    fn snapshot_restore(
        &self,
        reference: &str,
        scopes: &[PathBuf],
    ) -> Result<Restored, DriverError> {
        let clone = self.clone_create(&CloneId::generate(), Some(reference))?;
        self.clone_promote(&clone, scopes).map_err(|error| {
            let _ = self.clone_destroy(&clone);
            error
        })
    }

    /// Remove a snapshot.
    ///
    /// # Errors
    ///
    /// The snapshot is still there.
    fn snapshot_delete(&self, reference: &str) -> Result<(), DriverError>;

    /// What has changed since the snapshot, up to `later` or up to now. Only for drivers that
    /// know it without comparing all files.
    ///
    /// # Errors
    ///
    /// With [`DriverError::Unsupported`] the files have to be compared.
    fn snapshot_diff(
        &self,
        reference: &str,
        later: Option<&str>,
    ) -> Result<Vec<Change>, DriverError>;

    /// Make a copy that can be written to, of a snapshot or of the system as it is.
    ///
    /// # Errors
    ///
    /// Leaves nothing behind.
    fn clone_create(&self, id: &CloneId, base: Option<&str>) -> Result<String, DriverError>;

    /// The volumes that a clone has: the directory of the system that each belongs to, and
    /// where that is now.
    ///
    /// # Errors
    ///
    /// Fails when there is no such clone, or when it is no copy of volumes.
    fn clone_volumes(&self, reference: &str) -> Result<Vec<(PathBuf, PathBuf)>, DriverError> {
        let why = format!("{reference} has no volumes");
        Err(DriverError::Unsupported(why))
    }

    /// Make the volumes that `scopes` are in what they are in the clone.
    ///
    /// # Errors
    ///
    /// Changes nothing.
    fn clone_promote(&self, reference: &str, scopes: &[PathBuf]) -> Result<Restored, DriverError>;

    /// Remove a clone. Gives back how many bytes that freed.
    ///
    /// # Errors
    ///
    /// The clone is still there, or a part of it.
    fn clone_destroy(&self, reference: &str) -> Result<u64, DriverError>;

    /// The same, but in a hurry: `None` if it takes long to say how many bytes that freed.
    ///
    /// # Errors
    ///
    /// As [`StorageDriver::clone_destroy`].
    fn clone_remove(&self, reference: &str) -> Result<Option<u64>, DriverError> {
        self.clone_destroy(reference).map(Some)
    }

    /// How full the pool is.
    ///
    /// # Errors
    ///
    /// Fails when nobody can say.
    fn usage(&self) -> Result<Usage, DriverError>;

    /// How many bytes it would free to remove the first of these snapshots, the first two, and
    /// so on. What only two of them have is freed with the second.
    ///
    /// # Errors
    ///
    /// Fails when nobody can say.
    fn would_free(&self, _references: &[String]) -> Result<Vec<u64>, DriverError> {
        let why = "it does not say how large snapshots are";
        Err(DriverError::Unsupported(why.to_string()))
    }

    /// Wait until the room of what was removed counts as free.
    ///
    /// # Errors
    ///
    /// Fails when the file system does not say.
    fn settle(&self) -> Result<(), DriverError> {
        Ok(())
    }

    /// Set so many bytes aside that nothing else can use, or with 0 give them back. No snapshot
    /// may have them.
    ///
    /// # Errors
    ///
    /// Fails when there is not that much.
    fn reserve(&self, _bytes: u64) -> Result<(), DriverError> {
        Ok(())
    }
}
