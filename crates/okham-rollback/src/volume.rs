//! Which subvolumes of btrfs and datasets of ZFS the scopes are in (ST-RLB.3).
//!
//! A snapshot is one of a whole volume. So one of several scopes can have several parts. Each
//! is named after the directory that its volume is at.

use crate::driver::DriverError;
use crate::mounts::{over, Mount};
use crate::scope::is_excluded;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// A volume with a scope in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// The directory in the system that it begins at.
    pub at: PathBuf,
    /// The mount that shows it.
    pub mount: Mount,
    /// Where it begins in its file system.
    pub inside: PathBuf,
}

/// The volumes of `scopes`, each once. The system is in `root`, which is `/` except in tests.
///
/// # Errors
///
/// Fails when a directory cannot be read.
pub fn of(root: &Path, mounts: &[Mount], scopes: &[PathBuf]) -> Result<Vec<Volume>, DriverError> {
    let mut volumes: Vec<Volume> = Vec::new();
    for scope in scopes {
        let volume = find(root, mounts, scope)?;
        if !volumes.contains(&volume) {
            volumes.push(volume);
        }
    }
    Ok(volumes)
}

/// The number of the volume that a directory is in. `None` if there is no such directory.
fn number(path: &Path) -> Result<Option<u64>, DriverError> {
    match std::fs::metadata(path) {
        Ok(file) => Ok(Some(file.dev())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(DriverError::Failed(format!("{}: {error}", path.display()))),
    }
}

fn find(root: &Path, mounts: &[Mount], scope: &Path) -> Result<Volume, DriverError> {
    let unknown = || DriverError::Failed(format!("{}: is in no mount", scope.display()));
    let below = scope.strip_prefix("/").unwrap_or(scope);
    let mut found: Option<(u64, &Path)> = None;
    // Up from the scope: the first that exists, and on as long as it is the same volume.
    for path in below.ancestors() {
        match (number(&root.join(path))?, found) {
            (None, _) => {}
            (Some(here), Some((volume, _))) if here != volume => break,
            (Some(here), _) => found = Some((here, path)),
        }
    }
    let (_, at) = found.ok_or_else(unknown)?;
    let real = root.join(at);
    let mount = over(mounts, &real).ok_or_else(unknown)?;
    let rest = real.strip_prefix(&mount.at).map_err(|_| unknown())?;
    Ok(Volume {
        at: Path::new("/").join(at),
        inside: join(&mount.root, rest),
        mount: mount.clone(),
    })
}

/// What is below `scopes` and not in a snapshot: everything that is mounted there, and `more`.
/// A mount at one of the `kept` volumes is that volume.
pub fn uncovered(
    root: &Path,
    mounts: &[Mount],
    scopes: &[PathBuf],
    kept: &[PathBuf],
    more: Vec<PathBuf>,
) -> Vec<PathBuf> {
    let below = |mount: &Mount| mount.at.strip_prefix(root).ok().map(Path::to_path_buf);
    let mounted = mounts.iter().filter_map(below);
    let mounted = mounted.map(|path| join(Path::new("/"), &path));
    let mut found: Vec<PathBuf> = mounted.chain(more).collect();
    found.retain(|path| {
        let in_scope = scopes.iter().any(|scope| path.starts_with(scope));
        in_scope && !kept.contains(path) && !is_excluded(path)
    });
    found.sort();
    found.dedup();
    found
}

/// Like `join`, but without a `/` at the end if there is nothing to add.
pub fn join(path: &Path, rest: &Path) -> PathBuf {
    match rest.as_os_str().is_empty() {
        true => path.to_path_buf(),
        false => path.join(rest),
    }
}

/// The volume that `path` is in, of those that begin at `volumes`.
pub fn holder<'a>(volumes: &'a [PathBuf], path: &Path) -> Option<&'a PathBuf> {
    let over = volumes.iter().filter(|volume| path.starts_with(volume));
    over.max_by_key(|volume| volume.as_os_str().len())
}

/// A path as the name of one file.
pub fn encode(path: &Path) -> OsString {
    let mut name = Vec::new();
    for byte in path.as_os_str().as_bytes() {
        match byte {
            b'/' => name.extend_from_slice(b"%2F"),
            b'%' => name.extend_from_slice(b"%25"),
            other => name.push(*other),
        }
    }
    OsString::from_vec(name)
}

/// The path that [`encode`] made this name of.
pub fn decode(name: &OsStr) -> PathBuf {
    let mut path = Vec::new();
    let mut rest = name.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        let (byte, next) = match rest.get(..3) {
            Some(b"%2F") => (b'/', &rest[3..]),
            Some(b"%25") => (b'%', &rest[3..]),
            _ => (first, after),
        };
        path.push(byte);
        rest = next;
    }
    OsString::from_vec(path).into()
}
