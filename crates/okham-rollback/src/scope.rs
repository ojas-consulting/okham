//! Which directories can be undone, and which never (ST-RLB.2).
//!
//! Undoing a step must not undo what is written down about it. So the audit log and the
//! state of okham itself are in no scope, whatever a configuration or a request says.

use crate::driver::Backend;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// What nobody can undo: what does not outlive a boot, and what belongs to okham.
pub const EXCLUDED: [&str; 8] = [
    "/run",
    "/tmp",
    "/var/tmp",
    "/proc",
    "/sys",
    "/dev",
    "/var/log/okham",
    "/var/lib/okham",
];
/// These should be volumes of their own. A swap of a whole volume would take them along.
pub const SEPARATE: [&str; 2] = ["/var/log/okham/audit", "/var/lib/okham/rollback"];

const USUAL: [&str; 6] = ["/etc", "/usr", "/opt", "/srv", "/var/lib", "/home/agent"];
/// The only scope that may have something excluded in it. That is always left out.
const AROUND: &str = "/var/lib";

/// Directories that can be undone. None of them is in another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scopes(Vec<PathBuf>);

impl Default for Scopes {
    fn default() -> Self {
        Self(USUAL.map(PathBuf::from).to_vec())
    }
}

/// Whether it has no `..`, no `.` and nothing twice, and begins at `/`.
fn is_plain(path: &Path) -> bool {
    let mut parts = path.components();
    let whole = parts.next() == Some(Component::RootDir)
        && parts.all(|part| matches!(part, Component::Normal(_)));
    whole && path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
}

pub(crate) fn is_excluded(path: &Path) -> bool {
    EXCLUDED.iter().any(|excluded| path.starts_with(excluded))
}

impl Scopes {
    /// Check a list from a configuration.
    ///
    /// # Errors
    ///
    /// Names the scope that cannot be one.
    pub fn new(list: Vec<PathBuf>) -> Result<Self, String> {
        if list.is_empty() {
            return Err("there is no scope, so nothing could be undone".to_string());
        }
        for (n, scope) in list.iter().enumerate() {
            let name = scope.display();
            if !is_plain(scope) {
                return Err(format!("scope {name:?} is no plain path from /"));
            }
            let around = |excluded: &&&str| Path::new(excluded).starts_with(scope);
            let around = EXCLUDED.iter().find(around);
            if is_excluded(scope) {
                return Err(format!("scope {name} can never be undone"));
            }
            if let Some(excluded) = around.filter(|_| scope != Path::new(AROUND)) {
                return Err(format!("scope {name} has {excluded} in it"));
            }
            let mut others = list.iter().enumerate();
            if let Some((_, other)) = others.find(|(m, other)| *m != n && scope.starts_with(other))
            {
                return Err(format!("scope {name} is in {} already", other.display()));
            }
        }
        Ok(Self(list))
    }

    /// The directories.
    pub fn list(&self) -> &[PathBuf] {
        &self.0
    }

    /// Whether `path` may be changed by an undo.
    pub fn covers(&self, path: &Path) -> bool {
        is_plain(path) && !is_excluded(path) && self.0.iter().any(|scope| path.starts_with(scope))
    }

    /// Only a part of them. An empty list means all.
    ///
    /// # Errors
    ///
    /// Names what is in no scope.
    pub fn only(&self, wanted: &[PathBuf]) -> Result<Self, String> {
        if wanted.is_empty() {
            return Ok(self.clone());
        }
        match wanted.iter().find(|path| !self.covers(path)) {
            Some(path) => Err(format!("{} is in no scope", path.display())),
            None => Self::new(wanted.to_vec()),
        }
    }

    /// Look at the directories in `root`, which is `/` except in tests. One that is missing
    /// is fine.
    ///
    /// # Errors
    ///
    /// Names a scope that is a link or is reached through one. A snapshot does not have
    /// what is behind it.
    pub fn check(&self, root: &Path) -> Result<(), String> {
        let real_root = root.canonicalize();
        let real_root = real_root.map_err(|error| format!("{}: {error}", root.display()))?;
        for scope in &self.0 {
            let below = scope.strip_prefix("/").unwrap_or(scope);
            match root.join(below).canonicalize() {
                Ok(real) if real == real_root.join(below) => {}
                Ok(real) => {
                    let (scope, real) = (scope.display(), real.display());
                    return Err(format!("scope {scope} leads to {real}. Name that instead"));
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(format!("scope {}: {error}", scope.display())),
            }
        }
        Ok(())
    }

    /// Whether undo may start with this file system.
    ///
    /// # Errors
    ///
    /// Says what [`Scopes::check`] says, and names what needs a volume of its own first.
    pub fn ready(&self, root: &Path, backend: Backend) -> Result<(), String> {
        self.check(root)?;
        if backend.is_degraded() {
            return Ok(());
        }
        let shared = self.shared(root)?;
        if shared.is_empty() {
            return Ok(());
        }
        let shared: Vec<String> = shared
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        Err(format!(
            "an undo could take these back too, so each needs a volume of its own: {}",
            shared.join(", ")
        ))
    }

    /// Which of [`SEPARATE`] are in the same volume as a scope. Every subvolume of btrfs and
    /// every dataset of ZFS has a device number of its own.
    ///
    /// # Errors
    ///
    /// Fails when a directory cannot be read.
    pub fn shared(&self, root: &Path) -> Result<Vec<PathBuf>, String> {
        let volume = |path: &Path| volume(root, path);
        let scopes: Result<Vec<u64>, String> = self.0.iter().map(|path| volume(path)).collect();
        let scopes = scopes?;
        let mut shared = Vec::new();
        for path in SEPARATE.map(PathBuf::from) {
            if scopes.contains(&volume(&path)?) {
                shared.push(path);
            }
        }
        Ok(shared)
    }
}

/// The volume that `path` is in, or would be made in.
fn volume(root: &Path, path: &Path) -> Result<u64, String> {
    let mut below = path.strip_prefix("/").unwrap_or(path);
    loop {
        match std::fs::metadata(root.join(below)) {
            Ok(file) => return Ok(file.dev()),
            Err(error) if error.kind() == ErrorKind::NotFound => match below.parent() {
                Some(parent) => below = parent,
                None => return Err(format!("{}: {error}", root.display())),
            },
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
}
