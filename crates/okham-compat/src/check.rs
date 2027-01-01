//! Compares the registry with what is installed (ST-CMP.3).

use crate::registry::{Entry, Registry, Status};
use crate::{safe, LAUNCHER, SHIM_DIR};
use okham_core::ipc::{json_object, Json};
use std::fs::{metadata, symlink_metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// One thing that is not as the registry says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// What is wrong: `shim_not_registered`.
    pub problem: &'static str,
    /// With which file.
    pub path: PathBuf,
}

impl Mismatch {
    /// For the details of an error.
    pub fn to_json(&self) -> Json {
        json_object([
            ("problem", self.problem.into()),
            ("path", self.path.to_string_lossy().as_ref().into()),
        ])
    }
}

/// The file behind `path`, the same for every name of it.
fn identity(path: &Path) -> Option<(u64, u64)> {
    metadata(path).ok().map(|file| (file.dev(), file.ino()))
}

/// Everything in `root` that does not match the registry.
///
/// # Errors
///
/// The directory of the shims cannot be read.
pub fn check(registry: &Registry, root: &Path) -> io::Result<Vec<Mismatch>> {
    let at = |path: &Path| root.join(path.strip_prefix("/").unwrap_or(path));
    let mut found = Vec::new();
    let mut add = |problem, path: &Path| {
        let path = path.to_path_buf();
        found.push(Mismatch { problem, path });
    };
    let owner = metadata(root)?.uid();
    let dir = Path::new(SHIM_DIR);
    let there = symlink_metadata(at(dir)).is_ok();
    if !there {
        add("directory_missing", dir);
    }
    // Then no task gets the shims, see `overlay`.
    let parts = dir.ancestors().filter(|part| part.parent().is_some());
    for part in parts.filter(|part| there && !safe(&at(part), owner)) {
        add("directory_unsafe", part);
    }
    let launcher = identity(&at(Path::new(LAUNCHER)));
    if there && launcher.is_none() {
        add("launcher_missing", Path::new(LAUNCHER));
    }
    for entry in registry.entries() {
        let Entry {
            legacy_path,
            shim_path,
            status,
            ..
        } = entry;
        match metadata(at(legacy_path)) {
            // Without a shim nothing of ours leads there, and nobody has to have nano.
            Err(_) if shim_path.is_none() || *status == Status::RenamedAlias => {}
            Err(_) => add("command_missing", legacy_path),
            Ok(file) if launcher == Some((file.dev(), file.ino())) => {
                add("command_is_the_shim", legacy_path);
            }
            Ok(file) if !file.is_file() || file.mode() & 0o111 == 0 => {
                add("command_not_executable", legacy_path);
            }
            Ok(_) => {}
        }
        if let Some(shim) = shim_path.as_ref().filter(|_| there) {
            if symlink_metadata(at(shim)).is_err() {
                add("shim_missing", shim);
            } else if launcher.is_some() && identity(&at(shim)) != launcher {
                add("shim_is_something_else", shim);
            }
        }
    }
    if there {
        let files: Result<Vec<_>, _> = std::fs::read_dir(at(dir))?.collect();
        let mut names: Vec<_> = files?.iter().map(std::fs::DirEntry::file_name).collect();
        names.sort();
        let registered = |path: &PathBuf| {
            let mut entries = registry.entries().iter();
            entries.any(|entry| entry.shim_path.as_ref() == Some(path))
        };
        for path in names.iter().map(|name| dir.join(name)) {
            if !registered(&path) {
                add("shim_not_registered", &path);
            }
        }
    }
    Ok(found)
}
