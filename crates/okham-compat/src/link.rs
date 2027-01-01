//! Makes the shims that the registry names (ST-CMP.5).

use crate::registry::Registry;
use crate::{LAUNCHER, SHIM_DIR};
use std::fs::{metadata, symlink_metadata, DirBuilder};
use std::io::{Error, ErrorKind};
use std::os::unix::fs::{symlink, DirBuilderExt};
use std::path::{Path, PathBuf};

/// Make the shims that are missing in `root`. What is there already stays, whatever it is.
///
/// # Errors
///
/// The path that it is about, and the reason. `AlreadyExists` if something else has the
/// place of a shim; the others are made all the same.
pub fn link(registry: &Registry, root: &Path) -> Result<(), (PathBuf, Error)> {
    let at = |path: &Path| root.join(path.strip_prefix("/").unwrap_or(path));
    let launcher = Path::new(LAUNCHER);
    metadata(at(launcher)).map_err(|error| (launcher.to_path_buf(), error))?;
    let dir = Path::new(SHIM_DIR);
    let mut builder = DirBuilder::new();
    let made = builder.recursive(true).mode(0o755).create(at(dir));
    made.map_err(|error| (dir.to_path_buf(), error))?;
    // Relative, so that it is right in a package that is still being built.
    let target = Path::new("..").join(launcher.file_name().unwrap_or_default());
    let mut in_the_way = Ok(());
    let shims = registry
        .entries()
        .iter()
        .filter_map(|entry| entry.shim_path.as_ref());
    for shim in shims {
        match symlink_metadata(at(shim)) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                symlink(&target, at(shim)).map_err(|error| (shim.clone(), error))?;
            }
            Err(error) => return Err((shim.clone(), error)),
            Ok(_) if same_file(&at(shim), &at(launcher)) => {}
            Ok(_) => in_the_way = Err((shim.clone(), ErrorKind::AlreadyExists.into())),
        }
    }
    in_the_way
}

fn same_file(one: &Path, other: &Path) -> bool {
    let one = std::fs::canonicalize(one);
    one.is_ok_and(|one| std::fs::canonicalize(other).is_ok_and(|other| one == other))
}
