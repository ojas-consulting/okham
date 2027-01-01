//! Compatibility plane: familiar command names inside agent tasks (ST-CMP).
//!
//! A shim is a link in [`SHIM_DIR`] with the name of a command, and leads to one
//! launcher for all of them. The directory comes first in the `PATH` of an agent task,
//! and of a shell that asks for it. Nobody else sees it, and Debian's own commands in
//! `/usr/bin` stay as they are (`DESIGN.md` §3.7).

#![cfg(unix)]

pub mod alias;
pub mod call;
pub mod check;
pub mod cli;
pub mod link;
pub mod mode;
pub mod registry;

use std::ffi::OsStr;
use std::fs::{metadata, symlink_metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Where the shims are. Nothing else is in there.
pub const SHIM_DIR: &str = "/usr/local/okham/bin";
/// The program that every shim leads to.
pub const LAUNCHER: &str = "/usr/local/okham/shim";
/// Puts the shims into the `PATH` of a shell that reads it.
pub const PATH_SCRIPT: &str = "/usr/local/okham/path.sh";
/// Everything that this plane puts next to Debian's own programs.
pub const LAYOUT: [&str; 3] = [SHIM_DIR, LAUNCHER, PATH_SCRIPT];

/// Where Debian's own commands are. Only read.
pub const REAL_DIR: &str = "/usr/bin";

/// The variable that says that a shim runs already. `0` counts as not set, and anything
/// else means: straight to the real command.
pub const DEPTH: &str = "OKHAM_SHIM_DEPTH";

/// The command in `real_dir` that a shim called `argv0` stands for.
///
/// `PATH` is not asked, because the shims are in there.
///
/// # Errors
///
/// `NotFound` if there is none, and another kind if it is `launcher` again.
pub fn real_command(argv0: &OsStr, real_dir: &Path, launcher: &Path) -> io::Result<PathBuf> {
    let name = Path::new(argv0).file_name();
    let name = name.ok_or_else(|| io::Error::other("a shim needs the name of a command"))?;
    let real = real_dir.join(name);
    let file = |path: &Path| metadata(path).map(|file| (file.dev(), file.ino()));
    if file(&real)? == file(launcher)? {
        return Err(io::Error::other("it leads back to the shim"));
    }
    Ok(real)
}

/// `path` with the shims first, for the environment of an agent task. `root` is `/` and
/// `owner` is root, except in tests.
///
/// It stays as it is unless the directory and all that it is in belong to `owner`, are
/// no links, and nobody else can write to them. Otherwise another user could choose what
/// `ls` means for the task.
pub fn overlay(root: &Path, owner: u32, path: &str) -> String {
    let dir = root.join(SHIM_DIR.trim_start_matches('/'));
    let mut parts = dir.ancestors().take_while(|dir| *dir != root);
    if parts.all(|dir| safe(dir, owner)) {
        format!("{}:{path}", dir.display())
    } else {
        path.to_string()
    }
}

/// Whether `dir` is a real directory of `owner` that nobody else can write to.
fn safe(dir: &Path, owner: u32) -> bool {
    symlink_metadata(dir)
        .is_ok_and(|file| file.is_dir() && file.uid() == owner && file.mode() & 0o022 == 0)
}
