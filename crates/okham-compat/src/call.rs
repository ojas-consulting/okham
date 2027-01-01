//! What a call of a command needs from its shim besides records (ST-CMP.5).

use std::ffi::{OsStr, OsString};
use std::fs::metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Set for a command in agent mode that prints its own text, unless they are set already.
/// They only stop questions and pagers. With records `databus` sets more.
pub const NO_QUESTIONS: [(&str, &str); 4] = [
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("DEBCONF_NONINTERACTIVE_SEEN", "true"),
    ("PAGER", "cat"),
    ("SYSTEMD_PAGER", "cat"),
];

/// `path` without the directories in which `name` is the launcher.
///
/// The shims are for the agent. Whatever a command starts itself, such as the maintainer
/// scripts of a package, gets the commands of the system.
pub fn without_shims(path: &OsStr, name: &OsStr, launcher: &Path) -> OsString {
    let identity = |file: &Path| metadata(file).ok().map(|file| (file.dev(), file.ino()));
    let launcher = identity(launcher);
    let is_shim = |dir: &Path| launcher.is_some() && identity(&dir.join(name)) == launcher;
    let rest = std::env::split_paths(path).filter(|dir| !is_shim(dir));
    // It came out of such a list, so it fits into one.
    std::env::join_paths(rest).unwrap_or_else(|_| path.to_os_string())
}

/// Whether a call goes on until somebody stops it. Records come at the end, so there would
/// never be any.
pub fn is_endless(name: &str, args: &[OsString]) -> bool {
    // The letter, the word, and the letters behind which the rest is a value.
    let (letter, word, with_value) = match name {
        "journalctl" => ('f', "--follow", "cDgimMnopStTuUF"),
        "ss" => ('E', "--events", "ADFfN"),
        _ => return false,
    };
    args.iter().filter_map(|arg| arg.to_str()).any(|arg| {
        if arg.starts_with("--") {
            return arg == word;
        }
        let Some(letters) = arg.strip_prefix('-') else {
            return false;
        };
        let mut options = letters.chars().take_while(|&c| !with_value.contains(c));
        options.any(|c| c == letter)
    })
}

/// Whether a call says that it reads its input.
pub fn reads_input(name: &str, args: &[OsString]) -> bool {
    const DPKG: [&str; 3] = ["--set-selections", "--update-avail", "--merge-avail"];
    args.iter().filter_map(|arg| arg.to_str()).any(|arg| {
        arg == "-"
            || arg == "--stdin"
            || (arg.starts_with('-') && arg.ends_with("=-"))
            || (name == "dpkg" && DPKG.contains(&arg))
    })
}
