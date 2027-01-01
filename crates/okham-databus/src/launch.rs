//! Start a command that cannot ask questions (ST-DAT.5).
//!
//! No terminal, an empty stdin, and an environment that turns colours, pagers and
//! prompts off. The new session comes from Debian's `setsid` program: doing it from
//! here would need `unsafe`.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};

/// What `OKHAM_MODE=agent` puts into the environment (`DESIGN.md` §3.2.1).
///
/// `LC_ALL` is there because the adapters read what programs print.
pub const AGENT_ENV: [(&str, &str); 13] = [
    ("OKHAM_NO_TTY", "1"),
    ("NO_COLOR", "1"),
    ("TERM", "dumb"),
    ("PAGER", "cat"),
    ("SYSTEMD_PAGER", "cat"),
    ("GIT_PAGER", "cat"),
    ("MANPAGER", "cat"),
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("DEBCONF_NONINTERACTIVE_SEEN", "true"),
    ("PIP_NO_INPUT", "1"),
    ("NPM_CONFIG_PROGRESS", "false"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("LC_ALL", "C.UTF-8"),
];

/// Who is going to read the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A program: records, and no way to ask anything.
    Agent,
    /// A person: the command runs as if `databus` were not there.
    Human,
}

impl Mode {
    /// Read `OKHAM_MODE`. Everything but `human` is the agent mode.
    pub fn choose(env: Option<&str>) -> Self {
        match env {
            Some("human") => Mode::Human,
            _ => Mode::Agent,
        }
    }
}

/// Find a program the way a shell does. The error is `NotFound` or
/// `PermissionDenied`, which a shell reports as 127 and 126.
pub fn find_program(name: &OsStr, path: Option<&OsStr>) -> io::Result<PathBuf> {
    let usable = |candidate: &Path| -> io::Result<bool> {
        let Ok(meta) = std::fs::metadata(candidate) else {
            return Ok(false);
        };
        if meta.is_file() && is_executable(&meta) {
            return Ok(true);
        }
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    };
    let missing = || io::Error::from(io::ErrorKind::NotFound);
    if name.to_string_lossy().contains('/') {
        let name = Path::new(name);
        return usable(name)?
            .then(|| name.to_path_buf())
            .ok_or_else(missing);
    }
    let mut result = Err(missing());
    for dir in std::env::split_paths(path.unwrap_or_default()) {
        let candidate = dir.join(name);
        match usable(&candidate) {
            Ok(true) => return Ok(candidate),
            Ok(false) => {}
            // Remember it, but a later directory may have one that works.
            Err(error) => result = Err(error),
        }
    }
    result
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_: &std::fs::Metadata) -> bool {
    true
}

/// Whether this process could ask a question on a terminal.
pub fn has_terminal() -> bool {
    std::fs::File::open("/dev/tty").is_ok()
}

/// The command line that starts `program` in a session of its own.
pub fn in_new_session(program: &Path, args: &[OsString]) -> Vec<OsString> {
    let mut argv = vec![OsString::from("setsid"), program.into()];
    argv.extend_from_slice(args);
    argv
}
