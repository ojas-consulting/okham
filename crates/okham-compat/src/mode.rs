//! Whether a command answers with records or with its own text (ST-CMP.4).
//!
//! Records are for the agent, and text is for programs that expect the columns of the
//! command. A pipe does not say which of the two reads it: the tool of an agent collects
//! output through a pipe as well. But Linux shows who holds the other end.

use okham_databus::record::OutputMode;
use std::ffi::{OsStr, OsString};
use std::fs::{metadata, read, read_dir, read_link, symlink_metadata};
use std::io::IsTerminal;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

/// `passthrough` turns the shims off.
pub const COMPAT: &str = "OKHAM_COMPAT";
/// `1` asks for records also where the output goes to another program.
pub const STRUCTURED_PIPE: &str = "OKHAM_STRUCTURED_PIPE";

/// They collect output for a script, not for an agent.
const SHELLS: [&str; 8] = [
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "busybox",
];

/// The form of the records, or `None` if the command is to run as if there were no shim.
///
/// A `--json` as the first or the last argument is for the shim, and is taken out of
/// `args` when it counts. `captured` says whether the output goes to an agent, and is
/// only asked if nothing else decides.
pub fn records(
    env: &dyn Fn(&str) -> Option<String>,
    args: &mut Vec<OsString>,
    captured: impl FnOnce() -> bool,
) -> Option<OutputMode> {
    let is = |name: &str, value: &str| env(name).as_deref() == Some(value);
    if is_off(env) || is("OKHAM_MODE", "human") {
        return None;
    }
    let array = is("OKHAM_OUTPUT", "json");
    let form = if array {
        OutputMode::Json
    } else if is("OKHAM_OUTPUT", "full") {
        OutputMode::Full
    } else {
        OutputMode::Jsonl
    };
    if take_json(args) {
        return Some(form);
    }
    if is("OKHAM_OUTPUT", "text") {
        return None;
    }
    let wanted = array || is(STRUCTURED_PIPE, "1") || (is("OKHAM_MODE", "agent") && captured());
    wanted.then_some(form)
}

/// Whether the shim has nothing to do.
fn is_off(env: &dyn Fn(&str) -> Option<String>) -> bool {
    let below = env(crate::DEPTH).is_some_and(|depth| !depth.is_empty() && depth != "0");
    below || env(COMPAT).as_deref() == Some("passthrough")
}

/// Whether nobody is there who could answer a question.
pub fn is_for_an_agent(env: &dyn Fn(&str) -> Option<String>) -> bool {
    !is_off(env) && env("OKHAM_MODE").as_deref() == Some("agent")
}

/// Where a process prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// The answer.
    Stdout,
    /// What goes along with it.
    Stderr,
}

fn take_json(args: &mut Vec<OsString>) -> bool {
    let last = args.len().saturating_sub(1);
    let ends = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(usize::MAX);
    let found = [0, last]
        .into_iter()
        .find(|&at| at < ends && args.get(at).is_some_and(|arg| arg == "--json"));
    found.map(|at| args.remove(at)).is_some()
}

/// Whether what this process prints on `stream` goes to an agent.
///
/// In doubt it does not: text where records were possible costs a few tokens, and
/// records where a script expects text break the script.
pub fn captured(stream: Stream) -> bool {
    let above = ancestors("self");
    // The end of a pipeline, often once for every line. An envelope for each would be many
    // times as long as the text.
    if above.iter().any(|pid| program(pid) == "xargs") {
        return false;
    }
    let (is_terminal, file) = match stream {
        Stream::Stdout => (std::io::stdout().is_terminal(), "/proc/self/fd/1"),
        Stream::Stderr => (std::io::stderr().is_terminal(), "/proc/self/fd/2"),
    };
    if is_terminal {
        return true;
    }
    let Ok(open) = metadata(file) else {
        return false;
    };
    let kind = open.file_type();
    let file = (open.dev(), open.ino());
    if kind.is_socket() {
        return true;
    }
    if kind.is_file() {
        // The tool of an agent has the file open too. A script that sends a command to a
        // file leaves that to the shell.
        let mut tools = above.iter().filter(|pid| !is_shell(pid));
        return tools.any(|pid| has_open(pid, file, 0) == Some(true) && !is_run_by_an_agent(pid));
    }
    if !kind.is_fifo() {
        return false;
    }
    // A shell starts the reader before it lets go of the pipe. So if nothing above has the
    // pipe any more, the reader is there.
    let holder = above
        .iter()
        .find(|pid| has_open(pid, file, READABLE) == Some(true));
    match holder {
        Some(pid) => !is_shell(pid) && !is_run_by_an_agent(pid),
        // If nobody can be seen to read it, the agent is outside of a sandbox.
        // A reader that is just starting can be missed once, so look again.
        None => !(0..2).any(|_| another_program_reads(file, &above)),
    }
}

/// Whether what this process could read is meant for the command: a file, or what another
/// program says. Input that only the tool of the agent could give never comes, and a
/// command that asks for it would wait for ever.
pub fn input_is_for_the_command() -> bool {
    let Ok(stdin) = metadata("/proc/self/fd/0") else {
        return false;
    };
    let pipe = (stdin.dev(), stdin.ino());
    let from_the_tool = |pid: &String| {
        !is_shell(pid) && has_open(pid, pipe, WRITABLE) == Some(true) && !is_run_by_an_agent(pid)
    };
    let kind = stdin.file_type();
    kind.is_file() || (kind.is_fifo() && !ancestors("self").iter().any(from_the_tool))
}

/// Device and inode.
type File = (u64, u64);

/// In the mode of a link in `/proc/PID/fd`, which says how the file is open.
const READABLE: u32 = 0o400;
const WRITABLE: u32 = 0o200;

/// Whether a process has `file` open, with this `mode`. `None` if it does not say.
fn has_open(pid: &str, file: File, mode: u32) -> Option<bool> {
    let open = read_dir(format!("/proc/{pid}/fd")).ok()?;
    let is_it = |path: &Path| {
        metadata(path).is_ok_and(|open| (open.dev(), open.ino()) == file)
            && symlink_metadata(path).is_ok_and(|link| link.mode() & mode == mode)
    };
    // A shell that starts a program copies the pipe to 0 and then closes the first one,
    // which has a higher number. In this order one of the two is always seen.
    let mut paths: Vec<_> = open.flatten().map(|open| open.path()).collect();
    paths.reverse();
    Some(paths.iter().any(|path| is_it(path)))
}

/// Whether a process that is not `above` this one reads `pipe`.
fn another_program_reads(pipe: File, above: &[String]) -> bool {
    let own = std::process::id().to_string();
    let session = stat("self", SESSION);
    let processes = read_dir("/proc").into_iter().flatten().flatten();
    let mut pids = processes.filter_map(|process| process.file_name().into_string().ok());
    pids.any(|pid| {
        let is_process = pid.starts_with(|first: char| first.is_ascii_digit());
        if !is_process || pid == own || above.contains(&pid) {
            return false;
        }
        // `sudo` and others do not show what they have open. A process that has ended does
        // not either.
        has_open(&pid, pipe, READABLE).unwrap_or_else(|| {
            stat(&pid, SESSION) == session && stat(&pid, STATE).is_some_and(|state| state != "Z")
        })
    })
}

/// Whether a program was started by an agent. The tool of the agent sets `OKHAM_MODE`
/// for what it starts, and does not have it itself.
fn is_run_by_an_agent(pid: &str) -> bool {
    let above = ancestors(pid);
    std::iter::once(pid)
        .chain(above.iter().map(String::as_str))
        .any(|pid| {
            let env = read(format!("/proc/{pid}/environ")).unwrap_or_default();
            env.split(|byte| *byte == 0)
                .any(|entry| entry == b"OKHAM_MODE=agent")
        })
}

fn is_shell(pid: &str) -> bool {
    SHELLS.contains(&program(pid).as_str())
}

/// The name of the file that a process runs, or nothing if it does not say.
fn program(pid: &str) -> String {
    let program = read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
    let name = program.file_name().and_then(OsStr::to_str);
    name.unwrap_or_default().to_string()
}

/// The processes above `pid`, the nearest first.
fn ancestors(pid: &str) -> Vec<String> {
    let mut above: Vec<String> = Vec::new();
    let mut next = stat(pid, PARENT);
    while let Some(pid) = next.filter(|pid| pid != "0" && !above.contains(pid)) {
        next = stat(&pid, PARENT);
        above.push(pid);
    }
    above
}

// Fields of `/proc/PID/stat`, counted from behind the name, which can hold anything.
const STATE: usize = 0;
const PARENT: usize = 1;
const SESSION: usize = 3;

fn stat(pid: &str, field: usize) -> Option<String> {
    let stat = read(format!("/proc/{pid}/stat")).ok()?;
    let stat = String::from_utf8_lossy(&stat);
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(field).map(str::to_string)
}
