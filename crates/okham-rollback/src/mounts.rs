//! What is mounted where (ST-RLB.3).

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

/// A line of `/proc/PID/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// The file system. All mounts of one btrfs have the same.
    pub device: String,
    /// The part of the file system that is mounted.
    pub root: PathBuf,
    /// Where.
    pub at: PathBuf,
    /// `btrfs` for example.
    pub kind: String,
    /// The device or the dataset.
    pub source: OsString,
    /// The number of the subvolume, on btrfs.
    pub subvolume: Option<u64>,
}

/// The mounts that a process sees, `self` or a number.
///
/// # Errors
///
/// Fails when there is no such process.
pub fn of(process: &str) -> std::io::Result<Vec<Mount>> {
    Ok(parse(&std::fs::read(format!("/proc/{process}/mountinfo"))?))
}

/// The mounts that any process sees. A service of systemd often has a table of its own, and
/// still has there what is no longer mounted for others.
///
/// # Errors
///
/// Fails when `/proc` cannot be read.
pub fn of_all() -> std::io::Result<Vec<Mount>> {
    let mut mounts = of("self")?;
    for process in std::fs::read_dir("/proc")? {
        let name = process?.file_name();
        let Some(id) = name.to_str().filter(|name| name.parse::<u32>().is_ok()) else {
            continue;
        };
        // One that has ended meanwhile holds nothing.
        mounts.extend(of(id).unwrap_or_default());
    }
    Ok(mounts)
}

/// Read a table. A line that makes no sense is left out.
pub fn parse(table: &[u8]) -> Vec<Mount> {
    let lines = table.split(|byte| *byte == b'\n');
    lines.filter_map(mount).collect()
}

fn mount(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|byte| *byte == b' ');
    let device = String::from_utf8(fields.nth(2)?.to_vec()).ok()?;
    let root = unescape(fields.next()?).into();
    let at = unescape(fields.next()?).into();
    let mut fields = fields.skip_while(|field| *field != b"-").skip(1);
    let kind = String::from_utf8(fields.next()?.to_vec()).ok()?;
    let source = unescape(fields.next()?);
    let options = fields
        .next()
        .and_then(|field| std::str::from_utf8(field).ok());
    let mut options = options.unwrap_or("").split(',');
    let subvolume = options.find_map(|option| option.strip_prefix("subvolid=")?.parse().ok());
    Some(Mount {
        device,
        root,
        at,
        kind,
        source,
        subvolume,
    })
}

/// The mount that `path` is in. A later one hides those before it.
pub fn over<'a>(mounts: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    let over = mounts.iter().filter(|mount| path.starts_with(&mount.at));
    over.max_by_key(|mount| mount.at.as_os_str().len())
}

/// The kernel writes a space as `\040`.
fn unescape(field: &[u8]) -> OsString {
    let mut bytes = Vec::new();
    let mut rest = field;
    while let Some((&first, after)) = rest.split_first() {
        let code = (first == b'\\').then(|| after.get(..3)).flatten();
        let code = code.and_then(|digits| std::str::from_utf8(digits).ok());
        let code = code.and_then(|digits| u8::from_str_radix(digits, 8).ok());
        bytes.push(code.unwrap_or(first));
        rest = if code.is_some() { &after[3..] } else { after };
    }
    OsString::from_vec(bytes)
}
