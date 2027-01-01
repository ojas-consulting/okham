//! Which files belong to a program that is running (ST-RLB.8).
//!
//! A database keeps a part of its state in memory. With older files under it, it would destroy
//! both. So its files stay as they are, all of them, and an undo says so.

use crate::driver::Change;
use crate::facts::Facts;
use crate::tree::{look, path};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Services that have no file open at times, and where they keep their state.
const DATABASES: [(&str, &str); 11] = [
    ("containerd", "/var/lib/containerd"),
    ("docker", "/var/lib/docker"),
    ("etcd", "/var/lib/etcd"),
    ("influxdb", "/var/lib/influxdb"),
    ("mariadb", "/var/lib/mysql"),
    ("mongod", "/var/lib/mongodb"),
    ("mysql", "/var/lib/mysql"),
    ("postgresql", "/var/lib/postgresql"),
    ("redis-server", "/var/lib/redis"),
    ("slapd", "/var/lib/ldap"),
    ("valkey-server", "/var/lib/valkey"),
];

/// Every file that somebody has open for writing, and the process.
fn open_files() -> HashMap<(u64, u64), u32> {
    let mut open = HashMap::new();
    for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|pid| pid.parse().ok())
        else {
            continue;
        };
        let files = fs::read_dir(process.path().join("fd"));
        for file in files.into_iter().flatten().flatten() {
            let Ok(meta) = fs::metadata(file.path()) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let info = process.path().join("fdinfo").join(file.file_name());
            let info = fs::read_to_string(info).unwrap_or_default();
            let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
            let flags = flags.and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok());
            // Read only is 0.
            if flags.map_or(true, |flags| flags & 3 != 0) {
                open.insert((meta.dev(), meta.ino()), pid);
            }
        }
    }
    open
}

/// The unit of a process, or its name.
fn who(pid: u32) -> String {
    let proc = PathBuf::from(format!("/proc/{pid}"));
    let group = fs::read_to_string(proc.join("cgroup")).unwrap_or_default();
    let unit = group.trim().rsplit('/').next().unwrap_or("");
    if unit.ends_with(".service") && !unit.starts_with("user@") {
        return unit.to_string();
    }
    let name = fs::read_to_string(proc.join("comm")).unwrap_or_default();
    format!("{} (process {pid})", name.trim())
}

/// What belongs together: a directory of `/var/lib`, `/srv` and so on, but in `/etc` and `/usr`
/// only the file itself.
fn whole(scopes: &[PathBuf], file: &Path) -> PathBuf {
    let scope = scopes.iter().find(|scope| file.starts_with(scope));
    let Some(scope) = scope.filter(|scope| !["/etc", "/usr"].contains(&&*scope.to_string_lossy()))
    else {
        return file.to_path_buf();
    };
    let below = file.strip_prefix(scope).unwrap_or(file);
    match below.components().next() {
        Some(first @ Component::Normal(_)) => scope.join(first),
        _ => file.to_path_buf(),
    }
}

/// Which directories have to stay, and because of whom.
pub(crate) fn of(
    changes: &[Change],
    scopes: &[PathBuf],
    live: &dyn Fn(&Path) -> PathBuf,
    facts: &Facts,
) -> BTreeMap<PathBuf, String> {
    let open = open_files();
    let mut found = BTreeMap::new();
    for file in changes.iter().map(path) {
        if let Ok(Some(meta)) = look(&live(file)) {
            if let Some(pid) = open.get(&(meta.dev(), meta.ino())) {
                found
                    .entry(whole(scopes, file))
                    .or_insert_with(|| who(*pid));
            }
        }
        let database = DATABASES.iter().find(|(_, dir)| file.starts_with(dir));
        if let Some((name, dir)) = database {
            let mut units = facts.units.iter();
            let runs = units.find(|(unit, state)| {
                let rest = unit.strip_prefix(name);
                state.running && rest.is_some_and(|rest| rest.starts_with(['.', '@']))
            });
            if let Some((unit, _)) = runs {
                found.insert(PathBuf::from(dir), unit.clone());
            }
        }
    }
    found
}

/// Who is changing packages right now.
pub(crate) fn packages(live: &dyn Fn(&Path) -> PathBuf) -> Option<String> {
    let open = open_files();
    let locks = ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"];
    locks.iter().find_map(|lock| {
        let meta = look(&live(Path::new(lock))).ok()??;
        Some(who(*open.get(&(meta.dev(), meta.ino()))?))
    })
}
