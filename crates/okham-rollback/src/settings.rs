//! What somebody can change and no file has: kernel settings, mounts, modules, routes,
//! firewall rules and quotas (ST-RLB.8).
//!
//! No snapshot has them, so an undo cannot bring them back. It names them with their old value.

use crate::runner::Runner;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// This changes by itself, although it can be set.
const LAST_PID: &str = "kernel.ns_last_pid";

/// The kernel loads these when `ss` or `nft` is asked about the system, or for the first clone.
/// They change nothing by themselves, and rules of a firewall are named one by one.
const LOOKED: [&str; 8] = [
    "crc32c_generic",
    "inet_diag",
    "libcrc32c",
    "nf_tables",
    "nfnetlink",
    "overlay",
    "tcp_diag",
    "udp_diag",
];

/// Every boot makes a new one.
const NEW_AT_BOOT: &str = "sysctl net.ipv4.tcp_fastopen_key";
/// What disks are called by what is on them.
const NAMES: &str = "/dev/disk/by-uuid";

type All = BTreeMap<String, String>;

/// Look at this machine. What it does not have or does not say is left out.
pub fn all<R: Runner + ?Sized>(runner: &R) -> All {
    let mut all = All::new();
    std::thread::scope(|scope| {
        let jobs = [
            scope.spawn(sysctl),
            scope.spawn(|| {
                [mounts(), modules(), btrfs()]
                    .into_iter()
                    .flatten()
                    .collect()
            }),
            scope.spawn(|| routes(runner)),
            scope.spawn(|| firewall(runner)),
            scope.spawn(|| zfs(runner)),
        ];
        for job in jobs {
            all.extend(job.join().unwrap_or_default());
        }
    });
    all
}

fn read(path: &Path) -> Option<String> {
    let text = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&text).trim().replace('\t', " "))
}

fn sysctl() -> All {
    fn walk(dir: &Path, name: &str, all: &mut All) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = format!("{name}{}", entry.file_name().to_string_lossy());
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                walk(&entry.path(), &format!("{name}."), all);
                continue;
            }
            // What nobody can set only counts something.
            if meta.mode() & 0o222 == 0 || name == LAST_PID {
                continue;
            }
            if let Some(value) = read(&entry.path()) {
                all.insert(format!("sysctl {name}"), value);
            }
        }
    }
    let mut all = All::new();
    walk(Path::new("/proc/sys"), "", &mut all);
    all
}

/// A name for a disk that is the same after the next boot. `names` has a link for each.
pub fn lasting(source: &Path, names: &Path) -> String {
    let same = |link: &std::fs::DirEntry| {
        let device = std::fs::canonicalize(source).ok();
        device.is_some() && std::fs::canonicalize(link.path()).ok() == device
    };
    let mut links = std::fs::read_dir(names).into_iter().flatten().flatten();
    match links.find(same) {
        Some(link) => format!("UUID={}", link.file_name().to_string_lossy()),
        None => source.display().to_string(),
    }
}

/// Not what a login or a snapshot brings, or what no scope can have.
fn mounts() -> All {
    let mounts = crate::mounts::of("self").unwrap_or_default();
    let own = ["/run", "/proc", "/sys", "/dev", "/var/lib/okham"];
    let kept = mounts
        .iter()
        .filter(|mount| !own.iter().any(|own| mount.at.starts_with(own)));
    let pair = |mount: &crate::mounts::Mount| {
        let source = lasting(Path::new(&mount.source), Path::new(NAMES));
        let value = format!("{} {source}", mount.kind);
        (format!("mount {}", mount.at.display()), value)
    };
    kept.map(pair).collect()
}

fn modules() -> All {
    let modules = read(Path::new("/proc/modules")).unwrap_or_default();
    let names = modules.lines().filter_map(|line| line.split(' ').next());
    names
        .map(|name| (format!("module {name}"), String::new()))
        .collect()
}

/// How much a subvolume may have. 0 is no limit. One that is mounted goes by its place there,
/// all others by their number.
fn btrfs() -> All {
    let mut all = All::new();
    let list = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mounts = crate::mounts::of("self").unwrap_or_default();
    for pool in list(Path::new("/sys/fs/btrfs")) {
        let groups = pool.path().join("qgroups");
        if !groups.is_dir() {
            continue;
        }
        let name = pool.file_name().to_string_lossy().into_owned();
        let name = name.split('-').next().unwrap_or("").to_string();
        // They make every snapshot slower.
        all.insert(format!("quotas on {name}"), String::new());
        let is_here = |mount: &&crate::mounts::Mount| {
            let device = std::fs::canonicalize(&mount.source).unwrap_or_default();
            let device = device.file_name().unwrap_or_default();
            let known = mount.kind == "btrfs" && !device.is_empty();
            known && pool.path().join("devices").join(device).exists()
        };
        let here: Vec<_> = mounts.iter().filter(is_here).collect();
        for group in list(&groups) {
            let number = group.file_name().to_string_lossy().replace('_', "/");
            let id = number.strip_prefix("0/").and_then(|id| id.parse().ok());
            let mut places = here.iter();
            let place = places.find(|mount| id.is_some() && mount.subvolume == id);
            for limit in ["max_referenced", "max_exclusive"] {
                let Some(value) = read(&group.path().join(limit)) else {
                    continue;
                };
                match place {
                    Some(_) if value == "0" => {}
                    Some(place) => {
                        let at = place.at.display();
                        all.insert(format!("quota {limit} of {at}"), value);
                    }
                    None => {
                        all.insert(format!("quota {number} {limit} on {name}"), value);
                    }
                }
            }
        }
    }
    all
}

/// The lines of its output, or nothing.
fn lines<R: Runner + ?Sized>(runner: &R, program: &str, args: &[&str]) -> Option<Vec<String>> {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let output = runner.run(program, &args).ok().filter(|output| output.ok)?;
    let text = String::from_utf8_lossy(&output.out).into_owned();
    Some(text.lines().map(|line| line.trim().to_string()).collect())
}

fn each(kind: &str, lines: impl IntoIterator<Item = String>) -> All {
    let lines = lines.into_iter().filter(|line| !line.is_empty());
    lines
        .map(|line| (format!("{kind} {line}"), String::new()))
        .collect()
}

/// The addresses of this machine are among them.
fn routes<R: Runner + ?Sized>(runner: &R) -> All {
    let mut all = All::new();
    for family in ["-4", "-6"] {
        let args = [family, "-o", "route", "show", "table", "all"];
        let lines = lines(runner, "ip", &args).unwrap_or_default();
        // How long one is still valid is different every time.
        let plain = |line: String| {
            line.split(" expires ")
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        };
        all.extend(each("route", lines.into_iter().map(plain)));
    }
    all
}

fn firewall<R: Runner + ?Sized>(runner: &R) -> All {
    if let Some(rules) = lines(runner, "nft", &["-s", "list", "ruleset"]) {
        return each("firewall", rules.into_iter().filter(|line| line != "}"));
    }
    let rules = lines(runner, "iptables-save", &[]).unwrap_or_default();
    let rules = rules.into_iter().filter(|line| !line.starts_with('#'));
    // `:INPUT ACCEPT [12:3456]` counts packets.
    let plain = |line: String| match line.split_once(" [") {
        Some((rule, _)) if line.starts_with(':') => rule.to_string(),
        _ => line,
    };
    each("firewall", rules.map(plain))
}

/// Quotas and whatever else somebody has set.
fn zfs<R: Runner + ?Sized>(runner: &R) -> All {
    if !Path::new("/sys/module/zfs").exists() {
        return All::new();
    }
    let args = ["get", "-H", "-t", "filesystem,volume", "-s", "local", "-o"];
    let args = [&args[..], &["name,property,value", "all"]].concat();
    let lines = lines(runner, "zfs", &args).unwrap_or_default();
    let mut all = All::new();
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if let [set, property, value] = fields[..] {
            if !set.contains("/okham") {
                all.insert(format!("zfs {property} of {set}"), value.to_string());
            }
        }
    }
    all
}

/// Every difference, with the old value.
pub fn changed(before: &All, after: &All) -> Vec<String> {
    let mut found = Vec::new();
    let mut keys: Vec<&String> = before.keys().chain(after.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let module = key.strip_prefix("module ");
        if module.is_some_and(|name| LOOKED.contains(&name)) || key == NEW_AT_BOOT {
            continue;
        }
        // A subvolume that is not mounted. A snapshot is one, and has the limit of its origin.
        let volume = key.starts_with("quota 0/");
        if volume && !(before.contains_key(key) && after.contains_key(key)) {
            continue;
        }
        found.push(match (before.get(key), after.get(key)) {
            (Some(old), Some(new)) if old != new => format!("{key}: was {old}, is {new}"),
            (Some(old), None) if old.is_empty() => format!("{key}: is gone"),
            (Some(old), None) => format!("{key}: was {old}, is gone"),
            (None, Some(new)) if new.is_empty() => format!("{key}: is new"),
            (None, Some(new)) => format!("{key}: is new, {new}"),
            _ => continue,
        });
    }
    found
}
