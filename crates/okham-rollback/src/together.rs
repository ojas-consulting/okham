//! Packages and Nix generations, which have to fit to the files (ST-RLB.9, `DESIGN.md`
//! ADR-59).
//!
//! What dpkg knows is a file in a scope and goes back like any other. The digest says whether
//! that worked. What Nix has installed never changes. Only links say which generation counts,
//! so those go back in the same way, although `/nix` is in no scope.

use crate::apply::Place;
use crate::diff::installed;
use crate::driver::Change;
use rustix::fs::{chownat, utimensat, AtFlags, Gid, Timespec, Timestamps, Uid, CWD};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};

/// Where Nix keeps the profiles of the system.
pub(crate) const PROFILES: &str = "/nix/var/nix/profiles";
/// What dpkg knows.
pub(crate) const STATUS: &str = "/var/lib/dpkg/status";

/// The profiles: a name, and `SECONDS NANOS UID GID TARGET` of its link.
pub(crate) type Links = BTreeMap<String, String>;

/// `system-42-link` is 42.
fn number(target: &str) -> Option<u64> {
    let (_, number) = target.strip_suffix("-link")?.rsplit_once('-')?;
    number.parse().ok()
}

fn target(link: &str) -> &str {
    link.splitn(5, ' ').nth(4).unwrap_or("")
}

/// Which generations count now. Nothing, if there is no Nix.
pub(crate) fn links(dir: &Path) -> Links {
    let mut all = Links::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let (Some(name), Ok(target)) = (name.to_str(), fs::read_link(entry.path())) else {
            continue;
        };
        // The generations are links, too, but into the store.
        let Some(target) = target.to_str().filter(|target| number(target).is_some()) else {
            continue;
        };
        if let Ok(link) = entry.metadata() {
            let (time, nanos) = (link.mtime(), link.mtime_nsec());
            let value = format!("{time} {nanos} {} {} {target}", link.uid(), link.gid());
            all.insert(name.to_string(), value);
        }
    }
    all
}

/// The generation of the system, or of all users.
pub(crate) fn generation(links: &Links) -> Option<u64> {
    let mut names = ["system", "default"].iter();
    number(target(names.find_map(|name| links.get(*name))?))
}

/// Make a link that cannot be told from the one that was there.
fn make(link: &str, path: &Path) -> io::Result<()> {
    let mut numbers = link.split(' ').map(|field| field.parse::<i64>().ok());
    let mut number = || numbers.next().flatten().ok_or(io::ErrorKind::InvalidData);
    let time = Timespec {
        tv_sec: number()?,
        tv_nsec: number()?,
    };
    let id = |number: i64| u32::try_from(number).map_err(|_| io::ErrorKind::InvalidData);
    let (uid, gid) = (id(number()?)?, id(number()?)?);
    symlink(target(link), path)?;
    let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
    let flags = AtFlags::SYMLINK_NOFOLLOW;
    chownat(CWD, path, Some(uid), Some(gid), flags)?;
    let times = Timestamps {
        last_access: time,
        last_modification: time,
    };
    Ok(utimensat(CWD, path, &times, flags)?)
}

/// Write down the links of both states in `dir`, so that they can be handled like files.
pub(crate) fn places(dir: &Path, before: &Links, after: &Links) -> io::Result<Vec<Place>> {
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let changed: Vec<_> = names
        .into_iter()
        .filter(|name| before.get(*name) != after.get(*name))
        .collect();
    forget(dir)?;
    let mut places = Vec::new();
    for name in changed {
        let place = |side: &str, link: Option<&String>| {
            let side = dir.join(side);
            fs::create_dir_all(&side)?;
            let path = side.join(name);
            link.map_or(Ok(()), |link| make(link, &path))?;
            Ok::<_, io::Error>(path)
        };
        places.push(Place {
            from: place("from", after.get(name))?,
            to: place("to", before.get(name))?,
            scope: Path::new(PROFILES).join(name),
        });
    }
    Ok(places)
}

/// Remove what [`places`] wrote.
pub(crate) fn forget(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// What the links are changes of.
pub(crate) fn changes(places: &[Place]) -> Vec<Change> {
    let is_there = |path: &Path| path.symlink_metadata().is_ok();
    let own = places
        .iter()
        .filter(|place| place.scope.starts_with(PROFILES));
    let change = |place: &Place| match (is_there(&place.to), is_there(&place.from)) {
        (true, true) => Change::Modified(place.scope.clone()),
        (true, false) => Change::Deleted(place.scope.clone()),
        _ => Change::Added(place.scope.clone()),
    };
    own.map(change).collect()
}

/// A generation that is needed and that Nix has removed.
pub(crate) fn missing(dir: &Path, before: &Links, now: &Links) -> Option<PathBuf> {
    let changed = before
        .iter()
        .filter(|(name, link)| now.get(*name) != Some(link));
    let mut targets = changed.map(|(_, link)| dir.join(target(link)));
    targets.find(|target| target.symlink_metadata().is_err())
}

/// The packages in a `/var/lib/dpkg`, with version and state. `None` if there are none.
pub(crate) fn digest(dir: &Path) -> Result<Option<String>, String> {
    let all = installed(dir)?;
    if all.is_empty() {
        return Ok(None);
    }
    let mut hash = Sha256::new();
    for ((name, arch), (version, state)) in all {
        hash.update(format!("{name} {arch} {version} {state}\n"));
    }
    Ok(Some(format!("{:x}", hash.finalize())))
}
