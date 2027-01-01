//! What is different between two states, said briefly (ST-RLB.7, `DESIGN.md` ADR-57).
//!
//! An answer names packages, services, ports and the files that belong to no package that
//! changed. The whole list of files is behind a handle.

use crate::driver::{Change, DriverError, StorageDriver};
use crate::facts::UnitChange;
use crate::scope::Scopes;
use crate::tree::{compare, refine, Pair};
use okham_core::ipc::{json_object, Json};
use okham_databus::wrap::{Spill, Stored};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// How many entries of each kind an answer has.
pub const MAX_INLINE: usize = 50;
/// How many bytes the names of files may take in it.
const MAX_BYTES: usize = 4000;

/// Where dpkg says what is installed.
pub(crate) const DPKG: &str = "/var/lib/dpkg";

/// What became of one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Its name, with the architecture if there are several.
    pub name: String,
    /// The version before.
    pub old: Option<String>,
    /// The version now.
    pub new: Option<String>,
    /// How far dpkg is with it: `installed`, `unpacked`, `half-configured` and others.
    pub state: String,
    /// The files that it had or has.
    pub files: BTreeSet<PathBuf>,
}

impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = &self.name;
        match (&self.old, &self.new) {
            (_, None) => return write!(f, "-{name}"),
            (None, Some(new)) => write!(f, "+{name} {new}")?,
            (Some(old), Some(new)) if old == new => write!(f, "{name} {new}")?,
            (Some(old), Some(new)) => write!(f, "{name} {old} -> {new}")?,
        }
        // Without this, a package that is only half there would look like the others.
        if self.state != "installed" || self.old == self.new {
            write!(f, " ({})", self.state)?;
        }
        Ok(())
    }
}

/// Name and architecture, with the version and the state.
pub(crate) type Installed = BTreeMap<(String, String), (String, String)>;

pub(crate) fn installed(dir: &Path) -> Result<Installed, String> {
    let path = dir.join("status");
    let text = match std::fs::read(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let text = String::from_utf8_lossy(&text);
    let mut all = BTreeMap::new();
    for block in text.split("\n\n") {
        let field = |key: &str| {
            let mut lines = block.lines();
            let value = lines.find_map(|line| line.strip_prefix(key)?.strip_prefix(": "));
            value.unwrap_or("").to_string()
        };
        let status = field("Status");
        let state = status.rsplit(' ').next().unwrap_or("");
        let state = match state {
            "" | "not-installed" | "config-files" => continue,
            // It works, and only waits for others.
            "triggers-pending" | "triggers-awaited" => "installed",
            state => state,
        };
        let key = (field("Package"), field("Architecture"));
        all.insert(key, (field("Version"), state.to_string()));
    }
    Ok(all)
}

/// `/bin`, `/lib` and `/sbin` are links into `/usr`, and dpkg may know a file by either name.
fn merged(path: &str) -> PathBuf {
    let linked = ["/bin/", "/sbin/", "/lib/", "/lib64/"];
    if linked.iter().any(|dir| path.starts_with(dir)) {
        PathBuf::from(format!("/usr{path}"))
    } else {
        PathBuf::from(path)
    }
}

fn files_of(dir: &Path, name: &str, arch: &str) -> BTreeSet<PathBuf> {
    let names = [format!("{name}.list"), format!("{name}:{arch}.list")];
    let lists = names.map(|name| std::fs::read(dir.join("info").join(name)).unwrap_or_default());
    let lists = lists.map(|list| String::from_utf8_lossy(&list).into_owned());
    lists
        .iter()
        .flat_map(|list| list.lines())
        .map(merged)
        .collect()
}

/// Compare the packages of two `/var/lib/dpkg`.
///
/// # Errors
///
/// Fails when the list of dpkg cannot be read.
pub fn packages(old_dir: &Path, new_dir: &Path) -> Result<Vec<Package>, String> {
    let (old, new) = (installed(old_dir)?, installed(new_dir)?);
    let keys: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    let mut found = Vec::new();
    for key in &keys {
        let (was, is) = (old.get(key), new.get(key));
        if was == is {
            continue;
        }
        let (name, arch) = key;
        let several = keys.iter().filter(|other| other.0 == *name).count() > 1;
        let mut files = files_of(old_dir, name, arch);
        files.extend(files_of(new_dir, name, arch));
        found.push(Package {
            name: if several {
                format!("{name}:{arch}")
            } else {
                name.clone()
            },
            old: was.map(|(version, _)| version.clone()),
            new: is.map(|(version, _)| version.clone()),
            state: is.map(|(_, state)| state.clone()).unwrap_or_default(),
            files,
        });
    }
    Ok(found)
}

/// What is different between two states. It does not say who changed it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Every file, in the order of the names.
    pub files: Vec<Change>,
    /// Directories where only the time is different. They are in no answer.
    pub times: Vec<PathBuf>,
    /// The packages.
    pub packages: Vec<Package>,
    /// The units of systemd, from [`crate::facts::Facts::units_changed`].
    pub units: Vec<UnitChange>,
    /// Where somebody waits for connections, from [`crate::facts::Facts::ports_changed`].
    pub listening: Vec<String>,
    /// What is below the scopes and could not be compared.
    pub uncovered: Vec<PathBuf>,
}

/// The sign and the word for a change, and its file.
fn parts(change: &Change) -> (char, &'static str, &Path) {
    match change {
        Change::Added(path) => ('+', "added", path),
        Change::Modified(path) => ('~', "modified", path),
        Change::Deleted(path) => ('-', "deleted", path),
    }
}

/// A line for each file, and how many others are in it. A directory that came or went stands
/// for all that is in it.
fn fold<'a>(changes: impl IntoIterator<Item = &'a Change>) -> Vec<(String, u64)> {
    let mut lines: Vec<(String, u64)> = Vec::new();
    let mut last: BTreeMap<char, (&Path, usize)> = BTreeMap::new();
    for change in changes {
        let (sign, _, path) = parts(change);
        match last.get(&sign) {
            Some((dir, n)) if sign != '~' && path.starts_with(dir) => lines[*n].1 += 1,
            _ => {
                last.insert(sign, (path, lines.len()));
                lines.push((format!("{sign}{}", path.display()), 0));
            }
        }
    }
    lines
}

fn with_count(line: &str, inside: u64) -> String {
    match inside {
        0 => line.to_string(),
        inside => format!("{line} ({inside} inside)"),
    }
}

/// These changes as an answer names them.
pub(crate) fn lines(changes: &[Change]) -> Vec<String> {
    let lines = fold(changes).into_iter();
    lines
        .map(|(line, inside)| with_count(&line, inside))
        .collect()
}

/// The first of them, and how many are missing. Those go to `rest`.
fn some(key: &str, mut all: Vec<String>, max: usize, rest: &mut Vec<Json>) -> Json {
    if all.len() > max {
        let cut = all.split_off(max);
        all.push(format!("and {} more", cut.len()));
        rest.extend(
            cut.into_iter()
                .map(|text| json_object([(key, text.into())])),
        );
    }
    Json::Array(all.into_iter().map(Json::from).collect())
}

/// Gives a place for a long list. It gets the name of what is stored.
pub type Open<'a> = &'a dyn Fn(&str) -> Result<Box<dyn Spill>, String>;

/// Store everything.
pub(crate) fn store(files: &[Change], rest: Vec<Json>, open: Open<'_>) -> Result<Stored, String> {
    let mut spill = open("rollback.diff")?;
    for piece in files.chunks(1000) {
        let row = |change| {
            let (_, word, path) = parts(change);
            let path = path.to_string_lossy();
            json_object([("change", word.into()), ("path", path.as_ref().into())])
        };
        spill.add(piece.iter().map(row).collect())?;
    }
    if !rest.is_empty() {
        spill.add(rest)?;
    }
    spill.finish()
}

impl Diff {
    /// Compare the files and the packages of a snapshot with a later one, or with now. What
    /// runs is not in a snapshot, so the caller adds that.
    ///
    /// # Errors
    ///
    /// Fails when there is no such snapshot, or when something cannot be read.
    pub fn between(
        driver: &dyn StorageDriver,
        scopes: &Scopes,
        from: &str,
        to: Option<&str>,
    ) -> Result<Self, DriverError> {
        let later = |path: &Path| match to {
            Some(to) => driver.path_in(to, path),
            None => Ok(driver.live(path)),
        };
        let mut pairs = Vec::new();
        for scope in scopes.list() {
            pairs.push(Pair {
                scope: scope.clone(),
                old: driver.path_in(from, scope)?,
                new: later(scope)?,
            });
        }
        // Whatever the file system cannot say, a comparison of all files can.
        let said = driver.snapshot_diff(from, to).ok();
        let refined = said.map(|said| refine(&pairs, &said)).transpose();
        let found = match refined.map_err(DriverError::Failed)?.flatten() {
            Some(found) => found,
            None => compare(&pairs).map_err(DriverError::Failed)?,
        };
        let files = found.changes;
        let status = Path::new(DPKG).join("status");
        let packages = if files.iter().any(|change| parts(change).2 == status) {
            let dpkg = Path::new(DPKG);
            let found = packages(&driver.path_in(from, dpkg)?, &later(dpkg)?);
            found.map_err(DriverError::Failed)?
        } else {
            Vec::new()
        };
        Ok(Self {
            files,
            times: found.times,
            packages,
            uncovered: driver.uncovered(scopes.list())?,
            ..Self::default()
        })
    }

    /// The answer, as `rollback.diff.v1`. It has at most `max` entries of each kind. If it
    /// does not name every file, `open` is asked for a place for the whole list.
    pub fn answer(&self, from: &str, to: &str, max: usize, open: Open<'_>) -> Json {
        let mut owned = vec![0_u64; self.packages.len()];
        let mut package_data = 0_u64;
        let mut counts = [("added", 0_u64), ("modified", 0), ("deleted", 0)];
        let mut own = Vec::new();
        for change in &self.files {
            let (_, word, path) = parts(change);
            for count in counts.iter_mut().filter(|count| count.0 == word) {
                count.1 += 1;
            }
            let is_data = ["/var/lib/dpkg", "/var/lib/apt"]
                .iter()
                .any(|dir| path.starts_with(dir));
            if is_data && !self.packages.is_empty() {
                package_data += 1;
                continue;
            }
            let mut packages = self.packages.iter();
            if let Some(n) = packages.position(|package| package.files.contains(path)) {
                owned[n] += 1;
                continue;
            }
            own.push(change);
        }
        let lines = fold(own);

        let mut rest = Vec::new();
        let mut shown = Vec::new();
        let mut bytes = 0;
        let mut covered = 0;
        for (line, inside) in &lines {
            bytes += line.len();
            if shown.len() == max || bytes > MAX_BYTES {
                break;
            }
            covered += 1 + inside;
            shown.push(with_count(line, *inside).into());
        }
        let named = shown.len();
        let listed: u64 = lines.iter().map(|(_, inside)| 1 + inside).sum();
        let more = listed - covered;

        let package = |(package, files): (&Package, u64)| match files {
            0 => package.to_string(),
            1 => format!("{package}: 1 file"),
            files => format!("{package}: {files} files"),
        };
        let packages = self.packages.iter().zip(owned).map(package).collect();
        let units = self.units.iter().map(ToString::to_string).collect();
        let packages = some("package", packages, max, &mut rest);
        let units = some("unit", units, max, &mut rest);
        let listening = some("listening", self.listening.clone(), max, &mut rest);
        let uncovered = self.uncovered.iter().map(|path| path.display().to_string());
        let uncovered = some("uncovered", uncovered.collect(), max, &mut rest);

        let stored = if named < self.files.len() || !rest.is_empty() {
            Some(store(&self.files, rest, open))
        } else {
            None
        };
        let mut answer = vec![
            ("schema", "rollback.diff.v1".into()),
            ("from", from.into()),
            ("to", to.into()),
            (
                "files",
                json_object(counts.map(|(word, count)| (word, count.into()))),
            ),
        ];
        let mut say = |key, value: Json| match &value {
            Json::Array(all) if all.is_empty() => {}
            _ => answer.push((key, value)),
        };
        say("packages", packages);
        say("units", units);
        say("listening", listening);
        say("list", Json::Array(shown));
        if more > 0 {
            say("more", more.into());
        }
        if package_data > 0 {
            say("package_data", package_data.into());
        }
        say("uncovered", uncovered);
        match stored {
            Some(Ok(stored)) => say("handle", stored.handle.into()),
            Some(Err(why)) => {
                let note =
                    format!("Not every file is named here, and the list is not stored: {why}");
                say("note", note.into());
            }
            None => {}
        }
        let named = answer
            .into_iter()
            .map(|(key, value)| (key.to_string(), value));
        Json::Object(named.collect())
    }
}
