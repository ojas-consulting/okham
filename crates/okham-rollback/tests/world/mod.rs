//! A machine in a directory (ST-RLB.8). Its snapshots are copies, and its services are only
//! written down. It can crash at every rename.

#![allow(dead_code)] // no test needs all of it

use okham_core::ids::{CloneId, SnapshotId};
use okham_rollback::driver::{Backend, Change, DriverError, Restored, StorageDriver, Usage};
use okham_rollback::runner::{Name, Output, Runner};
use okham_rollback::scope::Scopes;
use okham_rollback::snapshot::Kind;
use okham_rollback::store::Store;
use okham_rollback::undo::{Keeper, Wanted};
use rustix::fs::RenameFlags;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

pub struct World(pub PathBuf, Arc<Mutex<State>>);

#[derive(Clone, Copy, PartialEq)]
pub enum Trouble {
    /// The rename says EBUSY.
    Busy,
    /// Nothing happens after this any more.
    Crash,
    /// Somebody writes to this file just before.
    Changed(&'static str),
}

#[derive(Default)]
struct State {
    boot: u32,
    clock: u64,
    /// Its state, its invocation, and when it changed.
    units: BTreeMap<String, (String, u64, u64)>,
    stuck: BTreeSet<String>,
    settings: BTreeMap<String, String>,
    log: Vec<String>,
    renames: usize,
    /// How many renames there had been when everything was written to the disk.
    synced: usize,
    /// The next time that everything is written fails.
    full: bool,
    /// How many bytes the disk has. Without that it is endless.
    size: Option<u64>,
    /// What is set aside for an undo.
    reserve: u64,
    /// Snapshots that are in use.
    held: BTreeSet<String>,
    /// The time of this file did not get to the disk, so a snapshot has an older one.
    unwritten: Option<&'static str>,
    /// Somebody writes to this file right after the next snapshot.
    after_snapshot: Option<&'static str>,
    /// Removed snapshots whose room is not free yet.
    unsettled: u64,
    /// For how many snapshots somebody asked what removing them would free.
    asked: Vec<usize>,
    /// Happens while that is found out.
    meanwhile: Option<Box<dyn FnOnce() + Send>>,
    trouble: Option<(usize, Trouble)>,
}

impl State {
    fn systemctl(&mut self, word: &str, unit: &str) {
        self.clock += 1_000_000_000;
        let (clock, stuck) = (self.clock, self.stuck.contains(unit));
        let Some(unit) = self.units.get_mut(unit) else {
            return;
        };
        match word {
            "start" | "restart" if stuck => *unit = ("failed".into(), clock, clock),
            "start" if unit.0 == "active" => {}
            "start" | "restart" => *unit = ("active".into(), clock, clock),
            "stop" => *unit = ("inactive".into(), unit.1, clock),
            "fail" => *unit = ("failed".into(), unit.1, clock),
            "reload" => unit.2 = clock,
            _ => {}
        }
    }
}

struct Machine {
    root: PathBuf,
    state: Arc<Mutex<State>>,
}

impl Runner for Machine {
    fn run(&self, program: &str, args: &[OsString]) -> io::Result<Output> {
        let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap()).collect();
        let mut state = self.state.lock().unwrap();
        let mut out = String::new();
        match (program, args[0]) {
            ("systemctl", "list-units") => {
                for (name, (active, ..)) in &state.units {
                    let sub = if active == "active" {
                        "running"
                    } else {
                        "dead"
                    };
                    out += &format!("{name} loaded {active} {sub} Its text\n");
                }
            }
            ("systemctl", "show") => {
                for name in args.iter().filter(|arg| state.units.contains_key(**arg)) {
                    let time = state.units[*name].2;
                    out += &format!("Id={name}\nStateChangeTimestampMonotonic={time}\n\n");
                }
            }
            ("systemctl", word) => {
                let units: Vec<_> = args[1..]
                    .iter()
                    .filter(|arg| !arg.starts_with('-'))
                    .collect();
                let conf = fs::read_to_string(self.root.join("etc/reloaded.conf"));
                let conf = conf.unwrap_or_else(|_| "gone".to_string());
                let units = units
                    .iter()
                    .fold(String::new(), |all, unit| all + " " + unit);
                let line = format!("{word}{units} (/etc/reloaded.conf is {conf})");
                state.log.push(line);
                for unit in &args[1..] {
                    state.systemctl(word, unit);
                }
            }
            // `port tcp 0.0.0.0:80` is a setting, too.
            ("ss", _) => {
                let ports = state.settings.keys();
                for port in ports.filter_map(|key| key.strip_prefix("port ")) {
                    let (kind, at) = port.split_once(' ').unwrap();
                    out += &format!("{kind} LISTEN 0 511 {at} 0.0.0.0:*\n");
                }
            }
            _ => return Err(io::ErrorKind::NotFound.into()),
        }
        Ok(Output {
            ok: true,
            out: out.into_bytes(),
            err: String::new(),
        })
    }

    fn boot(&self) -> io::Result<String> {
        Ok(self.state.lock().unwrap().boot.to_string())
    }

    fn uptime_us(&self) -> u64 {
        self.state.lock().unwrap().clock
    }

    fn invocation(&self, unit: &str) -> Option<String> {
        Some(self.state.lock().unwrap().units.get(unit)?.1.to_string())
    }

    fn settings(&self) -> BTreeMap<String, String> {
        let mut settings = self.state.lock().unwrap().settings.clone();
        settings.retain(|key, _| !key.starts_with("port "));
        settings
    }

    fn sync(&self, _: BorrowedFd<'_>) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if std::mem::take(&mut state.full) {
            return Err(io::Error::from_raw_os_error(28));
        }
        state.synced = state.renames;
        Ok(())
    }

    fn rename(&self, from: Name<'_>, to: Name<'_>, how: RenameFlags) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        state.renames += 1;
        match state.trouble {
            Some((n, trouble)) if n == state.renames => match trouble {
                Trouble::Busy => {
                    state.trouble = None;
                    return Err(io::Error::from_raw_os_error(16));
                }
                Trouble::Crash => {
                    drop(state);
                    std::panic::panic_any("the machine stopped");
                }
                Trouble::Changed(path) => {
                    fs::write(self.root.join(path), "in the last moment").unwrap();
                }
            },
            _ => {}
        }
        okham_rollback::runner::System.rename(from, to, how)
    }
}

/// Snapshots are copies.
pub struct Copies(PathBuf, Arc<Mutex<State>>);

type Result<T> = std::result::Result<T, DriverError>;

fn copy(from: &Path, to: &Path) {
    let status = Command::new("cp").arg("-a").arg(from).arg(to).status();
    assert!(status.unwrap().success());
}

impl Copies {
    /// Every content that is somewhere, but once. That is what copy-on-write does.
    fn contents(&self, without: &[String]) -> u64 {
        fn walk(root: &Path, dir: &Path, all: &mut BTreeMap<(PathBuf, Vec<u8>), u64>) {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                let file = fs::symlink_metadata(&path).unwrap();
                if file.is_dir() {
                    walk(root, &path, all);
                } else if file.is_file() {
                    let name = path.strip_prefix(root).unwrap().to_path_buf();
                    all.insert((name, fs::read(&path).unwrap()), file.len());
                }
            }
        }
        let mut all = BTreeMap::new();
        walk(&self.0.join("live"), &self.0.join("live"), &mut all);
        for entry in fs::read_dir(self.0.join("snaps"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if !without.iter().any(|gone| *entry.file_name() == **gone) {
                walk(&entry.path(), &entry.path(), &mut all);
            }
        }
        all.values().sum()
    }
}

impl StorageDriver for Copies {
    fn backend(&self) -> Backend {
        Backend::Btrfs
    }
    fn reference(&self, id: &SnapshotId) -> String {
        id.to_string()
    }
    fn snapshot_create(&self, id: &SnapshotId, _: &[PathBuf]) -> Result<String> {
        if self.usage()?.free == 0 {
            return Err(DriverError::Full(id.to_string()));
        }
        fs::create_dir_all(self.0.join("snaps")).unwrap();
        copy(
            &self.0.join("live"),
            &self.0.join("snaps").join(id.as_str()),
        );
        let mut state = self.1.lock().unwrap();
        if let Some(path) = state.unwritten {
            let file = self.0.join("snaps").join(id.as_str()).join(path);
            let old = "touch -d 2001-01-01 \"$0\"";
            let status = Command::new("sh").args(["-c", old]).arg(file).status();
            assert!(status.unwrap().success());
        }
        if let Some(path) = state.after_snapshot.take() {
            let file = self.0.join("live").join(path);
            let length = fs::read(&file).unwrap().len();
            std::thread::sleep(std::time::Duration::from_millis(50));
            fs::write(file, "!".repeat(length)).unwrap();
        }
        Ok(id.to_string())
    }
    fn path_in(&self, reference: &str, path: &Path) -> Result<PathBuf> {
        let dir = self.0.join("snaps").join(reference);
        if !dir.exists() {
            return Err(DriverError::NotFound(reference.to_string()));
        }
        Ok(dir.join(path.strip_prefix("/").unwrap()))
    }
    fn live(&self, path: &Path) -> PathBuf {
        self.0.join("live").join(path.strip_prefix("/").unwrap())
    }
    fn uncovered(&self, _: &[PathBuf]) -> Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }
    fn snapshot_delete(&self, reference: &str) -> Result<()> {
        let dir = self.path_in(reference, Path::new("/"))?;
        if self.1.lock().unwrap().held.contains(reference) {
            return Err(DriverError::Busy(reference.to_string()));
        }
        // Their room counts as free later.
        let before = self.contents(&[]);
        let after = self.contents(&[reference.to_string()]);
        self.1.lock().unwrap().unsettled += before - after;
        fs::remove_dir_all(dir).map_err(|error| DriverError::Failed(error.to_string()))
    }
    fn snapshot_diff(&self, _: &str, _: Option<&str>) -> Result<Vec<Change>> {
        Err(DriverError::Unsupported("copies".to_string()))
    }
    fn clone_create(&self, id: &CloneId, base: Option<&str>) -> Result<String> {
        let base = self.path_in(base.unwrap(), Path::new("/"))?;
        copy(&base, &self.0.join("snaps").join(id.as_str()));
        Ok(id.to_string())
    }
    fn clone_volumes(&self, reference: &str) -> Result<Vec<(PathBuf, PathBuf)>> {
        let top = PathBuf::from("/");
        Ok(vec![(top.clone(), self.path_in(reference, &top)?)])
    }
    fn clone_promote(&self, _: &str, _: &[PathBuf]) -> Result<Restored> {
        unimplemented!()
    }
    fn clone_destroy(&self, _: &str) -> Result<u64> {
        unimplemented!()
    }
    fn usage(&self) -> Result<Usage> {
        let (size, reserve) = {
            let state = self.1.lock().unwrap();
            (state.size, state.reserve + state.unsettled)
        };
        let Some(total) = size else {
            let endless = 1 << 50;
            return Ok(Usage {
                total: endless,
                free: endless,
            });
        };
        let free = total.saturating_sub(self.contents(&[]) + reserve);
        Ok(Usage { total, free })
    }
    fn would_free(&self, references: &[String]) -> Result<Vec<u64>> {
        self.1.lock().unwrap().asked.push(references.len());
        let meanwhile = self.1.lock().unwrap().meanwhile.take();
        if let Some(meanwhile) = meanwhile {
            meanwhile();
        }
        let all = self.contents(&[]);
        let left = (1..=references.len()).map(|n| self.contents(&references[..n]));
        Ok(left.map(|left| all - left).collect())
    }
    fn settle(&self) -> Result<()> {
        self.1.lock().unwrap().unsettled = 0;
        Ok(())
    }
    fn reserve(&self, bytes: u64) -> Result<()> {
        let free = self.usage()?.free;
        let mut state = self.1.lock().unwrap();
        if bytes > free + state.reserve {
            return Err(DriverError::Full("the reserve".to_string()));
        }
        state.reserve = bytes;
        Ok(())
    }
}

impl World {
    pub fn new(name: &str) -> Self {
        // Many of them can be there at once.
        let id = SnapshotId::generate();
        let dir = std::env::temp_dir().join(format!("rlb8-{name}-{id}"));
        let world = Self(dir, Arc::default());
        for (path, text) in [
            ("etc/hosts", "one"),
            ("etc/secret", "one"),
            ("etc/app/old.conf", "one"),
            ("etc/linked/a", "one"),
            ("root/other/a", "of somebody"),
            ("srv/site", "one"),
            ("srv/data/a/b", "one"),
            ("usr/bin/tool", "one"),
            ("root/.profile", "one"),
            ("var/log/okham/audit/seg.0", "one"),
            ("var/lib/okham/state", "one"),
            ("var/cache/x", "one"),
        ] {
            world.write(path, text);
        }
        fs::hard_link(world.at("usr/bin/tool"), world.at("usr/bin/tool2")).unwrap();
        std::os::unix::fs::symlink("hosts", world.at("etc/app/link")).unwrap();
        world.mode("etc/secret", 0o600);
        // Everything is old, so that a new time can be seen.
        let touch = "find \"$0\" -depth -exec touch -h -d 2001-01-01T01:01:01.123456789Z {} +";
        let status = Command::new("sh")
            .arg("-c")
            .arg(touch)
            .arg(world.0.join("live"))
            .status();
        assert!(status.unwrap().success());
        world.1.lock().unwrap().clock = 1_000;
        world
    }

    pub fn at(&self, path: &str) -> PathBuf {
        self.0.join("live").join(path)
    }

    pub fn write(&self, path: &str, text: &str) {
        fs::create_dir_all(self.at(path).parent().unwrap()).unwrap();
        fs::write(self.at(path), text).unwrap();
    }

    pub fn read(&self, path: &str) -> String {
        fs::read_to_string(self.at(path)).unwrap()
    }

    pub fn remove(&self, path: &str) {
        fs::remove_file(self.at(path)).unwrap();
    }

    pub fn mode(&self, path: &str, mode: u32) {
        fs::set_permissions(self.at(path), fs::Permissions::from_mode(mode)).unwrap();
    }

    pub fn driver(&self) -> Copies {
        Copies(self.0.clone(), Arc::clone(&self.1))
    }

    /// From now on the disk has only this many bytes.
    pub fn disk(&self, size: u64) {
        self.1.lock().unwrap().size = Some(size);
    }

    /// What is set aside for an undo.
    pub fn reserve(&self) -> u64 {
        self.1.lock().unwrap().reserve
    }

    /// The time of this file does not get to the disk, as on a full btrfs.
    pub fn unwritten(&self, path: &'static str) {
        self.1.lock().unwrap().unwritten = Some(path);
    }

    /// Somebody writes to this file right after the next snapshot.
    pub fn after_snapshot(&self, path: &'static str) {
        self.1.lock().unwrap().after_snapshot = Some(path);
    }

    /// Somebody uses a snapshot, or nobody any more.
    pub fn hold(&self, id: &SnapshotId, held: bool) {
        let all = &mut self.1.lock().unwrap().held;
        match held {
            true => all.insert(id.to_string()),
            false => all.remove(id.as_str()),
        };
    }

    /// For how many snapshots somebody asked what removing them would free, each time.
    pub fn asked(&self) -> Vec<usize> {
        std::mem::take(&mut self.1.lock().unwrap().asked)
    }

    /// Happens the next time that somebody asks that.
    pub fn meanwhile(&self, what: impl FnOnce() + Send + 'static) {
        self.1.lock().unwrap().meanwhile = Some(Box::new(what));
    }

    /// Whether a power loss could take a rename back now.
    pub fn at_risk(&self) -> bool {
        let state = self.1.lock().unwrap();
        state.synced < state.renames
    }

    /// The next time that everything is written to the disk fails.
    pub fn cannot_write(&self) {
        self.1.lock().unwrap().full = true;
    }

    /// The snapshots and clones that are there.
    pub fn copies(&self) -> usize {
        fs::read_dir(self.0.join("snaps")).map_or(0, Iterator::count)
    }

    /// Everything that a file in a scope has.
    pub fn listing(&self) -> Vec<String> {
        fn walk(root: &Path, dir: &Path, all: &mut Vec<String>) {
            let mut entries: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                let name = Path::new("/").join(path.strip_prefix(root).unwrap());
                let file = fs::symlink_metadata(&path).unwrap();
                let content = if file.is_symlink() {
                    fs::read_link(&path).unwrap().display().to_string()
                } else if file.is_file() {
                    fs::read_to_string(&path).unwrap()
                } else {
                    String::new()
                };
                if Scopes::default().covers(&name) {
                    let (mode, time) = (file.mode(), (file.mtime(), file.mtime_nsec()));
                    all.push(format!("{} {mode:o} {time:?} {content}", name.display()));
                }
                if file.is_dir() {
                    walk(root, &path, all);
                }
            }
        }
        let mut all = Vec::new();
        walk(&self.0.join("live"), &self.0.join("live"), &mut all);
        all
    }

    pub fn keeper(&self) -> Keeper {
        let machine = Machine {
            root: self.0.join("live"),
            state: Arc::clone(&self.1),
        };
        let store = Store::open(&self.0.join("meta.db")).unwrap();
        let driver = Arc::new(self.driver());
        Keeper::new(driver, Arc::new(machine), Scopes::default(), store)
    }

    pub fn snapshot(&self, keeper: &mut Keeper) -> SnapshotId {
        let wanted = Wanted {
            kind: Kind::PreStep,
            task_id: None,
            plan_id: None,
            step_id: None,
        };
        keeper.snapshot("uid:1000", wanted).unwrap().snapshot_id
    }

    /// Something happens at the rename with this number from now on.
    pub fn trouble(&self, n: usize, trouble: Trouble) {
        let mut state = self.1.lock().unwrap();
        state.trouble = Some((state.renames + n, trouble));
    }

    pub fn reboot(&self) {
        let mut state = self.1.lock().unwrap();
        state.boot += 1;
        state.trouble = None;
    }

    pub fn unit(&self, name: &str, active: &str) {
        let unit = (active.to_string(), 1, 1);
        self.1.lock().unwrap().units.insert(name.to_string(), unit);
    }

    pub fn systemctl(&self, word: &str, unit: &str) {
        self.1.lock().unwrap().systemctl(word, unit);
    }

    pub fn stuck(&self, unit: &str) {
        self.1.lock().unwrap().stuck.insert(unit.to_string());
    }

    pub fn setting(&self, key: &str, value: Option<&str>) {
        let settings = &mut self.1.lock().unwrap().settings;
        match value {
            Some(value) => settings.insert(key.to_string(), value.to_string()),
            None => settings.remove(key),
        };
    }

    /// What systemd was told, once.
    pub fn log(&self) -> Vec<String> {
        std::mem::take(&mut self.1.lock().unwrap().log)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
