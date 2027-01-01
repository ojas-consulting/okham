//! A file system whose copies are made with `cp`, and clones in real namespaces.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

#[path = "../../../okham-planbus/tests/common/namespaces.rs"]
pub mod namespaces;

use namespaces::{Dir, Namespaces, Plain};
use okham_core::ids::{CloneId, SnapshotId, TaskId};
use okham_core::ipc::{parse_json, Json};
use okham_core::seams::{CloneBackend, CloneCommand, CloneRequest, Limits, NetMode, SeamError};
use okham_databus::wrap::{Spill, Stored};
use okham_planbus::plan::{Plan, Step};
use okham_rollback::clones::Clones;
use okham_rollback::driver::{Backend, Change, DriverError, Restored, StorageDriver, Usage};
use okham_rollback::scope::Scopes;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// `tree` is the only volume, and `tree/inner` is one inside it that no snapshot has.
pub struct Copies {
    pub top: PathBuf,
    /// How often somebody asked where a clone is. Its creation does, and each comparison.
    pub looked: AtomicUsize,
    /// `clone_create` makes a part and stops.
    pub broken: Mutex<bool>,
    /// What it says about changes, if it does.
    pub says: Mutex<Option<Vec<Change>>>,
    /// So many times something still uses a clone.
    pub busy: AtomicUsize,
    /// It does not say how much a clone had.
    pub hasty: Mutex<bool>,
    /// How many percent of the disk are free.
    pub free: AtomicUsize,
}

pub type Result<T> = std::result::Result<T, DriverError>;

pub fn sh(line: &str, dir: &Path) -> String {
    let output = Command::new("sh")
        .args(["-ec", line])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(output.status.success(), "{line}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

impl Copies {
    pub fn tree(&self) -> PathBuf {
        self.top.join("tree")
    }

    pub fn copy(&self, from: &Path, name: &str) -> Result<String> {
        let to = self.top.join("copies").join(name);
        let from = from.display();
        let to = to.display();
        let line = format!("mkdir -p copies; cp -a '{from}' '{to}'; rm -rf '{to}'/inner/*");
        sh(&line, &self.top);
        Ok(name.to_string())
    }

    pub fn place(&self, reference: &str) -> Result<PathBuf> {
        let place = self.top.join("copies").join(reference);
        match place.exists() {
            true => Ok(place),
            false => Err(DriverError::NotFound(reference.to_string())),
        }
    }

    pub fn remove(&self, reference: &str) -> Result<()> {
        fs::remove_dir_all(self.place(reference)?).unwrap();
        Ok(())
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
        self.copy(&self.tree(), id.as_str())
    }
    fn path_in(&self, reference: &str, path: &Path) -> Result<PathBuf> {
        let below = path.strip_prefix(self.tree());
        let below = below.map_err(|_| DriverError::NotFound(path.display().to_string()))?;
        Ok(self.place(reference)?.join(below))
    }
    fn uncovered(&self, scopes: &[PathBuf]) -> Result<Vec<PathBuf>> {
        assert_eq!(scopes, [self.tree()]);
        Ok(vec![self.tree().join("inner")])
    }
    fn snapshot_delete(&self, reference: &str) -> Result<()> {
        self.remove(reference)
    }
    fn snapshot_diff(&self, _: &str, _: Option<&str>) -> Result<Vec<Change>> {
        let says = self.says.lock().unwrap().clone();
        says.ok_or_else(|| DriverError::Unsupported("copies".to_string()))
    }
    fn clone_create(&self, id: &CloneId, base: Option<&str>) -> Result<String> {
        let from = base.map_or(Ok(self.tree()), |base| self.place(base))?;
        self.copy(&from, id.as_str())?;
        match *self.broken.lock().unwrap() {
            true => Err(DriverError::Full("the pool".to_string())),
            false => Ok(id.to_string()),
        }
    }
    fn clone_volumes(&self, reference: &str) -> Result<Vec<(PathBuf, PathBuf)>> {
        self.looked.fetch_add(1, Ordering::Relaxed);
        Ok(vec![(self.tree(), self.place(reference)?)])
    }
    fn clone_promote(&self, _: &str, _: &[PathBuf]) -> Result<Restored> {
        unimplemented!()
    }
    fn clone_destroy(&self, reference: &str) -> Result<u64> {
        self.remove(reference)?;
        Ok(1_000_000)
    }
    fn clone_remove(&self, reference: &str) -> Result<Option<u64>> {
        let less = |busy: usize| busy.checked_sub(1);
        let busy = self
            .busy
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, less);
        if busy.is_ok() {
            return Err(DriverError::Busy(reference.to_string()));
        }
        let freed = self.clone_destroy(reference)?;
        Ok((!*self.hasty.lock().unwrap()).then_some(freed))
    }
    fn usage(&self) -> Result<Usage> {
        let free = self.free.load(Ordering::Relaxed) as u64;
        Ok(Usage { total: 100, free })
    }
}

/// A step as an agent writes it, in the directory of the test.
pub fn step(place: &Place, cmd: &str, more: &str) -> Step {
    let cwd = place.top().display().to_string();
    let step = Json::Object(vec![
        ("cmd".to_string(), cmd.into()),
        ("cwd".to_string(), cwd.into()),
        ("checks".to_string(), parse_json(more).unwrap()),
        (
            "budget".to_string(),
            parse_json(r#"{"time_s": 5}"#).unwrap(),
        ),
    ]);
    let plan = Json::Object(vec![("steps".to_string(), Json::Array(vec![step]))]);
    Plan::read(&plan).expect("a plan").steps.remove(0)
}

pub type Rows = Arc<Mutex<Vec<Json>>>;

pub struct Kept(Rows);

impl Spill for Kept {
    fn add(&mut self, rows: Vec<Json>) -> std::result::Result<(), String> {
        self.0.lock().unwrap().extend(rows);
        Ok(())
    }
    fn finish(self: Box<Self>) -> std::result::Result<Stored, String> {
        let rows = self.0.lock().unwrap().len() as u64;
        let handle = format!("objstore://q/{rows:012x}");
        Ok(Stored { handle, rows })
    }
}

pub struct Place {
    pub dir: Dir,
    pub driver: Arc<Copies>,
    pub clones: Clones,
    pub runner: Plain,
    pub rows: Rows,
}

/// The program that is in the units. It is the one of `planbusd` until there is a `rollbackd`.
pub fn program() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    let build = || {
        let words = ["build", "-q", "-p", "okham-planbus", "--bin", "planbusd"];
        let status = Command::new(env!("CARGO")).args(words).status().unwrap();
        assert!(status.success());
        // .../debug/deps/st_rlb_10-…
        let own = std::env::current_exe().unwrap();
        own.parent().unwrap().parent().unwrap().join("planbusd")
    };
    BUILT.get_or_init(build).clone()
}

impl Place {
    pub fn new(name: &str) -> Self {
        Self::with(name, true)
    }

    pub fn with(name: &str, copies: bool) -> Self {
        Self::make(Dir::new(name), copies)
    }

    /// In another directory than `/tmp`.
    pub fn below(top: &Path, name: &str) -> Self {
        let dir = top.join(format!("{name}-{}", SnapshotId::generate()));
        fs::create_dir_all(&dir).unwrap();
        Self::make(Dir(dir), true)
    }

    fn make(dir: Dir, copies: bool) -> Self {
        let line = "mkdir -p tree/sub tree/inner other; echo orig >tree/keep; echo x >tree/gone; \
                    echo a >tree/sub/a; echo in >tree/inner/file; echo other >other/file";
        sh(line, &dir.0);
        let top = dir.0.canonicalize().unwrap();
        let driver = Arc::new(Copies {
            top,
            looked: AtomicUsize::new(0),
            broken: Mutex::new(false),
            hasty: Mutex::new(false),
            free: AtomicUsize::new(50),
            says: Mutex::new(None),
            busy: AtomicUsize::new(0),
        });
        let (runner, rows) = (Plain::new(&dir.0), Rows::default());
        let clones = open(&dir, &runner, copies.then_some(&driver), &rows).unwrap();
        Self {
            dir,
            driver,
            clones,
            runner,
            rows,
        }
    }

    pub fn top(&self) -> PathBuf {
        self.driver.top.clone()
    }

    /// Another daemon after this one.
    pub fn again(&self) -> std::result::Result<Clones, SeamError> {
        open(&self.dir, &self.runner, Some(&self.driver), &self.rows)
    }

    pub fn clone(&self) -> CloneId {
        let made = self.clones.create(&request(None)).expect("a clone");
        assert!(!made[0].degraded);
        made[0].clone_id.clone()
    }

    pub fn sh(&self, clone: &CloneId, line: &str) -> (i32, String) {
        let done = self.clones.exec(clone, &self.command(line)).unwrap();
        (done.exit_code, done.output)
    }

    pub fn command(&self, line: &str) -> CloneCommand {
        CloneCommand {
            argv: ["sh", "-c", line].map(str::to_string).to_vec(),
            cwd: Some(self.driver.top.clone()),
            limits: Limits {
                time_s: Some(20),
                ..Limits::default()
            },
            ..CloneCommand::default()
        }
    }

    /// Everything about the files on the host.
    pub fn state(&self) -> String {
        let find = "find tree other -printf '%p %y %m %s %T@ %l\\n' | sort; \
                    find tree other -type f | sort | xargs sha256sum";
        sh(find, &self.dir.0)
    }

    /// What there is of clones and snapshots.
    pub fn left(&self) -> usize {
        let count = |dir| fs::read_dir(self.dir.0.join(dir)).map_or(0, Iterator::count);
        count("clones") + count("copies")
    }

    /// Added, modified and removed.
    pub fn diff(&self, clone: &CloneId) -> [Vec<String>; 3] {
        let diff = self.clones.diff(clone).unwrap();
        let name = |path: &PathBuf| {
            let path = path.strip_prefix(&self.driver.top).unwrap();
            path.display().to_string()
        };
        [diff.added, diff.modified, diff.removed].map(|paths| paths.iter().map(name).collect())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // Only root in a namespace can remove what overlayfs has made.
        let _ = self.again();
    }
}

pub fn open(
    dir: &Dir,
    runner: &Plain,
    driver: Option<&Arc<Copies>>,
    rows: &Rows,
) -> std::result::Result<Clones, SeamError> {
    let runner = Namespaces(runner.clone(), dir.0.canonicalize().unwrap());
    let driver = driver.map(|driver| {
        // The real scopes cannot be copied here, and the driver does not look at them.
        let driver = Arc::clone(driver) as Arc<dyn StorageDriver>;
        (driver, Scopes::default())
    });
    let rows = Arc::clone(rows);
    let shelf = move |_: &str| Ok(Box::new(Kept(Arc::clone(&rows))) as Box<dyn Spill>);
    let home = dir.0.join("clones");
    Clones::open(&home, Arc::new(runner), &program(), driver, Arc::new(shelf))
}

pub fn request(base: Option<SnapshotId>) -> CloneRequest {
    CloneRequest {
        base,
        count: 1,
        net: NetMode::None,
        ttl: Duration::from_secs(600),
        task_id: TaskId::generate(),
    }
}
