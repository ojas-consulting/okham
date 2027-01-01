//! Disposable copies of the running system, made with overlayfs (ST-PLN.5).
//!
//! On the disk a clone is a directory with what is different in it. It has no mount: every
//! command in a clone runs in a systemd unit of its own, and the first thing in that unit
//! ([`enter`]) mounts the clone where only the unit can see it. When the unit ends, also
//! because it was killed, the kernel takes the mounts away. So none can be left behind.
//!
//! `planbusd` has no capabilities and cannot mount or read what a clone contains. All of
//! that happens in such units, in [`enter`], [`compare`] and [`remove`].
//!
//! With [`Volumes`] a clone has real copies of the volumes of the system in place of layers
//! above them (ST-RLB.10). `okham-rollback` makes those with btrfs and ZFS.
//!
//! What a clone does not isolate: without copies it reads the live files, so what changes on the host
//! while a clone exists can be seen in it. And it takes space on the disk of the host.

mod apply;
mod inside;

pub use apply::{examine, has_to_be_told, promote};
pub use inside::{compare, enter, remove, FAILED};

use crate::runner::{slice, End, Job, Outcome, Runner, User};
use okham_core::ids::{CloneId, SnapshotId, Ulid};
use okham_core::seams::{
    CloneBackend, CloneCommand, CloneDiff, CloneInfo, CloneRequest, ExecOutcome, Limits, NetMode,
    SeamError,
};
use okham_core::taint::TaintLevel;
use okham_databus::error::End as CommandEnd;
use okham_databus::record::Summary;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// The arguments with which `planbusd` does something in the unit of a clone.
pub const ENTER: &str = "--clone-enter";
/// See [`ENTER`].
pub const COMPARE: &str = "--clone-compare";
/// See [`ENTER`].
pub const REMOVE: &str = "--clone-remove";

/// See [`ENTER`].
pub const PROMOTE: &str = "--clone-promote";
/// See [`ENTER`].
pub const EXAMINE: &str = "--clone-examine";

/// In the directory of a clone with copies: only its layers become real.
const LAYERS: &str = "layers-only";
/// How long a clone that became real is known after a restart.
const AFTER_RESTART: Duration = Duration::from_secs(600);
/// Clones that can exist at a time.
const MOST: usize = 16;
/// For what this module does itself in a clone.
const PATIENCE_S: u64 = 120;
/// For a command without a limit.
const LONGEST_S: u64 = 3600;
/// Bytes of the output of a command that are kept.
const KEEP: usize = 64 * 1024;

/// What the unit of a command in a clone cannot reach. [`enter`] does the rest.
///
/// There are no Unix sockets, because one that lies in a directory of the host leads to a
/// daemon of the host.
const ALONE: &[&str] = &[
    // The first one, see `exec`.
    "PrivateNetwork=yes",
    "PrivateMounts=yes",
    "PrivateIPC=yes",
    "PrivatePIDs=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictNamespaces=yes",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK",
    "SystemCallArchitectures=native",
    "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register @clock @module @raw-io \
     @reboot @swap",
    "SystemCallErrorNumber=EPERM",
    "KeyringMode=private",
    // The first process in there would not notice another signal.
    "KillSignal=SIGKILL",
];
/// For what this module does itself.
const QUIET: &[&str] = &["PrivateMounts=yes", "PrivateNetwork=yes"];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A part of the system in a clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// Which directory of the system it is.
    pub at: PathBuf,
    /// Where its copy is. Without one the clone has a layer above the directory of the system.
    pub copy: Option<PathBuf>,
}

/// Copies volumes for clones. `dir` is the directory of the clone, for notes about it.
pub trait Volumes: Send + Sync {
    /// Copy the system as it is, or as it was in `base`.
    ///
    /// # Errors
    ///
    /// May leave something behind. [`Volumes::remove`] is called then.
    fn make(
        &self,
        dir: &Path,
        clone: &CloneId,
        base: Option<&SnapshotId>,
    ) -> Result<Vec<Volume>, SeamError>;

    /// What is different in the copies.
    ///
    /// # Errors
    ///
    /// Fails when a file cannot be read.
    fn diff(&self, dir: &Path, clone: &CloneId) -> Result<CloneDiff, SeamError>;

    /// Remove what [`Volumes::make`] made, also if that was not all or nothing. Gives back how
    /// many bytes that freed.
    ///
    /// # Errors
    ///
    /// Something is still there.
    fn remove(&self, dir: &Path, clone: &CloneId) -> Result<u64, SeamError>;
}

/// How far a clone is on its way into the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Real {
    /// Nothing of it is there.
    No,
    /// Some of it may be there. The clone is needed to finish that.
    Partly,
    /// All of it is there.
    Yes,
}

/// Write down in the directory of a clone how far it is. Whoever makes clones after a crash
/// keeps those that are not [`Real::No`].
///
/// # Errors
///
/// Fails when that is not on the disk.
pub fn note(dir: &Path, real: Real) -> io::Result<()> {
    let applying = dir.join(apply::APPLYING);
    match real {
        Real::No => match fs::remove_file(&applying) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            removed => removed?,
        },
        Real::Partly => fs::write(&applying, "")?,
        Real::Yes => match fs::rename(&applying, dir.join(apply::APPLIED)) {
            // It was noted before.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            renamed => renamed?,
        },
    }
    fs::File::open(dir)?.sync_all()
}

/// One clone.
struct Copy {
    dir: PathBuf,
    /// Names its units.
    run: Ulid,
    until: Instant,
    /// How many units it had.
    units: Mutex<usize>,
    /// The unit that runs now.
    running: Mutex<Option<String>>,
    /// Held while something runs in it. Set once it is destroyed.
    gone: Mutex<bool>,
}

/// Makes clones below one directory.
pub struct OverlayClones {
    home: PathBuf,
    runner: Arc<dyn Runner>,
    /// `planbusd` itself.
    program: PathBuf,
    all: Mutex<HashMap<CloneId, Arc<Copy>>>,
    /// What changes here does not make a clone out of date.
    ignored: Vec<PathBuf>,
    volumes: Option<Arc<dyn Volumes>>,
}

impl std::fmt::Debug for OverlayClones {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlayClones")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

fn unavailable(what: &str, error: &io::Error) -> SeamError {
    SeamError::Unavailable(format!("{what}: {error}"))
}

impl OverlayClones {
    /// Use `home` for clones. Those of an earlier `planbusd` are removed: nobody knows them.
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be used, or not be emptied.
    pub fn open(home: &Path, runner: Arc<dyn Runner>, program: &Path) -> Result<Self, SeamError> {
        Self::open_with(home, runner, program, None)
    }

    /// The same, with real copies of the volumes that `volumes` knows.
    ///
    /// # Errors
    ///
    /// See [`OverlayClones::open`].
    pub fn open_with(
        home: &Path,
        runner: Arc<dyn Runner>,
        program: &Path,
        volumes: Option<Arc<dyn Volumes>>,
    ) -> Result<Self, SeamError> {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        let failed = |error| unavailable("the directory for clones", &error);
        builder.create(home).map_err(failed)?;
        let clones = Self {
            home: home.canonicalize().map_err(failed)?,
            runner,
            program: program.to_path_buf(),
            all: Mutex::default(),
            ignored: Vec::new(),
            volumes,
        };
        for entry in fs::read_dir(&clones.home).map_err(failed)? {
            let dir = entry.map_err(failed)?.path();
            // What still runs in it ends first.
            let name = dir.file_name().and_then(OsStr::to_str).unwrap_or("");
            let run = name.strip_prefix("clone-").map(Ulid::parse);
            if let Some(Ok(run)) = run {
                clones.runner.forget(&run);
                // Copies are finished by whoever made them, and that has happened already.
                let layers = clones.volumes.is_none() || dir.join(LAYERS).exists();
                if layers && dir.join(apply::APPLYING).exists() {
                    // The machine stopped in the middle. Half of it would be wrong.
                    let own = Ulid::generate();
                    if let Err(error) = clones.apply(PROMOTE, &dir, &own, 0) {
                        eprintln!("planbusd: {}: {error}", dir.display());
                    }
                    clones.runner.forget(&own);
                }
                let real = [apply::APPLYING, apply::APPLIED].map(|name| dir.join(name).exists());
                if let (true, Ok(id)) = (real.contains(&true), CloneId::parse_canonical(name)) {
                    // Whoever wanted it has to hear of that.
                    let copy = Copy::new(dir, run, AFTER_RESTART);
                    lock(&clones.all).insert(id, Arc::new(copy));
                    continue;
                }
            }
            clones.remove(&dir, &Ulid::generate())?;
        }
        Ok(clones)
    }

    /// Changes of these files and directories do not make a clone out of date.
    pub fn ignoring(mut self, paths: Vec<PathBuf>) -> Self {
        self.ignored = paths;
        self
    }

    /// Do something with a clone while no command can run in it and nobody can destroy it.
    /// `with` gets its directory, and what is different in its layers.
    ///
    /// # Errors
    ///
    /// Fails when there is no such clone, when it is damaged, or as `with` does.
    pub fn hold<T>(
        &self,
        clone: &CloneId,
        with: impl FnOnce(&Path, CloneDiff) -> Result<T, SeamError>,
    ) -> Result<T, SeamError> {
        let copy = self.find(clone)?;
        let gone = lock(&copy.gone);
        if *gone {
            return Err(SeamError::UnknownClone(clone.clone()));
        }
        self.chore(COMPARE, &copy.dir, &copy.run, copy.next())?;
        with(&copy.dir, difference(&copy.dir)?)
    }

    fn apply(&self, what: &str, dir: &Path, run: &Ulid, n: usize) -> Result<(), SeamError> {
        let ignored = self.ignored.iter();
        let ignored = ignored.map(|path| path.to_string_lossy().into_owned());
        let outcome = self.root(what, dir, run, n, ignored.collect());
        let why = outcome.output.text.trim().to_string();
        Err(match outcome.end {
            End::Exited(0) => return Ok(()),
            End::Exited(apply::STALE) => SeamError::Stale(why),
            End::Exited(apply::UNFIT) => SeamError::Unsupported(why),
            End::Exited(apply::PARTLY) => {
                SeamError::Unavailable(format!("only a part of it is in place: {why}"))
            }
            end => SeamError::Unavailable(format!("how far it came is not known: {end:?} {why}")),
        })
    }

    /// Only layers can be moved into the system.
    fn can_apply(&self) -> Result<(), SeamError> {
        match self.volumes {
            None => Ok(()),
            Some(_) => {
                let message = "only rollbackd makes a clone with copies of its own real";
                Err(SeamError::Unsupported(message.to_string()))
            }
        }
    }

    /// How many clones there are.
    pub fn count(&self) -> usize {
        lock(&self.all).len()
    }

    /// Whether the system has changed since the clone was made, or something in a layer could
    /// not become real. What a copy has different is for whoever made the copy.
    ///
    /// # Errors
    ///
    /// Says why.
    pub fn examine(&self, clone: &CloneId) -> Result<(), SeamError> {
        self.applied(clone, EXAMINE)
    }

    /// Make the layers of a clone real. Its copies have to be as they were.
    ///
    /// # Errors
    ///
    /// As [`CloneBackend::promote`].
    pub fn promote_layers(&self, clone: &CloneId) -> Result<(), SeamError> {
        let marked = fs::write(self.find(clone)?.dir.join(LAYERS), "");
        marked.map_err(|error| SeamError::Unsupported(format!("the clone: {error}")))?;
        self.applied(clone, PROMOTE)
    }

    fn applied(&self, clone: &CloneId, what: &str) -> Result<(), SeamError> {
        let copy = self.find(clone)?;
        let gone = lock(&copy.gone);
        if *gone {
            return Err(SeamError::UnknownClone(clone.clone()));
        }
        self.apply(what, &copy.dir, &copy.run, copy.next())
    }

    /// Destroy the clones whose time is over. Gives back how many that were.
    pub fn reap(&self) -> usize {
        let now = Instant::now();
        let all = lock(&self.all);
        let old = all.iter().filter(|(_, copy)| copy.until <= now);
        let old: Vec<_> = old.map(|(id, _)| id.clone()).collect();
        drop(all);
        let destroyed = old.iter().filter(|id| self.destroy(id).is_ok());
        destroyed.count()
    }

    fn find(&self, clone: &CloneId) -> Result<Arc<Copy>, SeamError> {
        let found = lock(&self.all).get(clone).cloned();
        found.ok_or_else(|| SeamError::UnknownClone(clone.clone()))
    }

    fn make(&self, ttl: Duration, base: Option<&SnapshotId>) -> Result<(CloneId, Copy), SeamError> {
        let run = Ulid::generate();
        let id = format!("clone-{}", run.to_base32());
        let id = CloneId::parse_canonical(&id)
            .map_err(|error| SeamError::Unavailable(error.to_string()))?;
        let dir = self.home.join(id.as_str());
        let made = || {
            fs::create_dir(&dir)?;
            fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
            for name in ["root", "upper", "work"] {
                fs::create_dir(dir.join(name))?;
            }
            fs::write(dir.join(apply::BEGAN), "")?;
            Ok(())
        };
        if let Err(error) = made() {
            let _ = fs::remove_dir_all(&dir);
            return Err(unavailable("a clone cannot be made", &error));
        }
        if let Some(volumes) = &self.volumes {
            let made = volumes.make(&dir, &id, base).and_then(|made| {
                let noted = inside::write_volumes(&dir, &made);
                noted.map_err(|error| unavailable("a clone cannot be made", &error))
            });
            if let Err(error) = made {
                self.discard(&dir);
                return Err(error);
            }
        }
        Ok((id, Copy::new(dir, run, ttl)))
    }

    /// Something that this module does as root.
    fn root(&self, what: &str, dir: &Path, run: &Ulid, n: usize, more: Vec<String>) -> Outcome {
        let program = self.program.to_string_lossy().into_owned();
        let dir = dir.to_string_lossy().into_owned();
        let mut argv = vec![program, what.to_string(), dir];
        argv.extend(more);
        self.runner.run(&Job {
            unit: unit(run, n),
            slice: slice(run),
            user: User { uid: 0, gid: 0 },
            argv,
            cwd: "/".into(),
            limits: Limits {
                time_s: Some(PATIENCE_S),
                ..Limits::default()
            },
            env: Vec::new(),
            keep: KEEP,
            properties: QUIET,
        })
    }

    fn chore(&self, what: &str, dir: &Path, run: &Ulid, n: usize) -> Result<Outcome, SeamError> {
        let outcome = self.root(what, dir, run, n, Vec::new());
        match &outcome.end {
            End::Exited(0) => Ok(outcome),
            end => {
                let words = outcome.output.text.trim();
                Err(SeamError::Unavailable(format!("{what}: {end:?} {words}")))
            }
        }
    }

    /// Remove the copies of a clone that nothing runs in.
    fn remove_volumes(&self, dir: &Path) -> Result<u64, SeamError> {
        let name = dir.file_name().and_then(OsStr::to_str).unwrap_or("");
        match (&self.volumes, CloneId::parse_canonical(name)) {
            (Some(volumes), Ok(clone)) => volumes.remove(dir, &clone),
            _ => Ok(0),
        }
    }

    /// Remove a clone that nothing ever ran in. What fails is done at the next start.
    fn discard(&self, dir: &Path) {
        if self.remove_volumes(dir).is_ok() {
            let _ = fs::remove_dir_all(dir);
        }
    }

    fn remove(&self, dir: &Path, run: &Ulid) -> Result<u64, SeamError> {
        // The directory says what there is, so it goes last.
        let copies = self.remove_volumes(dir)?;
        let outcome = self.chore(REMOVE, dir, run, 0)?;
        self.runner.forget(run);
        if dir.symlink_metadata().is_ok() {
            let message = format!("{} is still there", dir.display());
            return Err(SeamError::Unavailable(message));
        }
        Ok(copies + outcome.output.stdout.trim().parse().unwrap_or(0))
    }
}

/// What [`compare`] found in the layers of a clone.
fn difference(dir: &Path) -> Result<CloneDiff, SeamError> {
    let file = dir.join(inside::DIFFERENCE);
    let found = fs::read(&file).map_err(|error| unavailable("the difference", &error))?;
    let _ = fs::remove_file(&file);
    let mut diff = CloneDiff::default();
    for entry in found
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let mut parts = entry[1..].splitn(2, |byte| *byte == b':');
        let version = parts.next().and_then(|text| std::str::from_utf8(text).ok());
        let path = PathBuf::from(OsStr::from_bytes(parts.next().unwrap_or_default()));
        if let Some(version) = version.and_then(|text| text.parse().ok()) {
            diff.versions.insert(path.clone(), version);
        }
        match entry[0] {
            b'A' => diff.added.push(path),
            b'M' => diff.modified.push(path),
            _ => diff.removed.push(path),
        }
    }
    Ok(diff)
}

/// Do what the arguments of a unit of a clone say, and give back the exit code. `None` if
/// they are for somebody else. The program of every daemon with clones has to begin with this.
pub fn serve_unit(args: &[String]) -> Option<i32> {
    let [option, dir, rest @ ..] = args else {
        return None;
    };
    let dir = Path::new(dir);
    let done = match option.as_str() {
        ENTER => return Some(enter(dir, rest)),
        PROMOTE => return Some(promote(dir, rest)),
        EXAMINE => return Some(examine(dir, rest)),
        COMPARE => compare(dir),
        REMOVE => remove(dir).map(|bytes| {
            // Nobody may be there any more to read it.
            let _ = writeln!(io::stdout(), "{bytes}");
        }),
        _ => return None,
    };
    Some(match done {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    })
}

/// What a command in the clone changed in `/run` or `/dev/shm`, which it has only for itself.
pub fn aside(dir: &Path) -> Option<String> {
    let path = fs::read_to_string(dir.join(apply::ASIDE)).ok();
    path.filter(|path| !path.is_empty())
}

/// The units of a clone. Its own number is 0 for the last one, which removes it.
fn unit(run: &Ulid, n: usize) -> String {
    format!("okhamplan-{}-x{n:02}.service", run.to_base32())
}

impl Copy {
    fn new(dir: PathBuf, run: Ulid, ttl: Duration) -> Self {
        let now = Instant::now();
        Self {
            dir,
            run,
            until: now.checked_add(ttl).unwrap_or(now),
            units: Mutex::new(0),
            running: Mutex::default(),
            gone: Mutex::new(false),
        }
    }

    fn next(&self) -> usize {
        let mut units = lock(&self.units);
        *units += 1;
        *units
    }
}

impl CloneBackend for OverlayClones {
    fn create(&self, request: &CloneRequest) -> Result<Vec<CloneInfo>, SeamError> {
        if request.base.is_some() && self.volumes.is_none() {
            let message = "clones of a snapshot need rollbackd, and / on btrfs or ZFS";
            return Err(SeamError::Unsupported(message.to_string()));
        }
        if request.net != NetMode::None {
            let message = "these clones have no network";
            return Err(SeamError::Unsupported(message.to_string()));
        }
        self.reap();
        // Held until the end, so that nobody else takes the places that are counted here.
        let mut all = lock(&self.all);
        let count = usize::try_from(request.count).unwrap_or(usize::MAX);
        let free = MOST.saturating_sub(all.len());
        if count == 0 || count > MOST {
            let message = format!("the number of clones has to be from 1 to {MOST}");
            return Err(SeamError::InvalidRequest(message));
        }
        if count > free {
            let message = format!("there are {} clones already, of {MOST}", all.len());
            return Err(SeamError::Unavailable(message));
        }
        let mut made = Vec::new();
        for _ in 0..count {
            match self.make(request.ttl, request.base.as_ref()) {
                Ok(one) => made.push(one),
                Err(error) => {
                    for (_, copy) in &made {
                        self.discard(&copy.dir);
                    }
                    return Err(error);
                }
            }
        }
        let info = |(clone_id, copy): &(CloneId, Copy)| CloneInfo {
            clone_id: clone_id.clone(),
            root: copy.dir.join("root"),
            degraded: self.volumes.is_none(),
        };
        let infos = made.iter().map(info).collect();
        all.extend(made.into_iter().map(|(id, copy)| (id, Arc::new(copy))));
        Ok(infos)
    }

    fn exec(&self, clone: &CloneId, command: &CloneCommand) -> Result<ExecOutcome, SeamError> {
        if command.argv.is_empty() {
            return Err(SeamError::InvalidRequest("argv is empty".to_string()));
        }
        let copy = self.find(clone)?;
        let gone = lock(&copy.gone);
        if *gone {
            return Err(SeamError::UnknownClone(clone.clone()));
        }
        let (uid, gid) = command.user.unwrap_or((0, 0));
        let cwd = command.cwd.as_deref().unwrap_or(Path::new("/"));
        let mut argv = vec![
            self.program.to_string_lossy().into_owned(),
            ENTER.to_string(),
            copy.dir.to_string_lossy().into_owned(),
            match command.net {
                NetMode::None => inside::ALONE,
                NetMode::Routed => inside::ONLINE,
            }
            .to_string(),
            uid.to_string(),
            gid.to_string(),
            cwd.to_string_lossy().into_owned(),
        ];
        // In the arguments and not in the environment: `enter` runs as root, and nothing
        // that a plan chooses may change how.
        argv.extend(
            command
                .env
                .iter()
                .map(|(key, value)| format!("{key}={value}")),
        );
        argv.push("--".to_string());
        argv.extend_from_slice(&command.argv);
        let unit = unit(&copy.run, copy.next());
        let job = Job {
            unit: unit.clone(),
            slice: slice(&copy.run),
            user: User { uid: 0, gid: 0 },
            argv,
            cwd: "/".into(),
            limits: Limits {
                time_s: command.limits.time_s.or(Some(LONGEST_S)),
                ..command.limits
            },
            env: Vec::new(),
            keep: KEEP,
            properties: match command.net {
                NetMode::None => ALONE,
                NetMode::Routed => &ALONE[1..],
            },
        };
        *lock(&copy.running) = Some(unit);
        let outcome = self.runner.run(&job);
        *lock(&copy.running) = None;
        let failed = copy.dir.join(FAILED);
        if !copy.dir.join("upper").is_dir() {
            return Err(SeamError::Unavailable("the clone is damaged".to_string()));
        }
        if let Ok(why) = fs::read_to_string(&failed) {
            let _ = fs::remove_file(&failed);
            return Err(SeamError::Unavailable(why));
        }
        let end = match outcome.end {
            End::Exited(code) => CommandEnd::Exited(code),
            End::Signaled(signal) => CommandEnd::Signaled(signal),
            End::OutOfTime => CommandEnd::Exited(124),
            End::OutOfMemory => CommandEnd::Signaled(9),
            End::NotStarted(why) => return Err(SeamError::Unavailable(why)),
        };
        let exit_code = end.exit_code();
        let summary = Summary {
            exit_code,
            records_emitted: outcome.output.text.lines().count() as u64,
            records_spilled: 0,
            handle: outcome.output.handle.clone(),
            duration_ms: outcome.ms,
            stderr_bytes: 0,
            taint_max: TaintLevel::External,
        };
        Ok(ExecOutcome {
            exit_code,
            summary: summary.to_json(),
            output: outcome.output.text,
            diff: None,
        })
    }

    fn diff(&self, clone: &CloneId) -> Result<CloneDiff, SeamError> {
        self.hold(clone, |dir, layers| {
            let mut diff = match &self.volumes {
                Some(volumes) => volumes.diff(dir, clone)?,
                None => CloneDiff::default(),
            };
            diff.added.extend(layers.added);
            diff.modified.extend(layers.modified);
            diff.removed.extend(layers.removed);
            diff.versions.extend(layers.versions);
            for paths in [&mut diff.added, &mut diff.modified, &mut diff.removed] {
                paths.sort();
            }
            Ok(diff)
        })
    }

    fn promote(&self, clone: &CloneId, scope: &Path) -> Result<Option<SnapshotId>, SeamError> {
        self.find(clone)?;
        if scope != Path::new("/") {
            let message = "only all of a clone can become real";
            return Err(SeamError::Unsupported(message.to_string()));
        }
        self.can_apply()?;
        self.applied(clone, PROMOTE)?;
        Ok(None)
    }

    fn promotable(&self, clone: &CloneId) -> Result<(), SeamError> {
        self.find(clone)?;
        self.can_apply()?;
        self.examine(clone)
    }

    fn promoted(&self, clone: &CloneId) -> Result<bool, SeamError> {
        let Ok(copy) = self.find(clone) else {
            return Ok(false);
        };
        if copy.dir.join(apply::APPLYING).exists() {
            let message = "its files could not all be moved";
            return Err(SeamError::Unavailable(message.to_string()));
        }
        Ok(copy.dir.join(apply::APPLIED).exists())
    }

    fn destroy(&self, clone: &CloneId) -> Result<u64, SeamError> {
        let copy = self.find(clone)?;
        // Whatever runs in it ends now. It may be about to start, so once is not enough.
        let mut gone = loop {
            match copy.gone.try_lock() {
                Ok(gone) => break gone,
                Err(TryLockError::Poisoned(gone)) => break gone.into_inner(),
                Err(TryLockError::WouldBlock) => {}
            }
            if let Some(unit) = lock(&copy.running).clone() {
                self.runner.stop(&unit);
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if *gone {
            return Err(SeamError::UnknownClone(clone.clone()));
        }
        // If this fails the clone stays known, and can be destroyed again.
        let freed = self.remove(&copy.dir, &copy.run)?;
        *gone = true;
        lock(&self.all).remove(clone);
        Ok(freed)
    }
}
