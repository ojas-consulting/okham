//! What has changed since the last question (ST-OBJ.17, `DESIGN.md` ADR-70).
//!
//! Whoever keeps something that it read from a file asks `changes.since` from time to time, with
//! the paths. Asking is what makes them watched, and a path that nobody asks for any more is
//! forgotten. The kernel tells about files (`inotify`), and packages are compared when
//! somebody asks.
//!
//! Each path is in the list once, at its last change, so that a busy log file does not push out
//! the rest. Nothing is missed in silence: what was not watched, cannot be watched or has left
//! the list is named.

use crate::mounts::{hidden, OWN, SYSTEM};
use crate::table::unavailable;
use okham_core::ipc::{json_object, Json};
use okham_databus::error::ErrorEnvelope;
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::mem::MaybeUninit;
use std::ops::Bound;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// So many changes are kept. Each takes about 200 bytes.
const KEPT: usize = 10_000;
/// The kernel needs about 1 KiB for each folder that is watched.
const MAX_DIRS: usize = 10_000;
const MAX_ROOTS: usize = 4_096;
/// Nobody has asked for it any more.
const FORGET_AFTER: Duration = Duration::from_secs(3600);
/// An answer names at most so many places that cannot be watched.
const MAX_BLIND: usize = 50;
/// As the kernel does it.
const MAX_LINKS: usize = 40;

/// The kernel does not tell what changes in these.
const NO_FILES: [&str; 3] = ["/proc", "/sys", "/dev"];

type State = BTreeMap<String, String>;

/// What is asked for.
#[derive(Debug, Default)]
pub struct Ask {
    /// Where the last answer ended.
    pub cursor: Option<Cursor>,
    /// Only what is there or below. Empty: everything that is known.
    pub prefixes: Vec<PathBuf>,
    /// Without files.
    pub no_files: bool,
    /// Without packages.
    pub no_packages: bool,
    /// At most so many changes.
    pub limit: usize,
}

/// A place in the list of one run of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    run: String,
    seq: u64,
}

impl Cursor {
    /// Read what [`Feed::since`] gave out.
    pub fn parse(text: &str) -> Option<Self> {
        let (run, seq) = text.split_once('-')?;
        u64::from_str_radix(run, 16).ok()?;
        Some(Self {
            run: run.to_string(),
            seq: seq.parse().ok()?,
        })
    }
}

/// Whether this is a path as `changes.since` takes it.
pub fn is_plain(path: &str) -> bool {
    let plain = |part: &str| !part.is_empty() && part != "." && part != "..";
    path == "/"
        || path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(plain))
}

#[derive(Debug)]
struct Event {
    file: bool,
    name: String,
    gone: bool,
}

/// A path that somebody asks for.
#[derive(Debug)]
struct Root {
    /// It was watched from here on.
    since: u64,
    used: Instant,
    /// Where it is when all links are followed.
    real: PathBuf,
    /// The links on the way, and `real`. If one of them comes or goes, look again.
    stops: Vec<PathBuf>,
    /// Why it cannot be watched.
    blind: Option<String>,
}

#[derive(Debug, Default)]
struct Watched {
    seq: u64,
    /// Everything up to here can be missing.
    purged: u64,
    kept: usize,
    max_dirs: usize,
    events: BTreeMap<u64, Event>,
    /// Where a name is in `events`.
    places: HashMap<(bool, String), u64>,
    roots: BTreeMap<PathBuf, Root>,
    /// Which roots are at a place, by [`Root::real`].
    reals: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    /// Which roots depend on a place, by [`Root::stops`].
    stops: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    inotify: Option<Arc<OwnedFd>>,
    /// Why there is no `inotify`.
    broken: Option<String>,
    dirs: BTreeMap<PathBuf, i32>,
    names: HashMap<i32, PathBuf>,
    /// Folders below a root that cannot be watched, and why.
    blind: BTreeMap<PathBuf, String>,
    /// Places that look different to this daemon than to everybody else.
    private: Vec<PathBuf>,
    packages: Option<Packages>,
}

#[derive(Debug)]
struct Packages {
    since: u64,
    stamp: (u64, i64, i64, u64),
    state: State,
}

/// All changes that are known.
#[derive(Debug, Clone)]
pub struct Feed {
    watched: Arc<Mutex<Watched>>,
    dpkg: PathBuf,
    run: String,
}

/// `path` itself or something below it.
fn below<'a, T>(
    map: &'a BTreeMap<PathBuf, T>,
    path: &'a Path,
) -> impl Iterator<Item = (&'a PathBuf, &'a T)> {
    // `/a.b` sorts between `/a` and `/a/b` as text, but paths are compared part by part.
    map.range::<Path, _>((Bound::Included(path), Bound::Unbounded))
        .take_while(move |(at, _)| at.starts_with(path))
}

fn mask() -> WatchFlags {
    WatchFlags::MODIFY
        | WatchFlags::ATTRIB
        | WatchFlags::CREATE
        | WatchFlags::DELETE
        | WatchFlags::MOVED_FROM
        | WatchFlags::MOVED_TO
        | WatchFlags::ONLYDIR
        | WatchFlags::DONT_FOLLOW
}

/// Where a path leads, and what decides about that.
pub(crate) fn follow(path: &Path) -> (PathBuf, Vec<PathBuf>) {
    let mut left: Vec<PathBuf> = path
        .components()
        .rev()
        .map(|part| PathBuf::from(part.as_os_str()))
        .collect();
    let (mut real, mut stops, mut links) = (PathBuf::from("/"), Vec::new(), 0);
    while let Some(part) = left.pop() {
        match part.as_os_str().as_bytes() {
            b"/" => real = PathBuf::from("/"),
            b"." => {}
            b".." => {
                real.pop();
            }
            _ => {
                let next = real.join(&part);
                match fs::read_link(&next) {
                    Ok(target) if links < MAX_LINKS => {
                        links += 1;
                        stops.push(next);
                        let parts = target.components().rev();
                        left.extend(parts.map(|part| PathBuf::from(part.as_os_str())));
                    }
                    _ => real = next,
                }
            }
        }
    }
    stops.push(real.clone());
    (real, stops)
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let own = |(key, value): (&str, Json)| (key.to_string(), value);
    Json::Object(fields.into_iter().map(own).collect())
}

/// Without a slash at the end if there is no `rest`.
fn joined(path: &Path, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() {
        return path.to_path_buf();
    }
    path.join(rest)
}

fn name_of(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

impl Watched {
    fn tell(&mut self, file: bool, name: String, gone: bool) {
        self.seq += 1;
        let key = (file, name.clone());
        if let Some(old) = self.places.insert(key, self.seq) {
            self.events.remove(&old);
        }
        self.events.insert(self.seq, Event { file, name, gone });
        while self.events.len() > self.kept {
            let Some((seq, event)) = self.events.pop_first() else {
                break;
            };
            self.places.remove(&(event.file, event.name));
            self.purged = seq;
        }
    }

    /// Nobody knows what has happened until now.
    fn lost(&mut self) {
        self.seq += 1;
        self.purged = self.seq;
        self.events.clear();
        self.places.clear();
    }

    /// Watch one folder. It is no error if it is not there.
    fn watch(&mut self, dir: &Path) -> Result<(), String> {
        if self.dirs.contains_key(dir) {
            return Ok(());
        }
        let Some(inotify) = &self.inotify else {
            return Err(self.broken.clone().unwrap_or_default());
        };
        if self.dirs.len() >= self.max_dirs {
            return Err(format!(
                "objstored watches at most {} folders",
                self.max_dirs
            ));
        }
        match inotify::add_watch(inotify, dir, mask()) {
            Ok(wd) => {
                self.dirs.insert(dir.to_path_buf(), wd);
                if let Some(old) = self.names.insert(wd, dir.to_path_buf()) {
                    // It has another name now.
                    if old != dir {
                        self.dirs.remove(&old);
                    }
                }
                Ok(())
            }
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(()),
            Err(Errno::ACCESS) => Err(format!("objstored may not read {}", dir.display())),
            Err(Errno::NOSPC) => Err("fs.inotify.max_user_watches is reached".to_string()),
            Err(error) => Err(error.to_string()),
        }
    }

    fn unwatch_below(&mut self, path: &Path) {
        let gone: Vec<(PathBuf, i32)> = below(&self.dirs, path)
            .map(|(at, wd)| (at.clone(), *wd))
            .collect();
        for (at, wd) in gone {
            self.dirs.remove(&at);
            self.names.remove(&wd);
            if let Some(inotify) = &self.inotify {
                let _ = inotify::remove_watch(inotify, wd);
            }
        }
        let blind: Vec<PathBuf> = below(&self.blind, path).map(|(at, _)| at.clone()).collect();
        for at in blind {
            self.blind.remove(&at);
        }
    }

    /// Watch a folder with all that is in it. Gives back what is there. First it is watched
    /// and then read, so nothing falls in between.
    fn watch_tree(&mut self, top: &Path) -> Result<Vec<PathBuf>, String> {
        let (mut open, mut found) = (vec![top.to_path_buf()], Vec::new());
        while let Some(dir) = open.pop() {
            if self.dirs.len() >= self.max_dirs {
                return Err(format!(
                    "objstored watches at most {} folders",
                    self.max_dirs
                ));
            }
            if let Err(why) = self.watch(&dir) {
                self.blind.insert(dir, why);
                continue;
            }
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    open.push(entry.path());
                }
                found.push(entry.path());
            }
        }
        Ok(found)
    }

    /// Whether something of this folder is still asked for.
    fn is_needed(&self, dir: &Path) -> bool {
        let seen = |asked: &PathBuf| {
            self.roots
                .get(asked)
                .is_some_and(|root| root.blind.is_none())
        };
        below(&self.stops, dir).next().is_some()
            || dir
                .ancestors()
                .filter_map(|real| self.reals.get(real))
                .any(|all| all.iter().any(seen))
    }

    fn is_asked_for(&self, path: &Path) -> bool {
        path.ancestors().any(|real| self.reals.contains_key(real))
    }

    /// Where this root is, for the way back from a place to it.
    fn note(&mut self, asked: &Path, real: &Path, stops: &[PathBuf]) {
        let own = |at: &Path| (at.to_path_buf(), asked.to_path_buf());
        let (real, root) = own(real);
        self.reals.entry(real).or_default().insert(root);
        for (stop, root) in stops.iter().map(|stop| own(stop)) {
            self.stops.entry(stop).or_default().insert(root);
        }
    }

    fn forget(&mut self, asked: &Path) {
        let Some(root) = self.roots.get(asked) else {
            return;
        };
        let drop_from = |map: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>, at: &Path| {
            if let Some(all) = map.get_mut(at) {
                all.remove(asked);
                if all.is_empty() {
                    map.remove(at);
                }
            }
        };
        drop_from(&mut self.reals, &root.real);
        for stop in &root.stops {
            drop_from(&mut self.stops, stop);
        }
    }

    fn tidy(&mut self) {
        let old: Vec<PathBuf> = self
            .dirs
            .keys()
            .filter(|dir| !self.is_needed(dir))
            .cloned()
            .collect();
        for dir in old {
            if let Some(wd) = self.dirs.remove(&dir) {
                self.names.remove(&wd);
                if let Some(inotify) = &self.inotify {
                    let _ = inotify::remove_watch(inotify, wd);
                }
            }
        }
        let blind = std::mem::take(&mut self.blind);
        let asked = blind.into_iter().filter(|(dir, _)| self.is_asked_for(dir));
        self.blind = asked.collect();
    }

    /// Find out where a root is now, and watch that.
    fn look_at(&mut self, asked: &Path) {
        let (real, stops) = follow(asked);
        let mut blind = None;
        if NO_FILES.iter().any(|place| real.starts_with(place)) {
            blind = Some("these are no files on a disk".to_string());
        } else if self.private.iter().any(|place| real.starts_with(place)) {
            blind = Some("objstored has a folder of its own there".to_string());
        }
        if blind.is_none() {
            for stop in &stops {
                let Some(parent) = stop.parent() else {
                    continue;
                };
                for dir in parent.ancestors() {
                    // Further up it only matters if a whole folder is replaced.
                    if let (Err(why), true) = (self.watch(dir), dir == parent) {
                        blind = Some(why);
                    }
                }
                // Then the kernel does not say either that it is there.
                if let (None, Err(error)) = (&blind, fs::symlink_metadata(stop)) {
                    if error.kind() == std::io::ErrorKind::PermissionDenied {
                        blind = Some(format!("objstored may not read {}", parent.display()));
                    }
                }
            }
            if blind.is_none() {
                blind = self.watch_tree(&real).err();
            }
        }
        let partly = blind.is_some();
        self.forget(asked);
        self.note(asked, &real, &stops);
        if let Some(root) = self.roots.get_mut(asked) {
            (root.real, root.stops, root.blind) = (real, stops, blind);
        }
        if partly {
            self.tidy();
        }
    }

    /// Somebody asks for this path.
    fn ask_for(&mut self, asked: &Path) {
        if let Some(root) = self.roots.get_mut(asked) {
            root.used = Instant::now();
            return;
        }
        self.seq += 1;
        let root = Root {
            since: self.seq,
            used: Instant::now(),
            real: asked.to_path_buf(),
            stops: Vec::new(),
            blind: None,
        };
        self.roots.insert(asked.to_path_buf(), root);
        self.look_at(asked);
    }

    fn forget_old(&mut self) {
        let roots = self.roots.iter();
        let old = roots.filter(|(_, root)| root.used.elapsed() >= FORGET_AFTER);
        let old: Vec<PathBuf> = old.map(|(asked, _)| asked.clone()).collect();
        for asked in &old {
            self.forget(asked);
            self.roots.remove(asked);
        }
        if !old.is_empty() {
            self.tidy();
        }
    }

    /// Tell it under each name that somebody asks for.
    fn tell_file(&mut self, path: &Path, gone: bool) {
        let mut names = BTreeSet::new();
        for real in path.ancestors() {
            let rest = path.strip_prefix(real).unwrap_or(Path::new(""));
            for asked in self.reals.get(real).into_iter().flatten() {
                names.insert(name_of(&joined(asked, rest)));
            }
        }
        for name in names {
            self.tell(true, name, gone);
        }
    }

    fn happened(&mut self, wd: i32, flags: ReadFlags, name: Option<&Path>) {
        if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
            self.lost();
            let roots: Vec<PathBuf> = self.roots.keys().cloned().collect();
            self.unwatch_below(Path::new("/"));
            for asked in roots {
                self.look_at(&asked);
            }
            return;
        }
        if flags.contains(ReadFlags::IGNORED) {
            if let Some(dir) = self.names.remove(&wd) {
                self.dirs.remove(&dir);
            }
            return;
        }
        // What happens to a folder itself is told by the one that it is in.
        let (Some(dir), Some(name)) = (self.names.get(&wd), name) else {
            return;
        };
        let path = dir.join(name);
        let gone = flags.intersects(ReadFlags::DELETE | ReadFlags::MOVED_FROM);
        let came = flags.intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO);
        let is_dir = flags.contains(ReadFlags::ISDIR);
        if gone && is_dir {
            self.unwatch_below(&path);
        }
        let blind = flags.contains(ReadFlags::ATTRIB) && is_dir;
        let mut moved: BTreeSet<PathBuf> = BTreeSet::new();
        if gone || came || blind {
            let roots = below(&self.stops, &path).flat_map(|(_, roots)| roots);
            let is_blind = |asked: &PathBuf| {
                self.roots
                    .get(asked)
                    .is_some_and(|root| root.blind.is_some())
            };
            moved.extend(
                roots
                    .filter(|asked| gone || came || is_blind(asked))
                    .cloned(),
            );
        }
        for asked in moved {
            self.look_at(&asked);
            let there = self
                .roots
                .get(&asked)
                .map(|root| fs::symlink_metadata(&root.real).is_ok());
            self.tell(true, name_of(&asked), there != Some(true));
        }
        self.tell_file(&path, gone);
        let again = blind && self.blind.contains_key(&path);
        if is_dir && (came || again) && self.is_asked_for(&path) {
            self.blind.remove(&path);
            match self.watch_tree(&path) {
                Ok(found) => found.iter().for_each(|path| self.tell_file(path, false)),
                Err(why) => {
                    self.blind.insert(path, why);
                }
            }
        }
    }

    /// What stands between a caller and the truth about `asked`.
    fn unwatched(&self, asked: &Path) -> Vec<(String, String)> {
        let Some(root) = self.roots.get(asked) else {
            let why = format!("at most {MAX_ROOTS} paths are watched");
            return vec![(name_of(asked), why)];
        };
        if let Some(why) = &root.blind {
            return vec![(name_of(asked), why.clone())];
        }
        let named = |(dir, why): (&PathBuf, &String)| {
            let rest = dir.strip_prefix(&root.real).unwrap_or(Path::new(""));
            (name_of(&joined(asked, rest)), why.clone())
        };
        let list: Vec<_> = below(&self.blind, &root.real).map(named).collect();
        if list.len() > MAX_BLIND {
            let why = format!("{} folders in it cannot be watched", list.len());
            return vec![(name_of(asked), why)];
        }
        list
    }

    fn look_at_packages(&mut self, dpkg: &Path) -> Result<(), ErrorEnvelope> {
        let failed = |error: std::io::Error| {
            let hint = "Ask for the table `files` only.";
            unavailable("The dpkg status file", &error.to_string(), hint)
        };
        let path = dpkg.join("status");
        let meta = fs::metadata(&path).map_err(failed)?;
        let stamp = (meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.len());
        if self
            .packages
            .as_ref()
            .is_some_and(|known| known.stamp == stamp)
        {
            return Ok(());
        }
        let state = crate::tables::packages::states(&fs::read(&path).map_err(failed)?);
        let Some(mut known) = self.packages.take() else {
            self.seq += 1;
            let since = self.seq;
            self.packages = Some(Packages {
                since,
                stamp,
                state,
            });
            return Ok(());
        };
        for (name, version) in &state {
            if known.state.get(name) != Some(version) {
                self.tell(false, format!("package:{name}"), false);
            }
        }
        for name in known.state.keys() {
            if !state.contains_key(name) {
                self.tell(false, format!("package:{name}"), true);
            }
        }
        (known.stamp, known.state) = (stamp, state);
        self.packages = Some(known);
        Ok(())
    }
}

impl Feed {
    /// Packages come from `dpkg`, which is `/var/lib/dpkg`.
    pub fn new(dpkg: &Path) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let watched = Watched {
            kept: KEPT,
            max_dirs: MAX_DIRS,
            private: hidden(OWN.as_ref(), SYSTEM.as_ref()),
            ..Watched::default()
        };
        Self {
            watched: Arc::new(Mutex::new(watched)),
            dpkg: dpkg.to_path_buf(),
            run: format!("{:x}", now.as_nanos()),
        }
    }

    fn watched(&self) -> MutexGuard<'_, Watched> {
        self.watched.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep so many changes.
    #[must_use]
    pub fn keeping(self, most: usize) -> Self {
        self.watched().kept = most;
        self
    }

    /// Watch so many folders at most.
    #[must_use]
    pub fn watching(self, most: usize) -> Self {
        self.watched().max_dirs = most;
        self
    }

    /// Somebody who changed something says so.
    pub fn told(&self, uri: &str) {
        let mut watched = self.watched();
        if let Some(name) = uri.strip_prefix("file:") {
            let path = Path::new(name);
            let ours = !watched.private.iter().any(|place| path.starts_with(place));
            let missing = |error: std::io::Error| error.kind() == std::io::ErrorKind::NotFound;
            let gone = ours && fs::symlink_metadata(path).err().is_some_and(missing);
            watched.tell(true, name.to_string(), gone);
        } else if uri.starts_with("package:") {
            watched.tell(false, uri.to_string(), false);
        }
    }

    /// Start to listen, the first time that somebody asks for a path.
    fn listen(&self) {
        let mut watched = self.watched();
        if watched.inotify.is_some() || watched.broken.is_some() {
            return;
        }
        match inotify::init(CreateFlags::CLOEXEC) {
            Err(error) => watched.broken = Some(format!("there is no inotify: {error}")),
            Ok(fd) => {
                let fd = Arc::new(fd);
                watched.inotify = Some(Arc::clone(&fd));
                let feed = self.clone();
                std::thread::spawn(move || feed.hear(&fd));
            }
        }
    }

    fn hear(&self, fd: &OwnedFd) {
        let mut buffer = vec![MaybeUninit::uninit(); 64 << 10];
        let mut reader = inotify::Reader::new(fd, &mut buffer);
        loop {
            match reader.next() {
                Ok(event) => {
                    let name = event
                        .file_name()
                        .map(|name| PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes())));
                    self.watched()
                        .happened(event.wd(), event.events(), name.as_deref());
                }
                Err(Errno::INTR) => {}
                Err(error) => {
                    let mut watched = self.watched();
                    watched.lost();
                    watched.unwatch_below(Path::new("/"));
                    let why = format!("inotify does not work any more: {error}");
                    for root in watched.roots.values_mut() {
                        root.blind = Some(why.clone());
                    }
                    (watched.inotify, watched.broken) = (None, Some(why));
                    return;
                }
            }
        }
    }

    /// Answer `changes.since`.
    ///
    /// # Errors
    ///
    /// Fails when packages are asked for and there is no dpkg.
    pub fn since(&self, ask: &Ask) -> Result<Json, ErrorEnvelope> {
        let files = !ask.no_files;
        if files && !ask.prefixes.is_empty() {
            self.listen();
        }
        let mut watched = self.watched();
        watched.forget_old();
        if files {
            for path in &ask.prefixes {
                if watched.roots.len() < MAX_ROOTS || watched.roots.contains_key(path) {
                    watched.ask_for(path);
                }
            }
        }
        if !ask.no_packages {
            watched.look_at_packages(&self.dpkg)?;
        }
        let gap = |about: Option<(&'static str, String)>, why: &str| {
            let mut gap: Vec<(&str, Json)> = about
                .map(|(key, name)| (key, name.into()))
                .into_iter()
                .collect();
            gap.push(("why", why.into()));
            object(gap)
        };
        let mut gaps = Vec::new();
        let from = match &ask.cursor {
            None => watched.seq,
            Some(cursor) if cursor.run != self.run => {
                gaps.push(gap(None, "objstored was started again since"));
                watched.seq
            }
            Some(cursor) if cursor.seq < watched.purged => {
                gaps.push(gap(None, "too much has changed since"));
                watched.purged
            }
            Some(cursor) => {
                let why = "it was not watched before";
                for path in ask.prefixes.iter().filter(|_| files) {
                    let new = watched
                        .roots
                        .get(path)
                        .is_some_and(|root| root.since > cursor.seq);
                    if new {
                        gaps.push(gap(Some(("path", name_of(path))), why));
                    }
                }
                let new = |known: &Packages| known.since > cursor.seq;
                if !ask.no_packages && watched.packages.as_ref().is_some_and(new) {
                    gaps.push(gap(Some(("table", "packages".to_string())), why));
                }
                cursor.seq
            }
        };
        let is_wanted = |event: &Event| match event.file {
            false => !ask.no_packages,
            true => {
                let path = Path::new(&event.name);
                files
                    && (ask.prefixes.is_empty()
                        || ask.prefixes.iter().any(|prefix| path.starts_with(prefix)))
            }
        };
        let mut wanted = watched
            .events
            .range((Bound::Excluded(from), Bound::Unbounded))
            .filter(|(_, event)| is_wanted(event));
        let mut last = watched.seq;
        let mut events = Vec::new();
        for (seq, event) in wanted.by_ref().take(ask.limit) {
            last = *seq;
            let (table, key) = if event.file {
                ("files", "path")
            } else {
                ("packages", "uri")
            };
            events.push(json_object([
                ("table", table.into()),
                (key, event.name.as_str().into()),
                ("what", if event.gone { "gone" } else { "changed" }.into()),
            ]));
        }
        let more = wanted.next().is_some();
        if !more {
            last = watched.seq;
        }
        let mut answer: Vec<(&str, Json)> = vec![
            ("ok", true.into()),
            ("schema", "objstore.changes.v1".into()),
            ("events", Json::Array(events)),
            ("next_cursor", format!("{}-{last}", self.run).into()),
        ];
        if more {
            answer.push(("more", true.into()));
        }
        if !gaps.is_empty() {
            answer.push(("gaps", Json::Array(gaps)));
        }
        let blind = ask.prefixes.iter().filter(|_| files);
        let blind: BTreeMap<String, String> =
            blind.flat_map(|path| watched.unwatched(path)).collect();
        if !blind.is_empty() {
            let one = |(path, why): (String, String)| {
                json_object([("path", path.into()), ("why", why.into())])
            };
            answer.push((
                "unwatched",
                Json::Array(blind.into_iter().map(one).collect()),
            ));
        }
        Ok(object(answer))
    }
}
