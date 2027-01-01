//! `files` and `dirs` (ST-OBJ.3, and the scope rule of ST-OBJ.2).

use super::sha256::Sha256;
use super::{column, made_by, now_seconds, setting, utc};
use crate::access::{list, outside};
use crate::changes::follow;
use crate::mounts::{hidden, OWN, SYSTEM};
use crate::provenance::Provenance;
use crate::table::{Column, ForTasks, Op, Request, Rows, Scan, Table, Value};
use okham_caps::taint::{File, Verdict};
use okham_databus::error::{Category, ErrorEnvelope};
use rustix::fs::{getxattr, lgetxattr, open, openat, FileType, Mode, OFlags};
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// The code of a query that would read the whole disk without asking for it.
pub(crate) const UNBOUNDED: &str = "OBJ_QUERY_UNBOUNDED";

/// Not on a disk, and endless or misleading. They can be named explicitly.
const NOT_FILES: [&str; 3] = ["/proc", "/sys", "/dev"];

static FILE_COLUMNS: [Column; 20] = [
    column("path", "TEXT", "Full path. Narrow it: path LIKE '/etc/%'"),
    column("name", "TEXT", "Last part of the path"),
    column("dir", "TEXT", "The path without the name"),
    column(
        "type",
        "TEXT",
        "file, dir, symlink, socket, fifo, block or char",
    ),
    column("size", "INTEGER", "Bytes"),
    column("mode", "TEXT", "Permissions in octal: 0644"),
    column("uid", "INTEGER", "Owner"),
    column("gid", "INTEGER", "Group"),
    column("ino", "INTEGER", "Inode number"),
    column("dev", "INTEGER", "Device number"),
    column("mtime", "TEXT", "Last change of the content, UTC"),
    column(
        "ctime",
        "TEXT",
        "Last change of content or permissions, UTC",
    ),
    column(
        "sha256",
        "TEXT",
        "Digest. Reads the whole file, only if you ask for it",
    ),
    column(
        "producer",
        "TEXT",
        "What made it: package:nginx, or else what was recorded. Null: not known",
    ),
    column(
        "taint_level",
        "TEXT",
        "What its trust tag says. Null: it has none",
    ),
    column("taint_origin", "TEXT", "Where its tag says that it is from"),
    column("snapshot_id", "TEXT", "Not known yet"),
    column("age_s", "INTEGER", "Seconds since mtime: age_s < 3600"),
    setting("max_depth", "Setting: how many levels below the start"),
    setting("full_scan", "Setting: 1 allows reading the whole disk"),
];

static DIR_COLUMNS: [Column; 8] = [
    column("path", "TEXT", "Full path. Narrow it: path LIKE '/etc/%'"),
    column("entry_count", "INTEGER", "How many entries it has"),
    column("mode", "TEXT", "Permissions in octal: 0755"),
    column(
        "mtime",
        "TEXT",
        "When an entry was last added or removed, UTC",
    ),
    column("producer", "TEXT", "What made it, as in files"),
    column(
        "taint_level",
        "TEXT",
        "What its trust tag says. Null: it has none",
    ),
    setting("max_depth", "Setting: how many levels below the start"),
    setting("full_scan", "Setting: 1 allows reading the whole disk"),
];

/// The `files` table.
#[derive(Debug, Clone)]
pub struct Files {
    dpkg_info: PathBuf,
    edges: Provenance,
    /// The mounts of this process and of the system, see [`crate::mounts`].
    mounts: (PathBuf, PathBuf),
}

/// The `dirs` table.
#[derive(Debug, Clone, Default)]
pub struct Dirs {
    files: Files,
}

impl Default for Files {
    fn default() -> Self {
        Self {
            dpkg_info: PathBuf::from("/var/lib/dpkg/info"),
            edges: Provenance::default(),
            mounts: (OWN.into(), SYSTEM.into()),
        }
    }
}

impl Dirs {
    /// The directories among `files`.
    pub fn of(files: Files) -> Self {
        Self { files }
    }
}

impl Files {
    /// Read the lists of package files from another directory.
    pub fn with_dpkg_info(dir: &Path) -> Self {
        Self {
            dpkg_info: dir.to_path_buf(),
            ..Self::default()
        }
    }

    /// Read the mounts of this process and those of the system from other files.
    pub fn with_mounts(mut self, own: &Path, system: &Path) -> Self {
        self.mounts = (own.to_path_buf(), system.to_path_buf());
        self
    }

    /// Take the producers that dpkg does not know from `edges`.
    pub fn with_provenance(mut self, edges: &Provenance) -> Self {
        self.edges = edges.clone();
        self
    }

    /// The package of a path. The lists are read when the first path is asked for.
    pub(crate) fn package_of(self) -> impl Fn(&str) -> Option<String> {
        let owners = OnceLock::new();
        move |path| owners.get_or_init(|| self.owners()).get(path).cloned()
    }

    /// Finds the producer of a path, if the query wants to know.
    fn producers(
        &self,
        request: &Request,
        scan: &Arc<Scan>,
    ) -> Result<impl Fn(&str) -> Value + Send, ErrorEnvelope> {
        let wanted = request.uses("producer");
        let owners = wanted.then(|| self.all_owners(scan)).unwrap_or_default();
        let makers = wanted.then(|| self.edges.makers()).transpose()?;
        let scan = Arc::clone(scan);
        Ok(move |path: &str| match owners.get(path) {
            Some(package) => format!("package:{package}").into(),
            None => made_by(makers.as_ref(), &format!("file:{path}"), &scan),
        })
    }

    fn all_owners(&self, scan: &Scan) -> Arc<HashMap<String, String>> {
        Arc::clone(scan.owners.get_or_init(|| Arc::new(self.owners())))
    }

    fn owners(&self) -> HashMap<String, String> {
        let mut owners = HashMap::new();
        let diversions = self.diversions();
        for entry in std::fs::read_dir(&self.dpkg_info)
            .into_iter()
            .flatten()
            .flatten()
        {
            let file = entry.file_name().to_string_lossy().into_owned();
            let Some(package) = file.strip_suffix(".list") else {
                continue;
            };
            let package = package.split(':').next().unwrap_or(package);
            let list = std::fs::read_to_string(entry.path()).unwrap_or_default();
            for path in list.lines() {
                let path = match diversions.get(&in_usr(path)) {
                    Some((to, by)) if by != package => to,
                    _ => path,
                };
                owners.insert(in_usr(path), package.to_string());
                owners.insert(path.to_string(), package.to_string());
            }
        }
        owners
    }

    /// Paths that several packages ship: where dpkg puts the file instead, and the package
    /// whose own file stays in place.
    fn diversions(&self) -> HashMap<String, (String, String)> {
        let file = self.dpkg_info.with_file_name("diversions");
        let text = std::fs::read_to_string(file).unwrap_or_default();
        let mut lines = text.lines();
        let mut diversions = HashMap::new();
        while let (Some(from), Some(to), Some(by)) = (lines.next(), lines.next(), lines.next()) {
            diversions.insert(in_usr(from), (to.to_string(), by.to_string()));
        }
        diversions
    }
}

/// Old packages say /bin/x for what is now /usr/bin/x.
fn in_usr(path: &str) -> String {
    let moved = ["/bin/", "/sbin/", "/lib/", "/lib64/"];
    if moved.iter().any(|dir| path.starts_with(dir)) {
        format!("/usr{path}")
    } else {
        path.to_string()
    }
}

/// Which part of the filesystem a query can be about.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scope {
    start: PathBuf,
    /// Only paths that begin like this, whatever the case: `LIKE` ignores it.
    prefix: Option<String>,
    max_depth: Option<usize>,
}

impl Scope {
    fn of(request: &Request) -> Result<Self, ErrorEnvelope> {
        let number = |name| match request.equal(name) {
            Some(Value::Int(number)) => usize::try_from(*number).ok(),
            _ => None,
        };
        let max_depth = number("max_depth");
        let mut scope = Self {
            start: PathBuf::from("/"),
            prefix: None,
            max_depth,
        };
        if let Some(path) = request.equal("path").and_then(Value::as_str) {
            scope.start = PathBuf::from(path);
            scope.max_depth = Some(0);
            return Ok(scope);
        }
        if let Some(dir) = request.equal("dir").and_then(Value::as_str) {
            scope.start = PathBuf::from(dir);
            scope.max_depth = Some(1);
            return Ok(scope);
        }
        for term in &request.terms {
            let pattern = term.value.as_str().unwrap_or("");
            match (term.column.as_str(), term.op) {
                // What is in a folder has the name of the folder in front.
                ("path" | "dir", Op::Glob) => {
                    let fixed = pattern.split(['*', '?', '[']).next().unwrap_or("");
                    // Everything below the last directory that is certain.
                    let certain = fixed.rfind('/').map_or(0, |i| i + 1);
                    // Of two patterns the one that says more.
                    if certain > scope.start.as_os_str().len() {
                        scope.start = PathBuf::from(&fixed[..certain]);
                    }
                }
                ("path" | "dir", Op::Like) => {
                    let fixed = pattern.split(['%', '_']).next().unwrap_or("");
                    if fixed.len() >= scope.prefix.as_ref().map_or(0, String::len) {
                        scope.prefix = Some(fixed.to_ascii_lowercase());
                    }
                }
                _ => {}
            }
        }
        let has_start = scope.start.as_os_str().len() > 1;
        let has_prefix = scope.prefix.as_ref().is_some_and(|prefix| prefix.len() > 1);
        let named = request.equal("name").is_some();
        let asked = number("full_scan") == Some(1);
        if has_start || has_prefix || named || asked || max_depth.is_some() {
            if !scope.start.has_root() {
                scope.start = PathBuf::from("/");
            }
            return Ok(scope);
        }
        Err(ErrorEnvelope::new(
            UNBOUNDED,
            Category::Validation,
            "This would read the whole disk.",
            "Add WHERE path LIKE '/etc/%', or name = '...', or dir = '/etc', or max_depth = 2. \
             If you do want everything, add full_scan = 1.",
        )
        .exit(2))
    }

    /// Whether nothing outside of `dir` can match.
    fn is_inside(&self, dir: &Path) -> bool {
        let dir = format!("{}/", dir.to_string_lossy()).to_ascii_lowercase();
        let prefix = self.prefix.as_ref();
        prefix.is_some_and(|prefix| prefix.starts_with(&dir))
    }

    /// Whether something at or below `dir` can match.
    fn leads_somewhere(&self, dir: &str) -> bool {
        let Some(prefix) = &self.prefix else {
            return true;
        };
        let dir = format!("{}/", dir.trim_end_matches('/')).to_ascii_lowercase();
        dir.starts_with(prefix.as_str()) || prefix.starts_with(&dir)
    }
}

/// The directory in front of the first of the `signs` of a pattern.
fn directory<'a>(pattern: &'a str, signs: &[char]) -> &'a Path {
    let fixed = pattern.split(signs).next().unwrap_or("");
    let end = fixed.rfind('/').unwrap_or(0);
    Path::new(fixed.get(..end.max(1)).unwrap_or(""))
}

impl Scope {
    /// Where to begin, and how deep that is below `start`. This is one place, or for an
    /// agent task the parts of it that are `within` what it may see.
    fn starts(
        &self,
        request: &Request,
        scan: &Scan,
    ) -> Result<Vec<(PathBuf, usize)>, ErrorEnvelope> {
        // `/etc/` and `/etc` are the same place; `/` stays.
        let start: PathBuf = self.start.components().collect();
        let Some(within) = &request.within else {
            return Ok(vec![(start, 0)]);
        };
        // `/srv/../etc` begins with `/srv` and is not in it.
        let plain = |path: &Path| {
            let mut parts = path.components();
            path.has_root()
                && parts.all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
        };
        let mut sorted: Vec<_> = within.iter().filter(|path| plain(path)).collect();
        sorted.sort();
        // One inside another would give every row twice.
        let mut roots: Vec<&PathBuf> = Vec::new();
        for path in sorted {
            if !roots.iter().any(|root| path.starts_with(root)) {
                roots.push(path);
            }
        }
        let mut starts = Vec::new();
        if !plain(&start) {
            // Then it is nowhere.
        } else if roots.iter().any(|root| start.starts_with(root)) {
            starts.push((start, 0));
        } else {
            let depth = |path: &Path| path.components().count();
            let inside = roots.iter().filter(|root| root.starts_with(&start));
            let wanted = inside.filter(|root| self.leads_somewhere(&root.to_string_lossy()));
            starts.extend(wanted.map(|root| (root.to_path_buf(), depth(root) - depth(&start))));
            let whole = roots.iter().any(|root| self.is_inside(root));
            if !starts.is_empty() && !whole {
                let all: Vec<_> = starts.iter().map(|(root, _)| root.as_path()).collect();
                scan.limit(format!("files at or below {}", list(&all)));
            }
        }
        if starts.is_empty() {
            let mut terms = request.terms.iter();
            let place = terms.find(|term| ["path", "dir"].contains(&term.column.as_str()));
            let place = place.and_then(|term| term.value.as_str().map(|text| (term.op, text)));
            // Of a pattern, the last directory that is certain.
            let wanted = place.map(|(op, text)| match op {
                Op::Like => directory(text, &['%', '_']),
                Op::Glob => directory(text, &['*', '?', '[']),
                _ => Path::new(text),
            });
            let wanted = wanted.filter(|path| plain(path) && path.parent().is_some());
            let roots: Vec<_> = roots.iter().map(|root| root.as_path()).collect();
            let asked = place.map_or("files", |(_, text)| text);
            return Err(outside(asked, wanted, &roots));
        }
        let most = self.max_depth.unwrap_or(usize::MAX);
        starts.retain(|(_, depth)| *depth <= most);
        Ok(starts)
    }
}

/// How to get at files.
#[derive(Debug, Clone, Copy)]
enum Reach {
    /// By their path, as every program does.
    Free,
    /// Not through any symbolic link. An agent task can put links into its directories, at
    /// any moment, and must not lead this daemon out of them.
    NoLinks,
}

impl Reach {
    fn of(request: &Request) -> Self {
        match request.within {
            None => Self::Free,
            Some(_) => Self::NoLinks,
        }
    }

    /// Call `work` with a path for what is at `path` now. A link itself is not followed.
    fn at<T>(
        self,
        path: &Path,
        work: impl FnOnce(&Path) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        match self {
            Self::Free => work(path),
            Self::NoLinks => {
                let file = open_without_links(path)?;
                // This names the open file, whatever happens to its path.
                work(Path::new(&format!("/proc/self/fd/{}", file.as_raw_fd())))
            }
        }
    }

    fn metadata(self, path: &Path) -> std::io::Result<std::fs::Metadata> {
        match self {
            Self::Free => std::fs::symlink_metadata(path),
            Self::NoLinks => self.at(path, |file| std::fs::metadata(file)),
        }
    }
}

/// Open an absolute path name by name, so that no link on the way is followed. `openat2`
/// could do this in one call, but `RestrictSUIDSGID=` in a systemd unit forbids that call.
fn open_without_links(path: &Path) -> std::io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut parts = path.components().peekable();
    if parts.next() != Some(Component::RootDir) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut file = open("/", flags, Mode::empty())?;
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        // All but the last have to be directories, and a link is none.
        let kind = parts.peek().map_or(OFlags::empty(), |_| OFlags::DIRECTORY);
        file = openat(&file, name, flags | kind, Mode::empty())?;
    }
    Ok(file)
}

struct Found {
    path: PathBuf,
    meta: std::fs::Metadata,
}

/// Goes through directories one by one. Does not follow symbolic links.
struct Walk {
    scope: Scope,
    reach: Reach,
    scan: Arc<Scan>,
    /// Still to be read, with their depth.
    dirs: Vec<(PathBuf, usize)>,
    ready: Vec<Found>,
}

impl Walk {
    fn new(files: &Files, request: &Request, scan: Arc<Scan>) -> Result<Self, ErrorEnvelope> {
        let (own, system) = &files.mounts;
        scan.hidden.get_or_init(|| hidden(own, system));
        let scope = Scope::of(request)?;
        let starts = scope.starts(request, &scan)?;
        let mut walk = Self {
            ready: Vec::new(),
            dirs: Vec::new(),
            reach: Reach::of(request),
            scope,
            scan,
        };
        for (start, depth) in starts {
            // Where links on the way to it lead decides whose folder that is.
            let real = match walk.reach {
                Reach::Free => follow(&start).0,
                Reach::NoLinks => start.clone(),
            };
            if walk.is_hidden(&real) {
                continue;
            }
            match walk.reach.metadata(&start) {
                Ok(meta) => walk.found(start, meta, depth),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    walk.scan.deny(&start);
                }
                Err(_) => {} // There is nothing.
            }
        }
        Ok(walk)
    }

    /// Whether only this daemon has what it sees at `path`. Then the answer says so.
    fn is_hidden(&self, path: &Path) -> bool {
        let mut hidden = self.scan.hidden.get().into_iter().flatten();
        let place = hidden.find(|place| path.starts_with(place));
        if let Some(place) = place {
            self.scan.deny(place);
        }
        place.is_some()
    }

    fn found(&mut self, path: PathBuf, meta: std::fs::Metadata, depth: usize) {
        let deeper = self.scope.max_depth.map_or(true, |most| depth < most);
        let text = path.to_string_lossy();
        if self.scope.leads_somewhere(&text) && self.is_hidden(&path) {
            return;
        }
        // `path LIKE '/proc/%'` names a place as well as `dir = '/proc'` does.
        let inside = format!("{text}/").to_ascii_lowercase();
        let prefix = self.scope.prefix.as_deref().unwrap_or("");
        let named = path == self.scope.start || prefix.starts_with(&inside);
        // A link is only followed if it was named: /bin is one on Debian.
        let follow = named && matches!(self.reach, Reach::Free);
        let is_dir = meta.is_dir() || (follow && meta.is_symlink() && path.is_dir());
        let real = named || !NOT_FILES.contains(&text.as_ref());
        if is_dir && deeper && real && self.scope.leads_somewhere(&text) {
            self.dirs.push((path.clone(), depth + 1));
        }
        // Others cannot be in the answer, so they do not count for its trust either.
        if text.to_ascii_lowercase().starts_with(prefix) {
            self.ready.push(Found { path, meta });
        }
    }

    fn read(&mut self, dir: &Path, depth: usize) {
        let entries = match self.reach.at(dir, |dir| std::fs::read_dir(dir)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                self.scan.deny(dir);
                return;
            }
            Err(_) => {
                Scan::count(&self.scan.vanished);
                return;
            }
        };
        for entry in entries.flatten() {
            match entry.metadata() {
                Ok(meta) => self.found(dir.join(entry.file_name()), meta, depth),
                Err(_) => Scan::count(&self.scan.vanished),
            }
        }
    }
}

impl Iterator for Walk {
    type Item = Found;

    fn next(&mut self) -> Option<Found> {
        loop {
            if let Some(found) = self.ready.pop() {
                return Some(found);
            }
            if self.scan.is_late() {
                return None;
            }
            let (dir, depth) = self.dirs.pop()?;
            self.read(&dir, depth);
        }
    }
}

fn kind(meta: &std::fs::Metadata) -> &'static str {
    let kind = meta.file_type();
    if kind.is_file() {
        "file"
    } else if kind.is_dir() {
        "dir"
    } else if kind.is_symlink() {
        "symlink"
    } else if kind.is_socket() {
        "socket"
    } else if kind.is_fifo() {
        "fifo"
    } else if FileType::from_raw_mode(meta.mode()) == FileType::BlockDevice {
        "block"
    } else {
        "char"
    }
}

fn mode(meta: &std::fs::Metadata) -> Value {
    format!("{:04o}", meta.mode() & 0o7777).into()
}

/// Find out how far a file can be trusted, and count that for the whole answer.
fn judge(files: &Files, found: &Found, reach: Reach, scan: &Scan) -> Verdict {
    // Asked only if everything else speaks for the file, because the lists are long.
    let packaged = |dir: &Path| {
        let dir = dir.to_string_lossy();
        let name = if dir == "/" { "/." } else { dir.as_ref() };
        files.all_owners(scan).contains_key(name)
    };
    let look = |place: &Path| {
        let attribute = |name: &str, buffer: &mut [u8]| match reach {
            Reach::Free => lgetxattr(place, name, buffer),
            // This leads to the open file, also if that is a link.
            Reach::NoLinks => getxattr(place, name, buffer),
        };
        let file = File {
            path: &found.path,
            meta: &found.meta,
            attribute: &attribute,
            digest: &|| digest(&found.path, reach, scan),
        };
        let mut judge = scan.judge.lock().unwrap_or_else(|e| e.into_inner());
        Ok(judge.judge(&file, &packaged))
    };
    let verdict = reach.at(&found.path, look);
    let verdict = verdict.unwrap_or_else(|_| Verdict::unknown());
    scan.taint(verdict.mark);
    verdict
}

/// The level for a file that has a tag.
fn tagged(verdict: &Verdict) -> Value {
    let level = verdict.tagged.then(|| verdict.mark.level().name());
    level.into()
}

const DIGEST_HINT: &str = "Root gets it with: sha256sum PATH";

/// `None` if it cannot be read or the time is up before the end.
fn digest(path: &Path, reach: Reach, scan: &Scan) -> Option<String> {
    let opened = |path: &Path| {
        // It may be another one by now, and opening a pipe can take for ever.
        if !std::fs::metadata(path)?.is_file() {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        std::fs::File::open(path)
    };
    let mut file = reach.at(path, opened).ok()?;
    let mut hash = Sha256::default();
    let mut buffer = vec![0; 256 * 1024];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => return Some(hash.finish()),
            count => hash.update(&buffer[..count]),
        }
        if scan.is_late() {
            return None;
        }
    }
}

fn narrows(column: &str, op: Op) -> bool {
    matches!(
        (column, op),
        ("path" | "dir", Op::Eq | Op::Like | Op::Glob) | ("name", Op::Eq)
    )
}

impl Table for Files {
    fn name(&self) -> &'static str {
        "files"
    }

    fn about(&self) -> &'static str {
        "Files, directories and links as they are now. Needs a path, a name or a depth."
    }

    fn columns(&self) -> &[Column] {
        &FILE_COLUMNS
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        narrows(column, op)
    }

    fn key(&self) -> &'static [&'static str] {
        &["path"]
    }

    fn times(&self) -> &'static [&'static str] {
        &["mtime", "ctime"]
    }

    fn for_tasks(&self) -> ForTasks {
        ForTasks::Paths
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let reach = Reach::of(request);
        let walk = Walk::new(self, request, Arc::clone(scan))?;
        let producer = self.producers(request, scan)?;
        let with_digest = request.uses("sha256");
        let files = self.clone();
        let now = now_seconds();
        let scan = Arc::clone(scan);
        Ok(Box::new(walk.map(move |found| {
            let verdict = judge(&files, &found, reach, &scan);
            let Found { path, meta } = found;
            let text = path.to_string_lossy().into_owned();
            let name = path.file_name().map(OsString::from).unwrap_or_default();
            let dir = path.parent().map(|dir| dir.to_string_lossy().into_owned());
            let sum = (with_digest && meta.is_file())
                .then(|| digest(&path, reach, &scan))
                .flatten();
            if with_digest && meta.is_file() && sum.is_none() && !scan.is_late() {
                scan.unreadable("files.sha256", DIGEST_HINT);
            }
            vec![
                text.clone().into(),
                name.to_string_lossy().into_owned().into(),
                dir.into(),
                kind(&meta).into(),
                meta.size().into(),
                mode(&meta),
                meta.uid().into(),
                meta.gid().into(),
                meta.ino().into(),
                meta.dev().into(),
                utc(meta.mtime()).into(),
                utc(meta.ctime()).into(),
                sum.into(),
                producer(&text),
                tagged(&verdict),
                verdict.origin.into(),
                Value::Null,
                (now - meta.mtime()).into(),
                Value::Null,
                Value::Null,
            ]
        })))
    }
}

impl Table for Dirs {
    fn name(&self) -> &'static str {
        "dirs"
    }

    fn about(&self) -> &'static str {
        "Directories and how many entries they have. Needs a path or a depth."
    }

    fn columns(&self) -> &[Column] {
        &DIR_COLUMNS
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        narrows(column, op)
    }

    fn key(&self) -> &'static [&'static str] {
        &["path"]
    }

    fn times(&self) -> &'static [&'static str] {
        &["mtime"]
    }

    fn for_tasks(&self) -> ForTasks {
        ForTasks::Paths
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        let reach = Reach::of(request);
        let walk = Walk::new(&self.files, request, Arc::clone(scan))?;
        let producer = self.files.producers(request, scan)?;
        let files = self.files.clone();
        let scan = Arc::clone(scan);
        let with_count = request.uses("entry_count");
        Ok(Box::new(walk.filter(|found| found.meta.is_dir()).map(
            move |found| {
                let verdict = judge(&files, &found, reach, &scan);
                let Found { path, meta } = found;
                let text = path.to_string_lossy().into_owned();
                let entries = || match reach.at(&path, |dir| std::fs::read_dir(dir)) {
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                        scan.deny(&path);
                        None
                    }
                    entries => entries.ok(),
                };
                let count = with_count.then(entries).flatten();
                vec![
                    text.clone().into(),
                    count.map(|entries| entries.count() as u64).into(),
                    mode(&meta),
                    utc(meta.mtime()).into(),
                    producer(&text),
                    tagged(&verdict),
                    Value::Null,
                    Value::Null,
                ]
            },
        )))
    }
}
