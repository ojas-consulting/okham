//! A note does not outlive what it is about (ST-CTX.7).
//!
//! `objstored` says which files and packages have changed (`changes.since`), and `rollbackd`
//! what was undone. Before anybody gets notes, what has changed until then is known here. When
//! nobody has watched for a while, the files themselves say when they were written.
//!
//! In doubt a note goes: reading something again costs less than believing what is no longer
//! true. But a note that was written after the change stays, because that is what an agent does
//! all the time: it changes a file and notes what it did.

use crate::compact::PART;
use crate::item::Kind;
use crate::shelf::Objstore;
use crate::store::{one_name, sql, Store};
use okham_core::ids::{PlanId, SnapshotId, TaskId};
use okham_core::ipc::{json_object, parse_json, Json};
use okham_core::schema::Timestamp;
use okham_databus::error::ErrorEnvelope;
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::{BTreeSet, HashSet};
use std::fmt::Debug;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// `objstored` forgets after an hour what nobody asks for.
const ASK_AGAIN: Duration = Duration::from_secs(600);
/// So many paths are in one question.
const AT_ONCE: usize = 500;
/// The clock of files is up to so many nanoseconds behind.
const LAG: u64 = 20_000_000;
/// The most entries of a directory that are looked at.
const MOST: usize = 5_000;

type Result<T> = std::result::Result<T, ErrorEnvelope>;

/// Knows what has changed.
pub trait Feed: Debug + Send {
    /// The answer of `changes.since`. The paths are watched from then on. Without any: every
    /// change after `cursor`.
    ///
    /// # Errors
    ///
    /// Fails when nobody answers.
    fn since(&self, cursor: Option<&str>, paths: &[String]) -> std::result::Result<Json, String>;
}

impl Feed for Objstore {
    fn since(&self, cursor: Option<&str>, paths: &[String]) -> std::result::Result<Json, String> {
        let mut params = vec![("limit".to_string(), 1000.into())];
        if let Some(cursor) = cursor {
            params.push(("cursor".to_string(), cursor.into()));
        }
        if !paths.is_empty() {
            let paths = paths.iter().map(|path| path.as_str().into()).collect();
            params.push(("path_prefixes".to_string(), Json::Array(paths)));
        }
        self.call("changes.since", Json::Object(params))
    }
}

/// Who is asked, and what for.
#[derive(Debug)]
pub(crate) struct Follow {
    feed: Box<dyn Feed>,
    dpkg: PathBuf,
    asked: HashSet<String>,
    asked_at: Option<Instant>,
    unwatched: BTreeSet<String>,
}

/// What became of a round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Synced {
    /// So many notes no longer hold.
    pub outdated: u64,
    /// Why nobody could be asked. Then the files themselves were looked at.
    pub trouble: Option<String>,
    /// Nobody will say when these change. A note about them needs a `ttl_s`.
    pub unwatched: Vec<String>,
}

/// An undo, as `rollbackd` tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undone {
    /// The state that it went back to,
    pub snapshot_id: SnapshotId,
    /// when that was,
    pub since: String,
    /// and when it went back.
    pub at: String,
    /// Whose work was undone.
    pub task_id: Option<TaskId>,
    /// The plan.
    pub plan_id: Option<PlanId>,
    /// The files that are as before.
    pub files: Vec<String>,
    /// The packages.
    pub packages: Vec<String>,
    /// The units.
    pub units: Vec<String>,
    /// There were too many to name all of them.
    pub more: bool,
}

impl Undone {
    /// As it is sent.
    pub fn to_json(&self) -> Json {
        let list = |names: &[String]| {
            let names = names.iter().map(|name| name.as_str().into());
            Json::Array(names.collect())
        };
        json_object([
            ("snapshot_id", self.snapshot_id.as_str().into()),
            ("since", self.since.as_str().into()),
            ("at", self.at.as_str().into()),
            ("task_id", self.task_id.as_ref().map(TaskId::as_str).into()),
            ("plan_id", self.plan_id.as_ref().map(PlanId::as_str).into()),
            ("files", list(&self.files)),
            ("packages", list(&self.packages)),
            ("units", list(&self.units)),
            ("more", self.more.into()),
        ])
    }

    /// Read it.
    ///
    /// # Errors
    ///
    /// Says what is wrong with it.
    pub fn from_json(json: &Json) -> std::result::Result<Self, String> {
        let known = [
            "snapshot_id",
            "since",
            "at",
            "task_id",
            "plan_id",
            "files",
            "packages",
            "units",
            "more",
        ];
        let fields = crate::read::Fields::of(json, &known)?;
        let list = |name: &str| match fields.get(name) {
            Some(Json::Array(names)) => {
                let names = names.iter().map(|one| one.as_str().map(str::to_string));
                let names: Option<Vec<String>> = names.collect();
                names.ok_or_else(|| format!("{name}: has something else than text"))
            }
            _ => Err(format!("{name}: is not a list")),
        };
        let time = |name: &str| {
            let time = fields.time(name)?;
            time.ok_or_else(|| format!("{name}: is null"))
        };
        Ok(Self {
            snapshot_id: fields.id("snapshot_id", SnapshotId::parse)?,
            since: time("since")?,
            at: time("at")?,
            task_id: fields.optional_id("task_id", TaskId::parse)?,
            plan_id: fields.optional_id("plan_id", PlanId::parse)?,
            files: list("files")?,
            packages: list("packages")?,
            units: list("units")?,
            more: fields.get("more") == Some(&true.into()),
        })
    }
}

/// What has to be known of a note.
struct Subject {
    mem_id: String,
    created_at: String,
    refs: Vec<String>,
    epoch: Option<String>,
    task: Option<String>,
    fact: bool,
}

const SUBJECT: &str = "mem_id, created_at, source_refs, snapshot_epoch, task_id, kind";

fn subject(row: &rusqlite::Row<'_>) -> rusqlite::Result<Subject> {
    let refs: String = row.get(2)?;
    let refs = match parse_json(&refs) {
        Ok(Json::Array(refs)) => refs,
        _ => Vec::new(),
    };
    let refs = refs.iter().filter_map(Json::as_str).map(str::to_string);
    Ok(Subject {
        mem_id: row.get(0)?,
        created_at: row.get(1)?,
        refs: refs.collect(),
        epoch: row.get(3)?,
        task: row.get(4)?,
        fact: row.get::<_, String>(5)? == Kind::Fact.name(),
    })
}

/// Where the files are that a reference is about.
fn places(reference: &str) -> Vec<String> {
    if let Some(path) = one_name(reference).strip_prefix("file:") {
        return vec![path.to_string()];
    }
    let Some(unit) = reference.strip_prefix("unit:") else {
        return Vec::new();
    };
    vec![
        format!("/etc/systemd/system/{unit}"),
        format!("/etc/systemd/system/{unit}.d"),
        format!("/usr/lib/systemd/system/{unit}"),
    ]
}

/// `/` or `/var` change all the time, and have more folders than anybody can watch.
fn is_too_wide(place: &str) -> bool {
    place.matches('/').count() < 2
}

fn is_plain(place: &str) -> bool {
    let odd = |part: &str| part.is_empty() || part == "." || part == "..";
    place.starts_with('/') && !place[1..].split('/').any(odd)
}

fn is_below(path: &str, dir: &str) -> bool {
    path == dir
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// When something was written, as in a note, and a little later than the file says.
fn time_of(seconds: i64, nanos: i64) -> String {
    let nanos = seconds.max(0).unsigned_abs() * 1_000_000_000 + nanos.max(0).unsigned_abs();
    Timestamp::from_parts(nanos + LAG, 0).to_rfc3339()
}

/// The last change of a file, or of everything in a directory. `None`: nobody can tell.
fn written(path: &Path, left: &mut usize) -> Option<String> {
    *left = left.checked_sub(1)?;
    let about = match fs::symlink_metadata(path) {
        Ok(about) => about,
        // The directory says when something was taken out of it, or that it never was there.
        Err(error) if matches!(error.kind(), ErrorKind::NotFound) => {
            let mut above = path.ancestors().skip(1);
            let above = above.find_map(|dir| fs::metadata(dir).ok())?;
            return Some(time_of(above.mtime(), above.mtime_nsec()));
        }
        Err(_) => return None,
    };
    let mut last = time_of(about.ctime(), about.ctime_nsec());
    if about.is_symlink() {
        if let Ok(target) = fs::metadata(path) {
            last = last.max(time_of(target.ctime(), target.ctime_nsec()));
        }
    }
    if about.is_dir() {
        for entry in fs::read_dir(path).ok()? {
            last = last.max(written(&entry.ok()?.path(), left)?);
        }
    }
    Some(last)
}

/// When `dpkg` last did something to a package.
fn installed(dpkg: &Path, name: &str) -> Option<String> {
    let of = |file: PathBuf| {
        let about = fs::metadata(file).ok()?;
        Some(time_of(about.mtime(), about.mtime_nsec()))
    };
    let known = || {
        let (one, many) = (format!("{name}.list"), format!("{name}:"));
        fs::read_dir(dpkg.join("info")).ok()?.find_map(|entry| {
            let file = entry.ok()?.file_name().into_string().ok()?;
            let is_it = file == one || (file.starts_with(&many) && file.ends_with(".list"));
            is_it.then(|| of(dpkg.join("info").join(file)))?
        })
    };
    let exact = of(dpkg.join("info").join(format!("{name}.list")));
    exact.or_else(known).or_else(|| of(dpkg.join("status")))
}

/// Why the files of a note say that it is out of date, if nobody has watched them.
fn look(note: &Subject, dpkg: &Path, about: &dyn Fn(&str) -> bool) -> Option<String> {
    let old = |time: Option<String>, what: &str| match time {
        Some(time) if time < note.created_at => None,
        Some(_) => Some(format!("{what} has changed")),
        None => Some(format!("nobody can tell whether {what} has changed")),
    };
    note.refs.iter().find_map(|source| {
        if let Some(name) = source.strip_prefix("package:") {
            return about(source).then(|| old(installed(dpkg, name), source))?;
        }
        let places = places(source).into_iter();
        let mut places = places.filter(|place| !is_too_wide(place) && about(place));
        places.find_map(|place| old(written(Path::new(&place), &mut MOST.clone()), &place))
    })
}

/// A change that `objstored` has seen.
struct Event {
    name: String,
    gone: bool,
    file: bool,
}

impl Event {
    fn read(json: &Json) -> Option<Self> {
        let text = |name: &str| json.get(name).and_then(Json::as_str);
        let file = text("table")? == "files";
        Some(Self {
            name: text(if file { "path" } else { "uri" })?.to_string(),
            gone: text("what")? == "gone",
            file,
        })
    }

    fn concerns(&self, note: &Subject) -> bool {
        if !self.file {
            return note.refs.contains(&self.name);
        }
        let mut places = note.refs.iter().flat_map(|source| places(source));
        let touched = places.any(|place| {
            !is_too_wide(&place)
                && (is_below(&self.name, &place) || (self.gone && is_below(&place, &self.name)))
        });
        // The news can be a moment late, and the note be about what is there now.
        touched
            && written(Path::new(&self.name), &mut 1).map_or(true, |time| time >= note.created_at)
    }
}

fn list<'a>(answer: &'a Json, name: &str) -> &'a [Json] {
    match answer.get(name) {
        Some(Json::Array(list)) => list,
        _ => &[],
    }
}

/// Take what `why` says out of the notes that hold. Gives back how many.
fn mark(t: &Transaction<'_>, why: &dyn Fn(&Subject) -> Option<String>) -> rusqlite::Result<u64> {
    let mut set =
        t.prepare_cached("UPDATE items SET stale_why = ?, superseded_by = NULL WHERE mem_id = ?")?;
    let mut parts = t.prepare_cached(&format!(
        "SELECT {SUBJECT} FROM items WHERE superseded_by = ? AND stale_why = ? AND tier <> 'raw'"
    ))?;
    let mut fresh = t.prepare_cached(&format!(
        "SELECT {SUBJECT} FROM items WHERE stale_why IS NULL"
    ))?;
    let fresh: Vec<Subject> = fresh
        .query_map([], subject)?
        .collect::<rusqlite::Result<_>>()?;
    let mut known: HashSet<String> = HashSet::new();
    let mut next: Vec<(String, String)> = Vec::new();
    for note in &fresh {
        if let Some(why) = why(note) {
            next.push((note.mem_id.clone(), why));
        }
    }
    let mut count = 0;
    while let Some((id, reason)) = next.pop() {
        if !known.insert(id.clone()) {
            continue;
        }
        set.execute(params![reason, id])?;
        count += 1;
        // What was made of it goes too.
        for note in fresh.iter().filter(|note| note.refs.contains(&id)) {
            next.push((note.mem_id.clone(), format!("{id} no longer holds")));
        }
        // It could be a summary. What is not concerned holds as before.
        let mut summaries = vec![id];
        while let Some(summary) = summaries.pop() {
            let of = parts.query_map([summary.as_str(), PART], subject)?;
            for part in of.collect::<rusqlite::Result<Vec<_>>>()? {
                let reason = why(&part);
                if reason.is_some() {
                    summaries.push(part.mem_id.clone());
                }
                set.execute(params![reason, part.mem_id])?;
            }
        }
    }
    Ok(count)
}

/// Whether a note about this would have gone if it had changed. `unwatched`: what nobody sees.
pub(crate) fn is_watched(reference: &str, unwatched: &[String]) -> bool {
    let places = places(reference);
    let seen = |place: &String| !is_too_wide(place) && !unwatched.contains(place);
    reference.starts_with("package:") || (!places.is_empty() && places.iter().all(seen))
}

impl Store {
    /// Ask this one from now on what has changed. `dpkg`: `/var/lib/dpkg`.
    pub fn follow(&mut self, feed: Box<dyn Feed>, dpkg: &Path) {
        self.follow = Some(Follow {
            feed,
            dpkg: dpkg.to_path_buf(),
            asked: HashSet::new(),
            asked_at: None,
            unwatched: BTreeSet::new(),
        });
    }

    /// Ask what has changed, and take the notes about it out. It is done before every answer.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work, not when nobody can be asked.
    pub fn sync(&mut self) -> Result<Synced> {
        self.sync_with(&[])
    }

    /// The same, and watch what a new note is about.
    pub(crate) fn sync_with(&mut self, sources: &[String]) -> Result<Synced> {
        let Some(mut follow) = self.follow.take() else {
            return Ok(Synced::default());
        };
        let result = self.ask(&mut follow, sources);
        let mut synced = Synced {
            unwatched: follow.unwatched.iter().cloned().collect(),
            ..Synced::default()
        };
        let result = result.map(|(outdated, trouble)| {
            (synced.outdated, synced.trouble) = (outdated, trouble);
            synced
        });
        self.follow = Some(follow);
        result
    }

    fn ask(&mut self, follow: &mut Follow, sources: &[String]) -> Result<(u64, Option<String>)> {
        let cursor = "SELECT cursor FROM followed";
        let cursor = self.connection.query_row(cursor, [], |row| row.get(0));
        let mut cursor: Option<String> = cursor.optional().map_err(sql)?;
        let mut outdated = 0;
        // First everything that is new, without words about paths: with them, other changes
        // would be left out and never come again.
        if cursor.is_some() {
            loop {
                let answer = match follow.feed.since(cursor.as_deref(), &[]) {
                    Ok(answer) => answer,
                    Err(trouble) => return self.look_at_all(follow, trouble),
                };
                let events = list(&answer, "events").iter().filter_map(Event::read);
                let events: Vec<Event> = events.collect();
                let missed = !list(&answer, "gaps").is_empty();
                let next = answer.get("next_cursor").and_then(Json::as_str);
                let next = next.map(str::to_string).or(cursor);
                if !events.is_empty() || missed {
                    let dpkg = &follow.dpkg;
                    outdated += self.outdate(next.as_deref(), &|note| {
                        let event = events.iter().find(|event| event.concerns(note));
                        let event = event.map(|event| format!("{} has changed", event.name));
                        event.or_else(|| missed.then(|| look(note, dpkg, &|_| true))?)
                    })?;
                }
                if missed {
                    // Whoever has missed something does not watch for it either.
                    follow.asked_at = None;
                }
                cursor = next;
                if answer.get("more") != Some(&true.into()) {
                    break;
                }
            }
        }
        let again = follow
            .asked_at
            .map_or(true, |last| last.elapsed() > ASK_AGAIN);
        let mut paths: BTreeSet<String> = sources.iter().flat_map(|one| places(one)).collect();
        if again {
            follow.asked.clear();
            follow.unwatched.clear();
            paths.extend(self.about().map_err(sql)?);
        }
        let (wide, paths): (Vec<_>, Vec<_>) = paths
            .into_iter()
            .filter(|path| is_plain(path) || path == "/")
            .partition(|path| is_too_wide(path));
        follow.unwatched.extend(wide);
        let paths: Vec<String> = paths
            .into_iter()
            .filter(|path| !follow.asked.contains(path))
            .collect();
        let first = cursor.is_none();
        let mut unseen: HashSet<String> = HashSet::new();
        // Without any paths it still gives the first cursor, and packages are compared from then.
        let chunks = paths.chunks(AT_ONCE).map(<[String]>::to_vec);
        let none = (first && paths.is_empty()).then(Vec::new);
        for chunk in chunks.chain(none) {
            let answer = match follow.feed.since(cursor.as_deref(), &chunk) {
                Ok(answer) => answer,
                Err(trouble) => return self.look_at_all(follow, trouble),
            };
            for gap in list(&answer, "gaps") {
                let of = |name: &str| gap.get(name).and_then(Json::as_str);
                match (of("path"), of("table")) {
                    (Some(path), _) => drop(unseen.insert(path.to_string())),
                    (None, Some(_)) => drop(unseen.insert("packages".to_string())),
                    (None, None) => unseen.extend(chunk.iter().cloned()),
                }
            }
            for blind in list(&answer, "unwatched") {
                let path = blind.get("path").and_then(Json::as_str);
                follow.unwatched.extend(path.map(str::to_string));
            }
            if cursor.is_none() {
                let next = answer.get("next_cursor").and_then(Json::as_str);
                cursor = next.map(str::to_string);
            }
            follow.asked.extend(chunk);
        }
        if again {
            follow.asked_at = Some(Instant::now());
        }
        if first || !unseen.is_empty() {
            let dpkg = &follow.dpkg;
            outdated += self.outdate(cursor.as_deref(), &|note| {
                let is_new = |about: &str| {
                    first
                        || unseen.contains(about)
                        || (about.starts_with("package:") && unseen.contains("packages"))
                };
                look(note, dpkg, &is_new)
            })?;
        }
        Ok((outdated, None))
    }

    fn look_at_all(
        &mut self,
        follow: &mut Follow,
        trouble: String,
    ) -> Result<(u64, Option<String>)> {
        follow.asked_at = None;
        let outdated = self.outdate(None, &|note| look(note, &follow.dpkg, &|_| true))?;
        Ok((outdated, Some(trouble)))
    }

    /// Everything that the notes are about.
    fn about(&self) -> rusqlite::Result<BTreeSet<String>> {
        let query = format!("SELECT {SUBJECT} FROM items WHERE stale_why IS NULL");
        let mut query = self.connection.prepare_cached(&query)?;
        let mut all = BTreeSet::new();
        for note in query.query_map([], subject)? {
            all.extend(note?.refs.iter().flat_map(|source| places(source)));
        }
        Ok(all)
    }

    /// The place in the list and what followed from it are written together.
    fn outdate(
        &mut self,
        cursor: Option<&str>,
        why: &dyn Fn(&Subject) -> Option<String>,
    ) -> Result<u64> {
        let t = self.connection.transaction().map_err(sql)?;
        let count = mark(&t, why).map_err(sql)?;
        if let Some(cursor) = cursor {
            t.execute("DELETE FROM followed", []).map_err(sql)?;
            t.execute("INSERT INTO followed VALUES (?)", [cursor])
                .map_err(sql)?;
        }
        t.commit().map_err(sql)?;
        Ok(count)
    }

    /// Something was undone. The notes about what it had become go. Gives back how many.
    ///
    /// # Errors
    ///
    /// Fails when the database does not work.
    pub fn undone(&mut self, undone: &Undone) -> Result<u64> {
        let reason = format!("it was undone: back to {}", undone.snapshot_id);
        let plan = undone.plan_id.as_ref().map(|plan| format!("plan:{plan}"));
        let task = undone.task_id.as_ref().map(TaskId::as_str);
        let is_undone = |note: &Subject| {
            // Between the snapshot and the undo.
            if note.created_at <= undone.since || note.created_at >= undone.at {
                return false;
            }
            if note.epoch.as_deref() > Some(undone.snapshot_id.as_str()) {
                return true;
            }
            let mut says = false;
            for source in &note.refs {
                let package = source.strip_prefix("package:");
                let unit = source.strip_prefix("unit:");
                let places = places(source);
                if package.is_none() && places.is_empty() {
                    continue;
                }
                says = true;
                let named = |name: Option<&str>, all: &[String]| {
                    name.is_some_and(|name| all.iter().any(|one| one == name))
                };
                let touched = places.iter().any(|place| {
                    let mut files = undone.files.iter();
                    files.any(|file| is_below(file, place) || is_below(place, file))
                });
                if undone.more
                    || touched
                    || named(package, &undone.packages)
                    || named(unit, &undone.units)
                {
                    return true;
                }
            }
            // A fact of that work that does not say what it is about could be about anything.
            let same_task = task.is_some() && note.task.as_deref() == task;
            let same_plan = plan.as_ref().is_some_and(|plan| note.refs.contains(plan));
            !says && note.fact && (same_task || same_plan)
        };
        self.outdate(None, &|note| is_undone(note).then(|| reason.clone()))
    }
}
