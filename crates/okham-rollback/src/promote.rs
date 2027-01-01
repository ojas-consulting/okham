//! Makes what is different in a clone real (ST-RLB.12, `DESIGN.md` ADR-62).
//!
//! It is an undo the other way round: the files of the clone take their places one by one, all
//! of them or none, and a crash in between is finished at the next start. A snapshot from just
//! before stays, so that the promotion itself can be taken back.
//!
//! The clone was tried in the system of a while ago. A file that others have changed since is
//! never overwritten. What they changed elsewhere stays and is named, because the clone was
//! tried without it. In a clone nothing runs, so nothing is started here either.

use crate::apply::{check, clear, prepare, without, Place, Rules, Stop};
use crate::clones::{changes, Held};
use crate::diff::{lines, packages, Diff, Open, Package};
use crate::driver::Change;
use crate::facts::{Facts, UNIT_DIRS};
use crate::in_use;
use crate::scope::is_excluded;
use crate::snapshot::{CheckOutcome, Kind};
use crate::store::{Entry, State};
use crate::together::STATUS;
use crate::tree::{self, compare, path, refine, Found, Pair};
use crate::undo::{told, Keeper, Result, UndoError, Wanted, RESTLESS};
use okham_core::ids::SnapshotId;
use okham_core::ipc::Json;
use okham_planbus::clone::{has_to_be_told, note, Real};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Its name in the journal.
pub(crate) const PROMOTE: &str = "clone.promote";
/// What is made here in a clone names the disk of the clone.
const BOOT: &str = "/boot";
/// Services write here all the time, and no command depends on it.
const QUIET: &str = "/var/lib/systemd";

/// A clone that became the system.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Promoted {
    /// The state before. An undo goes back to it. There is none if the clone had no changes.
    pub safety_id: Option<SnapshotId>,
    /// The state after. With it an undo takes back only the promotion.
    pub after_id: Option<SnapshotId>,
    /// What is different now, without logs and caches. An undo leaves those as they are.
    pub became: Diff,
    /// What of the clone is not in the system, and why.
    pub left: Vec<String>,
    /// What others have changed since the clone was made. It was tried without that.
    pub others: Vec<String>,
    /// Files in no scope. An undo does not take them back.
    pub outside: Vec<String>,
    /// Units that start at every boot from now on, and do not run yet.
    pub start: Vec<String>,
}

impl Promoted {
    /// The answer, as in `rollback.race.v1`. See [`Diff::answer`].
    pub fn answer(&self, max: usize, open: Open<'_>) -> Json {
        let safety = self.safety_id.as_ref().map(SnapshotId::as_str);
        let after = self.after_id.as_ref().map(SnapshotId::as_str);
        let became = self
            .became
            .answer(safety.unwrap_or(""), after.unwrap_or("now"), max, open);
        let mut answer = vec![
            ("safety_id", safety.into()),
            ("after_id", after.into()),
            ("became", became),
        ];
        for (key, all) in [
            ("left", &self.left),
            ("others", &self.others),
            ("outside", &self.outside),
            ("start", &self.start),
        ] {
            if !all.is_empty() {
                answer.push((key, list(all, max)));
            }
        }
        let answer = answer.into_iter();
        Json::Object(
            answer
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }
}

/// The first of them, and how many are missing.
pub(crate) fn list(all: &[String], max: usize) -> Json {
    let mut some: Vec<Json> = all
        .iter()
        .take(max)
        .map(|text| text.as_str().into())
        .collect();
    if all.len() > max {
        some.push(format!("and {} more", all.len() - max).into());
    }
    Json::Array(some)
}

fn is_restless(path: &Path) -> bool {
    RESTLESS.iter().any(|dir| path.starts_with(dir))
}

/// The files that go from a clone into the system.
struct Way {
    places: Vec<Place>,
    found: Found,
    /// Those that never do.
    excluded: Vec<Change>,
    /// Those that a program has open, and which one.
    in_use: Vec<(PathBuf, String)>,
}

impl Way {
    fn new(keeper: &Keeper, held: &Held, facts: &Facts) -> Result<Self> {
        let driver = &*keeper.driver;
        let (pairs, mut found) = changes(driver, &driver.reference(&held.base), &held.clone)?;
        let place = |pair: Pair| Place {
            scope: pair.scope,
            from: pair.old,
            to: pair.new,
        };
        let mut places: Vec<Place> = pairs.into_iter().map(place).collect();
        // One volume can be inside another, and the first one that fits counts.
        places.sort_by_key(|place| std::cmp::Reverse(place.scope.components().count()));
        let excluded = |change: &&Change| is_excluded(path(change));
        let excluded: Vec<Change> = found.changes.iter().filter(excluded).cloned().collect();
        found.changes.retain(|change| !is_excluded(path(change)));
        found.times.retain(|dir| !is_excluded(dir));
        let live = |path: &Path| driver.live(path);
        let in_use = in_use::of(&found.changes, keeper.scopes.list(), &live, facts);
        Ok(Self {
            places,
            found,
            excluded,
            in_use: in_use.into_iter().collect(),
        })
    }

    /// Why it would be wrong to go it.
    fn is_wrong(&self, held: &Held) -> Result<()> {
        let refused = |why: String| Err(UndoError::Refused(why));
        let layers = [
            &held.layers.added,
            &held.layers.modified,
            &held.layers.removed,
        ];
        let mut layers = layers.into_iter().flatten();
        let paths = self.found.changes.iter().map(path);
        if let Some(path) = paths
            .chain(layers.clone().map(PathBuf::as_path))
            .find(|path| path.starts_with(BOOT))
        {
            let path = path.display();
            return refused(format!(
                "{path}: what a clone writes to {BOOT} names the disk of the clone, and the \
                 system would not start with it"
            ));
        }
        if let Some(path) = layers.find(|path| !is_excluded(path)) {
            let path = path.display();
            return refused(format!(
                "{path}: is in a volume that is in no snapshot, so it could not be taken back"
            ));
        }
        match self.in_use.iter().find(|(path, _)| !is_restless(path)) {
            Some((path, who)) => {
                let why = format!("{who} is writing to {}", path.display());
                Err(UndoError::Busy(why))
            }
            None => Ok(()),
        }
    }

    /// Logs that are being written stay as they are.
    fn leave_logs(&mut self) -> Vec<String> {
        let mut left = Vec::new();
        for (log, who) in std::mem::take(&mut self.in_use) {
            if is_restless(&log) {
                without(&mut self.found, std::slice::from_ref(&log));
                left.push(format!("{}: {who} is writing to it", log.display()));
            }
        }
        left
    }
}

impl Keeper {
    /// Make what is different in a clone real. The kind in `wanted` does not matter.
    ///
    /// # Errors
    ///
    /// The system is as it was, unless the error says something else.
    pub fn promote(&mut self, owner: &str, wanted: Wanted, held: &Held) -> Result<Promoted> {
        let promoted = self.make_real(owner, wanted, held);
        self.driver.put_away();
        promoted
    }

    fn make_real(&mut self, owner: &str, wanted: Wanted, held: &Held) -> Result<Promoted> {
        self.is_free()?;
        let facts = self.now()?;
        let mut way = Way::new(self, held, &facts)?;
        way.is_wrong(held)?;
        let mut left: Vec<String> = lines(&way.excluded);
        let layers = [
            &held.layers.added,
            &held.layers.modified,
            &held.layers.removed,
        ];
        left.extend(
            layers
                .into_iter()
                .flatten()
                .map(|path| path.display().to_string()),
        );
        left.extend(held.aside.clone());
        for line in &mut left {
            line.push_str(": changed only in the clone");
        }
        left.extend(way.leave_logs());
        if way.found.changes.is_empty() {
            return Ok(Promoted {
                left,
                ..Promoted::default()
            });
        }
        let safety = SnapshotId::generate();
        let kind = |kind| Wanted {
            kind,
            ..wanted.clone()
        };
        self.room(&[&held.base])?;
        self.keep(owner, safety.clone(), kind(Kind::PrePromote), &facts)?;
        let done = self.go(held, &safety, &mut way);
        let (became, others, kept) = match done {
            Ok(done) => done,
            Err(error) => {
                // It is refused if the promotion has to be finished with it.
                let _ = self.discard(&safety);
                return Err(error);
            }
        };
        left.extend(kept);
        let after = SnapshotId::generate();
        let after = match self
            .now()
            .and_then(|facts| self.keep(owner, after, kind(Kind::PostStep), &facts))
        {
            Ok(snapshot) => {
                self.expire(&snapshot.snapshot_id, CheckOutcome::Promoted);
                Some(snapshot.snapshot_id)
            }
            Err(error) => {
                left.push(format!("the state after it is not kept: {error}"));
                None
            }
        };
        // Logs and caches are no news.
        way.found
            .changes
            .retain(|change| !is_restless(path(change)));
        let changes = &way.found.changes;
        let outside = |change: &&Change| !self.scopes.covers(path(change));
        let outside: Vec<Change> = changes.iter().filter(outside).cloned().collect();
        Ok(Promoted {
            outside: lines(&outside),
            start: to_start(changes, &facts),
            became: Diff {
                files: way.found.changes,
                times: way.found.times,
                ..became
            },
            others,
            safety_id: Some(safety),
            after_id: after,
            left,
        })
    }

    /// Whether a clone, if it became real, would be all that its commands did, and nothing else
    /// (ADR-47). What others have changed is for [`crate::clones::Clones::examine`]. Gives back
    /// whether it changed something only where it has layers, or nothing.
    ///
    /// # Errors
    ///
    /// Says what would be missing, or why it has to run again.
    pub fn exactly(&self, held: &Held) -> Result<bool> {
        let exactly = self.is_exact(held);
        self.driver.put_away();
        exactly
    }

    fn is_exact(&self, held: &Held) -> Result<bool> {
        self.is_free()?;
        let facts = self.now()?;
        let way = Way::new(self, held, &facts)?;
        let refused = |path: &Path, why: &str| {
            let path = path.display();
            Err(UndoError::Refused(format!("{path}: {why}")))
        };
        if way.found.changes.is_empty() && way.excluded.is_empty() {
            return Ok(true);
        }
        way.is_wrong(held)?;
        let layers = &held.layers;
        let mut layers = [&layers.added, &layers.modified, &layers.removed]
            .into_iter()
            .flatten();
        if let Some(path) = way
            .excluded
            .iter()
            .map(path)
            .chain(layers.next().map(PathBuf::as_path))
            .next()
        {
            return refused(path, "was changed only in the clone, and would be missing");
        }
        if let Some((path, who)) = way.in_use.first() {
            let why = format!("{who} is writing to {}", path.display());
            return Err(UndoError::Refused(why));
        }
        let told = |change: &&Change| {
            let is_dir = |side: &PathBuf, place: &Place| {
                let below = path(change)
                    .strip_prefix(&place.scope)
                    .unwrap_or(Path::new(""));
                tree::at(side, below)
                    .symlink_metadata()
                    .map(|file| file.is_dir())
            };
            let place = way
                .places
                .iter()
                .find(|place| path(change).starts_with(&place.scope));
            let only_dir = place.is_some_and(|place| {
                let mut sides = [&place.from, &place.to]
                    .map(|side| is_dir(side, place))
                    .into_iter()
                    .flatten();
                sides.all(|is_dir| is_dir)
            });
            has_to_be_told(path(change)) && !only_dir
        };
        match way.found.changes.iter().find(told) {
            Some(change) => refused(path(change), "a running system has to be told about it"),
            None => Ok(false),
        }
    }

    fn go(
        &mut self,
        held: &Held,
        safety: &SnapshotId,
        way: &mut Way,
    ) -> Result<(Diff, Vec<String>, Vec<String>)> {
        // Whatever can fail comes first.
        let others = self.others(held, safety, way)?;
        let became = Diff {
            packages: self.packages(held, way)?,
            ..Diff::default()
        };
        let seq = self.store.begin(PROMOTE, safety, &held.to_json())?;
        let left = self.move_in(seq, held, safety, State::Preparing, way)?;
        Ok((became, others, left))
    }

    /// Move the files. Gives back which of them did not, and why.
    fn move_in(
        &mut self,
        seq: i64,
        held: &Held,
        safety: &SnapshotId,
        state: State,
        way: &mut Way,
    ) -> Result<Vec<String>> {
        let root = self.driver.live(Path::new("/"));
        let (runner, name) = (Arc::clone(&self.runner), safety.as_str());
        let finish = state != State::Preparing;
        let paths = way.found.changes.iter().map(path);
        let must: Vec<PathBuf> = match finish {
            true => Vec::new(),
            false => paths
                .filter(|path| !is_restless(path))
                .map(Path::to_path_buf)
                .collect(),
        };
        let rules = Rules {
            keep: true,
            must: &must,
            finish,
            was_full: None,
        };
        let done = prepare(&*runner, &root, &way.places, &way.found, name, rules);
        let done = done.and_then(|mut ready| {
            if !finish {
                let noted = note(&held.dir, Real::Partly);
                noted.map_err(|error| Stop::Failed(format!("the clone: {error}")))?;
                let begun = self.store.advance(seq, State::Promoting);
                begun.map_err(|error| Stop::Failed(error.to_string()))?;
            }
            ready.swap()?;
            let kept = std::mem::take(&mut ready.kept);
            ready.finish(&root, name, true)?;
            Ok(kept)
        });
        let kept = match done {
            Ok(kept) => kept,
            // It has to be finished, so the entry stays.
            Err(stop @ Stop::Half(_)) => return Err(told(stop)),
            Err(stop) => {
                let mut times: BTreeSet<PathBuf> = way.found.times.iter().cloned().collect();
                for change in &way.found.changes {
                    times.extend(path(change).parent().map(Path::to_path_buf));
                }
                clear(&*runner, &root, &way.places, name, &times, false).map_err(told)?;
                if !finish {
                    self.store.abandon(seq)?;
                    self.note(held, Real::No)?;
                }
                return Err(told(stop));
            }
        };
        let gone = |change: &Change| !kept.iter().any(|kept| kept == path(change));
        way.found.changes.retain(gone);
        let mut left = Vec::new();
        for path in &kept {
            left.push(format!("{}: was changed by others since", path.display()));
        }
        match check(&root, &way.places, &way.found) {
            Ok(wrong) => {
                let wrong = wrong.iter().map(|path| path.display());
                left.extend(wrong.map(|path| format!("{path}: is not as in the clone")));
            }
            Err(stop) => left.push(format!("not compared with the clone: {}", told(stop))),
        }
        let mut units = way.found.changes.iter().map(path);
        if units.any(|path| UNIT_DIRS.iter().any(|dir| path.starts_with(dir))) {
            let _ = self.runner.run("systemctl", &["daemon-reload".into()]);
        }
        self.note(held, Real::Yes)?;
        self.store.advance(seq, State::Committed)?;
        self.expire(safety, CheckOutcome::Promoted);
        Ok(left)
    }

    fn note(&self, held: &Held, real: Real) -> Result<()> {
        let noted = note(&held.dir, real);
        noted.map_err(|error| UndoError::Failed(format!("the clone {}: {error}", held.clone)))
    }

    /// What others changed between the base of the clone and the promotion.
    fn others(&self, held: &Held, safety: &SnapshotId, way: &Way) -> Result<Vec<String>> {
        let (base, now) = (
            self.driver.reference(&held.base),
            self.driver.reference(safety),
        );
        let mut pairs = Vec::new();
        for place in &way.places {
            pairs.push(Pair {
                scope: place.scope.clone(),
                old: place.from.clone(),
                new: self.driver.path_in(&now, &place.scope)?,
            });
        }
        let said = self.driver.snapshot_diff(&base, Some(&now)).ok();
        let refined = said.map(|said| refine(&pairs, &said)).transpose();
        let found = match refined.map_err(UndoError::Failed)?.flatten() {
            Some(found) => found,
            None => compare(&pairs).map_err(UndoError::Failed)?,
        };
        let ours: BTreeSet<&Path> = way.found.changes.iter().map(path).collect();
        let theirs = |change: &Change| {
            let path = path(change);
            !(is_restless(path) || path.starts_with(QUIET) || ours.contains(path))
        };
        let mut others = found.changes;
        others.retain(theirs);
        Ok(lines(&others))
    }

    /// What became of packages in the clone.
    fn packages(&self, held: &Held, way: &Way) -> Result<Vec<Package>> {
        let changes = &way.found.changes;
        if !changes
            .iter()
            .any(|change| path(change) == Path::new(STATUS))
        {
            return Ok(Vec::new());
        }
        let dir = Path::new(STATUS).parent().unwrap_or(Path::new("/"));
        let base = self.driver.reference(&held.base);
        let clone = self.driver.clone_reference(&held.clone);
        let old = self.driver.path_in(&base, dir)?;
        let new = self.driver.path_in(&clone, dir)?;
        packages(&old, &new).map_err(UndoError::Failed)
    }

    /// Finish a promotion that a crash interrupted, or forget it if nothing had changed yet.
    pub(crate) fn finish_promotion(&mut self, entry: &Entry) -> Result<()> {
        let held = Held::from_json(&entry.detail);
        let held = held.map_err(|error| UndoError::Failed(format!("the journal: {error}")))?;
        let facts = self.now()?;
        let mut way = Way::new(self, &held, &facts)?;
        let root = self.driver.live(Path::new("/"));
        let (safety, times) = (&entry.snapshot_id, BTreeSet::new());
        let cleared = clear(
            &*self.runner,
            &root,
            &way.places,
            safety.as_str(),
            &times,
            false,
        );
        cleared.map_err(told)?;
        if entry.state == State::Preparing {
            self.store.abandon(entry.seq)?;
            self.note(&held, Real::No)?;
            return self.discard(safety);
        }
        way.leave_logs();
        self.move_in(entry.seq, &held, safety, entry.state, &mut way)?;
        Ok(())
    }
}

/// Units that a target wants from now on and that do not run.
fn to_start(changes: &[Change], facts: &Facts) -> Vec<String> {
    let wanted = |change: &Change| {
        let Change::Added(path) = change else {
            return None;
        };
        let dir = path.parent()?;
        let is_wanted = ["wants", "requires"]
            .map(OsStr::new)
            .contains(&dir.extension()?);
        let name = path.file_name()?.to_str()?;
        let runs = facts
            .units
            .get(name)
            .is_some_and(|unit| unit.active == "active");
        let is_unit = UNIT_DIRS.iter().any(|top| dir.starts_with(top));
        (is_wanted && is_unit && !runs).then(|| name.to_string())
    };
    let names: BTreeSet<String> = changes.iter().filter_map(wanted).collect();
    names.into_iter().collect()
}
