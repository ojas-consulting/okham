//! Takes back what a step did (ST-RLB.8, `DESIGN.md` ADR-58).
//!
//! The changes of the step are what is different between the snapshot before it and one after
//! it. Only those are changed back, in the running system. What others have changed since is
//! never overwritten: such an undo is refused, or leaves those files out and names them.
//!
//! What cannot be taken back is named, too: kernel settings, mounts, files in no scope, and
//! the files of a database that is running.

use crate::apply::{check, clear, prepare, without, Place, Rules, Stop};
use crate::clones::patiently;
use crate::diff::{lines, Diff, Open};
use crate::driver::{DriverError, StorageDriver};
use crate::facts::{Facts, UNIT_DIRS};
use crate::gc::DELETE;
use crate::in_use;
use crate::policy::GcPolicy;
use crate::promote::PROMOTE;
use crate::runner::Runner;
use crate::scope::Scopes;
use crate::settings;
use crate::snapshot::{CheckOutcome, Kind, Snapshot};
use crate::store::{Entry, State, Store, StoreError};
use crate::together::{self, PROFILES, STATUS};
use crate::tree::{self, compare_around, path, Found, Pair};
use crate::{members, number, truth};
use okham_core::ids::{PlanId, SnapshotId, StepId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_core::schema::Timestamp;
use okham_core::seams::SeamError;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CREATE: &str = "snapshot.create";
const RESTORE: &str = "snapshot.restore";
/// How long services may take until they wait for connections again.
const PATIENCE: Duration = Duration::from_secs(3);
/// How long to look for changes outside of the scopes.
const AROUND: Duration = Duration::from_millis(500);
/// These change all the time.
pub(crate) const RESTLESS: [&str; 2] = ["/var/log", "/var/cache"];
/// What Nix installed never changes and does nothing by itself.
const NIX: &str = "/nix";
/// Where an undo writes down links, before its id.
const LINKS: &str = "/var/lib/okham/rollback/links-";

/// What to do about files that somebody else has changed since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conflicts {
    /// Change nothing at all.
    Refuse,
    /// Leave those files and take back the rest.
    Keep,
}

/// Why nothing was taken back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoError {
    /// Somebody else has changed these since.
    Changed(Vec<PathBuf>),
    /// It is not the time for it.
    Busy(String),
    /// The file system did not do it.
    Driver(DriverError),
    /// The list of snapshots did not do it.
    Store(StoreError),
    /// There is too little room on the disk to change anything.
    Full(String),
    /// It would be wrong. The text says why.
    Refused(String),
    /// The snapshot does not have the packages or the Nix generation that it should have.
    Mismatch(String),
    /// Something else.
    Failed(String),
}

impl fmt::Display for UndoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UndoError::Changed(paths) => {
                let some: Vec<_> = paths
                    .iter()
                    .take(10)
                    .map(|path| path.display().to_string())
                    .collect();
                let more = match paths.len().saturating_sub(10) {
                    0 => String::new(),
                    more => format!(" and {more} more"),
                };
                let some = some.join(", ");
                write!(f, "others have changed these files since: {some}{more}")
            }
            UndoError::Full(why) => write!(f, "RLB_POOL_FULL: {why}"),
            UndoError::Mismatch(why) => write!(f, "ROLLBACK_ERROR: {why}"),
            UndoError::Busy(why) | UndoError::Refused(why) | UndoError::Failed(why) => {
                f.write_str(why)
            }
            UndoError::Driver(error) => error.fmt(f),
            UndoError::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for UndoError {}

impl From<DriverError> for UndoError {
    fn from(error: DriverError) -> Self {
        UndoError::Driver(error)
    }
}

impl From<StoreError> for UndoError {
    fn from(error: StoreError) -> Self {
        UndoError::Store(error)
    }
}

impl From<SeamError> for UndoError {
    fn from(error: SeamError) -> Self {
        UndoError::Failed(error.to_string())
    }
}

pub(crate) type Result<T> = std::result::Result<T, UndoError>;

/// What a new snapshot is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// Why it is made.
    pub kind: Kind,
    /// Whose it is.
    pub task_id: Option<TaskId>,
    /// The plan that it is made for.
    pub plan_id: Option<PlanId>,
    /// The step that it is made for.
    pub step_id: Option<StepId>,
}

/// What an undo did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Undone {
    /// The snapshot that it went back to.
    pub snapshot_id: Option<SnapshotId>,
    /// The state that it left. With this the undo itself can be taken back.
    pub safety_id: Option<SnapshotId>,
    /// Nothing has changed yet. It happens when the machine starts the next time.
    pub reboot_required: bool,
    /// What the step had changed and is as before.
    pub took_back: Diff,
    /// What happened to services: `nginx.service: stopped`.
    pub units: Vec<String>,
    /// What is still different from before, and why.
    pub left: Vec<String>,
    /// Packages or Nix generations do not fit to the files. Somebody has to look at it.
    pub error: Option<String>,
}

impl Undone {
    /// Whether everything that can be seen is as it was before the step.
    pub fn complete(&self) -> bool {
        self.left.is_empty() && !self.reboot_required && self.error.is_none()
    }

    /// The answer, as `rollback.undo.v1`. See [`Diff::answer`].
    pub fn answer(&self, max: usize, open: Open<'_>) -> Json {
        let id = |id: &Option<SnapshotId>| id.as_ref().map(SnapshotId::as_str).into();
        let name = |id: &Option<SnapshotId>| id.as_ref().map_or("", |id| id.as_str()).to_string();
        let list = |all: &[String]| {
            let mut some: Vec<Json> = all
                .iter()
                .take(max)
                .map(|text| text.as_str().into())
                .collect();
            if all.len() > max {
                some.push(format!("and {} more", all.len() - max).into());
            }
            Json::Array(some)
        };
        let (from, to) = (name(&self.snapshot_id), name(&self.safety_id));
        let mut answer = json_object([
            ("schema", "rollback.undo.v1".into()),
            ("snapshot_id", id(&self.snapshot_id)),
            ("complete", self.complete().into()),
            ("reboot_required", self.reboot_required.into()),
            ("left", list(&self.left)),
            ("units", list(&self.units)),
            ("took_back", self.took_back.answer(&from, &to, max, open)),
            ("safety_id", id(&self.safety_id)),
        ]);
        if let (Json::Object(fields), Some(error)) = (&mut answer, &self.error) {
            let error = format!("ROLLBACK_ERROR: {error}");
            fields.push(("error".to_string(), error.into()));
        }
        answer
    }
}

/// What has to be known to go on with an undo after a crash.
struct Detail {
    after: SnapshotId,
    /// Whether that was made for this undo.
    own: bool,
    conflicts: Conflicts,
    /// The boot in which it began.
    boot: String,
    /// Whether it waits for the next one.
    at_boot: bool,
    /// Units that were stopped for it.
    stopped: Vec<String>,
    /// Only what this user has is taken back, and no service is touched.
    only: Option<u32>,
    /// See [`Rules::was_full`]. After a crash memory and disk are the same again.
    was_full: Option<(i64, i64)>,
}

impl Detail {
    fn to_json(&self) -> Json {
        let stopped = self.stopped.iter().map(|unit| unit.as_str().into());
        json_object([
            ("after", self.after.as_str().into()),
            ("own", self.own.into()),
            ("keep", (self.conflicts == Conflicts::Keep).into()),
            ("boot", self.boot.as_str().into()),
            ("at_boot", self.at_boot.into()),
            ("stopped", Json::Array(stopped.collect())),
            ("only", self.only.into()),
        ])
    }

    fn from_json(json: &Json) -> std::result::Result<Self, String> {
        members(
            json,
            &["after", "own", "keep", "boot", "at_boot", "stopped", "only"],
        )?;
        let text = |key: &str| json.get(key).and_then(Json::as_str).unwrap_or("");
        let after = SnapshotId::parse(text("after")).map_err(|error| error.to_string())?;
        let stopped = match json.get("stopped") {
            Some(Json::Array(units)) => units.iter().filter_map(Json::as_str),
            _ => return Err("stopped: is not a list".to_string()),
        };
        Ok(Self {
            after,
            own: truth(json, "own")?,
            conflicts: match truth(json, "keep")? {
                true => Conflicts::Keep,
                false => Conflicts::Refuse,
            },
            boot: text("boot").to_string(),
            at_boot: truth(json, "at_boot")?,
            stopped: stopped.map(str::to_string).collect(),
            // An entry of an older version has none.
            only: match json.get("only") {
                None | Some(Json::Null) => None,
                Some(_) => {
                    let uid = u32::try_from(number(json, "only")?);
                    Some(uid.map_err(|_| "only: is no user".to_string())?)
                }
            },
            was_full: None,
        })
    }
}

/// What has to happen to services.
#[derive(Default)]
struct Services {
    stop: Vec<String>,
    /// With the word for the answer.
    restart: Vec<(String, &'static str)>,
    reload: Vec<String>,
    /// Those that only others have started since. They stay as they are.
    since: Vec<String>,
    /// They failed, and did not run before.
    forget: Vec<String>,
    /// Somebody else has changed them since.
    left: Vec<String>,
}

/// Makes snapshots, and goes back to them.
pub struct Keeper {
    pub(crate) driver: Arc<dyn StorageDriver>,
    pub(crate) runner: Arc<dyn Runner>,
    pub(crate) scopes: Scopes,
    pub(crate) store: Store,
    pub(crate) policy: GcPolicy,
    /// Where clones are that began with a snapshot.
    pub(crate) homes: Vec<PathBuf>,
    /// Whether room for an undo is set aside.
    pub(crate) reserved: bool,
}

impl Keeper {
    /// Nothing happens yet. After a start [`Keeper::recover`] has to be the first.
    pub fn new(
        driver: Arc<dyn StorageDriver>,
        runner: Arc<dyn Runner>,
        scopes: Scopes,
        store: Store,
    ) -> Self {
        Self {
            driver,
            runner,
            scopes,
            store,
            policy: GcPolicy::default(),
            homes: Vec::new(),
            reserved: false,
        }
    }

    /// The list of snapshots.
    pub fn store(&mut self) -> &mut Store {
        &mut self.store
    }

    /// Keep the state of now, together with what runs.
    ///
    /// # Errors
    ///
    /// Leaves nothing behind. [`UndoError::Full`] if there is no room for a step either.
    pub fn snapshot(&mut self, owner: &str, wanted: Wanted) -> Result<Snapshot> {
        self.room(&[])?;
        let facts = self.now()?;
        let kept = self.keep(owner, SnapshotId::generate(), wanted, &facts);
        self.driver.put_away();
        kept
    }

    /// Whether the files of the system may be changed now.
    pub(crate) fn is_free(&self) -> Result<()> {
        for entry in self.store.unfinished()? {
            let why = match entry.operation.as_str() {
                RESTORE => "another undo is not finished. It may wait for the next boot",
                PROMOTE => "a clone is becoming the system, and that is not finished",
                _ => continue,
            };
            return Err(UndoError::Busy(why.to_string()));
        }
        match in_use::packages(&|path| self.driver.live(path)) {
            Some(who) => Err(UndoError::Busy(format!("{who} is changing packages"))),
            None => Ok(()),
        }
    }

    /// Remove a snapshot that nobody needs.
    pub(crate) fn discard(&mut self, id: &SnapshotId) -> Result<()> {
        let seq = self.store.let_go(DELETE, id)?;
        let reference = self.driver.reference(id);
        // If it stays now, the entry stays too.
        patiently(|| self.driver.snapshot_delete(&reference))?;
        Ok(self.store.abandon(seq)?)
    }

    /// A state that is only kept to go back to it once more does not stay forever.
    pub(crate) fn expire(&mut self, id: &SnapshotId, outcome: CheckOutcome) {
        let is_open = |snapshot: Snapshot| snapshot.check_outcome == CheckOutcome::Pending;
        if self.store.get(id).is_ok_and(is_open) {
            // The files are in their places, whether this works or not.
            let _ = self.store.mark(id, outcome, &self.policy, Timestamp::now());
        }
    }

    pub(crate) fn now(&self) -> Result<Facts> {
        let mut facts = Facts::now(&*self.runner)?;
        facts.nix = together::links(&self.driver.live(Path::new(PROFILES)));
        Ok(facts)
    }

    fn digest_in(&self, reference: &str) -> Result<Option<String>> {
        let status = self.driver.path_in(reference, Path::new(STATUS))?;
        let dir = status.parent().unwrap_or(Path::new("/"));
        together::digest(dir).map_err(UndoError::Failed)
    }

    /// Whether it has the packages and the Nix generation that belong to its files.
    fn fits(&self, before: &Snapshot, then: &Facts, now: &Facts) -> Result<()> {
        if before.dpkg_digest_sha256.is_some()
            && self.digest_in(&before.backend_ref)? != before.dpkg_digest_sha256
        {
            let why = format!(
                "the packages in {} are not those of then",
                before.snapshot_id
            );
            return Err(UndoError::Mismatch(why));
        }
        let dir = self.driver.live(Path::new(PROFILES));
        match together::missing(&dir, &then.nix, &now.nix) {
            Some(gone) => {
                let name = gone.file_name().unwrap_or_default().to_string_lossy();
                let why = format!("the Nix generation {PROFILES}/{name} is gone");
                Err(UndoError::Mismatch(why))
            }
            None => Ok(()),
        }
    }

    pub(crate) fn keep(
        &mut self,
        owner: &str,
        id: SnapshotId,
        wanted: Wanted,
        facts: &Facts,
    ) -> Result<Snapshot> {
        let seq = self.store.begin(CREATE, &id, &json_object([]))?;
        let made = self.driver.snapshot_create(&id, self.scopes.list());
        let reference = match made {
            Ok(reference) => reference,
            Err(error) => {
                self.store.abandon(seq)?;
                return Err(error.into());
            }
        };
        // From the snapshot, so that nobody can have changed it since.
        let digest = self.digest_in(&reference).unwrap_or_default();
        let snapshot = Snapshot {
            snapshot_id: id.clone(),
            parent_id: None,
            backend: self.driver.backend(),
            degraded: self.driver.is_degraded(),
            task_id: wanted.task_id,
            plan_id: wanted.plan_id,
            step_id: wanted.step_id,
            kind: wanted.kind,
            scopes: self.scopes.list().to_vec(),
            backend_ref: reference.clone(),
            nix_generation: together::generation(&facts.nix),
            dpkg_digest_sha256: digest,
            check_outcome: CheckOutcome::Pending,
            pinned: false,
            exclusive_bytes: None,
            shared_bytes: None,
            created_at: Timestamp::now().to_rfc3339(),
            expires_at: None,
            label: None,
        };
        let added = self.store.set_facts(&id, &facts.to_json());
        match added.and_then(|()| self.store.add(owner, snapshot)) {
            Ok(snapshot) => {
                self.store.advance(seq, State::Committed)?;
                Ok(snapshot)
            }
            Err(error) => {
                self.driver.snapshot_delete(&reference)?;
                self.store.abandon(seq)?;
                Err(error.into())
            }
        }
    }

    /// Take back what changed between the snapshot `id` and `after`. Without `after` that is
    /// everything until now, whoever did it.
    ///
    /// # Errors
    ///
    /// The files are as they were, and services that were stopped for it run again.
    pub fn undo(
        &mut self,
        id: &SnapshotId,
        after: Option<&SnapshotId>,
        conflicts: Conflicts,
    ) -> Result<Undone> {
        self.undo_of(id, after, conflicts, None)
    }

    /// The same, but with `only` nothing is taken back that belongs to somebody else than this
    /// user, and services stay as they are.
    ///
    /// # Errors
    ///
    /// See [`Keeper::undo`].
    pub fn undo_of(
        &mut self,
        id: &SnapshotId,
        after: Option<&SnapshotId>,
        conflicts: Conflicts,
        only: Option<u32>,
    ) -> Result<Undone> {
        let undone = self.undo_with_room(id, after, (conflicts, only));
        self.driver.put_away();
        undone
    }

    fn undo_with_room(
        &mut self,
        id: &SnapshotId,
        after: Option<&SnapshotId>,
        how: (Conflicts, Option<u32>),
    ) -> Result<Undone> {
        let was_full = self.make_room().then(moment);
        let undone = self.try_undo(id, after, how, was_full);
        match &undone {
            // One that has begun is not begun again. The next start finishes it.
            Err(error) if was_full.is_some() && is_full(error) && self.is_free().is_ok() => {}
            _ => return undone,
        }
        // What was set aside is not enough. Other snapshots can go.
        let needed: Vec<&SnapshotId> = [Some(id), after].into_iter().flatten().collect();
        let high = self.policy.high_watermark_pct;
        let done = self.collect(high, Timestamp::now(), &needed)?;
        match done.gone.is_empty() {
            true => undone,
            false => self.try_undo(id, after, how, was_full),
        }
    }

    fn try_undo(
        &mut self,
        id: &SnapshotId,
        after: Option<&SnapshotId>,
        (conflicts, only): (Conflicts, Option<u32>),
        was_full: Option<(i64, i64)>,
    ) -> Result<Undone> {
        let before = self.store.get(id)?;
        if before.degraded {
            let why = "nothing can be undone on this file system";
            return Err(DriverError::Unsupported(why.to_string()).into());
        }
        self.is_free()?;
        let now = self.now()?;
        let then = self.facts(id)?;
        let after_facts = match after {
            Some(after) => {
                self.store.get(after)?;
                Some(self.facts(after)?)
            }
            None => None,
        };
        self.fits(&before, &then, after_facts.as_ref().unwrap_or(&now))?;
        let services = match only {
            None => self.services(&then, after_facts.as_ref(), &now),
            Some(_) => Services::default(),
        };
        let detail = Detail {
            after: after.cloned().unwrap_or_else(SnapshotId::generate),
            own: after.is_none(),
            conflicts,
            boot: now.boot.clone(),
            at_boot: false,
            stopped: services.stop.clone(),
            only,
            was_full: was_full.filter(|_| after.is_none()),
        };
        let seq = self.store.begin(RESTORE, id, &detail.to_json())?;
        self.systemctl("stop", &services.stop);
        if after.is_none() {
            let wanted = Wanted {
                kind: Kind::PostStep,
                task_id: before.task_id.clone(),
                plan_id: before.plan_id.clone(),
                step_id: before.step_id.clone(),
            };
            let owner = self.store.owner(id)?;
            if let Err(error) = self.keep(&owner, detail.after.clone(), wanted, &now) {
                self.systemctl("start", &services.stop);
                self.store.abandon(seq)?;
                return Err(error);
            }
        }
        let undone = self.carry_out(seq, &before, &detail, State::Preparing, &services);
        if undone.is_err() && after.is_none() {
            let _ = self.discard(&detail.after);
        }
        undone
    }

    pub(crate) fn facts(&self, id: &SnapshotId) -> Result<Facts> {
        let facts = Facts::from_json(&self.store.facts(id)?);
        facts.map_err(|error| UndoError::Failed(format!("what ran at {id}: {error}")))
    }

    fn carry_out(
        &mut self,
        seq: i64,
        before: &Snapshot,
        detail: &Detail,
        state: State,
        services: &Services,
    ) -> Result<Undone> {
        let done = self.carry_out_files(seq, before, detail, state, services);
        self.forget_links(detail)?;
        done
    }

    /// Where the links of an undo are written down.
    fn links_dir(&self, detail: &Detail) -> PathBuf {
        let dir = format!("{LINKS}{}", detail.after);
        self.driver.live(Path::new(&dir))
    }

    fn forget_links(&self, detail: &Detail) -> Result<()> {
        let dir = self.links_dir(detail);
        together::forget(&dir).map_err(|error| failed(&dir, &error))
    }

    /// The files of an undo that was begun, and then the services.
    fn carry_out_files(
        &mut self,
        seq: i64,
        before: &Snapshot,
        detail: &Detail,
        state: State,
        services: &Services,
    ) -> Result<Undone> {
        let root = self.driver.live(Path::new("/"));
        let name = detail.after.as_str();
        let begun = self.compare(before, detail);
        let (places, mut diff, in_use) = match begun {
            Ok(begun) => begun,
            Err(error) if state == State::Swapping => return Err(error),
            Err(error) => {
                self.give_up(seq, detail)?;
                return Err(error);
            }
        };
        let mut found = Found {
            changes: std::mem::take(&mut diff.files),
            times: std::mem::take(&mut diff.times),
        };
        without(&mut found, &in_use.keys().cloned().collect::<Vec<_>>());
        let others = match detail.only {
            Some(uid) => {
                diff.packages = Vec::new();
                only_of(uid, &places, &mut found)
            }
            None => 0,
        };
        let finish = state == State::Swapping;
        let keep = finish || detail.conflicts == Conflicts::Keep;
        let runner = Arc::clone(&self.runner);
        // Packages without their files, or the other way round, are worse than no undo.
        let links = together::changes(&places);
        let links = links.iter().map(|link| path(link).to_path_buf());
        let mut together: Vec<PathBuf> = links.collect();
        if found
            .changes
            .iter()
            .any(|change| path(change) == Path::new(STATUS))
        {
            together.push(STATUS.into());
        }
        if detail.only.is_some() {
            together.retain(|link| found.changes.iter().any(|change| path(change) == link));
        }
        // An undo that has begun has to be finished all the same.
        let must: &[PathBuf] = if finish { &[] } else { &together };
        let rules = Rules {
            keep,
            must,
            finish,
            was_full: detail.was_full,
        };
        let done = prepare(&*runner, &root, &places, &found, name, rules);
        let done = done.and_then(|mut ready| {
            if !finish {
                let swapping = self.store.advance(seq, State::Swapping);
                swapping.map_err(|error| Stop::Failed(error.to_string()))?;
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
                // Files that came and went again have changed the times of these.
                let mut times: BTreeSet<PathBuf> = found.times.iter().cloned().collect();
                for change in &found.changes {
                    times.extend(path(change).parent().map(Path::to_path_buf));
                }
                clear(&*runner, &root, &places, name, &times, false).map_err(told)?;
                if let (Stop::Busy(path), false) = (&stop, finish) {
                    return self.wait_for_boot(seq, before, detail, path);
                }
                // Some files may be back since before the crash. The next start tries again.
                if !finish {
                    self.give_up(seq, detail)?;
                }
                return Err(told(stop));
            }
        };
        let mut left: Vec<String> = Vec::new();
        for path in &kept {
            left.push(format!("{}: was changed by others since", path.display()));
        }
        if others > 0 {
            left.push(format!(
                "{others} files that belong to others are different, too. Only root can take \
                 them back"
            ));
        }
        for (dir, who) in &in_use {
            left.push(format!("{}: is in use by {who}", dir.display()));
        }
        found
            .changes
            .retain(|change| !kept.iter().any(|kept| kept == path(change)));
        for path in check(&root, &places, &found).map_err(told)? {
            left.push(format!("{}: is not as it was", path.display()));
        }
        let error = self.does_not_fit(before, &together)?;
        let units = found.changes.iter().map(path);
        let mut units = units.filter(|path| UNIT_DIRS.iter().any(|dir| path.starts_with(dir)));
        let told = self.tell_services(services, units.next().is_some());
        self.store.advance(seq, State::Committed)?;
        if detail.own {
            self.expire(&detail.after, CheckOutcome::Failed);
        }
        diff.files = found.changes;
        left.extend(services.left.iter().cloned());
        for name in &services.since {
            if diff
                .files
                .iter()
                .any(|change| is_read_by(name, path(change)))
            {
                left.push(format!(
                    "{name}: was started by others since, and may have read what is undone"
                ));
            }
        }
        // At the next boot this runs before the services, and those start with the right files.
        if self.runner.boot().is_ok_and(|boot| boot == detail.boot) {
            left.extend(self.still_different(before, detail, services)?);
        }
        left.extend(self.outside(before, detail));
        Ok(Undone {
            snapshot_id: Some(before.snapshot_id.clone()),
            safety_id: Some(detail.after.clone()),
            reboot_required: false,
            took_back: diff,
            units: told,
            left,
            error,
        })
    }

    /// Look at the packages and the generations that were to come back.
    fn does_not_fit(&self, before: &Snapshot, changed: &[PathBuf]) -> Result<Option<String>> {
        let was_changed = |what: &str| changed.iter().any(|path| path == Path::new(what));
        let dir = self.driver.live(Path::new("/var/lib/dpkg"));
        if before.dpkg_digest_sha256.is_some()
            && was_changed(STATUS)
            && together::digest(&dir).map_err(UndoError::Failed)? != before.dpkg_digest_sha256
        {
            let why = "the packages are not those of the snapshot";
            return Ok(Some(why.to_string()));
        }
        let now = together::links(&self.driver.live(Path::new(PROFILES)));
        let then = self.facts(&before.snapshot_id)?.nix;
        let names = then.keys().chain(now.keys());
        let mut names = names.map(|name| (name, format!("{PROFILES}/{name}")));
        let wrong =
            names.find(|(name, path)| was_changed(path) && now.get(*name) != then.get(*name));
        Ok(wrong.map(|(_, path)| format!("{path} is not the generation of the snapshot")))
    }

    #[allow(clippy::type_complexity)] // it is used once
    fn compare(
        &self,
        before: &Snapshot,
        detail: &Detail,
    ) -> Result<(Vec<Place>, Diff, BTreeMap<PathBuf, String>)> {
        let after = self.driver.reference(&detail.after);
        let scopes = Scopes::new(before.scopes.clone()).map_err(UndoError::Failed)?;
        let places = self.places(before, detail)?;
        let mut diff = Diff::between(&*self.driver, &scopes, &before.backend_ref, Some(&after))?;
        diff.files.extend(together::changes(&places));
        let facts = Facts::now(&*self.runner)?;
        let live = |path: &Path| self.driver.live(path);
        let in_use = in_use::of(&diff.files, scopes.list(), &live, &facts);
        Ok((places, diff, in_use))
    }

    fn places(&self, before: &Snapshot, detail: &Detail) -> Result<Vec<Place>> {
        let after = self.driver.reference(&detail.after);
        let place = |scope: &PathBuf| {
            Ok(Place {
                scope: scope.clone(),
                from: self.driver.path_in(&after, scope)?,
                to: self.driver.path_in(&before.backend_ref, scope)?,
            })
        };
        let places: Result<Vec<Place>> = before.scopes.iter().map(place).collect();
        let (then, now) = (
            self.facts(&before.snapshot_id)?.nix,
            self.facts(&detail.after)?.nix,
        );
        let dir = self.links_dir(detail);
        let links = together::places(&dir, &then, &now).map_err(|error| failed(&dir, &error))?;
        Ok([places?, links].concat())
    }

    /// Nothing has changed, and it stays like that.
    fn give_up(&mut self, seq: i64, detail: &Detail) -> Result<()> {
        self.systemctl("start", &detail.stopped);
        Ok(self.store.abandon(seq)?)
    }

    fn wait_for_boot(
        &mut self,
        seq: i64,
        before: &Snapshot,
        detail: &Detail,
        path: &Path,
    ) -> Result<Undone> {
        let later = Detail {
            after: detail.after.clone(),
            own: detail.own,
            conflicts: detail.conflicts,
            boot: detail.boot.clone(),
            at_boot: true,
            stopped: Vec::new(),
            only: detail.only,
            was_full: None,
        };
        // The new entry first, so that there is always one.
        self.store
            .begin(RESTORE, &before.snapshot_id, &later.to_json())?;
        self.give_up(seq, detail)?;
        let path = path.display();
        let why = format!(
            "{path}: the kernel holds it. Nothing was taken back yet, that is for the next boot"
        );
        Ok(Undone {
            snapshot_id: Some(before.snapshot_id.clone()),
            safety_id: Some(detail.after.clone()),
            reboot_required: true,
            left: vec![why],
            ..Undone::default()
        })
    }

    /// Finish or forget what a crash interrupted, and do what was left for this boot. Gives
    /// back what became of every undo that was carried out, and why a clone could not become
    /// the system. [`okham_core::seams::CloneBackend::promoted`] knows the ones that did.
    ///
    /// # Errors
    ///
    /// Fails when the list of snapshots does not work.
    pub fn recover(&mut self) -> Result<Vec<Result<Undone>>> {
        let mut done = Vec::new();
        for entry in self.store.unfinished()? {
            match entry.operation.as_str() {
                CREATE => self.forget_unconfirmed(&entry)?,
                RESTORE => done.extend(self.go_on(&entry)?),
                PROMOTE => done.extend(self.finish_promotion(&entry).err().map(Err)),
                // If it still does not work, the next clean-up tries it again.
                DELETE => drop(self.finish_delete(&entry)?),
                _ => {}
            }
        }
        self.driver.put_away();
        Ok(done)
    }

    fn forget_unconfirmed(&mut self, entry: &Entry) -> Result<()> {
        match self.store.get(&entry.snapshot_id) {
            Ok(_) => return Ok(self.store.advance(entry.seq, State::Committed)?),
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        let reference = self.driver.reference(&entry.snapshot_id);
        match self.driver.snapshot_delete(&reference) {
            Ok(()) | Err(DriverError::NotFound(_)) => Ok(self.store.abandon(entry.seq)?),
            Err(error) => Err(error.into()),
        }
    }

    fn go_on(&mut self, entry: &Entry) -> Result<Option<Result<Undone>>> {
        let detail = Detail::from_json(&entry.detail);
        let detail = detail.map_err(|error| UndoError::Failed(format!("the journal: {error}")))?;
        let before = self.store.get(&entry.snapshot_id)?;
        let boot = self.runner.boot();
        let boot = boot.map_err(|error| UndoError::Failed(format!("the boot: {error}")))?;
        let same_boot = boot == detail.boot;
        if detail.at_boot && entry.state == State::Preparing && same_boot {
            return Ok(None);
        }
        let root = self.driver.live(Path::new("/"));
        // Without the second snapshot it had not got anywhere.
        if let Ok(places) = self.places(&before, &detail) {
            let name = detail.after.as_str();
            clear(&*self.runner, &root, &places, name, &BTreeSet::new(), false).map_err(told)?;
        }
        self.forget_links(&detail)?;
        if entry.state == State::Preparing && !detail.at_boot {
            if same_boot {
                self.systemctl("start", &detail.stopped);
            }
            self.store.abandon(entry.seq)?;
            if detail.own {
                self.expire(&detail.after, CheckOutcome::Failed);
            }
            return Ok(None);
        }
        // After a boot every service has read the files that are there. This runs before them.
        let services = if same_boot && detail.only.is_none() {
            let now = Facts::now(&*self.runner)?;
            let mut services = self.services(&self.facts(&before.snapshot_id)?, None, &now);
            services.left = Vec::new();
            services
        } else {
            Services::default()
        };
        self.systemctl("stop", &services.stop);
        Ok(Some(self.carry_out(
            entry.seq,
            &before,
            &detail,
            entry.state,
            &services,
        )))
    }

    /// What has to happen so that services are as they were `before`. If somebody else has
    /// changed one `after` the step, it stays.
    fn services(&self, before: &Facts, after: Option<&Facts>, now: &Facts) -> Services {
        let times = |names: &[&str]| Facts::times(&*self.runner, names).unwrap_or_default();
        let mut services = Services::default();
        for change in Facts::units_changed(before, now, &[], &times) {
            let name = change.name;
            let untouched = |after: &Facts| after.units.get(&name) == before.units.get(&name);
            // Whether the step reloaded it or somebody else later is not known. To do it once
            // more does no harm.
            if after.is_some_and(untouched) && change.what != ["reloaded"] {
                let unit = now.units.get(&name);
                if unit.is_some_and(|unit| unit.active == "active") {
                    services.since.push(name);
                }
                continue;
            }
            if after.is_some_and(|after| after.units.get(&name) != now.units.get(&name)) {
                services
                    .left
                    .push(format!("{name}: was changed by others since"));
                continue;
            }
            let ran = before
                .units
                .get(&name)
                .is_some_and(|unit| unit.active == "active");
            for what in change.what {
                match what.as_str() {
                    "restarted" => services.restart.push((name.clone(), "restarted")),
                    "reloaded" => services.reload.push(name.clone()),
                    _ if ran => services.restart.push((name.clone(), "started")),
                    "failed" => services.forget.push(name.clone()),
                    "stopped" => {}
                    _ => services.stop.push(name.clone()),
                }
            }
        }
        services
    }

    /// Whether it worked is seen afterwards.
    fn systemctl(&self, word: &str, units: &[String]) {
        if units.is_empty() {
            return;
        }
        let args = [word, "--"].into_iter().map(OsString::from);
        let args: Vec<OsString> = args.chain(units.iter().map(OsString::from)).collect();
        let _ = self.runner.run("systemctl", &args);
    }

    /// The files are back. Now tell those who have read others.
    fn tell_services(&self, services: &Services, unit_files: bool) -> Vec<String> {
        if unit_files {
            let _ = self.runner.run("systemctl", &["daemon-reload".into()]);
        }
        self.systemctl("reset-failed", &services.forget);
        let names = services.restart.iter().map(|(name, _)| name.clone());
        self.systemctl("restart", &names.collect::<Vec<_>>());
        self.systemctl("reload", &services.reload);
        let mut told: Vec<String> = Vec::new();
        told.extend(services.stop.iter().map(|name| format!("{name}: stopped")));
        let restart = services.restart.iter();
        told.extend(restart.map(|(name, word)| format!("{name}: {word}")));
        let reload = services.reload.iter();
        told.extend(reload.map(|name| format!("{name}: reloaded")));
        told.sort();
        told
    }

    /// What runs and is set otherwise than before, as far as the step has changed it.
    fn still_different(
        &self,
        before: &Snapshot,
        detail: &Detail,
        services: &Services,
    ) -> Result<Vec<String>> {
        let old = self.facts(&before.snapshot_id)?;
        let after = self.facts(&detail.after)?;
        let ports = Facts::ports_changed(&old, &after);
        let set = |facts: &Facts| {
            let mut settings = facts.settings.clone();
            settings.retain(|key, _| old.settings.get(key) != after.settings.get(key));
            settings
        };
        let touched = !(services.restart.is_empty() && services.stop.is_empty());
        let start = Instant::now();
        loop {
            let now = Facts::now(&*self.runner)?;
            let mut left = Vec::new();
            for change in Facts::units_changed(&old, &now, &[], &|_| BTreeMap::new()) {
                let others = services.left.iter();
                let mut others = others.map(|left| left.split(": ").next().unwrap_or(""));
                let touched = old.units.get(&change.name) != after.units.get(&change.name);
                let known = change.what == ["restarted"] || others.any(|name| name == change.name);
                if touched && !known {
                    left.push(change.to_string());
                }
            }
            let now_open = Facts::ports_changed(&old, &now).into_iter();
            left.extend(now_open.filter(|port| ports.contains(port)));
            if left.is_empty() || !touched || start.elapsed() > PATIENCE {
                left.extend(settings::changed(&set(&old), &set(&now)));
                return Ok(left);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// What the step changed where nothing is ever taken back. The snapshots have it if it is
    /// on the same volume.
    fn outside(&self, before: &Snapshot, detail: &Detail) -> Vec<String> {
        let top = Path::new("/");
        let after = self.driver.reference(&detail.after);
        let old = self.driver.path_in(&before.backend_ref, top);
        let (Ok(old), Ok(new)) = (old, self.driver.path_in(&after, top)) else {
            return Vec::new();
        };
        let pair = Pair {
            scope: top.to_path_buf(),
            old,
            new,
        };
        let places = [Place {
            scope: top.to_path_buf(),
            from: pair.new.clone(),
            to: pair.old.clone(),
        }];
        let skip = |path: &Path| {
            let known = before.scopes.iter().any(|scope| path.starts_with(scope));
            let nix = path.starts_with(NIX);
            known || nix || RESTLESS.iter().any(|dir| path.starts_with(dir))
        };
        match compare_around(&pair, &skip, Instant::now() + AROUND) {
            Ok(mut found) => {
                if let Some(uid) = detail.only {
                    only_of(uid, &places, &mut found);
                }
                let said = lines(&found.changes).into_iter();
                said.map(|line| format!("{line}: is in no scope")).collect()
            }
            Err(why) => vec![format!("files in no scope: {why}")],
        }
    }
}

/// Whether a file has the name of a unit in its path, as in `/etc/nginx/nginx.conf`,
/// `/etc/default/nginx` and `/etc/nginx.conf`. Nobody says which files a service has read.
fn is_read_by(unit: &str, file: &Path) -> bool {
    let name = unit.split(['@', '.']).next().unwrap_or(unit);
    // Pages about a service, and those that it serves, are no reason.
    let is_told = ["/etc", "/opt", "/usr"]
        .iter()
        .any(|dir| file.starts_with(dir));
    if !is_told || file.starts_with("/usr/share") {
        return false;
    }
    file.components().any(|part| {
        let part = part.as_os_str().to_string_lossy();
        part == name
            || part
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

/// Without what belongs, or belonged, to anybody else than this user. Gives back how many
/// files that were.
fn only_of(uid: u32, places: &[Place], found: &mut Found) -> usize {
    let is_theirs = |path: &Path| {
        let place = places.iter().find(|place| path.starts_with(&place.scope));
        let Some(place) = place else { return false };
        let below = path.strip_prefix(&place.scope).unwrap_or(path);
        let owner = |side: &Path| match std::fs::symlink_metadata(tree::at(side, below)) {
            Ok(file) => file.uid() == uid,
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        };
        owner(&place.from) && owner(&place.to)
    };
    let all = found.changes.len();
    found.changes.retain(|change| is_theirs(path(change)));
    found.times.retain(|dir| is_theirs(dir));
    all - found.changes.len()
}

/// Now. The time that the kernel gives to a file can be some milliseconds late, so this waits:
/// what changes after it has a later one.
fn moment() -> (i64, i64) {
    let now = Timestamp::now().wall_ns();
    std::thread::sleep(Duration::from_millis(20));
    let part = |ns: u64| i64::try_from(ns).unwrap_or(0);
    (part(now / 1_000_000_000), part(now % 1_000_000_000))
}

/// Whether there was no room for it.
fn is_full(error: &UndoError) -> bool {
    matches!(error, UndoError::Driver(DriverError::Full(_)))
        || error.to_string().contains("os error 28")
}

fn failed(path: &Path, error: &std::io::Error) -> UndoError {
    UndoError::Failed(format!("{}: {error}", path.display()))
}

pub(crate) fn told(stop: Stop) -> UndoError {
    match stop {
        Stop::Changed(paths) => UndoError::Changed(paths),
        Stop::Busy(path) => UndoError::Busy(format!("{}: the kernel holds it", path.display())),
        Stop::Failed(why) => UndoError::Failed(why),
        Stop::Half(why) => UndoError::Failed(format!("{why}. The next start finishes it")),
    }
}
