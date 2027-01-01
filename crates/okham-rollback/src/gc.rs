//! Removes snapshots, and refuses new ones when the disk is full (ST-RLB.13, `DESIGN.md`
//! ADR-63).
//!
//! A snapshot goes when its time is over, or when its task has enough newer ones. From the
//! upper mark of the policy on others go too, until the disk is no fuller than the lower one:
//! first what ran ahead, then what failed, then the oldest. What is pinned, what a human has to
//! decide about, and what an undo or a clone needs stays in any case.
//!
//! A step that fills the disk could not be undone: an undo needs a snapshot and new files, and
//! the database needs room as well. So a part of the disk is set aside, and is released for it.

use crate::clones::bases;
use crate::driver::{DriverError, StorageDriver, Usage};
use crate::policy::{GcPolicy, RESERVE_PCT};
use crate::snapshot::{CheckOutcome, Snapshot};
use crate::store::{Entry, Filter};
use crate::undo::{Keeper, Result, UndoError};
use okham_core::ids::SnapshotId;
use okham_core::ipc::{to_json_string, Json};
use okham_core::schema::Timestamp;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// One part in this many of the disk is set aside,
const RESERVE_PART: u64 = 50;
/// but no more than this.
const RESERVE_MOST: u64 = 1 << 30;
/// A dry run on a full disk begins with so many.
const FIRST: usize = 8;

/// How much is set aside.
fn aside(usage: Usage) -> u64 {
    (usage.total / RESERVE_PART).min(RESERVE_MOST)
}

/// Give what is set aside back if there is less room than that. Without that the database may not open, so
/// after a start this is the first. Gives back whether it was necessary.
///
/// # Errors
///
/// Fails when nobody can say how full it is, or when it could not be given back.
pub fn release(driver: &dyn StorageDriver) -> std::result::Result<bool, DriverError> {
    let usage = driver.usage()?;
    let is_full = usage.free < aside(usage);
    if is_full {
        driver.reserve(0)?;
    }
    Ok(is_full)
}

/// What was removed, or would be.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collected {
    /// Nothing was removed.
    pub dry_run: bool,
    /// The snapshots, in the order in which they go.
    pub gone: Vec<SnapshotId>,
    /// How many bytes that freed. Before it happens this is an estimate.
    pub bytes: u64,
    /// How full the disk is then.
    pub used_pct: u8,
    /// What could not be removed, and why.
    pub left: Vec<String>,
}

impl Collected {
    /// The answer, as `rollback.gc.v1`, with at most `max` names.
    pub fn answer(&self, max: usize) -> Json {
        let ids = self.gone.iter().take(max).map(|id| id.as_str().into());
        let mut ids: Vec<Json> = ids.collect();
        if self.gone.len() > max {
            ids.push(format!("and {} more", self.gone.len() - max).into());
        }
        let (gone, bytes) = match self.dry_run {
            true => ("would_delete", "bytes_estimated"),
            false => ("deleted_ids", "bytes_reclaimed"),
        };
        let mut answer = vec![
            ("schema", "rollback.gc.v1".into()),
            (gone, Json::Array(ids)),
            (bytes, self.bytes.into()),
            (
                "pool_free_pct",
                u32::from(100 - self.used_pct.min(100)).into(),
            ),
        ];
        if !self.left.is_empty() {
            let left = self.left.iter().take(max).map(|text| text.as_str().into());
            answer.push(("left", Json::Array(left.collect())));
        }
        let answer = answer.into_iter();
        Json::Object(
            answer
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }
}

/// What can go, in this order.
#[derive(Default)]
struct Order {
    /// Goes in any case.
    due: Vec<Snapshot>,
    /// Goes only if the disk is too full.
    more: Vec<Snapshot>,
    pinned: usize,
    waiting: usize,
}

/// What a dry run needs to know. To find out what it would free takes longer, but nobody has to
/// wait for that.
#[derive(Debug, Clone)]
pub struct Preview {
    /// How full the disk is now.
    before: Usage,
    is_full: bool,
    low: u8,
    /// The first ones go in any case.
    certain: usize,
    /// What could go, and its reference.
    all: Vec<(SnapshotId, String)>,
}

impl Preview {
    /// What would go, and what that would free.
    ///
    /// # Errors
    ///
    /// Fails when the file system does not say it, for example because one of them is gone.
    pub fn foresee(&self, driver: &dyn StorageDriver) -> Result<Collected> {
        let all: Vec<String> = self.all.iter().map(|(_, one)| one.clone()).collect();
        let (mut looked, mut free) = (self.certain, Vec::new());
        let after = |free: &[u64], n: usize| {
            let freed = n.checked_sub(1).and_then(|n| free.get(n)).copied();
            self.before.with(freed.unwrap_or(0))
        };
        let count = loop {
            if looked > 0 {
                free = driver.would_free(&all[..looked])?;
            }
            let is_enough = |n: &usize| !self.is_full || after(&free, *n).used_pct() <= self.low;
            match (self.certain..=looked).find(is_enough) {
                Some(count) => break count,
                None if looked == all.len() => break looked,
                // To look at all of them can take minutes.
                None => looked = (2 * looked).max(FIRST).min(all.len()),
            }
        };
        let after = after(&free, count);
        Ok(Collected {
            dry_run: true,
            gone: self.all[..count].iter().map(|(id, _)| id.clone()).collect(),
            bytes: after.free - self.before.free,
            used_pct: after.used_pct(),
            left: Vec::new(),
        })
    }
}

impl Keeper {
    /// Remove what is no longer needed. With `dry_run` only say what that would be.
    ///
    /// # Errors
    ///
    /// Fails when the list of snapshots or the file system does not work. What could not be
    /// removed is no error.
    pub fn gc(&mut self, dry_run: bool, now: Timestamp) -> Result<Collected> {
        match dry_run {
            true => self.preview(now)?.foresee(&*self.driver),
            false => self.collect(self.policy.high_watermark_pct, now, &[]),
        }
    }

    /// The same before the disk is so full that a step has to do it.
    pub(crate) fn tidy(&mut self, now: Timestamp) -> Result<Collected> {
        self.collect(self.policy.early_pct(), now, &[])
    }

    /// Whether [`Keeper::tidy`] has to make room.
    pub(crate) fn is_nearly_full(&self) -> bool {
        let usage = self.driver.usage();
        usage.is_ok_and(|usage| usage.used_pct() >= self.policy.early_pct())
    }

    /// What could go now.
    ///
    /// # Errors
    ///
    /// As [`Keeper::gc`].
    pub fn preview(&self, now: Timestamp) -> Result<Preview> {
        let high = self.policy.high_watermark_pct;
        let (before, is_full, certain, all) = self.candidates(high, now, &[])?;
        let named = |one: Snapshot| (one.snapshot_id, one.backend_ref);
        Ok(Preview {
            before,
            is_full,
            low: self.policy.low_watermark_pct,
            certain,
            all: all.into_iter().map(named).collect(),
        })
    }

    /// Whether all of them are still there.
    pub(crate) fn has(&self, ids: &[SnapshotId]) -> bool {
        ids.iter().all(|id| self.store.get(id).is_ok())
    }

    /// How full it is, whether that is `high` or more, and what can go: the first ones in any
    /// case, and the others only if it is.
    fn candidates(
        &self,
        high: u8,
        now: Timestamp,
        needed: &[&SnapshotId],
    ) -> Result<(Usage, bool, usize, Vec<Snapshot>)> {
        let before = self.driver.usage()?;
        let is_full = before.used_pct() >= high;
        let Order { due, more, .. } = self.order(now, needed)?;
        let certain = due.len();
        let mut all = due;
        if is_full {
            all.extend(more);
        }
        Ok((before, is_full, certain, all))
    }

    /// From `high` on down to the lower mark. `needed` stays.
    pub(crate) fn collect(
        &mut self,
        high: u8,
        now: Timestamp,
        needed: &[&SnapshotId],
    ) -> Result<Collected> {
        let mut done = Collected::default();
        for entry in self.store.unfinished()? {
            if entry.operation == DELETE {
                done.left.extend(self.finish_delete(&entry)?);
            }
        }
        let low = self.policy.low_watermark_pct;
        let (before, _, certain, all) = self.candidates(high, now, needed)?;
        let mut after = before;
        for (n, snapshot) in all.iter().enumerate() {
            if n >= certain && after.used_pct() <= low {
                break;
            }
            let id = &snapshot.snapshot_id;
            if snapshot.pinned {
                self.store.pin(id, false)?;
            }
            match self.let_go(id)? {
                Some(why) => done.left.push(why),
                None => done.gone.push(id.clone()),
            }
            // What is certain goes without looking.
            if n + 1 >= certain {
                self.driver.settle()?;
                after = self.driver.usage()?;
            }
        }
        done.bytes = after.free.saturating_sub(before.free);
        done.used_pct = after.used_pct();
        Ok(done)
    }

    /// What can go. The oldest is the first of its kind.
    fn order(&self, now: Timestamp, needed: &[&SnapshotId]) -> Result<Order> {
        let all = self.store.list(&Filter::default())?;
        let open = self.store.unfinished()?;
        let open: Vec<String> = open
            .iter()
            .map(|entry| format!("{} {}", entry.snapshot_id, to_json_string(&entry.detail)))
            .collect();
        let mut kept: BTreeSet<SnapshotId> = needed.iter().map(|id| (*id).clone()).collect();
        for home in &self.homes {
            kept.extend(bases(home)?);
        }
        let is_needed = |id: &SnapshotId| {
            kept.contains(id) || open.iter().any(|entry| entry.contains(id.as_str()))
        };
        // How many newer ones the task of each has.
        let mut newer = HashMap::new();
        let mut enough = BTreeSet::new();
        for one in all.iter().rev() {
            let Some(task) = &one.task_id else { continue };
            let count = newer.entry(task).or_insert(0_u64);
            if *count >= self.policy.keep_last_n_per_task {
                enough.insert(one.snapshot_id.clone());
            }
            *count += 1;
        }
        let mut order = Order::default();
        let now = now.to_rfc3339();
        for one in all {
            let is_pending = one.check_outcome == CheckOutcome::Pending;
            if one.pinned && self.policy.protect_pinned {
                order.pinned += 1;
            } else if is_pending && self.policy.protect_pending_merge {
                order.waiting += 1;
            } else if is_needed(&one.snapshot_id) {
            } else if enough.contains(&one.snapshot_id)
                || one.expires_at.as_ref().is_some_and(|end| *end <= now)
            {
                order.due.push(one);
            } else {
                order.more.push(one);
            }
        }
        order.more.sort_by_key(|one| match one.check_outcome {
            CheckOutcome::Discarded => 0,
            CheckOutcome::Failed => 1,
            CheckOutcome::Passed | CheckOutcome::Promoted => 2,
            CheckOutcome::Pending => 3,
        });
        Ok(order)
    }

    /// Before anything changes the system: make room if there is little, and refuse it if there
    /// is still too little. `needed` stays.
    pub(crate) fn room(&mut self, needed: &[&SnapshotId]) -> Result<()> {
        let mut usage = self.driver.usage()?;
        let now = Timestamp::now();
        if usage.used_pct() >= self.policy.high_watermark_pct {
            self.collect(self.policy.high_watermark_pct, now, needed)?;
            usage = self.driver.usage()?;
        }
        if usage.used_pct() >= RESERVE_PCT {
            let Order {
                pinned, waiting, ..
            } = self.order(now, needed)?;
            return Err(UndoError::Full(format!(
                "the disk is {} % full, and from {RESERVE_PCT} % on nothing may change the \
                 system. Of the snapshots {pinned} are pinned and {waiting} wait for a decision",
                usage.used_pct()
            )));
        }
        if !self.reserved {
            // Without it everything works, except an undo on a full disk.
            self.reserved = self.driver.reserve(aside(usage)).is_ok();
        }
        Ok(())
    }

    /// Before an undo, which is never refused because the disk is full. Gives back whether it
    /// was nearly full, also if a start has released what is set aside already.
    pub(crate) fn make_room(&mut self) -> bool {
        self.reserved &= !release(&*self.driver).unwrap_or(false);
        let usage = self.driver.usage();
        usage.is_ok_and(|usage| usage.used_pct() >= RESERVE_PCT)
    }

    /// Remove a snapshot. If that does not work now, nobody can go back to it any more, and it
    /// is tried again later. Gives back why.
    fn let_go(&mut self, id: &SnapshotId) -> Result<Option<String>> {
        let seq = self.store.let_go(DELETE, id)?;
        self.delete(seq, id)
    }

    fn delete(&mut self, seq: i64, id: &SnapshotId) -> Result<Option<String>> {
        match self.driver.snapshot_delete(&self.driver.reference(id)) {
            Ok(()) | Err(DriverError::NotFound(_)) => {
                self.store.abandon(seq)?;
                Ok(None)
            }
            Err(error) => Ok(Some(format!("{id}: {error}"))),
        }
    }

    /// Remove what could not be removed before.
    pub(crate) fn finish_delete(&mut self, entry: &Entry) -> Result<Option<String>> {
        self.delete(entry.seq, &entry.snapshot_id)
    }

    /// The policy from now on. When a snapshot expires was written down with the one of then.
    pub fn set_policy(&mut self, policy: GcPolicy) {
        self.policy = policy;
    }

    /// Never remove a snapshot that a clone below `home` began with.
    pub fn watch_clones(&mut self, home: &Path) {
        self.homes.push(home.to_path_buf());
    }
}

/// Its name in the journal.
pub(crate) const DELETE: &str = "snapshot.delete";
