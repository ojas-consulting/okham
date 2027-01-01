//! `rollback.gc_policy.v1`: how long snapshots stay (ST-RLB.1).

use crate::{members, number, truth};
use okham_core::ipc::{json_object, Json};

/// The schema of a policy.
pub const POLICY: &str = "rollback.gc_policy.v1";
/// Above this nothing may change the system any more, whatever the policy says.
pub const RESERVE_PCT: u8 = 92;

const FIELDS: [&str; 8] = [
    "keep_last_n_per_task",
    "passed_ttl_s",
    "failed_ttl_s",
    "speculative_ttl_s",
    "high_watermark_pct",
    "low_watermark_pct",
    "protect_pinned",
    "protect_pending_merge",
];

/// When a snapshot may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcPolicy {
    /// The newest ones of a task stay until they expire.
    pub keep_last_n_per_task: u64,
    /// Seconds, for a snapshot before a step that did what it should.
    pub passed_ttl_s: u64,
    /// The same if the step failed.
    pub failed_ttl_s: u64,
    /// The same for what ran ahead.
    pub speculative_ttl_s: u64,
    /// From here on snapshots go before they expire,
    pub high_watermark_pct: u8,
    /// until the pool is no fuller than this.
    pub low_watermark_pct: u8,
    /// Whether pinned snapshots stay in any case.
    pub protect_pinned: bool,
    /// Whether snapshots stay that a human still has to decide about.
    pub protect_pending_merge: bool,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            keep_last_n_per_task: 20,
            passed_ttl_s: 604_800,
            failed_ttl_s: 86_400,
            speculative_ttl_s: 3_600,
            high_watermark_pct: 85,
            low_watermark_pct: 70,
            protect_pinned: true,
            protect_pending_merge: true,
        }
    }
}

impl GcPolicy {
    /// Read a policy. Every field has to be there.
    ///
    /// # Errors
    ///
    /// Names the field that is wrong.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        members(json, &FIELDS)?;
        let pct = |key: &str| {
            let pct = number(json, key)?;
            u8::try_from(pct).map_err(|_| format!("{key}: is more than 100"))
        };
        let policy = Self {
            keep_last_n_per_task: number(json, "keep_last_n_per_task")?,
            passed_ttl_s: number(json, "passed_ttl_s")?,
            failed_ttl_s: number(json, "failed_ttl_s")?,
            speculative_ttl_s: number(json, "speculative_ttl_s")?,
            high_watermark_pct: pct("high_watermark_pct")?,
            low_watermark_pct: pct("low_watermark_pct")?,
            protect_pinned: truth(json, "protect_pinned")?,
            protect_pending_merge: truth(json, "protect_pending_merge")?,
        };
        let (low, high) = (policy.low_watermark_pct, policy.high_watermark_pct);
        if low == 0 || low >= high || high > RESERVE_PCT {
            return Err(format!(
                "low_watermark_pct {low} has to be above 0 and below high_watermark_pct {high}, \
                 and that at most {RESERVE_PCT}"
            ));
        }
        Ok(policy)
    }

    /// From here on the daemon cleans up by itself, so that no step comes to the upper mark: a
    /// third of the way between the two before it.
    pub fn early_pct(&self) -> u8 {
        let (low, high) = (self.low_watermark_pct, self.high_watermark_pct);
        high - high.saturating_sub(low).div_ceil(3)
    }

    /// As it is stored.
    pub fn to_json(&self) -> Json {
        json_object([
            ("keep_last_n_per_task", self.keep_last_n_per_task.into()),
            ("passed_ttl_s", self.passed_ttl_s.into()),
            ("failed_ttl_s", self.failed_ttl_s.into()),
            ("speculative_ttl_s", self.speculative_ttl_s.into()),
            (
                "high_watermark_pct",
                u32::from(self.high_watermark_pct).into(),
            ),
            (
                "low_watermark_pct",
                u32::from(self.low_watermark_pct).into(),
            ),
            ("protect_pinned", self.protect_pinned.into()),
            ("protect_pending_merge", self.protect_pending_merge.into()),
        ])
    }
}
