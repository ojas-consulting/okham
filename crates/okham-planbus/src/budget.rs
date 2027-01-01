//! Turns what a plan asks for into limits of systemd units (ST-PLN.6). The kernel enforces
//! them.
//!
//! Nothing is counted or charged, and only the time has a limit without being asked for.

use okham_core::seams::Limits;

use crate::plan::Budget;

/// The limits of the unit of one step.
pub fn limits(budget: &Budget) -> Limits {
    Limits {
        time_s: Some(budget.time_s),
        mem_mb: budget.mem_mb,
        cpu_quota_pct: budget.cpu_quota_pct,
        pids: budget.pids,
    }
}

/// The same as properties for `systemd-run`.
pub fn properties(limits: &Limits) -> Vec<(&'static str, String)> {
    let mut all = vec![
        // A limit that is reached ends everything in the unit at once.
        ("OOMPolicy", "kill".to_string()),
        ("KillMode", "control-group".to_string()),
        ("KillSignal", "SIGKILL".to_string()),
    ];
    if let Some(seconds) = limits.time_s {
        all.push(("RuntimeMaxSec", seconds.to_string()));
    }
    if let Some(mem_mb) = limits.mem_mb {
        all.push(("MemoryMax", mem_mb.saturating_mul(1 << 20).to_string()));
        all.push(("MemorySwapMax", "0".to_string()));
    }
    if let Some(percent) = limits.cpu_quota_pct {
        all.push(("CPUQuota", format!("{percent}%")));
    }
    // Otherwise systemd would set a limit of its own.
    let pids = limits.pids.map(|pids| pids.to_string());
    all.push(("TasksMax", pids.unwrap_or_else(|| "infinity".to_string())));
    all
}
