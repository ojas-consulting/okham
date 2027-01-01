//! ST-PLN.6 — limits that a plan asks for.
//!
//! Acceptance criteria (STORIES.md):
//! - The properties of the unit are exactly the numbers of the budget.
//! - A unit that hits `RuntimeMaxSec` or `MemoryMax` fails, never only with a
//!   warning. `live_systemd.rs` shows it with real units.
//! - Swap is off.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{outcome, plan, text, Always, Daemon, Dir, Plain};
use okham_planbus::budget::{limits, properties};
use okham_planbus::runner::{how_it_ended, End};

fn of(budget: &str) -> Vec<(&'static str, String)> {
    let plan = plan(&format!(
        r#"{{"steps": [{{"cmd": "x", "budget": {budget}}}]}}"#
    ));
    properties(&limits(&plan.steps[0].budget))
}

#[test]
fn the_properties_are_the_numbers_of_the_budget() {
    let all = of(r#"{"time_s": 120, "mem_mb": 512, "cpu_quota_pct": 200, "pids": 256}"#);
    for (key, value) in [
        ("RuntimeMaxSec", "120"),
        ("MemoryMax", "536870912"),
        ("MemorySwapMax", "0"),
        ("CPUQuota", "200%"),
        ("TasksMax", "256"),
        ("OOMPolicy", "kill"),
        ("KillSignal", "SIGKILL"),
    ] {
        assert!(
            all.contains(&(key, value.to_string())),
            "{key}={value} is not in {all:?}"
        );
    }
}

/// Okham does not hold back what nobody asked it to hold back.
#[test]
fn a_step_that_asks_for_nothing_has_only_a_time_limit() {
    let all = of("null");
    let get = |key: &str| all.iter().find(|(name, _)| *name == key);
    assert_eq!(get("RuntimeMaxSec").unwrap().1, "3600");
    assert_eq!(get("TasksMax").unwrap().1, "infinity");
    for key in ["MemoryMax", "MemorySwapMax", "CPUQuota"] {
        assert!(get(key).is_none(), "{key} is set");
    }
}

#[test]
fn a_limit_that_was_hit_is_known_from_the_unit() {
    let known = |result: &str, status: &str, active: &str| {
        let pairs = [
            ("LoadState", "loaded"),
            ("Result", result),
            ("ExecMainStatus", status),
            ("ActiveEnterTimestampMonotonic", active),
        ];
        pairs.map(|(key, value)| (key.to_string(), value.to_string()))
    };
    let shown = |result, status| known(result, status, "99445584631");
    assert_eq!(how_it_ended(1, &shown("timeout", "9")), End::OutOfTime);
    assert_eq!(how_it_ended(1, &shown("oom-kill", "9")), End::OutOfMemory);
    assert_eq!(how_it_ended(3, &shown("exit-code", "3")), End::Exited(3));
    assert_eq!(
        how_it_ended(200, &shown("exit-code", "200")),
        End::Exited(200)
    );
    // A command can end before systemd has written down that it ran. The codes of systemd itself
    // begin at 200, so these are of the command.
    for code in [1, 2, 127, 199] {
        let shown = known("exit-code", &code.to_string(), "0");
        assert_eq!(how_it_ended(code, &shown), End::Exited(code));
    }
    assert!(matches!(
        how_it_ended(200, &known("exit-code", "200", "0")),
        End::NotStarted(_)
    ));
    assert_eq!(
        how_it_ended(139, &shown("core-dump", "11")),
        End::Signaled(11)
    );
    // Without a word from systemd nothing counts as done.
    assert!(matches!(how_it_ended(1, &[]), End::NotStarted(_)));
    assert!(matches!(
        how_it_ended(1, &shown("something-new", "0")),
        End::NotStarted(_)
    ));
}

#[test]
fn a_limit_that_was_hit_fails_the_plan() {
    for (end, limit) in [(End::OutOfTime, "7 s"), (End::OutOfMemory, "33 MiB")] {
        let dir = Dir::new("st6");
        let plain = Plain::new(&dir.0);
        let daemon = Daemon::with(dir, plain, Box::new(Always(outcome(end, "half\n"))));
        let report = daemon.submit(
            r#"{"steps": [{"cmd": "x", "budget": {"time_s": 7, "mem_mb": 33}}, {"cmd": "y"}]}"#,
        );
        assert_eq!(text(&report, "state"), "failed");
        let step = &common::list(&report, "steps")[0];
        let why = text(step, "why");
        assert!(
            why.starts_with("It was stopped") && why.contains(limit),
            "{why}"
        );
        assert_eq!(
            text(step, "output"),
            "half\n",
            "what it said until then is there"
        );
        assert!(
            text(&report, "summary").contains("Not run: s-02"),
            "{report:?}"
        );
    }
}
