//! ST-CORE.9 — Abstract backend seam traits.
//!
//! Acceptance criteria (STORIES.md):
//! - Trait signatures match the DESIGN.md §3.3–3.8 methods and need no Phase
//!   3/5/6 crate. (The crate has no dependencies at all: see `st_core_1`.)
//! - Mock implementations pass full lifecycle calls and error paths.
//! - No type leaks backend details such as `btrfs`, `zfs` or `AppArmor`.
//!
//! Every test goes through `Box<dyn Trait>`, as `planbusd` will.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ids::{CloneId, TaskId};
use okham_core::ipc::Json;
use okham_core::seams::mock::*;
use okham_core::seams::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn clones() -> Box<dyn CloneBackend> {
    Box::new(InMemoryCloneBackend::default())
}

fn request(count: u32) -> CloneRequest {
    CloneRequest {
        base: None,
        count,
        net: NetMode::None,
        ttl: Duration::from_secs(60),
        task_id: TaskId::generate(),
    }
}

fn run(argv: &[&str]) -> CloneCommand {
    CloneCommand {
        argv: argv.iter().map(ToString::to_string).collect(),
        ..CloneCommand::default()
    }
}

#[test]
fn clone_lifecycle_from_create_to_destroy() {
    let backend = clones();
    let made = backend.create(&request(2)).expect("two clones");
    assert_eq!(made.len(), 2);
    let (winner, loser) = (&made[0].clone_id, &made[1].clone_id);
    assert_ne!(winner, loser);
    assert_ne!(made[0].root, made[1].root);

    assert_eq!(
        backend
            .exec(winner, &run(&["true"]))
            .expect("ran")
            .exit_code,
        0
    );
    assert_eq!(
        backend
            .exec(loser, &run(&["false"]))
            .expect("ran")
            .exit_code,
        1
    );

    // A clone's changes stay inside that clone.
    backend
        .exec(winner, &run(&["touch", "/etc/nginx.conf"]))
        .expect("ran");
    let diff = backend.diff(winner).expect("diff");
    assert_eq!(diff.added, [PathBuf::from("/etc/nginx.conf")]);
    assert_eq!(backend.diff(loser).expect("diff"), CloneDiff::default());

    backend
        .promote(winner, Path::new("/etc"))
        .expect("promoted");
    backend.destroy(loser).expect("destroyed");
    backend.destroy(winner).expect("destroyed");
}

#[test]
fn clone_errors_are_reported_not_ignored() {
    let backend = clones();
    let stranger = CloneId::generate();
    let unknown = SeamError::UnknownClone(stranger.clone());
    assert_eq!(
        backend.exec(&stranger, &run(&["true"])),
        Err(unknown.clone())
    );
    assert_eq!(backend.diff(&stranger), Err(unknown.clone()));
    assert_eq!(
        backend.promote(&stranger, Path::new("/etc")),
        Err(unknown.clone())
    );
    assert_eq!(backend.destroy(&stranger), Err(unknown));

    assert!(matches!(
        backend.create(&request(0)),
        Err(SeamError::InvalidRequest(_))
    ));

    let clone = backend.create(&request(1)).expect("clone")[0]
        .clone_id
        .clone();
    assert!(matches!(
        backend.exec(&clone, &run(&[])),
        Err(SeamError::InvalidRequest(_))
    ));
    backend
        .promote(&clone, Path::new("/etc"))
        .expect("promoted");
    // Its content is live now, so running more in it would change the host.
    assert!(matches!(
        backend.exec(&clone, &run(&["true"])),
        Err(SeamError::InvalidRequest(_))
    ));
    backend.destroy(&clone).expect("destroyed");
    assert_eq!(backend.destroy(&clone), Err(SeamError::UnknownClone(clone)));
}

fn spend(tokens: u64, cost_microusd: u64) -> Spend {
    Spend {
        tokens,
        cost_microusd,
        ..Spend::default()
    }
}

fn budgets(cap: Spend) -> Box<dyn BudgetEnforcer> {
    Box::new(InMemoryBudgetEnforcer::new(cap))
}

fn approved(outcome: ReserveOutcome) -> (ReservationId, Spend) {
    match outcome {
        ReserveOutcome::Approved { id, remaining } => (id, remaining),
        ReserveOutcome::Denied { remaining } => panic!("denied with {remaining:?} left"),
    }
}

#[test]
fn budget_reserve_commit_and_release() {
    let budget = budgets(spend(100, 1_000_000));
    let task = TaskId::generate();

    let (id, remaining) = approved(budget.reserve(&task, &spend(50, 500_000)).expect("answer"));
    assert_eq!(remaining, spend(50, 500_000));
    // Only what was used is charged; the rest of the reservation comes back.
    let after = budget.commit(&id, &spend(40, 400_000)).expect("settled");
    assert_eq!(after.remaining, spend(60, 600_000));
    assert!(!after.exhausted);

    let (id, _) = approved(budget.reserve(&task, &spend(10, 100_000)).expect("answer"));
    let after = budget.release(&id).expect("refunded");
    assert_eq!(after.remaining, spend(60, 600_000));
}

#[test]
fn budget_denies_what_does_not_fit_and_charges_nothing_for_it() {
    let budget = budgets(spend(100, 1_000_000));
    let task = TaskId::generate();
    // Enough tokens, not enough money.
    assert_eq!(
        budget.reserve(&task, &spend(1, 1_000_001)).expect("answer"),
        ReserveOutcome::Denied {
            remaining: spend(100, 1_000_000)
        }
    );
    // On top of an earlier reservation, this overflows to a small number if the
    // sum wraps around.
    let (id, _) = approved(budget.reserve(&task, &spend(10, 0)).expect("answer"));
    assert!(matches!(
        budget.reserve(&task, &spend(u64::MAX, 0)).expect("answer"),
        ReserveOutcome::Denied { .. }
    ));
    budget.release(&id).expect("refunded");
    approved(
        budget
            .reserve(&task, &spend(100, 1_000_000))
            .expect("answer"),
    );

    // One task's spending does not use up another's budget.
    let other = TaskId::generate();
    approved(
        budget
            .reserve(&other, &spend(100, 1_000_000))
            .expect("answer"),
    );
}

#[test]
fn budget_overspend_is_recorded_and_flagged() {
    let budget = budgets(spend(100, 0));
    let task = TaskId::generate();
    let (id, _) = approved(budget.reserve(&task, &spend(90, 0)).expect("answer"));
    let after = budget.commit(&id, &spend(150, 0)).expect("settled");
    assert!(after.exhausted);
    assert_eq!(after.remaining, spend(0, 0));
}

#[test]
fn budget_reservations_settle_once() {
    let budget = budgets(spend(100, 0));
    let task = TaskId::generate();
    let (id, _) = approved(budget.reserve(&task, &spend(10, 0)).expect("answer"));
    budget.commit(&id, &spend(10, 0)).expect("settled");
    let gone = SeamError::UnknownReservation(id.clone());
    assert_eq!(budget.commit(&id, &spend(10, 0)), Err(gone.clone()));
    assert_eq!(budget.release(&id), Err(gone));
}

#[test]
fn parallel_reservations_never_exceed_the_cap() {
    let budget: Arc<dyn BudgetEnforcer> = Arc::new(InMemoryBudgetEnforcer::new(spend(100, 0)));
    let task = TaskId::generate();
    let workers: Vec<_> = (0..32)
        .map(|_| {
            let (budget, task) = (Arc::clone(&budget), task.clone());
            std::thread::spawn(move || {
                matches!(
                    budget.reserve(&task, &spend(10, 0)),
                    Ok(ReserveOutcome::Approved { .. })
                )
            })
        })
        .collect();
    let granted = workers
        .into_iter()
        .map(|worker| worker.join().expect("worker"))
        .filter(|granted| *granted)
        .count();
    assert_eq!(granted, 10);
}

#[test]
fn limits_reach_the_enforcer() {
    let budget = InMemoryBudgetEnforcer::new(Spend::default());
    let task = TaskId::generate();
    let limits = Limits {
        mem_mb: Some(512),
        ..Limits::default()
    };
    let seam: &dyn BudgetEnforcer = &budget;
    seam.enforce_limits(&task, &limits).expect("applied");
    assert_eq!(budget.limits(&task), Some(limits));
    assert_eq!(budget.limits(&TaskId::generate()), None);
}

#[test]
fn audit_sink_keeps_events_in_order() {
    let memory = Arc::new(InMemoryAuditSink::default());
    let sink: Arc<dyn AuditSink> = memory.clone();
    let task = TaskId::generate();
    for event_type in ["step.started", "step.succeeded"] {
        sink.append(&AuditEvent::new(&task, event_type, Json::Null))
            .expect("stored");
    }
    let stored: Vec<_> = memory
        .events()
        .iter()
        .map(|e| e.event_type.clone())
        .collect();
    assert_eq!(stored, ["step.started", "step.succeeded"]);
}

#[test]
fn seams_do_not_name_a_backend() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/seams.rs");
    let source = std::fs::read_to_string(source).expect("read seams.rs");
    for line in source.lines() {
        let code = line.split("//").next().unwrap_or("").to_lowercase();
        for backend in ["btrfs", "zfs", "apparmor", "overlay", "seccomp", "cgroup"] {
            assert!(!code.contains(backend), "seams.rs leaks {backend}: {line}");
        }
    }
}
