//! ST-PLN.2 — the order of steps, and cycles.
//!
//! Acceptance criteria (STORIES.md):
//! - A sequential plan compiles in the order of the list.
//! - A diamond gives valid layers, which show what could run at the same time.
//! - Cycles and references to nothing are `PLAN_INVALID_DAG`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::plan;
use okham_planbus::order::layers;

/// Steps from `name: needs needs`.
fn compile(steps: &[(&str, &[&str])]) -> Result<Vec<Vec<usize>>, String> {
    let step = |(id, needs): &(&str, &[&str])| {
        format!(r#"{{"cmd": "x", "step_id": "{id}", "depends_on": {needs:?}}}"#)
    };
    let steps: Vec<_> = steps.iter().map(step).collect();
    let plan = plan(&format!(r#"{{"steps": [{}]}}"#, steps.join(",")));
    layers(&plan.steps).map_err(|error| format!("{} {}", error.code, error.message))
}

#[test]
fn without_dependencies_the_list_is_the_order() {
    let order = compile(&[("s-c", &[]), ("s-a", &[]), ("s-b", &[])]);
    assert_eq!(order.unwrap(), [[0], [1], [2]]);
}

#[test]
fn a_diamond_has_three_layers() {
    let order = compile(&[
        ("s-4", &["s-2", "s-3"]),
        ("s-2", &["s-1"]),
        ("s-3", &["s-1"]),
        ("s-1", &[]),
    ]);
    assert_eq!(order.unwrap(), [vec![3], vec![1, 2], vec![0]]);
}

/// The steps of a plan: a name and what it depends on.
type Steps<'a> = &'a [(&'a str, &'a [&'a str])];

#[test]
fn what_cannot_be_ordered_is_refused() {
    let bad: [(Steps, &str); 4] = [
        (&[("s-1", &["s-2"]), ("s-2", &["s-1"])], "s-1, s-2"),
        (&[("s-1", &["s-1"])], "itself"),
        (&[("s-1", &["s-9"])], "s-9"),
        // Only those in the way are named.
        (
            &[("s-0", &[]), ("s-1", &["s-0", "s-2"]), ("s-2", &["s-1"])],
            ": s-1, s-2.",
        ),
    ];
    for (steps, names) in bad {
        let error = compile(steps).unwrap_err();
        assert!(
            error.starts_with("PLAN_INVALID_DAG ") && error.contains(names),
            "{error}"
        );
    }
}
