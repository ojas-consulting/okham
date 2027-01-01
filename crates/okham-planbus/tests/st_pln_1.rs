//! ST-PLN.1 — `planbus.plan.v1` and the plan from `SPEC.md` §8.
//!
//! Acceptance criteria (STORIES.md):
//! - The exact example from SPEC.md §8 parses with no extra fields.
//! - The full plan from DESIGN.md §3.3.3 parses.
//! - Missing `steps`, negative budgets or an unknown `impact_class` fail with a
//!   structured error.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{json, plan};
use okham_databus::error::{Category, ErrorEnvelope};
use okham_databus::registry::Registry;
use okham_planbus::plan::{Check, Impact, Mode, Plan, Run, EXAMPLE};

/// The first JSON object after `heading` in a document of this repository.
fn example(document: &str, start: &str) -> String {
    let path = format!("{}/../../{document}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect(document);
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("{document} has no {start:?}"));
    let text = &text[from + start.len()..];
    let mut depth = 0;
    let end = text.char_indices().find_map(|(at, c)| {
        depth += match c {
            '{' => 1,
            '}' => -1,
            _ => 0,
        };
        (c == '}' && depth == 0).then_some(at + 1)
    });
    text[..end.expect("a whole object")].trim().to_string()
}

fn error(text: &str) -> ErrorEnvelope {
    Plan::read(&json(text)).expect_err(text)
}

fn schema_accepts(text: &str) -> bool {
    let registry = Registry::load(None).expect("schemas");
    registry
        .get("planbus.plan.v1")
        .expect("the schema")
        .check(&json(text))
        .is_ok()
}

#[test]
fn the_example_of_the_spec_is_a_plan() {
    let text = example("SPEC.md", "// planbus submit\n");
    let plan = plan(&text);
    assert_eq!(plan.plan_id.as_str(), "p-123");
    assert_eq!(plan.mode, Mode::Execute);
    assert_eq!(plan.notify, ["step.failed", "plan.done"]);
    let step = &plan.steps[0];
    assert_eq!(step.step_id.as_str(), "s-01");
    assert_eq!(step.run, Run::Shell("apt-get install nginx".to_string()));
    assert_eq!((step.budget.time_s, step.budget.mem_mb), (120, Some(512)));
    assert_eq!(
        step.checks,
        [Check::Shell("systemctl is-active nginx".to_string())]
    );
    assert_eq!(step.budget.pids, None, "nobody asked for a limit");
    assert!(schema_accepts(&text));
}

#[test]
fn the_full_plan_of_the_design_is_a_plan() {
    let text = example("DESIGN.md", "**Plan Submission Schema (`planbus.plan.v1`)** — backward-compatible superset of [SPEC.md](SPEC.md) §8:\n```json\n");
    let plan = plan(&text);
    let step = &plan.steps[0];
    assert!(plan.dry_run_first);
    assert_eq!(step.budget.cpu_quota_pct, Some(200));
    assert_eq!(step.impact_class, Some(Impact::SystemPackage));
    assert_eq!(step.rollback_on_fail, Some(true));
    let Check::ObjstoreSql { expect, .. } = &step.checks[1] else {
        panic!("{:?}", step.checks);
    };
    assert!(expect.holds(&json("1")) && !expect.holds(&json("0")));
    assert!(schema_accepts(&text));
}

#[test]
fn the_smallest_plan_is_one_command() {
    let plan = plan(r#"{"steps": [{"cmd": "ls"}]}"#);
    assert!(
        plan.plan_id.is_ulid(),
        "a plan without a name gets a new one"
    );
    assert_eq!(plan.steps[0].cwd.to_str(), Some("/"));
    Plan::read(&json(EXAMPLE)).expect("the example in every error is a good plan");
}

#[test]
fn bad_plans_are_refused() {
    let one = |fields: &str| format!(r#"{{"steps": [{{"cmd": "ls", {fields}}}]}}"#);
    let cases = [
        (r#"{"plan_id": "p-1"}"#.to_string(), "steps"),
        (r#"{"steps": []}"#.to_string(), "at least one step"),
        (r#"{"steps": "ls"}"#.to_string(), "has to be a list"),
        (r#"{"steps": ["ls"]}"#.to_string(), "steps[0]"),
        (
            r#"{"steps": [{"checks": []}]}"#.to_string(),
            "\"cmd\" is missing",
        ),
        (
            r#"{"plan_id": "nginx", "steps": [{"cmd": "ls"}]}"#.to_string(),
            "plan_id",
        ),
        (r#"[]"#.to_string(), "JSON object"),
        (one(r#""budget": {"time_s": -1}"#), "steps[0].budget.time_s"),
        (one(r#""budget": {"mem_mb": 0}"#), "steps[0].budget.mem_mb"),
        (
            one(r#""budget": {"time_s": 1.5}"#),
            "steps[0].budget.time_s",
        ),
        (
            one(r#""budget": {"cost_usd": -0.1}"#),
            "steps[0].budget.cost_usd",
        ),
        (one(r#""impact_class": "bogus""#), "system_package"),
        (one(r#""checks": [{"type": "magic"}]"#), "systemd_active"),
        (
            one(r#""checks": [{"type": "http", "url": "https://x/"}]"#),
            "curl",
        ),
        (
            one(r#""checks": [{"type": "objstore_sql", "sql": "SELECT 1"}]"#),
            "expect",
        ),
        (
            one(r#""checks": [{"type": "json_assert", "cmd": "x", "expect": "> big"}]"#),
            "expect",
        ),
        (one(r#""argv": ["A=B", "x"]"#), "argv"),
        (one(r#""cwd": "here""#), "cwd"),
    ];
    for (text, names) in cases {
        let error = error(&text);
        assert_eq!(
            (error.code.as_str(), error.category),
            ("PLAN_INVALID", Category::Validation)
        );
        assert!(error.message.contains(names), "{text}: {}", error.message);
        assert!(error.hint.contains(EXAMPLE));
    }
}

/// A misspelled `checks` must not run the step without its checks.
#[test]
fn unknown_fields_are_refused_and_the_known_ones_named() {
    let error = error(r#"{"steps": [{"command": "ls", "check": ["true"]}]}"#);
    for names in [
        "\"command\"",
        "\"check\"",
        "cmd, argv",
        "\"cmd\" is missing",
    ] {
        assert!(error.message.contains(names), "{names}: {}", error.message);
    }
}

/// Each answer costs the agent a round trip, so one answer has to name everything.
#[test]
fn all_problems_are_named_at_once() {
    let error = error(
        r#"{"mode": "now", "steps": [
            {"cmd": "", "budget": {"time_s": "long"}},
            {"cmd": "ls", "step_id": "two", "depends_on": ["one"]}]}"#,
    );
    let problems = common::list(&error.details, "problems");
    assert_eq!(problems.len(), 5, "{problems:?}");
}

#[test]
fn comparisons_know_numbers_from_text() {
    let holds = |expect: &str, actual: &str| {
        let text = format!(
            r#"{{"steps": [{{"cmd": "x", "checks":
                [{{"type": "json_assert", "cmd": "x", "expect": {expect}}}]}}]}}"#
        );
        match &plan(&text).steps[0].checks[0] {
            Check::JsonAssert { expect, .. } => expect.holds(&json(actual)),
            other => panic!("{other:?}"),
        }
    };
    assert!(holds("\">= 10\"", "10") && holds("\">= 10\"", "\"11\""));
    assert!(!holds("\">= 10\"", "9") && !holds("\">= 10\"", "\"many\""));
    assert!(holds("\"running\"", "\"running\"") && holds("\"!= running\"", "\"dead\""));
    assert!(holds("true", "true") && holds("\"true\"", "true") && !holds("true", "false"));
    assert!(holds("3", "3") && holds("3", "3.0") && holds("\"= 3\"", "3"));
}
