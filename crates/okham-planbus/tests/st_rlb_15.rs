//! ST-RLB.15 — plans whose steps can be undone.
//!
//! The story itself is in `okham-rollback`, with the daemon and its client. This file has
//! what `planbusd` does with them (ADR-65):
//! - the state before each step is kept, and its name is stored before the step starts;
//! - `rollback_on_fail` takes back what a failed step changed, and only that;
//! - `plan cancel --rollback` takes back all steps, the last one first;
//! - whatever could not be undone is said, and never called undone.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, json, list, text, until, Crash, Daemon, Dir, Plain, Served};
use okham_core::ids::{PlanId, SnapshotId, StepId};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::seams::mock::InMemoryCloneBackend;
use okham_databus::registry::Registry;
use okham_planbus::events::Kind;
use okham_planbus::rollback::{NoUndo, Undo, Undone};
use okham_planbus::store::{Key, Store};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type Files = BTreeMap<String, String>;

/// Keeps the files of one directory. What it cannot do is up to the test.
#[derive(Default)]
struct Kept {
    dir: PathBuf,
    states: Mutex<BTreeMap<String, Files>>,
    /// `keep before p-1 s-01` and so on.
    log: Mutex<Vec<String>>,
    no_keep: Mutex<Option<NoUndo>>,
    no_undo: Mutex<Option<NoUndo>>,
    left: Mutex<Vec<String>>,
    deaf: AtomicBool,
    /// `planbusd` ends during an undo.
    cut: AtomicBool,
    /// Somebody changes `conf` as soon as the state after a step is kept.
    amid: AtomicBool,
    /// Calls of `mark`.
    tried: AtomicUsize,
}

fn files(dir: &Path) -> Files {
    let entries = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap());
    let read = |path: PathBuf| std::fs::read_to_string(path).unwrap_or_default();
    entries
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, read(entry.path()))
        })
        .collect()
}

impl Kept {
    fn note(&self, what: String) {
        self.log.lock().unwrap().push(what);
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.states.lock().unwrap().len()
    }
}

impl Undo for Kept {
    fn ready(&self) -> Result<(), NoUndo> {
        match &*self.no_keep.lock().unwrap() {
            Some(why) => Err(why.clone()),
            None => Ok(()),
        }
    }

    fn keep(
        &self,
        _: &str,
        plan: &PlanId,
        step: &StepId,
        after: bool,
    ) -> Result<SnapshotId, NoUndo> {
        self.ready()?;
        let id = SnapshotId::generate();
        let states = &mut self.states.lock().unwrap();
        states.insert(id.to_string(), files(&self.dir));
        let when = if after { "after" } else { "before" };
        self.note(format!("keep {when} {plan} {step}"));
        if after && self.amid.swap(false, Ordering::SeqCst) {
            std::fs::write(self.dir.join("conf"), "of somebody").unwrap();
        }
        Ok(id)
    }

    fn mark(&self, ids: &[SnapshotId], passed: bool) -> Result<(), NoUndo> {
        let deaf = self.deaf.load(Ordering::SeqCst);
        if !deaf {
            self.note(format!("mark {} {passed}", ids.len()));
        }
        self.tried.fetch_add(1, Ordering::SeqCst);
        if deaf {
            return Err(NoUndo::Gone("nobody there".to_string()));
        }
        Ok(())
    }

    fn undo(
        &self,
        before: &SnapshotId,
        after: &SnapshotId,
        only: Option<u32>,
    ) -> Result<Undone, NoUndo> {
        self.note(format!("undo {only:?}"));
        if self.cut.swap(false, Ordering::SeqCst) {
            panic!("this is where planbusd was killed");
        }
        if let Some(why) = &*self.no_undo.lock().unwrap() {
            return Err(why.clone());
        }
        let states = self.states.lock().unwrap();
        let (old, new) = (&states[before.as_str()], &states[after.as_str()]);
        let now = files(&self.dir);
        let names = old.keys().chain(new.keys()).chain(now.keys());
        let mut names: Vec<_> = names
            .filter(|name| old.get(*name) != new.get(*name))
            .collect();
        names.sort();
        names.dedup();
        let is_new = |name: &&&String| {
            new.get(**name) != now.get(**name) && old.get(**name) != now.get(**name)
        };
        if let Some(name) = names.iter().find(is_new) {
            return Err(NoUndo::Refused(format!("others have changed {name}")));
        }
        for name in &names {
            let path = self.dir.join(name);
            match old.get(*name) {
                Some(text) => std::fs::write(path, text).unwrap(),
                None => drop(std::fs::remove_file(path)),
            }
        }
        Ok(Undone {
            detail: json_object([(
                "took_back",
                names
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .into(),
            )]),
            left: self.left.lock().unwrap().clone(),
            ..Undone::default()
        })
    }
}

struct Place {
    daemon: Daemon,
    kept: Arc<Kept>,
    app: PathBuf,
}

impl Place {
    fn new(name: &str) -> Self {
        Self::with(name, |dir| Box::new(Plain::new(&dir.0)))
    }

    fn with(name: &str, runner: impl Fn(&Dir) -> Box<dyn okham_planbus::runner::Runner>) -> Self {
        let dir = Dir::new(name);
        let app = dir.0.join("app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("conf"), "old").unwrap();
        let kept = Arc::new(Kept {
            dir: app.clone(),
            ..Kept::default()
        });
        let engine = engine_with(&dir, runner(&dir));
        let engine = engine.with_undo(Arc::clone(&kept) as Arc<dyn Undo>);
        let plain = Plain::new(&dir.0);
        let daemon = Daemon::of(dir, plain, engine).of_root();
        Self { daemon, kept, app }
    }

    /// `planbusd` is started again.
    fn again(self) -> Self {
        let Place { daemon, kept, app } = self;
        let Daemon { dir, .. } = daemon;
        let engine = engine_with(&dir, Box::new(Plain::new(&dir.0)));
        let engine = engine.with_undo(Arc::clone(&kept) as Arc<dyn Undo>);
        let plain = Plain::new(&dir.0);
        let daemon = Daemon::of(dir, plain, engine).of_root();
        assert_eq!(daemon.engine.reconcile().unwrap(), 1);
        Place { daemon, kept, app }
    }

    /// `@` stands for the directory.
    fn submit(&self, plan: &str) -> Json {
        let plan = plan.replace('@', &self.app.display().to_string());
        good(self.daemon.submit(&plan))
    }

    fn cancel(&self, plan: &str) -> Json {
        let params = json_object([("plan_id", plan.into()), ("rollback", true.into())]);
        good(self.daemon.call("plan.cancel", params))
    }

    fn show(&self, plan: &str, step: &str) -> Json {
        let params = json_object([("plan_id", plan.into()), ("step_id", step.into())]);
        let step = self.daemon.call("plan.get", params);
        check("planbus.step.v1", &step);
        step
    }

    fn files(&self) -> String {
        let files = files(&self.app).into_iter();
        let files = files.map(|(name, text)| format!("{name}={}", text.trim()));
        files.collect::<Vec<_>>().join(" ")
    }

    fn events(&self) -> Vec<(Kind, Option<bool>)> {
        let store = Store::open(&self.daemon.dir.0.join("state.db")).unwrap();
        let events = store.events_after("uid:0", 0).unwrap().into_iter();
        events
            .map(|event| (event.kind, event.rolled_back))
            .collect()
    }
}

fn check(schema: &str, json: &Json) {
    let registry = Registry::load(None).unwrap();
    let checked = registry.get(schema).unwrap().check(json);
    assert!(checked.is_ok(), "{checked:?} {}", to_json_string(json));
}

fn good(report: Json) -> Json {
    check("planbus.report.v1", &report);
    report
}

fn step<'a>(report: &'a Json, id: &str) -> &'a Json {
    let mut steps = list(report, "steps").iter();
    let step = steps.find(|step| text(step, "step_id") == id);
    step.unwrap_or_else(|| panic!("no {id} in {}", to_json_string(report)))
}

fn undone(report: &Json) -> String {
    let steps = list(report, "rolled_back_steps").iter();
    let steps: Vec<_> = steps.filter_map(Json::as_str).collect();
    steps.join(" ")
}

// 1. A failed step.

#[test]
fn a_failed_step_is_undone_and_those_before_it_are_not() {
    let place = Place::new("s15-auto");
    let report = place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo good >@/one"},
            {"cmd": "echo bad >@/conf; echo x >@/new; exit 3", "rollback_on_fail": true}]}"#,
    );
    assert_eq!(place.files(), "conf=old one=good");
    assert_eq!(text(&report, "state"), "failed");
    let failed = step(&report, "s-02");
    assert_eq!(failed.get("rolled_back"), Some(&true.into()));
    let shown = place.show("p-1", "s-02");
    let undo = to_json_string(shown.get("undo").unwrap());
    assert_eq!(undo, r#"{"took_back":["conf","new"]}"#);
    let summary = text(&report, "summary");
    assert!(summary.contains("Exit code 3."), "{summary}");
    assert!(summary.contains("Undone: s-02."), "{summary}");
    assert!(summary.contains("Done and not undone: s-01"), "{summary}");
    let events = place.events();
    assert!(events.contains(&(Kind::StepRolledBack, Some(true))));
    assert!(events.contains(&(Kind::StepFailed, Some(true))));
}

#[test]
fn a_step_whose_check_fails_is_undone_too() {
    let place = Place::new("s15-check");
    let report = place.submit(
        r#"{"steps": [{"cmd": "echo bad >@/conf", "rollback_on_fail": true,
            "checks": ["grep -q good @/conf"]}]}"#,
    );
    assert_eq!(place.files(), "conf=old");
    let failed = step(&report, "s-01");
    assert_eq!(failed.get("rolled_back"), Some(&true.into()));
    assert_eq!(list(failed, "checks_failed").len(), 1);
}

#[test]
fn what_is_still_different_is_named_and_it_does_not_count_as_undone() {
    let place = Place::new("s15-left");
    *place.kept.left.lock().unwrap() = vec!["vm.swappiness: 60 -> 1".to_string()];
    let plan = r#"{"steps": [{"cmd": "echo bad >@/conf; exit 1", "rollback_on_fail": true}]}"#;
    let report = place.submit(plan);
    assert_eq!(place.files(), "conf=old");
    let failed = step(&report, "s-01");
    assert_eq!(failed.get("rolled_back"), Some(&false.into()));
    assert!(text(failed, "warning").contains("vm.swappiness"));
    assert!(!text(&report, "summary").contains("Undone:"));
    assert!(text(&report, "summary").contains("Undone in part: s-01."));
}

#[test]
fn what_others_changed_meanwhile_is_not_thrown_away() {
    let place = Place::new("s15-others");
    let why = NoUndo::Refused("others have changed conf".to_string());
    *place.kept.no_undo.lock().unwrap() = Some(why);
    let plan = r#"{"steps": [{"cmd": "echo bad >@/conf; exit 1", "rollback_on_fail": true}]}"#;
    let report = place.submit(plan);
    assert_eq!(text(&report, "state"), "failed");
    let failed = step(&report, "s-01");
    assert_eq!(failed.get("rolled_back"), Some(&false.into()));
    let warning = text(failed, "warning");
    assert!(warning.contains("Nothing was undone"), "{warning}");
    assert!(warning.contains("others have changed conf"), "{warning}");
    assert_eq!(place.files(), "conf=bad");
}

#[test]
fn an_undo_that_broke_is_an_error_of_its_own() {
    let place = Place::new("s15-broken");
    *place.kept.no_undo.lock().unwrap() = Some(NoUndo::Failed("half of it".to_string()));
    let plan = r#"{"steps": [{"cmd": "exit 1", "rollback_on_fail": true}, {"cmd": "true"}]}"#;
    let report = place.submit(plan);
    assert_eq!(text(&report, "state"), "rollback_error");
    let failed = step(&report, "s-01");
    assert_eq!(text(failed, "code"), "ROLLBACK_ERROR");
    assert!(text(failed, "warning").contains("half of it"));
    let events = place.events();
    assert!(events.iter().any(|(kind, _)| *kind == Kind::RollbackError));
    assert!(events.iter().all(|(kind, _)| *kind != Kind::StepRolledBack));
}

/// What two plans did at the same time cannot be told apart.
#[test]
fn a_step_is_not_undone_if_another_plan_ran_meanwhile() {
    let place = Place::new("s15-overlap");
    let slow = r#"{"plan_id": "p-slow", "steps": [{"cmd":
        "echo a >@/a; while ! test -e @/go; do sleep 0.05; done; exit 1",
        "rollback_on_fail": true}]}"#;
    let slow = slow.replace('@', &place.app.display().to_string());
    let params = json_object([("plan", json(&slow))]);
    place.daemon.call("plan.submit", params);
    until(|| place.app.join("a").exists());
    place.submit(r#"{"plan_id": "p-other", "steps": [{"cmd": "echo b >@/b"}]}"#);
    std::fs::write(place.app.join("go"), "").unwrap();
    let params = json_object([("plan_id", "p-slow".into()), ("wait_s", 30.into())]);
    let report = good(place.daemon.call("plan.get", params));
    let failed = step(&report, "s-01");
    assert_eq!(failed.get("rolled_back"), Some(&false.into()));
    assert!(text(failed, "warning").contains("p-other"));
    assert!(!text(&report, "next").contains("--rollback"));
    assert_eq!(place.files(), "a=a b=b conf=old go=");
    // The same for the other one, later and on request.
    let report = place.cancel("p-other");
    assert_eq!(undone(&report), "");
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("p-slow"), "{warnings}");
    assert_eq!(place.files(), "a=a b=b conf=old go=");
}

#[test]
fn one_user_gets_back_only_what_is_theirs() {
    let place = Place::new("s15-user");
    let plan = r#"{"steps": [{"cmd": "exit 1", "rollback_on_fail": true}]}"#;
    let params = json_object([("plan", json(plan)), ("wait_s", 60.into())]);
    let host = common::host(1000);
    place.daemon.call_as(&host, "plan.submit", params);
    assert!(place.kept.log().contains(&"undo Some(1000)".to_string()));
    place.submit(plan);
    assert!(place.kept.log().contains(&"undo None".to_string()));
}

// 2. All of a plan.

#[test]
fn a_whole_plan_can_be_undone_after_it_has_failed() {
    let place = Place::new("s15-cancel");
    let report = place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/conf"}, {"cmd": "echo 2 >@/conf"},
            {"cmd": "echo 3 >@/conf; exit 1"}, {"cmd": "true"}]}"#,
    );
    // Nobody has asked for more yet.
    assert_eq!(place.files(), "conf=3");
    let shown = place.show("p-1", "s-03");
    let states = place.kept.states.lock().unwrap();
    assert_eq!(states[text(&shown, "snapshot_id")]["conf"].trim(), "2");
    drop(states);
    let next = text(&report, "next");
    assert!(next.contains("plan cancel p-1 --rollback"), "{next}");

    let report = place.cancel("p-1");
    assert_eq!(place.files(), "conf=old");
    assert_eq!(undone(&report), "s-01 s-02 s-03");
    assert_eq!(text(&report, "state"), "failed");
    assert_eq!(report.get("ok"), Some(&true.into()));
    let params = json_object([("plan_id", "p-1".into())]);
    let report = good(place.daemon.call("plan.get", params));
    let next = text(&report, "next");
    assert!(
        next.ends_with("only these steps: s-01, s-02, s-03, s-04"),
        "{next}"
    );
    let summary = text(&report, "summary");
    assert!(summary.contains("Undone: s-01, s-02, s-03."), "{summary}");
    assert!(!summary.contains("not undone"), "{summary}");
    // All in one go, because nothing was between them.
    let undos = place.kept.log();
    let undos = undos.iter().filter(|line| line.starts_with("undo"));
    assert_eq!(undos.count(), 1);
    // Whoever asks again gets the same answer, and nothing happens.
    let count = place.kept.log().len();
    assert_eq!(undone(&place.cancel("p-1")), "s-01 s-02 s-03");
    assert_eq!(place.kept.log().len(), count);
}

#[test]
fn a_plan_that_went_well_can_be_undone_too() {
    let place = Place::new("s15-late");
    place.submit(r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/conf"}]}"#);
    let report = place.cancel("p-1");
    assert_eq!(place.files(), "conf=old");
    assert_eq!(undone(&report), "s-01");
    let summary = text(&report, "summary");
    assert!(summary.contains("Undone: s-01."), "{summary}");
}

/// Whoever asks for an undo knows the output already, and pays for each byte.
#[test]
fn the_answer_to_an_undo_does_not_say_everything_again() {
    let place = Place::new("s15-short");
    place.submit(r#"{"plan_id": "p-1", "steps": [{"cmd": "echo words; echo 1 >@/conf"}]}"#);
    let report = to_json_string(&place.cancel("p-1"));
    assert!(!report.contains("words") && report.len() < 250, "{report}");
    // This one has not been told yet.
    let plan = r#"{"plan_id": "p-2", "steps": [{"cmd": "echo words; echo 1 >@/conf; sleep 60"}]}"#;
    let plan = plan.replace('@', &place.app.display().to_string());
    let params = json_object([("plan", json(&plan))]);
    place.daemon.call("plan.submit", params);
    until(|| place.files() == "conf=1");
    let report = place.cancel("p-2");
    assert_eq!(text(step(&report, "s-01"), "output"), "words\n");
}

/// Two states of the plan have nothing between them only if it is the same state.
#[test]
fn what_the_plan_did_not_want_to_undo_stays() {
    let place = Place::new("s15-between");
    place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/one"},
            {"cmd": "echo 2 >@/two", "rollback_on_fail": false}, {"cmd": "echo 3 >@/three"}]}"#,
    );
    let report = place.cancel("p-1");
    assert_eq!(undone(&report), "s-01 s-03");
    assert_eq!(place.files(), "conf=old two=2");
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("s-02 was not undone"), "{warnings}");
}

#[test]
fn it_stops_where_somebody_else_has_changed_something() {
    let place = Place::new("s15-stop");
    place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/one"}, {"cmd": "echo 2 >@/conf"},
            {"cmd": "echo 3 >@/three"}]}"#,
    );
    std::fs::write(place.app.join("conf"), "of somebody").unwrap();
    let report = place.cancel("p-1");
    assert_eq!(undone(&report), "s-03");
    assert_eq!(place.files(), "conf=of somebody one=1");
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(
        warnings.contains("s-02 was not undone: others have changed conf"),
        "{warnings}"
    );
    assert!(warnings.contains("s-01"), "{warnings}");
}

/// To undo both steps in one go would take the older state of it.
#[test]
fn what_somebody_changed_between_two_steps_stays() {
    let place = Place::new("s15-amid");
    place.kept.amid.store(true, Ordering::SeqCst);
    place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/one"},
            {"cmd": "echo 2 >@/two", "impact_class": "system_package"}]}"#,
    );
    assert_eq!(place.files(), "conf=of somebody one=1 two=2");
    assert_eq!(undone(&place.cancel("p-1")), "s-01 s-02");
    assert_eq!(place.files(), "conf=of somebody");
}

#[test]
fn after_an_undo_that_broke_nothing_else_is_tried() {
    let place = Place::new("s15-broke");
    place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/one"}, {"cmd": "echo 2 >@/two"}]}"#,
    );
    let broken = NoUndo::Failed("the disk is gone".to_string());
    *place.kept.no_undo.lock().unwrap() = Some(broken);
    let report = place.cancel("p-1");
    let warnings = to_json_string(report.get("warnings").unwrap());
    let wanted = "s-01, s-02 was not undone";
    assert!(warnings.contains(wanted), "{warnings}");
    let undos = place.kept.log();
    let undos = undos.iter().filter(|line| line.starts_with("undo"));
    assert_eq!(undos.count(), 1);
}

/// ADR-64: whatever became of its files, what it sent is gone.
#[test]
fn a_step_that_nothing_can_undo_is_named_and_the_others_are_undone() {
    let place = Place::new("s15-outside");
    let waits = place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/one"},
            {"cmd": "echo 2 >@/two; exit 1", "non_snapshot_atomic": true,
             "rollback_on_fail": true}]}"#,
    );
    assert_eq!(text(&waits, "state"), "awaiting_confirm");
    let params = json_object([("plan_id", "p-1".into()), ("wait_s", 60.into())]);
    let report = good(place.daemon.call("plan.confirm", params));
    let failed = step(&report, "s-02");
    assert_eq!(failed.get("rolled_back"), Some(&false.into()));
    assert_eq!(place.files(), "conf=old one=1 two=2");
    let report = place.cancel("p-1");
    assert_eq!(undone(&report), "s-01");
    assert_eq!(report.get("ok"), Some(&false.into()));
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("s-02 is not undone"), "{warnings}");
    assert!(warnings.contains("Only its files"), "{warnings}");
    assert_eq!(place.files(), "conf=old");
}

#[test]
fn a_running_plan_is_stopped_and_undone() {
    let place = Place::new("s15-running");
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/conf; sleep 60"}]}"#;
    let plan = plan.replace('@', &place.app.display().to_string());
    let params = json_object([("plan", json(&plan))]);
    place.daemon.call("plan.submit", params);
    until(|| place.files() == "conf=1");
    let report = place.cancel("p-1");
    assert_eq!(text(&report, "state"), "cancelled");
    assert_eq!(undone(&report), "s-01");
    assert_eq!(place.files(), "conf=old");
}

// 3. What it costs, and when there is no way back.

#[test]
fn one_state_is_the_end_of_a_step_and_the_beginning_of_the_next() {
    let place = Place::new("s15-cost");
    let report = place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/a"}, {"cmd": "echo 2 >@/b"},
            {"cmd": "cat @/a", "impact_class": "read_only"},
            {"cmd": "echo 3 >@/c", "rollback_on_fail": false}]}"#,
    );
    until(|| place.kept.log().len() == 4);
    let log = place.kept.log();
    let kept = ["before p-1 s-01", "before p-1 s-02", "after p-1 s-02"];
    let kept: Vec<_> = kept.iter().map(|one| format!("keep {one}")).collect();
    assert_eq!(log[..3], kept[..]);
    assert_eq!(place.kept.count(), 3);
    // Each of them expires from now on.
    assert_eq!(log[3..], ["mark 3 true"]);
    // Nobody pays for that in the answer.
    let without = Daemon::new("s15-without").of_root();
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "true"}, {"cmd": "true"},
        {"cmd": "echo 1", "impact_class": "read_only"},
        {"cmd": "true", "rollback_on_fail": false}]}"#;
    let without = without.submit(plan);
    assert_eq!(to_json_string(&report), to_json_string(&without));
}

/// Others may change something while a step waits for its turn.
#[test]
fn a_step_that_may_wait_does_not_lend_its_state_to_the_one_before() {
    let place = Place::new("s15-turn");
    place.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/a"},
            {"cmd": "echo 2 >@/b", "impact_class": "system_package"}]}"#,
    );
    let log = place.kept.log()[..4].join(", ");
    let wanted = "keep before p-1 s-01, keep after p-1 s-01, keep before p-1 s-02, \
                  keep after p-1 s-02";
    assert_eq!(log, wanted);
}

#[test]
fn an_undo_during_a_step_of_another_plan_is_no_change_of_that_step() {
    let place = Place::new("s15-meanwhile");
    place.submit(r#"{"plan_id": "p-old", "steps": [{"cmd": "echo 1 >@/conf"}]}"#);
    let slow = r#"{"plan_id": "p-slow", "steps": [{"cmd":
        "echo a >@/a; while ! test -e @/go; do sleep 0.05; done"}]}"#;
    let slow = slow.replace('@', &place.app.display().to_string());
    let params = json_object([("plan", json(&slow))]);
    place.daemon.call("plan.submit", params);
    until(|| place.app.join("a").exists());
    assert_eq!(undone(&place.cancel("p-old")), "s-01");
    std::fs::write(place.app.join("go"), "").unwrap();
    let params = json_object([("plan_id", "p-slow".into()), ("wait_s", 30.into())]);
    place.daemon.call("plan.get", params);
    let report = place.cancel("p-slow");
    assert_eq!(undone(&report), "");
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("p-old"), "{warnings}");
    assert_eq!(place.files(), "a=a conf=old go=");
}

#[test]
fn the_exit_code_says_whether_everything_was_undone() {
    let place = Place::new("s15-exit");
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/conf"}]}"#;
    let served = Served::over(place.daemon);
    served.submit(&plan.replace('@', &place.app.display().to_string()));
    std::fs::write(place.app.join("conf"), "of somebody").unwrap();
    assert_eq!(served.plan(&["cancel", "p-1", "--rollback"]).1, 1);
    std::fs::write(place.app.join("conf"), "1\n").unwrap();
    assert_eq!(served.plan(&["cancel", "p-1", "--rollback"]).1, 0);
}

#[test]
fn a_failed_step_is_marked_as_failed() {
    let place = Place::new("s15-mark");
    place.submit(r#"{"steps": [{"cmd": "true"}, {"cmd": "exit 1"}]}"#);
    until(|| place.kept.log().len() == 5);
    let log = place.kept.log();
    assert_eq!(log[3..], ["mark 1 true", "mark 2 false"]);
    // Whoever does not answer now is told later. Otherwise they would stay forever.
    place.kept.deaf.store(true, Ordering::SeqCst);
    place.submit(r#"{"steps": [{"cmd": "true"}]}"#);
    until(|| place.kept.tried.load(Ordering::SeqCst) == 3);
    place.kept.deaf.store(false, Ordering::SeqCst);
    place.submit(r#"{"steps": [{"cmd": "true"}]}"#);
    until(|| place.kept.tried.load(Ordering::SeqCst) == 4);
    assert_eq!(place.kept.log().last().unwrap(), "mark 4 true");
}

#[test]
fn nothing_runs_without_a_way_back_if_the_disk_is_full() {
    let place = Place::new("s15-full");
    let why = NoUndo::Full("the disk is 95 % full".to_string());
    *place.kept.no_keep.lock().unwrap() = Some(why);
    let report = place.submit(r#"{"steps": [{"cmd": "echo 1 >@/conf"}]}"#);
    let refused = step(&report, "s-01");
    assert_eq!(text(refused, "code"), "RLB_POOL_FULL");
    assert!(text(refused, "why").contains("It was not run"));
    assert_eq!(place.files(), "conf=old");
    // Whoever wants to free some room can.
    let plan = r#"{"steps": [{"cmd": "rm @/conf", "rollback_on_fail": false}]}"#;
    assert_eq!(text(&place.submit(plan), "state"), "succeeded");
}

#[test]
fn without_rollbackd_only_steps_that_need_it_are_refused() {
    let place = Place::new("s15-gone");
    let why = NoUndo::Gone("rollbackd does not answer".to_string());
    *place.kept.no_keep.lock().unwrap() = Some(why);
    let report = place.submit(r#"{"steps": [{"cmd": "echo 1 >@/conf"}]}"#);
    assert_eq!(text(&report, "state"), "succeeded");
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("rollbackd does not answer"), "{warnings}");
    let plan = r#"{"steps": [{"cmd": "echo 2 >@/conf", "rollback_on_fail": true}]}"#;
    let report = place.submit(plan);
    assert!(text(step(&report, "s-01"), "why").contains("It was not run"));
    assert_eq!(place.files(), "conf=1");
}

#[test]
fn where_nothing_can_be_undone_the_plan_says_so_before_and_after() {
    let place = Place::new("s15-ext4");
    let why = "Undo needs / on btrfs or ZFS".to_string();
    *place.kept.no_keep.lock().unwrap() = Some(NoUndo::Unsupported(why));
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/conf; exit 1",
        "rollback_on_fail": true}]}"#;
    let report = place.submit(plan);
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("btrfs or ZFS"), "{warnings}");
    let failed = step(&report, "s-01");
    assert_eq!(failed.get("rolled_back"), Some(&false.into()));
    assert!(!text(&report, "next").contains("--rollback"));
    let report = place.cancel("p-1");
    assert_eq!(undone(&report), "");
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("Nothing was rolled back"), "{warnings}");
    assert!(warnings.contains("btrfs or ZFS"), "{warnings}");
    assert_eq!(place.files(), "conf=1");
}

// 4. Steps that ran ahead, and restarts.

/// A daemon in which two steps have run ahead, and the name of their copy.
fn ahead(name: &str) -> (Place, String) {
    let place = Place::new(name);
    let Place { daemon, kept, app } = place;
    let Daemon { dir, .. } = daemon;
    let engine = engine_with(&dir, Box::new(Plain::new(&dir.0)))
        .with_undo(Arc::clone(&kept) as Arc<dyn Undo>)
        .with_clones(Arc::new(InMemoryCloneBackend::default()));
    let plain = Plain::new(&dir.0);
    let daemon = Daemon::of(dir, plain, engine).of_root();
    daemon.submit(
        r#"{"plan_id": "p-0", "speculative": true, "steps": [{"argv": ["true"]}],
            "candidates": [{"branch_id": "b", "confidence": 1, "steps":
                [{"argv": ["true"]}, {"argv": ["touch", "/x"]}]}]}"#,
    );
    let copies = || {
        let params = json_object([("plan_id", "p-0".into())]);
        let answer = daemon.call("plan.clone.list", params);
        let first = list(&answer, "clones").first();
        first.map(|one| text(one, "clone_id").to_string())
    };
    until(|| copies().is_some() && kept.log().len() == 3);
    let copy = copies().unwrap();
    (Place { daemon, kept, app }, copy)
}

#[test]
fn what_ran_ahead_is_undone_as_one() {
    let (place, _) = ahead("s15-ahead");
    let report = place
        .submit(r#"{"plan_id": "p-1", "steps": [{"argv": ["true"]}, {"argv": ["touch", "/x"]}]}"#);
    let summary = text(&report, "summary");
    assert!(summary.contains("was run ahead"), "{summary}");
    let log = place.kept.log()[3..].to_vec();
    assert_eq!(log[..2], ["keep before p-1 s-01", "keep after p-1 s-02"]);
    assert_eq!(undone(&place.cancel("p-1")), "s-01 s-02");
    let undos = place.kept.log();
    let undos = undos.iter().filter(|line| line.starts_with("undo"));
    assert_eq!(undos.count(), 1);
}

/// The first step only looks, and brings the changes of the others.
#[test]
fn the_first_step_brings_what_ran_ahead_even_if_it_only_looks() {
    let (place, _) = ahead("s15-ahead-look");
    let report = place.submit(
        r#"{"plan_id": "p-1", "steps": [{"argv": ["true"], "impact_class": "read_only"},
            {"argv": ["touch", "/x"]}]}"#,
    );
    assert!(text(&report, "summary").contains("was run ahead"));
    assert_eq!(undone(&place.cancel("p-1")), "s-01 s-02");
}

#[test]
fn a_later_one_of_those_that_ran_ahead_is_not_undone_alone() {
    let (place, _) = ahead("s15-ahead-check");
    let report = place.submit(
        r#"{"plan_id": "p-1", "steps": [{"argv": ["true"]},
            {"argv": ["touch", "/x"], "checks": ["false"], "rollback_on_fail": true}]}"#,
    );
    let failed = step(&report, "s-02");
    assert_eq!(failed.get("rolled_back"), Some(&false.into()));
    let warning = text(failed, "warning");
    assert!(
        warning.contains("ran ahead together with s-01"),
        "{warning}"
    );
    assert_eq!(undone(&place.cancel("p-1")), "s-01 s-02");
}

#[test]
fn a_copy_that_becomes_real_names_the_state_from_before() {
    let (place, copy) = ahead("s15-promote");
    let params = json_object([
        ("plan_id", "p-0".into()),
        ("clone_id", copy.into()),
        ("wait_s", 60.into()),
    ]);
    let report = good(place.daemon.call("plan.clone.promote", params));
    assert_eq!(report.get("promoted"), Some(&true.into()));
    let states = place.kept.states.lock().unwrap();
    assert!(states.contains_key(text(&report, "snapshot_id")));
}

#[test]
fn an_undo_that_was_cut_off_is_no_undo() {
    let place = Place::new("s15-cut-undo");
    place.kept.cut.store(true, Ordering::SeqCst);
    let plan = r#"{"plan_id": "p-1", "steps": [
        {"cmd": "echo 1 >@/conf; exit 3", "rollback_on_fail": true}, {"cmd": "true"}]}"#;
    let plan = plan.replace('@', &place.app.display().to_string());
    let params = json_object([("plan", json(&plan))]);
    place.daemon.call("plan.submit", params);
    until(|| place.kept.log().iter().any(|line| line.starts_with("undo")));
    let place = place.again();
    let params = json_object([("plan_id", "p-1".into())]);
    let report = good(place.daemon.call("plan.get", params));
    assert_eq!(text(&report, "state"), "rollback_error");
    let failed = step(&report, "s-01");
    assert_eq!(text(failed, "why"), "Exit code 3.");
    assert_eq!(text(failed, "code"), "ROLLBACK_ERROR");
    assert!(text(failed, "warning").contains("restarted"));
    // Both states are known, so it can be done again.
    let next = text(&report, "next");
    assert_eq!(next, "To try the undo again: plan cancel p-1 --rollback");
    assert_eq!(undone(&place.cancel("p-1")), "s-01");
    assert_eq!(place.files(), "conf=old");
}

#[test]
fn an_older_database_is_taken_over() {
    let dir = Dir::new("s15-old");
    let file = dir.0.join("state.db");
    drop(Store::open(&file).unwrap());
    let old = rusqlite::Connection::open(&file).unwrap();
    for column in ["after", "no_undo", "marked"] {
        let drop = format!("ALTER TABLE steps DROP COLUMN {column}");
        old.execute_batch(&drop).unwrap();
    }
    drop(old);
    let store = Store::open(&file).unwrap();
    assert_eq!(store.unmarked().unwrap(), []);
}

/// Nobody hears about the plans of others, not even their names.
#[test]
fn the_plan_of_another_user_is_not_named() {
    let place = Place::new("s15-secret");
    let slow = r#"{"plan_id": "p-slow", "steps": [{"cmd":
        "echo a >@/a; while ! test -e @/go; do sleep 0.05; done; exit 1",
        "rollback_on_fail": true}]}"#;
    let slow = slow.replace('@', &place.app.display().to_string());
    let params = json_object([("plan", json(&slow))]);
    let theirs = common::host(1000);
    place.daemon.call_as(&theirs, "plan.submit", params);
    until(|| place.app.join("a").exists());
    place.submit(r#"{"plan_id": "p-secret", "steps": [{"cmd": "echo b >@/b"}]}"#);
    std::fs::write(place.app.join("go"), "").unwrap();
    let params = json_object([("plan_id", "p-slow".into()), ("wait_s", 30.into())]);
    let report = place.daemon.call_as(&theirs, "plan.get", params);
    let warning = text(step(&report, "s-01"), "warning");
    assert!(warning.contains("a plan of another user"), "{warning}");
    assert!(!to_json_string(&report).contains("p-secret"));
}

/// `planbusd` ended while `what` ran, and starts again.
fn after_a_crash(name: &str, plan: &str) -> Place {
    let over = Arc::new(AtomicBool::new(false));
    let place = Place::with(name, |dir| {
        Box::new(Crash {
            inner: Box::new(Plain::new(&dir.0)),
            what: "s02",
            after: true,
            over: Arc::clone(&over),
        })
    });
    let plan = plan.replace('@', &place.app.display().to_string());
    let params = json_object([("plan", json(&plan))]);
    place.daemon.call("plan.submit", params);
    until(|| over.load(Ordering::SeqCst));
    place.again()
}
#[test]
fn a_step_that_was_cut_off_is_not_undone_by_itself_and_its_state_is_named() {
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/one"},
        {"cmd": "echo 2 >@/conf", "rollback_on_fail": true}]}"#;
    let place = after_a_crash("s15-cut", plan);
    let params = json_object([("plan_id", "p-1".into())]);
    let report = good(place.daemon.call("plan.get", params));
    assert_eq!(text(&report, "state"), "failed");
    let id = text(&place.show("p-1", "s-02"), "snapshot_id").to_string();
    assert!(!place.kept.log().iter().any(|line| line.starts_with("undo")));
    // Its states expire like all others.
    let marks = place.kept.log();
    let marks = marks.iter().filter(|line| line.starts_with("mark"));
    assert!(marks.count() > 0);
    let report = place.cancel("p-1");
    assert_eq!(undone(&report), "");
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("s-02 was not undone"), "{warnings}");
    assert!(warnings.contains("restarted"), "{warnings}");
    assert!(warnings.contains(&id), "{warnings}");
    assert_eq!(place.files(), "conf=2 one=1");
}

/// The name of the state is on the disk before anything changes.
#[test]
fn the_state_before_a_step_is_known_while_it_runs() {
    let place = Place::new("s15-known");
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >@/a; sleep 60"}]}"#;
    let plan = plan.replace('@', &place.app.display().to_string());
    place
        .daemon
        .call("plan.submit", json_object([("plan", json(&plan))]));
    until(|| place.app.join("a").exists());
    let store = Store::open(&place.daemon.dir.0.join("state.db")).unwrap();
    let key = Key {
        owner: "uid:0".to_string(),
        plan_id: PlanId::parse("p-1").unwrap(),
    };
    let row = store.get(&key).unwrap();
    let id = row.steps[0].snapshot.clone().expect("a snapshot");
    assert!(place.kept.states.lock().unwrap().contains_key(id.as_str()));
    place.cancel("p-1");
}
