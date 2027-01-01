//! ST-PLN.12 — likely next steps run ahead of time, in a copy of the system.
//!
//! Acceptance criteria (STORIES.md):
//! - Candidate with `confidence: 0.40` is skipped; `0.82` runs in an isolated clone emitting
//!   `speculative.ready`.
//! - Hit promotes clone without re-running step; miss destroys clone immediately and records
//!   `speculative.miss`.
//! - 10 consecutive misses trip the circuit breaker and cap total speculative spend ≤ 20% of
//!   parent budget.
//!
//! What `capsd` would not let run now does not run in a copy either (ST-CAP.14).
//!
//! Budgets are about time only. The copies are real ones, as in `st_pln_5.rs`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{
    engine_with, error_code, host, json, list, text, until, Crash, Daemon, Dir, Namespaces, Plain,
};
use okham_core::ids::{CloneId, GrantId};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::seams::{CloneBackend, CloneCommand, Limits, SeamError};
use okham_planbus::clone::OverlayClones;
use okham_planbus::grant::{Decision, Gate, Verdict, Whose};
use okham_planbus::plan::Step;
use okham_planbus::runner::Runner;
use okham_planbus::store::Store;
use okham_planbus::trial;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn run(dir: &Path, line: &str) -> String {
    let shell = Command::new("sh")
        .args(["-c", line])
        .current_dir(dir)
        .output();
    String::from_utf8(shell.unwrap().stdout).unwrap()
}

/// Everything about the files below `dir` apart from times.
fn state(dir: &Path) -> String {
    let look = "find . -printf '%p %y %m %s %l\\n' | sort; find . -type f | sort | xargs sha256sum";
    run(dir, look)
}

/// A directory with files, and copies of the system to change them in.
struct Place {
    dir: Dir,
    clones: Arc<OverlayClones>,
}

const FILES: &str = "mkdir -p app/sub/deep app/old/deeper app/swap; echo orig >app/keep; \
    echo x >app/gone; echo m >app/mode; echo a >app/sub/a; echo b >app/sub/deep/b; \
    echo c >app/old/deeper/c; echo d >app/swap/d; echo e >app/file; ln -s keep app/link";

impl Place {
    fn new(name: &str) -> Self {
        let dir = Dir::new(name);
        run(&dir.0, FILES);
        run(
            &dir.0,
            "mkdir pids; touch state.db state.db-wal state.db-shm",
        );
        let clones = Arc::new(open(&dir));
        Self { dir, clones }
    }

    fn app(&self) -> PathBuf {
        self.dir.0.join("app")
    }

    fn copy(&self) -> CloneId {
        self.clones
            .create(&trial::request())
            .unwrap()
            .remove(0)
            .clone_id
    }

    fn sh(&self, clone: &CloneId, line: &str) -> i32 {
        let command = CloneCommand {
            argv: ["sh", "-c", line].map(str::to_string).to_vec(),
            cwd: Some(self.app()),
            limits: Limits {
                time_s: Some(20),
                ..Limits::default()
            },
            ..CloneCommand::default()
        };
        self.clones.exec(clone, &command).unwrap().exit_code
    }

    fn promote(&self, clone: &CloneId) -> Result<(), SeamError> {
        self.clones.promote(clone, Path::new("/")).map(|_| ())
    }
}

fn namespaces(dir: &Dir) -> Namespaces {
    let home = dir.0.canonicalize().unwrap();
    Namespaces(Plain::new(&dir.0.join("pids")), home)
}

fn open(dir: &Dir) -> OverlayClones {
    open_with(dir, Arc::new(namespaces(dir)))
}

fn open_with(dir: &Dir, runner: Arc<dyn Runner>) -> OverlayClones {
    let home = dir.0.canonicalize().unwrap();
    let program = PathBuf::from(env!("CARGO_BIN_EXE_planbusd"));
    // What the tests themselves write to.
    let mut ignored: Vec<_> = ["pids", "system", "state.db", "state.db-wal", "state.db-shm"]
        .map(|name| home.join(name))
        .to_vec();
    ignored.push(program.parent().unwrap().to_path_buf());
    let clones = OverlayClones::open(&dir.0.join("clones"), runner, &program);
    clones.unwrap().ignoring(ignored)
}

const CHANGE: &str = "echo changed >keep; echo more >>sub/a; mkdir -p new/dir; echo n >new/dir/n; \
    rm gone; chmod 700 mode; chmod 711 sub/deep; rm -r old; mkdir old; echo o >old/o; \
    rm -r swap; echo now-a-file >swap; rm file; mkdir file; echo i >file/i; \
    ln -sfn sub link; mv sub/deep/b sub/deep/c; ln new/dir/n new/dir/same";

// 1. What is in a copy becomes real.

#[test]
fn promoting_leaves_the_same_as_running_the_commands() {
    let (tried, real) = (Place::new("st12-same"), Place::new("st12-direct"));
    run(&real.app(), CHANGE);
    let before = state(&tried.app());
    let copy = tried.copy();
    assert_eq!(tried.sh(&copy, CHANGE), 0);
    assert_eq!(state(&tried.app()), before);
    tried.promote(&copy).unwrap();
    assert_eq!(state(&tried.app()), state(&real.app()));
    // Nothing of overlayfs is left, and the two names are still one file.
    let left = "import os\nfor d, _, names in os.walk('.'):\n  for n in [d] + [d + '/' + x for x in names]:\n    \
                a = os.listxattr(n, follow_symlinks=False)\n    if a: print(n, a)";
    let left = format!("python3 -c \"{left}\" 2>&1");
    assert_eq!(run(&tried.app(), &left), "");
    assert_eq!(run(&tried.app(), "stat -c %h new/dir/n"), "2\n");
    tried.clones.destroy(&copy).unwrap();
    assert_eq!(state(&tried.app()), state(&real.app()));
}

#[test]
fn a_copy_is_out_of_date_as_soon_as_something_else_has_changed() {
    let place = Place::new("st12-stale");
    for (step, meanwhile) in [
        // The same file, another file, one that is new, and one that is gone.
        ("echo tried >keep", "echo host >keep"),
        ("cp keep made", "echo host >sub/a"),
        ("cp keep made", "echo host >sub/new"),
        ("cp keep made", "rm -f sub/deep/b"),
        ("rm -r old", "echo host >old/deeper/c"),
        ("cp keep made", "chmod 600 mode"),
    ] {
        let copy = place.copy();
        assert_eq!(place.sh(&copy, step), 0);
        run(&place.app(), meanwhile);
        let before = state(&place.app());
        let refused = place.promote(&copy);
        assert!(
            matches!(refused, Err(SeamError::Stale(_))),
            "{meanwhile}: {refused:?}"
        );
        assert_eq!(state(&place.app()), before, "{meanwhile}");
        place.clones.destroy(&copy).unwrap();
    }
}

#[test]
fn what_a_copy_cannot_keep_or_replace_is_never_promoted() {
    let place = Place::new("st12-unfit");
    run(&place.app(), "ln keep second");
    let before = state(&place.app());
    for (step, word) in [
        // The copy forgets these files, so the step would be done only in part.
        ("echo x >/run/something && echo y >made", "/run/something"),
        ("echo x >/dev/shm/something", "/dev/shm/something"),
        // The other name would keep the old content.
        ("echo x >>keep", "another name"),
        ("echo x >/etc/new-file", "another file system"),
    ] {
        let copy = place.copy();
        assert_eq!(place.sh(&copy, step), 0);
        match place.promote(&copy) {
            Err(SeamError::Unsupported(why)) => assert!(why.contains(word), "{step}: {why}"),
            other => panic!("{step}: {other:?}"),
        }
        assert_eq!(state(&place.app()), before);
        place.clones.destroy(&copy).unwrap();
    }
    // A lock that is left does not matter: whoever had it is gone.
    let copy = place.copy();
    assert_eq!(place.sh(&copy, "touch /run/lock/x && echo y >made"), 0);
    place.promote(&copy).unwrap();
    assert_eq!(run(&place.app(), "cat made"), "y\n");
}

#[test]
fn a_promotion_that_was_interrupted_is_finished_at_the_next_start() {
    let (tried, real) = (Place::new("st12-crash"), Place::new("st12-crash-direct"));
    run(&real.app(), CHANGE);
    let copy = tried.copy();
    assert_eq!(tried.sh(&copy, CHANGE), 0);
    // As after a loss of power: it has begun, and two files are in place already.
    let app = tried.app().canonicalize().unwrap();
    let mount = tried.dir.0.canonicalize().unwrap().display().to_string();
    let upper = tried.dir.0.join("clones").join(copy.as_str()).join("upper");
    let upper = upper.join(mount.replace('/', "%2F")).join("app");
    std::fs::rename(upper.join("keep"), app.join("keep")).unwrap();
    std::fs::remove_file(app.join("gone")).unwrap();
    std::fs::write(
        tried
            .dir
            .0
            .join("clones")
            .join(copy.as_str())
            .join("applying"),
        "",
    )
    .unwrap();
    let runner = namespaces(&tried.dir);
    let slices = Arc::clone(&runner.0.slices);
    let again = open_with(&tried.dir, Arc::new(runner));
    assert!(slices.lock().unwrap().is_empty());
    assert_eq!(state(&tried.app()), state(&real.app()));
    // It is still known, for the plan that wanted it.
    assert_eq!(again.promoted(&copy), Ok(true));
    again.destroy(&copy).unwrap();
    assert_eq!(state(&tried.app()), state(&real.app()));
    assert_eq!(run(&tried.dir.0, "ls clones"), "");
}

// 2. Likely next steps.

/// `planbusd` that can try steps ahead, for root, because only that is somebody in there.
struct Agent {
    place: Place,
    daemon: Daemon,
}

impl Agent {
    fn new(name: &str) -> Self {
        Self::of(Place::new(name))
    }

    fn of(place: Place) -> Self {
        Self::with(place, |plain| Box::new(plain))
    }

    fn with(place: Place, runner: impl Fn(Plain) -> Box<dyn Runner>) -> Self {
        Self::gated(place, runner, None)
    }

    fn gated(
        place: Place,
        runner: impl Fn(Plain) -> Box<dyn Runner>,
        gate: Option<Arc<dyn Gate>>,
    ) -> Self {
        let plain = Plain::new(&place.dir.0.join("pids"));
        let engine = engine_with(&place.dir, runner(plain.clone()));
        let mut engine = engine.with_clones(Arc::clone(&place.clones) as Arc<dyn CloneBackend>);
        if let Some(gate) = gate {
            engine = engine.with_gate(gate);
        }
        let daemon = Daemon::of(Dir::new("st12"), plain, engine);
        Self { place, daemon }
    }

    /// Start `planbusd` again after a crash.
    fn again(mut self) -> Self {
        self.place.clones = Arc::new(open(&self.place.dir));
        let agent = Self::of(self.place);
        assert_eq!(agent.daemon.engine.reconcile().unwrap(), 1);
        agent
    }

    fn call(&self, method: &str, params: Json) -> Json {
        self.daemon.call_as(&host(0), method, params)
    }

    /// `@` stands for the directory of the app.
    fn submit(&self, plan: &str) -> Json {
        let plan = plan.replace('@', &self.place.app().display().to_string());
        let params = json_object([("plan", json(&plan)), ("wait_s", 60.into())]);
        self.call("plan.submit", params)
    }

    fn events(&self) -> Vec<(String, String)> {
        let store = Store::open(&self.place.dir.0.join("state.db")).unwrap();
        let mut all = Vec::new();
        loop {
            let next = store.events_after("uid:0", all.len() as u64).unwrap();
            if next.is_empty() {
                return all;
            }
            all.extend(
                next.into_iter()
                    .map(|e| (e.kind.name().to_string(), e.summary)),
            );
        }
    }

    /// Wait for the `n`th event of this type.
    fn wait_for(&self, kind: &str, n: usize) -> String {
        for _ in 0..600 {
            let events = self.events();
            let mut found = events.into_iter().filter(|(name, _)| name == kind);
            if let Some((_, summary)) = found.nth(n - 1) {
                return summary;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("no {kind} number {n}: {:?}", self.events());
    }

    fn count(&self, kind: &str) -> usize {
        self.events()
            .iter()
            .filter(|(name, _)| name == kind)
            .count()
    }

    fn copies(&self) -> usize {
        std::fs::read_dir(self.place.dir.0.join("clones"))
            .unwrap()
            .count()
    }

    fn no_copies(&self) {
        for _ in 0..100 {
            if self.copies() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{} copies are left", self.copies());
    }

    /// The commands that ran for real as steps.
    fn ran(&self) -> usize {
        self.daemon
            .plain
            .units()
            .iter()
            .filter(|unit| !unit.contains("-c0"))
            .count()
    }
}

/// A first plan that says what will come next.
const FIRST: &str = r#"{"plan_id": "p-first", "speculative": true,
    "steps": [{"cmd": "true"}],
    "candidates": [
        {"branch_id": "B2", "confidence": 0.40, "steps": [{"cmd": "echo no >@/no"}]},
        {"branch_id": "B1", "confidence": 0.82, "steps": [
            {"cmd": "echo built; echo made >@/made; date +%N >@/when",
             "checks": ["test -s @/made"]}]}]}"#;

const NEXT: &str = r#"{"plan_id": "p-next", "steps": [
    {"cmd": "echo built; echo made >@/made; date +%N >@/when", "checks": ["grep made @/made"]},
    {"cmd": "echo and more >>@/made"}]}"#;

#[test]
fn a_likely_step_is_run_ahead_and_a_doubtful_one_is_not() {
    let agent = Agent::new("st12-ready");
    let before = state(&agent.place.app());
    let report = agent.submit(FIRST);
    assert_eq!(text(&report, "state"), "succeeded");
    let ready = agent.wait_for("speculative.ready", 1);
    assert!(ready.starts_with("B1: "), "{ready}");
    assert_eq!(agent.count("speculative.ready"), 1);
    assert_eq!(
        state(&agent.place.app()),
        before,
        "nothing of it is real yet"
    );
    assert_eq!(agent.copies(), 1);
}

#[test]
fn a_hit_is_put_in_place_without_running_again() {
    let agent = Agent::new("st12-hit");
    agent.submit(FIRST);
    agent.wait_for("speculative.ready", 1);
    let ran = agent.ran();
    let report = agent.submit(NEXT);
    assert_eq!(text(&report, "state"), "succeeded");
    // Only the second step. `date` would have given it away.
    assert_eq!(agent.ran(), ran + 1);
    assert_eq!(run(&agent.place.app(), "cat made"), "made\nand more\n");
    // The output is there as if it had run now, and the report does not hide that it did not.
    let first = &list(&report, "steps")[0];
    assert_eq!(text(first, "output"), "built\n");
    let summary = text(&report, "summary");
    assert!(summary.contains("s-01 was run ahead"), "{summary}");
    // Its own checks were asked, on the real system.
    let checks = agent.daemon.plain.units();
    assert_eq!(
        checks
            .iter()
            .filter(|unit| unit.contains("s01-c01"))
            .count(),
        1
    );
    assert_eq!(
        (
            agent.count("speculative.hit"),
            agent.count("speculative.miss")
        ),
        (1, 0)
    );
    agent.no_copies();
}

#[test]
fn a_miss_is_gone_at_once_and_the_plan_runs_as_always() {
    let agent = Agent::new("st12-miss");
    agent.submit(FIRST);
    agent.wait_for("speculative.ready", 1);
    let report = agent.submit(r#"{"steps": [{"cmd": "echo else >@/else"}]}"#);
    assert_eq!(text(&report, "state"), "succeeded");
    assert_eq!(
        run(&agent.place.app(), "cat else; ls made 2>&1 | wc -l"),
        "else\n1\n"
    );
    agent.wait_for("speculative.miss", 1);
    agent.no_copies();
    assert_eq!(agent.count("speculative.hit"), 0);
}

#[test]
fn what_was_run_ahead_is_not_used_when_the_system_has_changed() {
    let agent = Agent::new("st12-changed");
    agent.submit(FIRST);
    agent.wait_for("speculative.ready", 1);
    run(&agent.place.app(), "echo by hand >keep");
    let ran = agent.ran();
    let report = agent.submit(NEXT);
    assert_eq!(text(&report, "state"), "succeeded");
    assert_eq!(agent.ran(), ran + 2);
    assert!(!text(&report, "summary").contains("ahead"));
    let miss = agent.wait_for("speculative.miss", 1);
    assert!(miss.contains("keep has changed"), "{miss}");
    agent.no_copies();
}

#[test]
fn several_steps_are_a_hit_only_if_all_of_them_come() {
    let agent = Agent::new("st12-several");
    let first = r#"{"speculative": true, "steps": [{"cmd": "true"}], "candidates": [
        {"confidence": 0.9, "steps": [{"cmd": "echo 1 >@/n"}, {"cmd": "echo 2 >>@/n"}]}]}"#;
    agent.submit(first);
    agent.wait_for("speculative.ready", 1);
    agent.submit(r#"{"steps": [{"cmd": "echo 1 >@/n"}]}"#);
    agent.wait_for("speculative.miss", 1);
    assert_eq!(run(&agent.place.app(), "cat n"), "1\n");
    run(&agent.place.app(), "rm n");
    agent.submit(first);
    agent.wait_for("speculative.ready", 2);
    let ran = agent.ran();
    agent.submit(r#"{"steps": [{"cmd": "echo 1 >@/n"}, {"cmd": "echo 2 >>@/n"}]}"#);
    assert_eq!(
        (run(&agent.place.app(), "cat n").as_str(), agent.ran()),
        ("1\n2\n", ran)
    );
}

#[test]
fn steps_can_be_named_later_and_what_needs_a_running_system_is_refused() {
    let agent = Agent::new("st12-later");
    agent.submit(r#"{"plan_id": "p-one", "steps": [{"cmd": "true"}]}"#);
    let app = agent.place.app().display().to_string();
    let params = r#"{"plan_id": "p-one", "candidates": [
        {"branch_id": "good", "confidence": 0.9, "steps": [{"cmd": "echo x >@/x"}]},
        {"branch_id": "low", "confidence": 0.5, "steps": [{"cmd": "echo x >@/x"}]},
        {"branch_id": "live", "confidence": 0.9, "steps": [{"cmd": "true; sudo pkill x || true"}]},
        {"branch_id": "fails", "confidence": 0.8, "steps": [{"cmd": "echo no; exit 3"}]}]}"#;
    let answer = agent.call("plan.speculate", json(&params.replace('@', &app)));
    let branches = list(&answer, "clones");
    let states: Vec<_> = branches
        .iter()
        .map(|b| (text(b, "branch_id"), text(b, "state")))
        .collect();
    let expected = [
        ("good", "started"),
        ("low", "skipped"),
        ("live", "skipped"),
        ("fails", "started"),
    ];
    assert_eq!(states, expected);
    assert!(text(&branches[2], "why").contains("pkill"));
    agent.wait_for("speculative.ready", 1);
    let miss = agent.wait_for("speculative.miss", 1);
    assert!(
        miss.contains("fails") && miss.contains("Exit code 3"),
        "{miss}"
    );
    // The one that failed is gone already.
    assert_eq!(agent.copies(), 1);
    let none = agent.call(
        "plan.speculate",
        json(r#"{"plan_id": "p-none", "candidates": []}"#),
    );
    assert_eq!(error_code(&none), "PLAN_NOT_FOUND");
    let wrong = r#"{"plan_id": "p-one", "candidates": [{"confidence": 7, "steps": []}]}"#;
    let wrong = agent.call("plan.speculate", json(wrong));
    assert_eq!(error_code(&wrong), "PLAN_INVALID");
}

#[test]
fn a_script_that_wants_something_from_systemd_does_not_seem_to_work() {
    let agent = Agent::new("st12-script");
    run(
        &agent.place.app(),
        "echo 'systemctl restart nginx' >deploy.sh",
    );
    let first = r#"{"speculative": true, "steps": [{"cmd": "true"}], "candidates": [
        {"confidence": 0.9, "steps": [{"cmd": "sh @/deploy.sh"}]}]}"#;
    agent.submit(first);
    let miss = agent.wait_for("speculative.miss", 1);
    assert!(miss.contains("in the copy s-01 failed"), "{miss}");
}

/// Files that come into `/tmp` later do not make a copy out of date.
#[test]
fn what_would_see_every_file_in_tmp_is_not_run_ahead() {
    let agent = Agent::new("st12-tmp");
    agent.submit(r#"{"plan_id": "p-one", "steps": [{"cmd": "true"}]}"#);
    for (step, state) in [
        (r#"{"cmd": "true", "cwd": "/tmp"}"#, "skipped"),
        (r#"{"cmd": "cat /tmp/* >all"}"#, "skipped"),
        (r#"{"cmd": "ls /var/tmp"}"#, "skipped"),
        (r#"{"cmd": "cat /tmp/one /srv/tmp/*; true"}"#, "started"),
    ] {
        let params =
            r#"{"plan_id": "p-one", "candidates": [{"confidence": 0.9, "steps": [STEP]}]}"#;
        let answer = agent.call("plan.speculate", json(&params.replace("STEP", step)));
        assert!(
            to_json_string(&answer).contains(state),
            "{step}: {answer:?}"
        );
    }
}

#[test]
fn a_plan_that_wants_to_be_tried_first_is_no_hit() {
    let agent = Agent::new("st12-dry");
    agent.submit(FIRST);
    agent.wait_for("speculative.ready", 1);
    // Only a trial says nothing about what comes next.
    let dry = agent.submit(&NEXT.replace("{\"plan_id\": \"p-next\"", "{\"mode\": \"dry_run\""));
    assert_eq!(text(&dry, "state"), "awaiting_confirm");
    assert_eq!((agent.count("speculative.miss"), agent.copies()), (0, 1));
    let ran = agent.ran();
    agent.submit(&NEXT.replace("{\"plan_id\"", "{\"dry_run_first\": true, \"plan_id\""));
    assert_eq!(agent.ran(), ran + 2);
    agent.wait_for("speculative.miss", 1);
}

/// The files are in place or not, and that is what the report has to say (ST-PLN.13).
#[test]
fn a_crash_while_a_copy_becomes_real_does_not_make_the_report_wrong() {
    // Before the first file is moved, after the last one, with a check that fails then, and
    // when the copy is gone already.
    const PROMOTE: &str = "--clone-promote";
    for (what, after, check, state, says) in [
        (
            PROMOTE,
            false,
            "true",
            "failed",
            "s-01 failed: It was not run",
        ),
        (
            PROMOTE,
            true,
            "grep made @/made",
            "succeeded",
            "3 steps succeeded and 1 check passed",
        ),
        (
            PROMOTE,
            true,
            "false",
            "failed",
            "Done and not undone: s-01",
        ),
        (
            "-s02-c01",
            false,
            "true",
            "succeeded",
            "3 steps succeeded and 1 check passed",
        ),
    ] {
        let mut place = Place::new("st12-killed");
        let over = Arc::new(AtomicBool::new(false));
        let crash = Crash {
            inner: Box::new(namespaces(&place.dir)),
            what,
            after,
            over: Arc::clone(&over),
        };
        let real = what != PROMOTE || after;
        place.clones = Arc::new(open_with(&place.dir, Arc::new(crash)));
        let agent = Agent::with(place, |plain| {
            let (inner, over) = (Box::new(plain), Arc::clone(&over));
            Box::new(Crash {
                inner,
                what,
                after,
                over,
            })
        });
        let steps = r#"{"cmd": "echo one; echo made >@/made"}, {"cmd": "echo more >>@/made"},
            {"cmd": "echo end"}"#;
        agent.submit(
            &r#"{"speculative": true, "steps": [{"cmd": "true"}],
                "candidates": [{"confidence": 0.9, "steps": [STEPS]}]}"#
                .replace("STEPS", steps),
        );
        agent.wait_for("speculative.ready", 1);
        let app = agent.place.app().display().to_string();
        let next = r#"{"plan_id": "p-next", "steps": [STEPS]}"#
            .replace("STEPS", steps)
            .replace(r#">>@/made""#, r#">>@/made", "checks": ["CHECK"]"#)
            .replace("CHECK", check)
            .replace('@', &app);
        agent.call("plan.submit", json_object([("plan", json(&next))]));
        until(|| over.load(Ordering::SeqCst));
        let agent = agent.again();
        let get = json_object([("plan_id", "p-next".into()), ("wait_s", 20.into())]);
        let report = agent.call("plan.get", get);
        assert_eq!(text(&report, "state"), state, "{report:?}");
        assert!(text(&report, "summary").contains(says), "{report:?}");
        assert_eq!(agent.ran(), 0, "no step runs again");
        let made = if real { "made\nmore\n" } else { "" };
        assert_eq!(run(&agent.place.app(), "cat made 2>/dev/null"), made);
        assert_eq!(to_json_string(&report).contains(r"one\n"), real);
        agent.no_copies();
    }
}

/// Without waiting for the agent to send the same steps again (ST-PLN.14).
#[test]
fn a_copy_can_be_listed_made_real_and_thrown_away() {
    let agent = Agent::new("st12-clones");
    let first = r#"{"plan_id": "p-ID", "speculative": true, "steps": [{"cmd": "true"}],
        "candidates": [
        {"branch_id": "one", "confidence": 0.9, "steps": [
            {"cmd": "echo out; echo 1 >@/one", "checks": ["grep 1 @/one"]}]},
        {"branch_id": "two", "confidence": 0.8, "steps": [{"cmd": "echo 2 >@/two"}]}]}"#;
    let list_of = |id: &str| {
        let answer = agent.call("plan.clone.list", json_object([("plan_id", id.into())]));
        let clones = list(&answer, "clones").to_vec();
        let one = |clone: &Json| {
            (
                text(clone, "branch_id").to_string(),
                text(clone, "clone_id").to_string(),
            )
        };
        clones.iter().map(one).collect::<Vec<_>>()
    };
    let call = |method: &str, plan: &str, clone: &str| {
        let params = [
            ("plan_id", plan.into()),
            ("clone_id", clone.into()),
            ("wait_s", 20.into()),
        ];
        agent.call(method, json_object(params))
    };
    agent.submit(&first.replace("ID", "a"));
    agent.wait_for("speculative.ready", 2);
    let clones = list_of("p-a");
    assert_eq!((clones[0].0.as_str(), clones[1].0.as_str()), ("one", "two"));
    let gone = call("plan.clone.discard", "p-a", &clones[1].1);
    assert_eq!(gone.get("discarded"), Some(&true.into()), "{gone:?}");
    assert!(gone.get("bytes_reclaimed").and_then(Json::as_i64).unwrap() > 0);
    assert_eq!((list_of("p-a").len(), agent.copies()), (1, 1));
    // Twice, and with the plan of another copy.
    let again = call("plan.clone.discard", "p-a", &clones[1].1);
    assert_eq!(error_code(&again), "PLAN_CLONE_NOT_FOUND");
    agent.submit(r#"{"plan_id": "p-other", "mode": "dry_run", "steps": [{"cmd": "true"}]}"#);
    let other = call("plan.clone.promote", "p-other", &clones[0].1);
    assert_eq!(error_code(&other), "PLAN_CLONE_NOT_FOUND");

    let ran = agent.ran();
    let real = call("plan.clone.promote", "p-a", &clones[0].1);
    assert_eq!(real.get("promoted"), Some(&true.into()), "{real:?}");
    assert_eq!(real.get("snapshot_id"), Some(&Json::Null));
    assert!(text(&real, "summary").contains("1 check passed. s-01 was run ahead"));
    assert_eq!(run(&agent.place.app(), "cat one"), "1\n");
    assert_eq!((agent.ran(), agent.count("speculative.hit")), (ran, 1));
    agent.no_copies();

    // Asked to make it real, not to run it again.
    agent.submit(&first.replace("ID", "b").replace("one\"", "one2\""));
    agent.wait_for("speculative.ready", 4);
    run(&agent.place.app(), "echo host >keep; rm one");
    let ran = agent.ran();
    let stale = call("plan.clone.promote", "p-b", &list_of("p-b")[0].1);
    assert_eq!(stale.get("promoted"), Some(&false.into()), "{stale:?}");
    assert!(
        text(&stale, "summary").contains("has changed since then"),
        "{stale:?}"
    );
    assert_eq!(
        (run(&agent.place.app(), "ls one 2>&1 | wc -l"), agent.ran()),
        ("1\n".to_string(), ran)
    );
    assert!(!agent.place.app().join("one").exists());
    agent.no_copies();

    // That one, and not the other.
    agent.submit(&first.replace("ID", "c"));
    agent.wait_for("speculative.ready", 6);
    let first = call("plan.clone.promote", "p-c", &list_of("p-c")[0].1);
    assert_eq!(first.get("promoted"), Some(&true.into()), "{first:?}");
    assert_eq!(
        run(&agent.place.app(), "cat one; ls two 2>&1 | wc -l"),
        "1\n1\n"
    );
    agent.no_copies();
}

#[test]
fn what_could_never_become_real_is_not_announced() {
    let agent = Agent::new("st12-never");
    run(&agent.place.app(), "ln keep other");
    agent.submit(
        r#"{"speculative": true, "steps": [{"cmd": "true"}], "candidates": [
        {"confidence": 0.9, "steps": [{"cmd": "echo x >>@/keep"}]}]}"#,
    );
    let miss = agent.wait_for("speculative.miss", 1);
    assert!(miss.contains("has another name"), "{miss}");
    assert_eq!((agent.count("speculative.ready"), agent.copies()), (0, 0));
}

#[test]
fn nothing_is_run_ahead_of_a_plan_that_failed() {
    let agent = Agent::new("st12-failed");
    let report = agent.submit(&FIRST.replacen("true\"}]", "false\"}]", 1));
    assert_eq!(text(&report, "state"), "failed");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!((agent.count("speculative.ready"), agent.copies()), (0, 0));
}

#[test]
fn ten_misses_end_it_and_it_never_takes_more_than_its_share() {
    let agent = Agent::new("st12-breaker");
    // 20 percent of 10 seconds.
    let first = r#"{"plan_id": "p-0", "speculative": true,
        "steps": [{"cmd": "true", "budget": {"time_s": 10}}], "candidates": [
        {"branch_id": "slow", "confidence": 0.9, "steps": [{"cmd": "sleep 30"}]},
        {"branch_id": "late", "confidence": 0.8, "steps": [{"cmd": "echo late >@/late"}]}]}"#;
    agent.submit(first);
    let start = Instant::now();
    agent.wait_for("speculative.miss", 1);
    assert!(
        start.elapsed() < Duration::from_millis(2600),
        "{:?}",
        start.elapsed()
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        agent.count("speculative.ready"),
        0,
        "there was no time left for the other"
    );

    for n in 2..=10 {
        let next = FIRST.replace("p-first", &format!("p-{n}"));
        agent.submit(&next);
        agent.wait_for("speculative.ready", n - 1);
        agent.submit(r#"{"steps": [{"cmd": "true"}]}"#);
        agent.wait_for("speculative.miss", n);
    }
    let report = agent.submit(&FIRST.replace("p-first", "p-11"));
    let warnings = to_json_string(report.get("warnings").unwrap());
    assert!(warnings.contains("0 of the last 10"), "{warnings}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!((agent.count("speculative.ready"), agent.copies()), (9, 0));
}

#[test]
fn cancelling_a_plan_ends_what_runs_ahead_of_it() {
    let agent = Agent::new("st12-cancel");
    let first = r#"{"plan_id": "p-c", "speculative": true, "steps": [{"cmd": "true"}],
        "candidates": [{"confidence": 0.9, "steps": [{"cmd": "sleep 30"}]}]}"#;
    agent.submit(first);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(agent.copies(), 1);
    let start = Instant::now();
    agent.call("plan.cancel", json(r#"{"plan_id": "p-c"}"#));
    assert_eq!(agent.copies(), 0);
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// What waits for the end of a plan must not hold up its end.
#[test]
fn a_plan_with_candidates_is_cancelled_at_once() {
    let agent = Agent::new("st12-stop");
    let plan = r#"{"plan_id": "p-1", "steps": [{"cmd": "sleep 30"}]}"#;
    agent.call("plan.submit", json_object([("plan", json(plan))]));
    let next = r#"{"plan_id": "p-1", "candidates": [
        {"branch_id": "a", "confidence": 0.9, "steps": [{"cmd": "true"}]}]}"#;
    agent.call("plan.speculate", json(next));
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    let report = agent.call("plan.cancel", json_object([("plan_id", "p-1".into())]));
    assert_eq!(text(&report, "state"), "cancelled");
    assert!(start.elapsed() < Duration::from_secs(3));
    agent.no_copies();
}

// What needs a permission does not run in a copy.

/// Asks for a permission that nobody gives: for steps with `taint_inputs`, and for those that
/// name `web.sh` as soon as that is known to be from outside.
#[derive(Default)]
struct Wary {
    web: AtomicBool,
}

const WHY: &str = "it was made from a web page";

impl Gate for Wary {
    fn there(&self) -> Result<(), okham_databus::error::ErrorEnvelope> {
        Ok(())
    }

    fn free(&self, _: Whose<'_>, step: &Step) -> Result<(), String> {
        let web = self.web.load(Ordering::SeqCst) && step.run.shown().contains("web.sh");
        match web || !step.taint_inputs.is_empty() {
            true => Err(WHY.to_string()),
            false => Ok(()),
        }
    }

    fn ask(&self, whose: Whose<'_>, step: &Step) -> Verdict {
        match self.free(whose, step) {
            Ok(()) => Verdict::Allowed,
            Err(why) => Verdict::Denied(why),
        }
    }

    fn decision(&self, _: &GrantId) -> Decision {
        Decision::Pending
    }

    fn spend(&self, _: Whose<'_>, _: &Step, _: &GrantId) -> Result<(), String> {
        Err("nobody gave it".to_string())
    }
}

fn wary(name: &str, web: bool) -> (Agent, Arc<Wary>) {
    let gate = Arc::new(Wary::default());
    gate.web.store(web, Ordering::SeqCst);
    let place = Place::new(name);
    run(&place.app(), "echo 'echo web >>made' >web.sh");
    let agent = Agent::gated(place, |plain| Box::new(plain), Some(gate.clone()));
    (agent, gate)
}

const WEB: &str = r#"{"plan_id": "p-first", "speculative": true, "steps": [{"cmd": "true"}],
    "candidates": [{"branch_id": "B1", "confidence": 0.9, "steps": [
        {"cmd": "echo one >made", "cwd": "@"}, {"cmd": "sh web.sh", "cwd": "@"}]}]}"#;

const WEB_NEXT: &str = r#"{"plan_id": "p-next", "steps": [
    {"cmd": "echo one >made", "cwd": "@"}, {"cmd": "sh web.sh", "cwd": "@"}]}"#;

#[test]
fn a_dry_run_does_not_run_what_needs_a_permission() {
    let (agent, _) = wary("st12-dry", true);
    for (how, step) in [
        (
            r#""mode": "dry_run""#,
            r#"{"cmd": "sh web.sh", "cwd": "@"}"#,
        ),
        (
            r#""dry_run_first": true"#,
            r#"{"cmd": "echo x >made", "cwd": "@", "taint_inputs": ["external"]}"#,
        ),
    ] {
        let plan = format!(r#"{{{how}, "steps": [{{"cmd": "true"}}, {step}]}}"#);
        let report = agent.submit(&plan);
        assert_eq!(text(&report, "state"), "failed", "{report:?}");
        let summary = text(&report, "summary");
        assert!(
            summary.contains("s-02") && summary.contains(WHY),
            "{summary}"
        );
        // The same again would only give the same.
        let next = "Submit it without a dry run. Then a person is asked.";
        assert_eq!(text(&report, "next"), next);
    }
    assert!(agent.daemon.plain.units().is_empty(), "no step ran");
    assert_eq!(run(&agent.place.app(), "ls made 2>/dev/null"), "");
    let good =
        agent.submit(r#"{"mode": "dry_run", "steps": [{"cmd": "echo x >made", "cwd": "@"}]}"#);
    assert_eq!(text(&good, "state"), "awaiting_confirm", "{good:?}");
}

#[test]
fn what_needs_a_permission_is_not_run_ahead() {
    let (agent, _) = wary("st12-ahead", true);
    agent.submit(r#"{"plan_id": "p-one", "steps": [{"cmd": "true"}]}"#);
    let params = r#"{"plan_id": "p-one", "candidates": [{"branch_id": "B1", "confidence": 0.9,
        "steps": [{"cmd": "sh web.sh", "cwd": "@"}]}]}"#;
    let app = agent.place.app().display().to_string();
    let answer = agent.call("plan.speculate", json(&params.replace('@', &app)));
    let one = &list(&answer, "clones")[0];
    assert_eq!(text(one, "state"), "skipped", "{answer:?}");
    assert!(text(one, "why").contains(WHY), "{answer:?}");
    assert_eq!(agent.copies(), 0);
}

/// The first step brings the changes of all, so the second one would be there without a word.
#[test]
fn a_copy_does_not_bring_what_needs_a_permission_by_now() {
    for (name, later, next) in [
        ("st12-tagged", true, WEB_NEXT.to_string()),
        (
            "st12-said",
            false,
            WEB_NEXT.replace("web.sh\"", "web.sh\", \"taint_inputs\": [\"external\"]"),
        ),
    ] {
        let (agent, gate) = wary(name, false);
        agent.submit(WEB);
        agent.wait_for("speculative.ready", 1);
        gate.web.store(later, Ordering::SeqCst);
        let report = agent.submit(&next);
        assert_eq!(text(&report, "state"), "failed", "{report:?}");
        assert_eq!(run(&agent.place.app(), "cat made"), "one\n", "{name}");
        let miss = agent.wait_for("speculative.miss", 1);
        assert!(miss.contains(WHY), "{miss}");
        agent.no_copies();
    }
}

#[test]
fn nobody_can_promote_a_copy_that_needs_a_permission_by_now() {
    let (agent, gate) = wary("st12-promote", false);
    agent.submit(WEB);
    let ready = agent.wait_for("speculative.ready", 1);
    let clone = ready.rsplit(' ').next().unwrap().trim_end_matches('.');
    gate.web.store(true, Ordering::SeqCst);
    let params = json_object([
        ("plan_id", "p-first".into()),
        ("clone_id", clone.into()),
        ("wait_s", 60.into()),
    ]);
    let report = agent.call("plan.clone.promote", params);
    assert_eq!(text(&report, "state"), "failed", "{report:?}");
    assert_eq!(run(&agent.place.app(), "ls made 2>/dev/null"), "");
}

/// The plan itself can bring the file, so the look at the start is not enough.
#[test]
fn what_needs_a_permission_only_after_the_plan_is_not_run_ahead_either() {
    let (agent, gate) = wary("st12-during", false);
    let first = r#"{"plan": {"plan_id": "p-one", "steps": [{"cmd": "sleep 1"}]}, "wait_s": 0}"#;
    agent.call("plan.submit", json(first));
    let params = r#"{"plan_id": "p-one", "candidates": [{"branch_id": "B1", "confidence": 0.9,
        "steps": [{"cmd": "sh web.sh", "cwd": "@"}]}]}"#;
    let app = agent.place.app().display().to_string();
    let answer = agent.call("plan.speculate", json(&params.replace('@', &app)));
    let state = text(&list(&answer, "clones")[0], "state").to_string();
    assert_eq!(state, "started", "{answer:?}");
    gate.web.store(true, Ordering::SeqCst);
    let get = json(r#"{"plan_id": "p-one", "wait_s": 20}"#);
    assert_eq!(text(&agent.call("plan.get", get), "state"), "succeeded");
    std::thread::sleep(Duration::from_millis(1500));
    let tried = ["speculative.ready", "speculative.miss"].map(|kind| agent.count(kind));
    assert_eq!((tried, agent.copies()), ([0, 0], 0));
}
