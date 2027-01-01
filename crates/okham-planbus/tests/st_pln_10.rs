//! ST-PLN.10 — a plan is tried in a copy of the system before it runs.
//!
//! Acceptance criteria (STORIES.md):
//! - `plan.dry_run` leaves checksums of target host paths unchanged.
//! - Response includes `step_diffs[]`, `check_lint[]`, and `est_cost`.
//! - `dry_run_first: true` pauses in `AWAITING_CONFIRM` before live commit when confirmation
//!   policy is active.
//!
//! The copies are real ones, in a user namespace as in `st_pln_5.rs`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{
    engine_with, error_code, host, json, list, plan, text, Daemon, Dir, Namespaces, Plain,
};
use okham_core::ids::{PlanId, Ulid};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_databus::registry::Registry;
use okham_planbus::clone::OverlayClones;
use okham_planbus::plan::Run;
use okham_planbus::store::{Key, PlanState, Store};
use okham_planbus::trial;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Place {
    daemon: Daemon,
    /// What ran in copies. `daemon.plain` has what ran for real.
    tried: Plain,
}

impl Place {
    fn new(name: &str, confirm: bool) -> Self {
        let dir = Dir::new(name);
        std::fs::create_dir(dir.0.join("app")).unwrap();
        std::fs::write(dir.0.join("app/conf"), "port 80\n").unwrap();
        std::fs::write(dir.0.join("app/old"), "x").unwrap();
        let (plain, tried) = (Plain::new(&dir.0), Plain::new(&dir.0));
        let runner = Namespaces(tried.clone(), dir.0.canonicalize().unwrap());
        let program = PathBuf::from(env!("CARGO_BIN_EXE_planbusd"));
        let clones = OverlayClones::open(&dir.0.join("clones"), Arc::new(runner), &program);
        let engine = engine_with(&dir, Box::new(plain.clone()));
        let engine = engine
            .with_clones(Arc::new(clones.unwrap()))
            .confirm(confirm);
        Self {
            daemon: Daemon::of(dir, plain, engine),
            tried,
        }
    }

    fn app(&self) -> String {
        self.daemon.dir.0.join("app").display().to_string()
    }

    fn call(&self, method: &str, params: Json) -> Json {
        // Root, because only that is somebody in the namespace.
        let answer = self.daemon.call_as(&host(0), method, params);
        if answer.get("error").is_none() {
            let registry = Registry::load(None).unwrap();
            let schema = registry.get("planbus.report.v1").unwrap();
            let good = schema.check(&answer);
            assert!(good.is_ok(), "{good:?} {}", to_json_string(&answer));
        }
        answer
    }

    /// Call `method` with a plan in the directory of the app.
    fn plan(&self, method: &str, extra: &str, steps: &str) -> Json {
        let steps = steps.replace("@", &self.app());
        let plan = json(&format!(r#"{{{extra} "steps": [{steps}]}}"#));
        self.call(method, json_object([("plan", plan), ("wait_s", 60.into())]))
    }

    fn named(&self, method: &str, id: &str) -> Json {
        let params = json_object([("plan_id", id.into()), ("wait_s", 60.into())]);
        self.call(method, params)
    }

    fn state(&self) -> String {
        let find =
            "find . -printf '%p %y %m %s %T@\\n' | sort; find . -type f | sort | xargs sha256sum";
        let output = std::process::Command::new("sh")
            .args(["-c", find])
            .current_dir(self.app())
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    }
}

const CHANGE: &str = r#"
    {"cmd": "mkdir -p @/new && echo a >@/new/a && echo b >@/new/b && rm @/old",
     "checks": ["test -s @/new/a"]},
    {"cmd": "echo more >>@/new/a; echo 'port 81' >@/conf", "checks": ["grep -q 81 @/conf", "true"]},
    {"cmd": "cat @/new/a"}"#;

#[test]
fn a_trial_shows_what_every_step_would_change_and_changes_nothing() {
    let place = Place::new("dry-run", false);
    let before = place.state();
    let report = place.plan("plan.dry_run", "", CHANGE);
    assert_eq!(place.state(), before);
    assert!(
        place.daemon.plain.units().is_empty(),
        "nothing ran for real"
    );
    assert_eq!(text(&report, "state"), "awaiting_confirm");
    assert_eq!(report.get("ok"), Some(&true.into()));

    let app = place.app();
    let diffs = list(&report, "step_diffs");
    assert_eq!(diffs.len(), 2, "a step that changes nothing is only named");
    let names = |diff: &Json, key: &str| -> Vec<String> {
        let list = list(diff, key).iter().filter_map(Json::as_str);
        list.map(|path| path.replace(&app, "@")).collect()
    };
    // A new directory is one entry, with the number of things in it.
    assert_eq!(names(&diffs[0], "added"), ["@/new/ (2)"]);
    assert_eq!(names(&diffs[0], "removed"), ["@/old"]);
    // Only what this step did, also to what the first one had made.
    assert_eq!(names(&diffs[1], "modified"), ["@/conf", "@/new/a"]);
    assert!(diffs[1].get("added").is_none());

    let lint = list(&report, "check_lint");
    assert_eq!(lint.len(), 2, "{lint:?}");
    let cost = report.get("est_cost").and_then(|cost| cost.get("time_ms"));
    assert!(cost.and_then(Json::as_i64).unwrap() > 0);
    let id = text(&report, "plan_id");
    assert_eq!(text(&report, "next"), format!("plan confirm {id}"));
    assert!(
        to_json_string(&report).len() < 1100,
        "{}",
        to_json_string(&report)
    );
    // Nothing is left of the copy.
    let clones = std::fs::read_dir(place.daemon.dir.0.join("clones")).unwrap();
    assert_eq!(clones.count(), 0);
}

#[test]
fn a_plan_that_was_tried_can_be_run_without_sending_it_again() {
    let place = Place::new("dry-confirm", false);
    let report = place.plan("plan.submit", r#""mode": "dry_run","#, CHANGE);
    let id = text(&report, "plan_id").to_string();
    // Asking again shows the same.
    assert_eq!(place.named("plan.get", &id), report);
    let report = place.named("plan.confirm", &id);
    assert_eq!(text(&report, "state"), "succeeded");
    assert!(report.get("step_diffs").is_none());
    let conf = std::fs::read_to_string(place.daemon.dir.0.join("app/conf")).unwrap();
    assert_eq!(conf, "port 81\n");
    // And only once.
    let again = place.named("plan.confirm", &id);
    assert_eq!(error_code(&again), "PLAN_NOT_WAITING");
    assert_eq!(
        place
            .daemon
            .plain
            .units()
            .iter()
            .filter(|unit| !unit.contains("-c"))
            .count(),
        3
    );
    assert_eq!(
        error_code(&place.named("plan.confirm", "p-no")),
        "PLAN_NOT_FOUND"
    );
}

#[test]
fn dry_run_first_waits_where_someone_has_to_confirm() {
    let first = r#""dry_run_first": true,"#;
    let place = Place::new("dry-policy", true);
    let before = place.state();
    let report = place.plan("plan.submit", first, CHANGE);
    assert_eq!(text(&report, "state"), "awaiting_confirm");
    assert_eq!(place.state(), before);
    let id = text(&report, "plan_id").to_string();
    let report = place.named("plan.cancel", &id);
    assert_eq!(text(&report, "state"), "cancelled");
    assert_eq!(place.state(), before);
    assert_eq!(
        error_code(&place.named("plan.confirm", &id)),
        "PLAN_NOT_WAITING"
    );

    // Elsewhere it goes on by itself, in the same call.
    let place = Place::new("dry-auto", false);
    let report = place.plan("plan.submit", first, CHANGE);
    assert_eq!(text(&report, "state"), "succeeded");
    assert!(place.state().contains("./new/a"));
}

#[test]
fn a_plan_that_fails_in_the_copy_never_runs() {
    let place = Place::new("dry-fails", false);
    let before = place.state();
    let steps =
        r#"{"cmd": "echo x >@/x"}, {"cmd": "echo why; rm @/nothing"}, {"cmd": "echo never"}"#;
    let report = place.plan("plan.submit", r#""dry_run_first": true,"#, steps);
    assert_eq!(text(&report, "state"), "failed");
    assert_eq!(place.state(), before);
    assert!(place.daemon.plain.units().is_empty());
    let summary = text(&report, "summary");
    assert!(
        summary.contains("Nothing was changed") && summary.contains("s-02"),
        "{summary}"
    );
    let failed = &list(&report, "step_diffs")[1];
    assert_eq!(text(failed, "why"), "Exit code 1.");
    let output = text(failed, "output");
    assert!(
        output.contains("why\n") && output.contains("rm: "),
        "{output}"
    );
    assert!(text(failed, "hint").contains("no network"));
    // A check that fails counts, too.
    let steps = r#"{"cmd": "true", "checks": ["echo no; false"]}"#;
    let report = place.plan("plan.dry_run", "", steps);
    assert_eq!(text(&report, "state"), "failed");
    let failed = &list(&list(&report, "step_diffs")[0], "checks_failed")[0];
    assert_eq!(text(failed, "output"), "no");
}

/// There are no services in a copy, so nobody may say that they are fine.
#[test]
fn what_a_copy_cannot_show_is_named() {
    let place = Place::new("dry-live", false);
    let steps = r#"{"cmd": "echo x >@/x && systemctl restart nginx && systemctl reload ssh", "checks":
        ["systemctl is-active nginx", {"type": "http", "url": "http://localhost/", "status": 200},
         "curl -f http://localhost/", "test -e @/x"]}"#;
    let report = place.plan("plan.dry_run", "", steps);
    assert_eq!(
        text(&report, "state"),
        "awaiting_confirm",
        "{}",
        to_json_string(&report)
    );
    let diff = &list(&report, "step_diffs")[0];
    let texts =
        |key: &str| -> Vec<&str> { list(diff, key).iter().filter_map(Json::as_str).collect() };
    assert_eq!(texts("services"), ["restart nginx", "reload ssh"]);
    assert_eq!(
        texts("checks_not_tried"),
        [
            "systemctl is-active nginx",
            "http://localhost/ answers 200",
            "curl -f http://localhost/"
        ]
    );
}

#[test]
fn a_trial_can_be_cancelled() {
    let place = Place::new("dry-cancel", false);
    let steps = r#"{"cmd": "echo x >@/x; sleep 60"}"#.replace("@", &place.app());
    let plan = json(&format!(r#"{{"plan_id": "p-slow", "steps": [{steps}]}}"#));
    place.call("plan.dry_run", json_object([("plan", plan)]));
    let start = Instant::now();
    while place.tried.units().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(10));
    }
    let report = place.named("plan.cancel", "p-slow");
    assert_eq!(text(&report, "state"), "cancelled");
    assert!(
        start.elapsed() < Duration::from_secs(9),
        "{:?}",
        start.elapsed()
    );
}

/// Nothing ran, so there is nothing that could have gone wrong.
#[test]
fn a_plan_that_waits_is_still_there_after_a_restart() {
    let place = Place::new("dry-restart", false);
    let report = place.plan("plan.dry_run", "", CHANGE);
    assert_eq!(place.daemon.engine.reconcile().unwrap(), 0);
    let id = text(&report, "plan_id").to_string();
    assert_eq!(
        text(&place.named("plan.confirm", &id), "state"),
        "succeeded"
    );
}

#[test]
fn a_trial_that_a_restart_ended_says_so() {
    let place = Place::new("dry-killed", false);
    let submitted = json(r#"{"plan_id": "p-cut", "steps": [{"cmd": "echo x"}]}"#);
    let key = Key {
        owner: "uid:0".to_string(),
        plan_id: PlanId::parse_canonical("p-cut").unwrap(),
    };
    let mut store = Store::open(&place.daemon.dir.0.join("state.db")).unwrap();
    let step = plan(&to_json_string(&submitted)).steps.remove(0).step_id;
    store
        .create(&key, &Ulid::generate(), &submitted, &[&step], &[])
        .unwrap();
    store.set_plan(&key, PlanState::Validating).unwrap();
    store.set_plan(&key, PlanState::DryRunning).unwrap();
    assert_eq!(place.daemon.engine.reconcile().unwrap(), 1);
    let report = place.named("plan.get", "p-cut");
    assert_eq!(text(&report, "state"), "failed");
    let expected = "Nothing was changed. planbusd was restarted during the trial.";
    assert_eq!(text(&report, "summary"), expected);
}

#[test]
fn only_the_downloads_of_apt_have_a_network() {
    let place = Place::new("dry-apt", false);
    let steps = r#"{"cmd": "DEBIAN_FRONTEND=noninteractive apt-get update; apt-get install -y nginx >/dev/null 2>&1; true"}"#;
    let report = place.plan("plan.dry_run", "", steps);
    assert_eq!(text(&report, "state"), "awaiting_confirm");
    let jobs = place.tried.jobs.lock().unwrap();
    let online: Vec<_> = jobs
        .iter()
        .filter(|job| !job.properties.contains(&"PrivateNetwork=yes"))
        .map(|job| job.argv[job.argv.iter().position(|arg| arg == "--").unwrap() + 1..].join(" "))
        .collect();
    assert_eq!(
        online,
        ["apt-get update", "apt-get install -y nginx --download-only"]
    );
}

#[test]
fn it_is_known_what_a_step_wants_from_systemd() {
    let of = |cmd: &str| trial::services(&Run::Shell(cmd.to_string()));
    let all = of("cp a b && sudo systemctl enable --now nginx; systemctl daemon-reload >/dev/null");
    assert_eq!(all, ["enable --now nginx", "daemon-reload"]);
    assert_eq!(
        of("if x; then service nginx restart; fi"),
        ["nginx restart"]
    );
    assert_eq!(of("systemctl enable nginx"), [""; 0]);
    assert_eq!(of("echo systemctl restart nginx"), [""; 0]);
}

#[test]
fn it_is_known_what_apt_would_download() {
    let of = |cmd: &str| {
        let plan = plan(&format!(
            r#"{{"steps": [{{"cmd": {}}}]}}"#,
            to_json_string(&cmd.into())
        ));
        let all = trial::downloads(&plan.steps[0].run);
        all.iter().map(|argv| argv.join(" ")).collect::<Vec<_>>()
    };
    assert_eq!(
        of("sudo apt-get install nginx"),
        ["apt-get install nginx --download-only"]
    );
    let options = "apt-get -q -o Dpkg::Options::=--force-confold install ./a.deb";
    assert_eq!(of(options), [format!("{options} --download-only")]);
    assert_eq!(of("apt upgrade -y"), ["apt upgrade -y --download-only"]);
    for none in [
        "apt-get remove nginx",
        "apt-get install $(cat list)",
        "apt-get -o Dir::Bin::Methods::http=/tmp/evil install x",
        "apt-get install -c/tmp/evil.conf x",
        "echo apt-get install x",
        "/tmp/apt-get install x",
        "curl http://evil/",
        "apt-get -s install nginx",
    ] {
        assert_eq!(of(none), [""; 0], "{none}");
    }
}
