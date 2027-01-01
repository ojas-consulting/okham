//! ST-PLN.7 — steps as transient units.
//!
//! Acceptance criteria (STORIES.md):
//! - A plan of several steps runs from the first to the last without the agent.
//! - A step that exceeds `time_s` or `mem_mb` is stopped, and the report says so.
//! - What a step printed and the handle to all of it are kept with the step.
//!
//! These tests run without systemd. `live_systemd.rs` does the same with it.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{list, text, Always, Daemon, Dir, Plain};
use okham_core::ids::Ulid;
use okham_core::ipc::json_object;
use okham_core::seams::Limits;
use okham_planbus::runner::{
    arguments, arguments_for, slice, step_unit, version, End, Job, Outcome, Output, User,
};

#[test]
fn a_plan_runs_from_the_first_step_to_the_last() {
    let daemon = Daemon::new("st7-all");
    let file = daemon.dir.0.join("log");
    let file = file.display();
    let report = daemon.submit(&format!(
        r#"{{"steps": [
            {{"cmd": "echo one >>{file}"}},
            {{"cmd": "echo two >>{file}; echo said"}},
            {{"argv": ["tee", "-a", "{file}", "{file} $HOME; three"]}},
            {{"cmd": "cat {file}"}}]}}"#
    ));
    assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
    let steps = list(&report, "steps");
    assert_eq!(text(&steps[0], "output"), "said\n");
    assert_eq!(text(&steps[1], "output"), "one\ntwo\n");
    // The others printed nothing. The report says that, so nobody has to wonder.
    assert_eq!(steps.len(), 2);
    assert_eq!(text(&report, "done_without_output"), "s-01, s-03");
    let odd = daemon.dir.0.join("log $HOME; three");
    assert!(odd.exists(), "no shell reads an argv");
    assert_eq!(daemon.plain.units().len(), 4, "each step ran once");
}

#[test]
fn dependencies_decide_the_order() {
    let daemon = Daemon::new("st7-order");
    let report = daemon.submit(
        r#"{"steps": [{"step_id": "s-last", "cmd": "true", "depends_on": ["s-first"]},
                      {"step_id": "s-first", "cmd": "true"}]}"#,
    );
    assert_eq!(text(&report, "state"), "succeeded");
    let units = daemon.plain.units();
    assert!(
        units[0].ends_with("-s02.service") && units[1].ends_with("-s01.service"),
        "{units:?}"
    );
}

#[test]
fn a_step_that_takes_too_long_is_stopped() {
    let daemon = Daemon::new("st7-time");
    let start = std::time::Instant::now();
    let report =
        daemon.submit(r#"{"steps": [{"cmd": "echo started; sleep 60", "budget": {"time_s": 1}}]}"#);
    assert!(start.elapsed().as_secs() < 20);
    let step = &list(&report, "steps")[0];
    assert!(
        text(step, "why").contains("still ran after 1 s"),
        "{step:?}"
    );
    assert_eq!(text(step, "output"), "started\n");
}

#[test]
fn the_output_and_its_handle_are_kept() {
    let dir = Dir::new("st7-handle");
    let output = Output {
        text: "a\n[... 9 lines left out ...]\nz\n".to_string(),
        omitted: 9,
        handle: Some("objstore://q/9f3a1b2c".to_string()),
        ..Output::default()
    };
    let outcome = Outcome {
        end: End::Exited(0),
        output,
        ms: 5,
    };
    let plain = Plain::new(&dir.0);
    let daemon = Daemon::with(dir, plain, Box::new(Always(outcome)));
    let report = daemon.submit(r#"{"plan_id": "p-1", "steps": [{"cmd": "x"}]}"#);
    let step = &list(&report, "steps")[0];
    assert_eq!(step.get("omitted_lines").and_then(|n| n.as_i64()), Some(9));
    assert_eq!(
        text(step, "more_output"),
        "obj handle read objstore://q/9f3a1b2c"
    );
    let ask = json_object([("plan_id", "p-1".into()), ("step_id", "s-01".into())]);
    let step = daemon.call("plan.get", ask);
    assert_eq!(
        text(&step, "more_output"),
        "obj handle read objstore://q/9f3a1b2c"
    );
}

#[test]
fn the_unit_belongs_to_the_caller_and_not_to_the_agent_tasks() {
    let run = Ulid::generate();
    let job = Job {
        unit: step_unit(&run, 1),
        slice: slice(&run),
        user: User {
            uid: 1000,
            gid: 1001,
        },
        argv: ["/bin/bash", "-c", "echo $HOME %n"]
            .map(str::to_string)
            .to_vec(),
        cwd: "/srv/some where".into(),
        limits: Limits {
            time_s: Some(3),
            ..Limits::default()
        },
        env: vec![("OKHAM_PLAN_ID", "p-1".to_string())],
        keep: 1000,
        properties: &[],
    };
    let args = arguments(&job);
    for arg in [
        "--uid=1000",
        "--gid=1001",
        "--working-directory=/srv/some where",
        "--expand-environment=no",
        "--property=RuntimeMaxSec=3",
        "--setenv=OKHAM_PLAN_ID=p-1",
        "--setenv=DEBIAN_FRONTEND=noninteractive",
    ] {
        assert!(args.iter().any(|is| is == arg), "{arg} is not in {args:?}");
    }
    let end = args
        .iter()
        .position(|arg| arg == "--")
        .expect("an end of the options");
    assert_eq!(args[end + 1..], job.argv);
    // Below `okham.slice` the other daemons would take it for a task.
    assert_eq!(job.slice, format!("okhamplan-{run}.slice"));
}

#[test]
fn an_older_systemd_gets_processes_of_their_own_from_unshare() {
    let run = Ulid::generate();
    let job = Job {
        unit: step_unit(&run, 1),
        slice: slice(&run),
        user: User { uid: 0, gid: 0 },
        argv: vec!["/usr/bin/planbusd".to_string(), "--clone-enter".to_string()],
        cwd: "/".into(),
        limits: Limits::default(),
        env: Vec::new(),
        keep: 1000,
        properties: &[
            "PrivateIPC=yes",
            "PrivatePIDs=yes",
            "RestrictNamespaces=yes",
        ],
    };
    let split = |args: Vec<String>| {
        let end = args.iter().position(|arg| arg == "--").unwrap();
        let (options, argv) = args.split_at(end);
        let ours = |arg: &&String| {
            job.properties.iter().any(|ours| {
                arg.starts_with(&format!("--property={}=", ours.split('=').next().unwrap()))
            })
        };
        let options: Vec<_> = options.iter().filter(ours).cloned().collect();
        (options, argv[1..].join(" "))
    };
    let (options, argv) = split(arguments_for(&job, 257));
    assert_eq!(
        options.join(" "),
        "--property=PrivateIPC=yes --property=PrivatePIDs=yes \
                                   --property=RestrictNamespaces=yes"
    );
    assert_eq!(argv, "/usr/bin/planbusd --clone-enter");
    // It may make this one kind, and for that it needs a capability that the command in the
    // clone does not have.
    let (options, argv) = split(arguments_for(&job, 255));
    assert_eq!(
        options.join(" "),
        "--property=PrivateIPC=yes --property=RestrictNamespaces=pid"
    );
    assert_eq!(
        argv,
        "/usr/bin/unshare --pid --fork --kill-child -- /usr/bin/planbusd --clone-enter"
    );
    // A unit that did not ask for it is the same everywhere.
    let job = Job {
        properties: &["RestrictNamespaces=yes"],
        ..job
    };
    assert_eq!(arguments_for(&job, 255), arguments_for(&job, 257));
}

#[test]
fn the_version_of_systemd_is_read_from_what_it_says() {
    assert_eq!(
        version("systemd 255 (255.4-1ubuntu8.6)\n+PAM +AUDIT"),
        Some(255)
    );
    assert_eq!(version("systemd 257 (257.9-1~deb13u1)\n"), Some(257));
    assert_eq!(version("systemd 258~rc1 (258~rc1)\n"), Some(258));
    assert_eq!(version("something else"), None);
}
