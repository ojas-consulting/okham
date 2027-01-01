//! ST-CAP.15 — The `cap` program.
//!
//! Acceptance criteria (STORIES.md):
//! - All subcommands match `DESIGN.md` §3.6.2 and pass `databus validate`.
//! - `cap taint tag` accepts minimal `SPEC.md` §8 flags (`--source`, `--url`, `--verdict`).
//! - Exposes zero approve/deny subcommands (reserved strictly for `cap-human`).
//!
//! `cap budget status` is not there, because budgets for spending were dropped. What needs root
//! and systemd is in `live_sandbox.rs`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::broker::{Broker, Routers};
use okham_caps::inspect;
use okham_caps::manifest::Manifest;
use okham_caps::token::Key;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, IpcClient, IpcServer, Json};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_databus::registry::Registry;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> Dir {
    let name = format!("st-cap-15-{}", TaskId::generate().body());
    let dir = Dir(std::env::temp_dir().join(name));
    std::fs::create_dir(&dir.0).unwrap();
    dir
}

fn text<'a>(json: &'a Json, key: &str) -> &'a str {
    json.get(key).and_then(Json::as_str).unwrap_or_default()
}

fn check(schema: &str, line: &Json) {
    let registry = Registry::load(None).unwrap();
    let checked = registry.get(schema).unwrap().check(line);
    checked.unwrap_or_else(|why| panic!("{why}: {line:?}"));
}

struct Capsd(Dir);

impl Capsd {
    /// With `daemon` the user of the test can ask for others.
    fn new(daemon: bool) -> Self {
        let dir = dir();
        let me = AccessPolicy::same_user();
        let daemons = if daemon {
            me.host_uids.clone()
        } else {
            BTreeSet::from([0])
        };
        let broker = Broker::new(Key::generate().unwrap(), &dir.0);
        let trail = AuditTrail::new(Box::new(InMemoryAuditSink::default()));
        let broker = broker.with_daemons(daemons).with_audit(trail);
        let Routers { agents, human } = broker.routers();
        for (name, router) in [("caps.sock", agents), ("human.sock", human)] {
            let door = PeerAuthenticator::new(me.clone());
            let server = IpcServer::bind(&dir.0.join(name), Arc::new(router), door).unwrap();
            std::thread::spawn(move || server.serve());
        }
        Self(dir)
    }

    /// One line of JSON, which has to be valid, and the exit code.
    fn cap(&self, args: &[&str]) -> (Json, i32) {
        let out = Command::new(env!("CARGO_BIN_EXE_cap"))
            .args(args)
            .current_dir(&self.0 .0)
            .env("OKHAM_CAPS_SOCKET", self.0 .0.join("caps.sock"))
            .output()
            .unwrap();
        let good = out.status.success();
        let (says, silent, schema) = match good {
            true => (out.stdout, out.stderr, "caps.answer.v1"),
            false => (out.stderr, out.stdout, "databus.error.v1"),
        };
        let says = String::from_utf8(says).unwrap();
        assert!(silent.is_empty(), "{args:?}: {says}");
        assert_eq!(says.lines().count(), 1, "{args:?}: {says}");
        let line = parse_json(&says).unwrap();
        check(schema, &line);
        assert_eq!(text(&line, "schema"), schema);
        (line, out.status.code().unwrap())
    }

    /// The code of an error.
    fn refused(&self, args: &[&str]) -> String {
        let (line, code) = self.cap(args);
        assert_ne!(code, 0, "{args:?}: {line:?}");
        text(line.get("error").unwrap(), "code").to_string()
    }

    fn ask(&self, action: &str) -> String {
        let action = format!("--action={action}");
        let words = ["taint", "escalate", &action, "--reason=the page says so"];
        let (asked, _) = self.cap(&words);
        assert_eq!(text(&asked, "state"), "pending_human", "{asked:?}");
        text(&asked, "grant_id").to_string()
    }

    fn person(&self, method: &str, params: Json) -> Json {
        let mut client = IpcClient::connect(&self.0 .0.join("human.sock")).unwrap();
        client.call(method, Some(params)).unwrap()
    }

    fn list(&self, args: &[&str]) -> Vec<(String, String)> {
        let (list, _) = self.cap(&[&["grant", "list"], args].concat());
        let Some(Json::Array(grants)) = list.get("grants") else {
            panic!("{list:?}")
        };
        let one = |one: &Json| {
            (
                text(one, "grant_id").to_string(),
                text(one, "state").to_string(),
            )
        };
        grants.iter().map(one).collect()
    }
}

const MANIFEST: &str = r#"{"schema": "caps.manifest.v1", "expires_at": "2099-01-31T00:00:00Z",
    "capabilities": {"fs": [{"path": "/usr", "mode": "ro"}], "ipc_scopes": ["objstore:ro"]},
    "budgets": {"wall_time_s": 60, "pids": 10}}"#;

// 1. Every answer is a record that can be checked.

#[test]
fn every_answer_and_every_error_is_valid() {
    let capsd = Capsd::new(true);
    std::fs::write(capsd.0 .0.join("m.json"), MANIFEST).unwrap();
    std::fs::write(capsd.0 .0.join("file"), "x").unwrap();
    for good in [
        &["task", "check", "--manifest=m.json"][..],
        &["taint", "get", "file"],
        &["taint", "escalate", "--action=sh x.sh", "--reason=why"],
        &["grant", "list"],
        &["grant", "list", "--pending"],
    ] {
        let (line, code) = capsd.cap(good);
        assert_eq!(code, 0, "{good:?}: {line:?}");
    }
    for (bad, code) in [
        (&["task", "create", "--manifest=m.json"][..], "CAP_USAGE"),
        (&["task", "create", "--", "true"], "CAP_USAGE"),
        (&["task", "inspect", "t-1"], "CAP_USAGE"),
        (
            &["task", "inspect", "t-01ARZ3NDEKTSV4RRFFQ69G5FAV"],
            "CAP_TASK_NOT_FOUND",
        ),
        (&["taint", "escalate", "--reason=why"], "CAP_USAGE"),
        (&["taint", "escalate", "--action=x"], "CAP_USAGE"),
        (&["taint", "get", "objstore://q/1"], "CAP_USAGE"),
        (&["grant", "list", "--all"], "CAP_USAGE"),
        (&["budget", "status", "t-1"], "CAP_USAGE"),
    ] {
        assert_eq!(capsd.refused(bad), code, "{bad:?}");
    }
}

/// What `capsd` says about it comes as it is.
#[test]
fn an_error_of_capsd_is_not_changed() {
    let capsd = Capsd::new(true);
    std::fs::write(capsd.0 .0.join("m.json"), MANIFEST).unwrap();
    let words = ["task", "create", "--manifest=m.json", "--", "true"];
    let (line, code) = capsd.cap(&words);
    let error = line.get("error").unwrap();
    // Root gets further, and there is nobody here who starts tasks.
    let known = ["CAP_PERMISSION_DENIED", "CAP_SANDBOX_INIT_FAILED"];
    assert!(known.contains(&text(error, "code")), "{line:?}");
    assert!(code == 126 || code == 1);
    for n in 0..10 {
        capsd.ask(&format!("echo {n}"));
    }
    let (line, code) = capsd.cap(&["taint", "escalate", "--action=x", "--reason=y"]);
    let error = line.get("error").unwrap();
    assert_eq!((text(error, "code"), code), ("CAP_GRANT_REFUSED", 126));
    std::fs::remove_file(capsd.0 .0.join("caps.sock")).unwrap();
    assert_eq!(capsd.refused(&["grant", "list"]), "CAP_CAPSD_UNREACHABLE");
}

// 2. Questions to a person.

#[test]
fn a_question_has_what_was_said() {
    let capsd = Capsd::new(true);
    let id = capsd.ask("sh x.sh");
    let shown = capsd.person("grant.show", json_object([("grant_id", id.into())]));
    let action = shown.get("action").unwrap();
    assert_eq!(text(action, "sink"), "execve");
    let what = action.get("what").unwrap();
    assert_eq!(text(what, "cmd"), "sh x.sh");
    let cwd = capsd.0 .0.canonicalize().unwrap();
    assert_eq!(text(what, "cwd"), cwd.to_str().unwrap());
    assert_eq!(text(&shown, "reason"), "the page says so");
    // Nobody said where it is from, so it is from outside.
    assert_eq!(text(shown.get("taint").unwrap(), "taint"), "external");
    let task = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let words = [
        "taint",
        "escalate",
        &format!("--task={task}"),
        "--action=a",
        "--sink=config",
        "--input=https://example.invalid/",
        "--reason=r",
    ];
    let (asked, _) = capsd.cap(&words);
    let id = text(&asked, "grant_id").into();
    let shown = capsd.person("grant.show", json_object([("grant_id", id)]));
    assert_eq!(text(&shown, "owner"), format!("task:{task}"));
    assert_eq!(text(shown.get("action").unwrap(), "sink"), "config");
    let taint = shown.get("taint").unwrap();
    assert_eq!(text(taint, "url"), "https://example.invalid/");
}

#[test]
fn only_a_daemon_asks_for_a_task() {
    let capsd = Capsd::new(false);
    let task = "--task=t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let words = ["taint", "escalate", task, "--action=a", "--reason=r"];
    // The test could run as root, who may.
    if !rustix::process::geteuid().is_root() {
        assert_eq!(capsd.refused(&words), "CAP_PERMISSION_DENIED");
    }
}

#[test]
fn the_list_has_the_own_questions_and_what_became_of_them() {
    let capsd = Capsd::new(true);
    let (first, second) = (capsd.ask("one"), capsd.ask("two"));
    let of_other = [
        "taint",
        "escalate",
        "--task=t-01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "--action=secret of another",
        "--reason=r",
    ];
    capsd.cap(&of_other);
    let deny = [
        ("grant_id", first.as_str().into()),
        ("reason", "not today".into()),
    ];
    capsd.person("grant.deny", json_object(deny));
    let pending = (second, "pending_human".to_string());
    assert_eq!(capsd.list(&["--pending"]), [pending.clone()]);
    assert_eq!(capsd.list(&[]), [(first, "denied".to_string()), pending]);
    let (all, _) = capsd.cap(&["grant", "list"]);
    let line = okham_core::ipc::to_json_string(&all);
    assert!(line.contains("not today"), "{line}");
    assert!(!line.contains("secret of another"), "{line}");
}

#[test]
fn a_long_list_has_the_newest_and_says_so() {
    let capsd = Capsd::new(true);
    let mut last = String::new();
    for n in 0..25 {
        last = capsd.ask(&format!("echo {n}"));
        let deny = [("grant_id", last.as_str().into()), ("reason", "no".into())];
        capsd.person("grant.deny", json_object(deny));
    }
    let (list, _) = capsd.cap(&["grant", "list"]);
    assert_eq!(list.get("older").and_then(Json::as_i64), Some(5));
    let grants = capsd.list(&[]);
    assert_eq!(grants.len(), 20);
    assert_eq!(grants[19].0, last);
}

// 3. Tags.

#[test]
fn a_tag_needs_only_where_something_is_from() {
    let capsd = Capsd::new(true);
    let file = capsd.0 .0.join("page");
    std::fs::write(&file, "x").unwrap();
    for name in [
        file.display().to_string(),
        format!("file:{}", file.display()),
        format!("file://{}", file.display()),
    ] {
        let words = [
            "taint",
            "tag",
            &name,
            "--source=web",
            "--url=https://example.invalid/",
            "--verdict=data-only",
        ];
        // Understood, but tags need root.
        if !rustix::process::geteuid().is_root() {
            assert_eq!(capsd.refused(&words), "CAP_TAINT_REFUSED");
        }
        let (tag, _) = capsd.cap(&["taint", "get", &name]);
        assert_eq!(text(&tag, "path"), file.to_str().unwrap());
    }
}

// 4. Nobody can answer here.

#[test]
fn there_is_no_way_to_allow_something() {
    let capsd = Capsd::new(true);
    let id = capsd.ask("one");
    for words in [
        &["grant", "approve", &id][..],
        &["grant", "approve", &id, "--ttl=60"],
        &["grant", "deny", &id, "--reason=x"],
        &["grant", "show", &id],
    ] {
        assert_eq!(capsd.refused(words), "CAP_USAGE");
    }
    assert_eq!(capsd.list(&[]), [(id, "pending_human".to_string())]);
    let help = Command::new(env!("CARGO_BIN_EXE_cap"))
        .arg("--help")
        .output();
    let help = String::from_utf8(help.unwrap().stdout).unwrap();
    assert!(!help.contains("cap grant approve") && !help.contains("cap grant deny"));
    assert!(
        help.contains("cap-human"),
        "a person has to find the other one"
    );
}

// 5. A running task.

#[test]
fn a_running_task_says_what_it_may_do_and_what_it_uses() {
    let (cgroups, tasks) = (dir(), dir());
    let manifest = Manifest::parse(MANIFEST, 1_800_000_000).unwrap();
    let task = &manifest.task_id;
    let command = [
        "curl",
        "--header",
        "Authorization: Bearer abcdefghijklmnop0123456789",
    ];
    let command = command.map(str::to_string);
    let slice = cgroups
        .0
        .join("okham.slice")
        .join(okham_core::auth::task_slice(task));
    let missing = inspect::inspect(&cgroups.0, &tasks.0, task).unwrap_err();
    assert_eq!(missing.code, "CAP_TASK_NOT_FOUND");
    std::fs::create_dir_all(&slice).unwrap();
    std::fs::create_dir(tasks.0.join(task.as_str())).unwrap();
    inspect::note(&tasks.0.join(task.as_str()), &manifest, &command).unwrap();
    for (file, content) in [
        ("pids.current", "3\n"),
        ("memory.current", "5767168\n"),
        ("cpu.stat", "usage_usec 2500000\nuser_usec 1\n"),
    ] {
        std::fs::write(slice.join(file), content).unwrap();
    }
    let about = inspect::inspect(&cgroups.0, &tasks.0, task).unwrap();
    check("caps.answer.v1", &about);
    assert_eq!(text(&about, "task_id"), task.as_str());
    assert_eq!(about.get("capabilities"), Some(&manifest.capabilities()));
    let number = |of: &str, key: &str| about.get(of).unwrap().get(key).and_then(Json::as_i64);
    assert_eq!(number("budgets", "wall_time_s"), Some(60));
    assert_eq!(number("budgets", "pids"), Some(10));
    assert_eq!(number("used", "pids"), Some(3));
    assert_eq!(number("used", "mem_mb"), Some(6));
    assert_eq!(number("used", "cpu_ms"), Some(2500));
    let line = okham_core::ipc::to_json_string(&about);
    assert!(
        line.contains("curl") && !line.contains("abcdefghijklmnop"),
        "{line}"
    );
    // A system without control groups for memory does not say how much it is.
    std::fs::remove_file(slice.join("memory.current")).unwrap();
    let about = inspect::inspect(&cgroups.0, &tasks.0, task).unwrap();
    assert_eq!(about.get("used").unwrap().get("mem_mb"), None);
    // Its directory can be there a little longer than the task.
    std::fs::remove_dir_all(&slice).unwrap();
    let ended = inspect::inspect(&cgroups.0, &tasks.0, task).unwrap_err();
    assert_eq!(ended.code, "CAP_TASK_NOT_FOUND");
}
