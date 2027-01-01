//! ST-CAP.13 — `capsd` as a whole: tasks begin and end there, each socket has its methods.
//!
//! Acceptance criteria (STORIES.md):
//! - `task.create`, `task.validate_peer`, `task.revoke`, `taint.*` and `grant.*` work over their
//!   sockets. There is no `budget.*`: spending budgets were dropped (ST-CAP.6, ST-CAP.7).
//! - `caps.sock` refuses `grant.approve` and `grant.deny`.
//! - `task.revoke` makes the token worthless, stops everything in the control group, and the
//!   AppArmor profile goes with it.
//!
//! systemd is not used here. `live_sandbox.rs` has real tasks.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::broker::{Broker, Routers};
use okham_caps::start::Starter;
use okham_caps::token::Key;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{task_slice, AuthError, Caller, CgroupReader, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_databus::error::{Category, ErrorEnvelope};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every process is in this task.
#[derive(Clone, Default)]
struct In(Arc<Mutex<Option<TaskId>>>);

impl CgroupReader for In {
    fn read(&self, _: u32) -> Result<String, AuthError> {
        let task = self.0.lock().unwrap();
        let task = task.as_ref().ok_or(AuthError::CgroupUnreadable)?;
        Ok(format!("0::/okham.slice/{}/x.service\n", task_slice(task)))
    }
}

fn send(router: &Router, uid: u32, method: &str, params: Json) -> Json {
    let pid = std::process::id();
    let credentials = PeerCredentials { pid, uid, gid: uid };
    let line = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        ("params", params),
    ]);
    let answer = router.dispatch(&Caller::Host { credentials }, &to_json_string(&line));
    let answer = parse_json(&answer.unwrap()).unwrap();
    answer
        .get("result")
        .unwrap_or_else(|| panic!("{answer:?}"))
        .clone()
}

type Started = (TaskId, String, Vec<String>);

/// What `cap task run` does, without a sandbox.
#[derive(Clone, Default)]
struct Cap {
    router: Arc<OnceLock<Router>>,
    dir: PathBuf,
    /// Then it does not get far.
    broken: bool,
    /// What it was told to run, and with which manifest.
    started: Arc<Mutex<Vec<Started>>>,
    cleared: Arc<Mutex<Vec<TaskId>>>,
    /// Those that have their token.
    done: Arc<Mutex<Vec<TaskId>>>,
}

impl Cap {
    fn slice(&self, task: &TaskId) -> PathBuf {
        self.dir.join("okham.slice").join(task_slice(task))
    }
}

impl Starter for Cap {
    fn start(
        &self,
        task: &TaskId,
        manifest: &str,
        command: &[String],
    ) -> Result<(), ErrorEnvelope> {
        let mut started = self.started.lock().unwrap();
        started.push((task.clone(), manifest.to_string(), command.to_vec()));
        if self.broken {
            return Ok(());
        }
        std::fs::create_dir_all(self.slice(task)).unwrap();
        std::fs::write(self.slice(task).join("cgroup.kill"), "").unwrap();
        std::fs::create_dir_all(self.dir.join("tasks").join(task.as_str())).unwrap();
        let (cap, task, manifest) = (self.clone(), task.clone(), manifest.to_string());
        std::thread::spawn(move || {
            let params = [
                ("task_id", task.as_str().into()),
                ("manifest", manifest.into()),
            ];
            send(
                cap.router.get().unwrap(),
                0,
                "task.register",
                json_object(params),
            );
        });
        Ok(())
    }

    fn started(&self, task: &TaskId) {
        self.done.lock().unwrap().push(task.clone());
    }

    fn failure(&self, _: &TaskId) -> Option<ErrorEnvelope> {
        self.broken.then(|| {
            let hint = "Its real path is /usr/bin.";
            ErrorEnvelope::new(
                "CAP_SANDBOX_INIT_FAILED",
                Category::Security,
                "/bin is a link.",
                hint,
            )
        })
    }

    fn clear(&self, task: &TaskId) {
        self.cleared.lock().unwrap().push(task.clone());
        let _ = std::fs::remove_dir_all(self.dir.join("tasks").join(task.as_str()));
    }
}

struct Capsd {
    dir: Dir,
    cap: Cap,
    process: In,
    human: Router,
}

impl Capsd {
    fn new(broken: bool) -> Self {
        let name = format!("st-cap-13-{}", TaskId::generate().body());
        let dir = Dir(std::env::temp_dir().join(name));
        std::fs::create_dir(&dir.0).unwrap();
        let cap = Cap {
            dir: dir.0.clone(),
            broken,
            ..Cap::default()
        };
        let process = In::default();
        let Routers { agents, human } = Broker::new(Key::generate().unwrap(), &dir.0)
            .with_audit(AuditTrail::new(Box::new(InMemoryAuditSink::default())))
            .with_cgroup_reader(Box::new(process.clone()))
            .with_starter(Box::new(cap.clone()), &dir.0.join("tasks"))
            .routers();
        assert!(cap.router.set(agents).is_ok());
        Self {
            dir,
            cap,
            process,
            human,
        }
    }

    fn call(&self, uid: u32, method: &str, params: Json) -> Json {
        send(self.cap.router.get().unwrap(), uid, method, params)
    }

    fn create(&self, uid: u32, manifest: &str, command: &[&str]) -> Json {
        let params = json_object([
            ("manifest", manifest.into()),
            ("command", Json::from(command.to_vec())),
        ]);
        self.call(uid, "task.create", params)
    }
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    let value = answer.get(key).or_else(|| answer.get("error")?.get(key));
    value.and_then(Json::as_str).unwrap_or_default()
}

const MANIFEST: &str = r#"{"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z"}"#;

#[test]
fn a_task_is_made_and_has_its_token() {
    let capsd = Capsd::new(false);
    let answer = capsd.create(0, MANIFEST, &["sleep", "60"]);
    let task = TaskId::parse_canonical(text(&answer, "task_id")).unwrap();
    let slice = task_slice(&task);
    assert_eq!(
        text(&answer, "cgroup_path"),
        format!("/okham.slice/{slice}")
    );
    assert!(
        text(&answer, "apparmor_profile").contains(task.body()),
        "{answer:?}"
    );
    assert!(text(&answer, "expires_at").ends_with('Z'));
    {
        let started = capsd.cap.started.lock().unwrap();
        let [(id, manifest, command)] = &started[..] else {
            panic!("{started:?}")
        };
        assert_eq!(
            (id, &command[..]),
            (&task, &["sleep".to_string(), "60".to_string()][..])
        );
        // `cap` has to make the same task from it.
        let manifest = parse_json(manifest).unwrap();
        assert_eq!(text(&manifest, "task_id"), task.as_str());
    }
    assert_eq!(*capsd.cap.done.lock().unwrap(), [task.clone()]);
    *capsd.process.0.lock().unwrap() = Some(task.clone());
    let params = json_object([
        ("pid", std::process::id().into()),
        ("cap_token", text(&answer, "cap_token").into()),
    ]);
    let peer = capsd.call(0, "task.validate_peer", params);
    assert_eq!(text(&peer, "task_id"), task.as_str(), "{peer:?}");
}

#[test]
fn a_task_keeps_the_name_that_the_manifest_has() {
    let capsd = Capsd::new(false);
    let task = TaskId::generate();
    let named = MANIFEST.replace('}', &format!(r#", "task_id": "{task}"}}"#));
    assert_eq!(
        text(&capsd.create(0, &named, &["true"]), "task_id"),
        task.as_str()
    );
    let again = capsd.create(0, &named, &["true"]);
    assert_eq!(text(&again, "code"), "CAP_TASK_EXISTS");
    assert_eq!(capsd.cap.started.lock().unwrap().len(), 1);
}

#[test]
fn only_root_makes_tasks_and_only_good_ones() {
    let capsd = Capsd::new(false);
    for (uid, manifest, command, code) in [
        (1000, MANIFEST, &["true"][..], "CAP_PERMISSION_DENIED"),
        (0, "{}", &["true"], "CAP_MANIFEST_INVALID"),
        (0, MANIFEST, &[], "CAP_USAGE"),
        (0, MANIFEST, &["a\0b"], "CAP_USAGE"),
    ] {
        let answer = capsd.create(uid, manifest, command);
        assert_eq!(text(&answer, "code"), code);
    }
    let params = json_object([("manifest", MANIFEST.into()), ("command", "true".into())]);
    assert_eq!(
        text(&capsd.call(0, "task.create", params), "code"),
        "CAP_USAGE"
    );
    assert!(capsd.cap.started.lock().unwrap().is_empty());
}

#[test]
fn whoever_asks_learns_why_a_task_did_not_start() {
    let capsd = Capsd::new(true);
    let start = Instant::now();
    let answer = capsd.create(0, MANIFEST, &["true"]);
    assert_eq!(text(&answer, "code"), "CAP_SANDBOX_INIT_FAILED");
    assert_eq!(text(&answer, "message"), "/bin is a link.");
    assert!(start.elapsed() < Duration::from_secs(5));
    // The name is free again.
    let named = MANIFEST.replace('}', r#", "task_id": "t-01ARZ3NDEKTSV4RRFFQ69G5FAV"}"#);
    for _ in 0..2 {
        let answer = capsd.create(0, &named, &["true"]);
        assert_eq!(text(&answer, "code"), "CAP_SANDBOX_INIT_FAILED");
    }
}

#[test]
fn a_revoked_task_is_gone_with_all_that_belonged_to_it() {
    let capsd = Capsd::new(false);
    let revoke = |task: &TaskId| {
        capsd.call(
            0,
            "task.revoke",
            json_object([("task_id", task.as_str().into())]),
        )
    };
    let made = || {
        let answer = capsd.create(0, MANIFEST, &["sleep", "60"]);
        (
            TaskId::parse_canonical(text(&answer, "task_id")).unwrap(),
            text(&answer, "cap_token").to_string(),
        )
    };
    let place = |task: &TaskId| capsd.dir.0.join("tasks").join(task.as_str());

    // Its `cap` takes away the profile, and the directory after that.
    let (task, token) = made();
    let there = place(&task);
    let lock = std::fs::File::open(&there).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let cap = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        std::fs::remove_dir_all(there).unwrap();
    });
    let answer = revoke(&task);
    assert!(!place(&task).exists(), "it says so before it is true");
    cap.join().unwrap();
    assert_eq!(answer.get("revoked"), Some(&true.into()), "{answer:?}");
    assert_eq!(answer.get("cleared"), Some(&true.into()));
    let kill = std::fs::read_to_string(capsd.cap.slice(&task).join("cgroup.kill"));
    assert_eq!(kill.unwrap(), "1");
    assert!(capsd.cap.cleared.lock().unwrap().is_empty());
    *capsd.process.0.lock().unwrap() = Some(task);
    let params = json_object([
        ("pid", std::process::id().into()),
        ("cap_token", token.into()),
    ]);
    let peer = capsd.call(0, "task.validate_peer", params);
    assert_eq!(text(&peer, "code"), "CAP_TOKEN_REVOKED");

    // One that was only about to start its command. The first stop hits nobody.
    let (task, _) = made();
    let (there, kill) = (place(&task), capsd.cap.slice(&task).join("cgroup.kill"));
    let cap = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        std::fs::write(&kill, "").unwrap();
        let start = Instant::now();
        while std::fs::read_to_string(&kill).unwrap() != "1" {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "it runs, and was revoked"
            );
        }
        std::fs::remove_dir_all(there).unwrap();
    });
    // As long as its `cap` lives, this is locked.
    let lock = std::fs::File::open(place(&task)).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    assert_eq!(revoke(&task).get("cleared"), Some(&true.into()));
    cap.join().unwrap();

    // A `cap` that was killed does not do it any more.
    let (task, _) = made();
    let answer = revoke(&task);
    assert_eq!(answer.get("cleared"), Some(&true.into()));
    assert_eq!(*capsd.cap.cleared.lock().unwrap(), [task]);
}

#[test]
fn each_socket_has_its_methods_and_no_others() {
    let capsd = Capsd::new(false);
    let agents = capsd.cap.router.get().unwrap();
    for method in [
        "health",
        "task.create",
        "task.register",
        "task.validate_peer",
        "task.revoke",
        "taint.observe",
        "taint.check_sink",
        "taint.escalate.request",
        "grant.get",
    ] {
        assert!(agents.has_method(method), "{method}");
        assert!(!capsd.human.has_method(method), "{method}");
    }
    for method in ["grant.list", "grant.show", "grant.approve", "grant.deny"] {
        assert!(capsd.human.has_method(method), "{method}");
    }
    for method in ["grant.approve", "grant.deny"] {
        let answer = capsd.call(0, method, Json::Null);
        assert_eq!(text(&answer, "code"), "CAP_UNAUTHORIZED_GRANT_ATTEMPT");
    }
    for method in ["budget.reserve", "budget.commit", "budget.release"] {
        assert!(!agents.has_method(method), "{method}");
    }
}

#[test]
fn a_capsd_that_cannot_start_tasks_says_so() {
    let dir = Path::new("/nonexistent");
    let router = Broker::new(Key::generate().unwrap(), dir).router();
    let params = [
        ("manifest", MANIFEST.into()),
        ("command", vec!["true"].into()),
    ];
    let answer = send(&router, 0, "task.create", json_object(params));
    assert_eq!(answer.get("ok"), Some(&false.into()), "{answer:?}");
}
