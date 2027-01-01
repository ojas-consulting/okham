//! ST-CAP.1 — `caps.manifest.v1` and the signed `cap_token`.
//!
//! Acceptance criteria (STORIES.md):
//! - A manifest that asks for `allow_ambient_root: true` is rejected.
//! - A forged signature, an expired token or another `cgroup_inode` always fails.
//! - What a task may do by default holds no ambient root privileges.
//!
//! `tests/manifest.rs` has more about manifests, `tests/live_sandbox.rs` real tasks.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::broker::Broker;
use okham_caps::manifest::Manifest;
use okham_caps::token::{Grant, Key, MAX_TOKEN};
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{task_slice, AuthError, Caller, CgroupReader, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcClient, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use std::collections::HashMap;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NOW: u64 = 1_798_081_200; // 2026-12-24T03:00:00Z

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let name = format!("st-cap-1-{}", TaskId::generate().body());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn grant() -> Grant {
    Grant {
        task_id: TaskId::generate(),
        cgroup_inode: 4242,
        issued_at: NOW,
        expires_at: NOW + 60,
        capabilities: json_object([("ipc_scopes", vec!["objstore:ro"].into())]),
    }
}

fn code<T: std::fmt::Debug>(result: Result<T, okham_databus::error::ErrorEnvelope>) -> String {
    result.unwrap_err().code
}

// ---------------------------------------------------------------------------
// The token
// ---------------------------------------------------------------------------

#[test]
fn a_token_says_what_was_signed() {
    let key = Key::generate().unwrap();
    let grant = grant();
    let token = key.sign(&grant).unwrap();
    assert_eq!(key.verify(&token, NOW).unwrap(), grant);
    // It goes into an environment variable and into JSON.
    assert!(token.chars().all(|c| c.is_ascii_alphanumeric() || c == '.'));
}

#[test]
fn no_character_of_a_token_can_be_changed() {
    let key = Key::generate().unwrap();
    let token = key.sign(&grant()).unwrap();
    for (index, old) in token.char_indices() {
        // Another digit, and in turn what is no digit.
        let digit = if old == '0' { "1" } else { "0" };
        for other in [digit, ["A", "g", ".", ""][index % 4]] {
            let mut forged = token.clone();
            forged.replace_range(index..=index, other);
            if forged != token {
                let error = code(key.verify(&forged, NOW));
                assert_eq!(error, "CAP_TOKEN_INVALID", "{index} {other:?}");
            }
        }
    }
    for wrong in ["", ".", "v1", "v1..", "v1.7b7d.", " ", "\u{e9}"] {
        assert_eq!(code(key.verify(wrong, NOW)), "CAP_TOKEN_INVALID", "{wrong}");
    }
    assert!(key.verify(&token.to_uppercase(), NOW).is_err());
    assert!(key.verify(&format!("{token}\n"), NOW).is_err());
}

#[test]
fn a_signature_belongs_to_one_key_and_one_text() {
    let (key, other) = (Key::generate().unwrap(), Key::generate().unwrap());
    let (one, two) = (key.sign(&grant()).unwrap(), key.sign(&grant()).unwrap());
    assert_eq!(code(other.verify(&one, NOW)), "CAP_TOKEN_INVALID");
    let (body, _) = one.rsplit_once('.').unwrap();
    let (_, signature) = two.rsplit_once('.').unwrap();
    let mixed = format!("{body}.{signature}");
    assert_eq!(code(key.verify(&mixed, NOW)), "CAP_TOKEN_INVALID");
}

#[test]
fn a_token_ends_on_time() {
    let key = Key::generate().unwrap();
    let token = key.sign(&grant()).unwrap();
    assert!(key.verify(&token, NOW + 59).is_ok());
    for late in [NOW + 60, NOW + 61, u64::MAX] {
        assert_eq!(code(key.verify(&token, late)), "CAP_TOKEN_EXPIRED");
    }
}

#[test]
fn a_token_that_would_not_fit_is_not_made() {
    let key = Key::generate().unwrap();
    let mut large = grant();
    large.capabilities = "x".repeat(MAX_TOKEN / 2).into();
    assert_eq!(code(key.sign(&large)), "CAP_MANIFEST_INVALID");
}

// ---------------------------------------------------------------------------
// The key
// ---------------------------------------------------------------------------

#[test]
fn the_key_is_kept_and_only_its_owner_can_read_it() {
    let dir = Dir::new();
    let file = dir.0.join("token.key");
    let token = Key::open(&file).unwrap().sign(&grant()).unwrap();
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    // A new capsd still knows the tokens of the tasks that run.
    assert!(Key::open(&file).unwrap().verify(&token, NOW).is_ok());
    let names = std::fs::read_dir(&dir.0).unwrap().count();
    assert_eq!(names, 1, "nothing else is left there");
}

#[test]
fn a_key_that_others_could_know_is_not_used() {
    let dir = Dir::new();
    let file = dir.0.join("token.key");
    Key::open(&file).unwrap();
    for mode in [0o640, 0o604, 0o620] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(Key::open(&file).is_err(), "{mode:o}");
    }
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.0.join("link");
    symlink(&file, &link).unwrap();
    assert!(Key::open(&link).is_err(), "a link");
    symlink(dir.0.join("nothing"), dir.0.join("dangling")).unwrap();
    assert!(Key::open(&dir.0.join("dangling")).is_err());
    assert!(!dir.0.join("nothing").exists());
    for length in [0, 31, 33] {
        std::fs::write(&file, vec![7; length]).unwrap();
        assert!(Key::open(&file).is_err(), "{length} bytes");
    }
}

// ---------------------------------------------------------------------------
// capsd: who gets a token, and what it is good for
// ---------------------------------------------------------------------------

/// What `/proc/<pid>/cgroup` says, for processes that are in no real task.
#[derive(Clone, Default)]
struct Cgroups(Arc<Mutex<HashMap<u32, String>>>);

impl CgroupReader for Cgroups {
    fn read(&self, pid: u32) -> Result<String, AuthError> {
        let files = self.0.lock().unwrap();
        files.get(&pid).cloned().ok_or(AuthError::CgroupUnreadable)
    }
}

struct Sink(Arc<InMemoryAuditSink>);

impl AuditSink for Sink {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

/// A `capsd` with a directory in the place of `/sys/fs/cgroup`.
struct Capsd {
    dir: Dir,
    cgroups: Cgroups,
    log: Arc<InMemoryAuditSink>,
    clock: Arc<AtomicU64>,
    router: Router,
}

/// A task that has a slice and one process.
struct Task {
    id: TaskId,
    process: Child,
}

impl Drop for Task {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

const ROOT: u32 = 0;
/// A daemon such as `objstored`.
const DAEMON: u32 = 990;

impl Capsd {
    fn new() -> Self {
        let dir = Dir::new();
        let (cgroups, clock) = (Cgroups::default(), Arc::new(AtomicU64::new(NOW)));
        let log = Arc::new(InMemoryAuditSink::default());
        let time = Arc::clone(&clock);
        let router = Broker::new(Key::generate().unwrap(), &dir.0)
            .with_daemons([0, DAEMON].into())
            .with_cgroup_reader(Box::new(cgroups.clone()))
            .with_clock(move || time.load(Ordering::SeqCst))
            .with_audit(AuditTrail::new(Box::new(Sink(Arc::clone(&log)))))
            .router();
        Self {
            dir,
            cgroups,
            log,
            clock,
            router,
        }
    }

    fn slice(&self, id: &TaskId) -> PathBuf {
        self.dir.0.join("okham.slice").join(task_slice(id))
    }

    fn task(&self) -> Task {
        let id = TaskId::generate();
        std::fs::create_dir_all(self.slice(&id)).unwrap();
        let mut sleep = Command::new("sleep");
        let process = sleep.arg("60").stdin(Stdio::null()).spawn().unwrap();
        let line = format!("0::/okham.slice/{}/x.service\n", task_slice(&id));
        self.cgroups.0.lock().unwrap().insert(process.id(), line);
        Task { id, process }
    }

    /// The `result` of a call.
    fn call(&self, uid: u32, method: &str, params: Json) -> Json {
        let credentials = PeerCredentials {
            pid: 1,
            uid,
            gid: uid,
        };
        let line = to_json_string(&json_object([
            ("jsonrpc", "2.0".into()),
            ("id", 1.into()),
            ("method", method.into()),
            ("params", params),
        ]));
        let answer = self.router.dispatch(&Caller::Host { credentials }, &line);
        let answer = parse_json(&answer.unwrap()).unwrap();
        answer
            .get("result")
            .unwrap_or_else(|| panic!("{answer:?}"))
            .clone()
    }

    fn register(&self, uid: u32, id: &TaskId, more: &str) -> Json {
        let manifest = format!(
            r#"{{"schema": "caps.manifest.v1", "expires_at": "2026-12-24T04:00:00Z"{more}}}"#
        );
        let params = [
            ("task_id", id.as_str().into()),
            ("manifest", manifest.into()),
        ];
        self.call(uid, "task.register", json_object(params))
    }

    fn token(&self, task: &Task) -> String {
        let answer = self.register(ROOT, &task.id, "");
        let token = answer.get("cap_token").and_then(Json::as_str);
        token.unwrap_or_else(|| panic!("{answer:?}")).to_string()
    }

    fn validate(&self, pid: u32, token: &str) -> Json {
        let params = [("pid", pid.into()), ("cap_token", token.into())];
        self.call(DAEMON, "task.validate_peer", json_object(params))
    }

    fn revoke(&self, uid: u32, id: &TaskId) -> Json {
        let params = json_object([("task_id", id.as_str().into())]);
        self.call(uid, "task.revoke", params)
    }
}

/// `ok`, or the code of the error.
fn verdict(answer: &Json) -> &str {
    if answer.get("ok") == Some(&Json::Bool(true)) {
        return "ok";
    }
    assert_eq!(answer.get("valid"), None, "{answer:?}");
    answer
        .get("error")
        .unwrap()
        .get("code")
        .unwrap()
        .as_str()
        .unwrap()
}

#[test]
fn a_token_is_good_for_the_processes_of_its_task() {
    let capsd = Capsd::new();
    let task = capsd.task();
    let more = r#", "capabilities": {"ipc_scopes": ["ctxmgr:notes", "objstore:ro"],
        "fs": [{"path": "/srv/app", "mode": "rw"}],
        "net": {"egress_allow": ["deb.debian.org:443"]},
        "allow_exec_bins": ["/usr/bin/curl"]}"#;
    let answer = capsd.register(ROOT, &task.id, more);
    let token = answer.get("cap_token").unwrap().as_str().unwrap();

    let answer = capsd.validate(task.process.id(), token);
    assert_eq!(verdict(&answer), "ok", "{answer:?}");
    assert_eq!(answer.get("valid"), Some(&Json::Bool(true)));
    assert_eq!(answer.get("task_id"), Some(&task.id.as_str().into()));
    let expected = r#"{"fs":[{"path":"/srv/app","mode":"rw"}],"net":{"egress_allow":["deb.debian.org:443"]},"allow_exec_bins":["/usr/bin/curl"],"ipc_scopes":["objstore:ro","ctxmgr:notes"]}"#;
    let capabilities = to_json_string(answer.get("capabilities").unwrap());
    assert_eq!(capabilities, expected);
}

#[test]
fn by_default_a_task_may_do_nothing_special() {
    let capsd = Capsd::new();
    let task = capsd.task();
    let answer = capsd.validate(task.process.id(), &capsd.token(&task));
    let expected = r#"{"fs":[],"net":{"egress_allow":[]},"allow_exec_bins":null,"ipc_scopes":[]}"#;
    let capabilities = to_json_string(answer.get("capabilities").unwrap());
    assert_eq!(capabilities, expected);

    let root = capsd.register(ROOT, &task.id, r#", "allow_ambient_root": true"#);
    assert_eq!(verdict(&root), "CAP_AMBIENT_ROOT_DENIED");
}

#[test]
fn a_token_is_no_good_for_anybody_else() {
    let capsd = Capsd::new();
    let (task, thief) = (capsd.task(), capsd.task());
    let token = capsd.token(&task);
    let stolen = capsd.validate(thief.process.id(), &token);
    assert_eq!(verdict(&stolen), "CAP_TOKEN_MISMATCH");
    let events = capsd.log.events();
    let refused = events.last().unwrap();
    assert_eq!(refused.event_type, "token.refused");
    assert_eq!(refused.task_id, Some(thief.id.clone()));
    assert!(!to_json_string(&refused.to_json()).contains(&token));

    // Processes of the host, of no task, and none at all.
    let own = std::process::id();
    for line in ["0::/user.slice\n", "0::/okham.slice/x.service\n", ""] {
        capsd
            .cgroups
            .0
            .lock()
            .unwrap()
            .insert(own, line.to_string());
        let answer = capsd.validate(own, &token);
        assert_eq!(verdict(&answer), "CAP_PEER_NOT_IN_TASK", "{line:?}");
    }
    let mut gone = capsd.task();
    let pid = gone.process.id();
    gone.process.kill().unwrap();
    gone.process.wait().unwrap();
    for pid in [pid, 0, u32::MAX] {
        assert_eq!(
            verdict(&capsd.validate(pid, &token)),
            "CAP_PEER_NOT_IN_TASK"
        );
    }
}

#[test]
fn a_token_ends_with_the_control_group() {
    let capsd = Capsd::new();
    let task = capsd.task();
    let token = capsd.token(&task);
    let slice = capsd.slice(&task.id);
    // Moved and not removed, so that the new one cannot get the same number.
    let inode = std::fs::metadata(&slice).unwrap().ino();
    std::fs::rename(&slice, capsd.dir.0.join("old")).unwrap();
    let answer = capsd.validate(task.process.id(), &token);
    assert_eq!(verdict(&answer), "CAP_PEER_NOT_IN_TASK");
    // The same task id once more is another task.
    std::fs::create_dir(&slice).unwrap();
    assert_ne!(std::fs::metadata(&slice).unwrap().ino(), inode);
    let answer = capsd.validate(task.process.id(), &token);
    assert_eq!(verdict(&answer), "CAP_TOKEN_MISMATCH");
}

#[test]
fn a_token_ends_with_the_time_of_the_task() {
    let capsd = Capsd::new();
    let task = capsd.task();
    let short = r#", "budgets": {"wall_time_s": 30}"#;
    for (more, seconds) in [("", 600), (short, 30)] {
        capsd.clock.store(NOW, Ordering::SeqCst);
        let answer = capsd.register(ROOT, &task.id, more);
        let token = answer.get("cap_token").unwrap().as_str().unwrap();
        capsd.clock.store(NOW + seconds - 1, Ordering::SeqCst);
        assert_eq!(verdict(&capsd.validate(task.process.id(), token)), "ok");
        capsd.clock.store(NOW + seconds, Ordering::SeqCst);
        let answer = capsd.validate(task.process.id(), token);
        assert_eq!(verdict(&answer), "CAP_TOKEN_EXPIRED");
    }
    // An hour later the manifest has expired as well.
    capsd.clock.store(NOW + 3600, Ordering::SeqCst);
    let answer = capsd.register(ROOT, &task.id, "");
    assert_eq!(verdict(&answer), "CAP_MANIFEST_INVALID");
}

#[test]
fn a_revoked_task_is_stopped_and_gets_no_token_again() {
    let capsd = Capsd::new();
    let (task, other) = (capsd.task(), capsd.task());
    let (token, others) = (capsd.token(&task), capsd.token(&other));
    let kill = capsd.slice(&task.id).join("cgroup.kill");
    std::fs::write(&kill, "").unwrap();
    assert_eq!(verdict(&capsd.revoke(ROOT, &task.id)), "ok");
    assert_eq!(std::fs::read_to_string(&kill).unwrap(), "1");
    // The process is still there, because this control group is only a directory.
    let answer = capsd.validate(task.process.id(), &token);
    assert_eq!(verdict(&answer), "CAP_TOKEN_REVOKED");
    let answer = capsd.register(ROOT, &task.id, "");
    assert_eq!(verdict(&answer), "CAP_TOKEN_REVOKED");
    assert_eq!(verdict(&capsd.validate(other.process.id(), &others)), "ok");

    let unknown = capsd.revoke(ROOT, &TaskId::generate());
    assert_eq!(verdict(&unknown), "CAP_TASK_NOT_FOUND");
}

#[test]
fn a_token_is_revoked_even_when_the_task_cannot_be_stopped() {
    let capsd = Capsd::new();
    let task = capsd.task();
    let token = capsd.token(&task);
    std::fs::create_dir(capsd.slice(&task.id).join("cgroup.kill")).unwrap();
    assert_eq!(
        verdict(&capsd.revoke(ROOT, &task.id)),
        "CAP_TASK_NOT_STOPPED"
    );
    let answer = capsd.validate(task.process.id(), &token);
    assert_eq!(verdict(&answer), "CAP_TOKEN_REVOKED");
}

#[test]
fn only_root_makes_and_revokes_tokens() {
    let capsd = Capsd::new();
    let task = capsd.task();
    let token = capsd.token(&task);
    let answer = capsd.register(DAEMON, &task.id, "");
    assert_eq!(verdict(&answer), "CAP_PERMISSION_DENIED");
    let answer = capsd.revoke(DAEMON, &task.id);
    assert_eq!(verdict(&answer), "CAP_PERMISSION_DENIED");
    assert_eq!(verdict(&capsd.validate(task.process.id(), &token)), "ok");
}

#[test]
fn a_token_needs_a_task_that_is_there_and_fits_the_manifest() {
    let capsd = Capsd::new();
    let answer = capsd.register(ROOT, &TaskId::generate(), "");
    assert_eq!(verdict(&answer), "CAP_TASK_NOT_FOUND");
    let task = capsd.task();
    let named = |id: &TaskId| format!(r#", "task_id": "{id}""#);
    let answer = capsd.register(ROOT, &task.id, &named(&TaskId::generate()));
    assert_eq!(verdict(&answer), "CAP_MANIFEST_INVALID");
    let answer = capsd.register(ROOT, &task.id, &named(&task.id));
    assert_eq!(verdict(&answer), "ok");
    for params in [Json::Null, json_object([("task_id", "../x".into())])] {
        for method in ["task.register", "task.revoke", "task.validate_peer"] {
            let answer = capsd.call(ROOT, method, params.clone());
            assert_eq!(verdict(&answer), "CAP_USAGE", "{method}");
        }
    }
}

/// `max_taint_read` in what `capsd` says about a task.
fn read_so_far(answer: &Json) -> &str {
    let level = answer.get("max_taint_read").and_then(Json::as_str);
    level.unwrap_or_else(|| panic!("{answer:?}"))
}

fn observe(capsd: &Capsd, task: &TaskId, level: &str) -> Json {
    let params = [("task_id", task.as_str().into()), ("level", level.into())];
    capsd.call(DAEMON, "taint.observe", json_object(params))
}

#[test]
fn what_a_task_has_read_sticks_to_it() {
    let capsd = Capsd::new();
    let (one, two) = (capsd.task(), capsd.task());
    let tokens = [capsd.token(&one), capsd.token(&two)];
    let seen = |task: &Task, token| {
        let answer = capsd.validate(task.process.id(), token);
        read_so_far(&answer).to_string()
    };
    // Nobody sees what a task reads from its own files or its input.
    assert_eq!(seen(&one, &tokens[0]), "external");
    for (level, then) in [
        ("trusted_system", "external"),
        ("restricted_secret", "restricted_secret"),
        ("external", "restricted_secret"),
        ("trusted_system", "restricted_secret"),
    ] {
        assert_eq!(verdict(&observe(&capsd, &one.id, level)), "ok");
        assert_eq!(seen(&one, &tokens[0]), then, "after {level}");
    }
    assert_eq!(seen(&two, &tokens[1]), "external", "only for that task");
    // A new token does not make it forget.
    let again = capsd.token(&one);
    assert_eq!(seen(&one, &again), "restricted_secret");
    assert_eq!(verdict(&observe(&capsd, &one.id, "none")), "CAP_USAGE");
    let nobody = TaskId::generate();
    let answer = observe(&capsd, &nobody, "external");
    assert_eq!(verdict(&answer), "CAP_TASK_NOT_FOUND");
}

#[test]
fn a_capsd_that_was_restarted_expects_the_worst() {
    let capsd = Capsd::new();
    let task = capsd.task();
    let key = capsd.dir.0.join("token.key");
    let make = || {
        Broker::new(Key::open(&key).unwrap(), &capsd.dir.0)
            .with_daemons([0, DAEMON].into())
            .with_cgroup_reader(Box::new(capsd.cgroups.clone()))
            .with_clock(|| NOW)
            .router()
    };
    let mut old = Capsd {
        dir: Dir::new(),
        cgroups: capsd.cgroups.clone(),
        log: Arc::clone(&capsd.log),
        clock: Arc::clone(&capsd.clock),
        router: make(),
    };
    let token = old.token(&task);
    old.router = make();
    let answer = old.validate(task.process.id(), &token);
    assert_eq!(read_so_far(&answer), "restricted_secret");
}

#[test]
fn the_projection_of_a_manifest_can_be_read_as_a_manifest_again() {
    let text = r#"{"schema": "caps.manifest.v1", "expires_at": "2026-12-24T04:00:00Z",
        "capabilities": {"net": {"egress_allow": ["[2001:db8::1]:443", "a.b:1"]}}}"#;
    let manifest = Manifest::parse(text, NOW).unwrap();
    let again = to_json_string(&json_object([
        ("schema", "caps.manifest.v1".into()),
        ("expires_at", "2026-12-24T04:00:00Z".into()),
        ("capabilities", manifest.capabilities()),
    ]));
    let again = Manifest::parse(&again, NOW).unwrap();
    assert_eq!(again.capabilities(), manifest.capabilities());
    assert_eq!(again.egress, manifest.egress);
}

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn capsd_answers_at_its_socket() {
    let dir = Dir::new();
    let (socket, key) = (dir.0.join("caps.sock"), dir.0.join("token.key"));
    let mut capsd = Command::new(env!("CARGO_BIN_EXE_capsd"));
    capsd
        .arg(format!("--socket={}", socket.display()))
        .arg(format!("--key={}", key.display()))
        .arg(format!("--audit-log={}", dir.0.join("audit").display()));
    let _capsd = Program(capsd.spawn().unwrap());
    let start = Instant::now();
    let mut client = loop {
        match IpcClient::connect(&socket) {
            Ok(client) => break client,
            Err(error) => assert!(start.elapsed() < Duration::from_secs(10), "{error}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let health = client.call("health", None).unwrap();
    assert_eq!(health.get("daemon"), Some(&"capsd".into()));
    let params = [
        ("pid", std::process::id().into()),
        ("cap_token", "x".into()),
    ];
    let answer = client.call("task.validate_peer", Some(json_object(params)));
    assert_eq!(verdict(&answer.unwrap()), "CAP_PEER_NOT_IN_TASK");
    assert!(key.exists());
    let log = std::fs::read_to_string(dir.0.join("audit")).unwrap();
    assert!(log.contains("token.refused"), "{log}");
}

#[test]
fn capsd_does_not_start_with_a_wrong_setting() {
    let dir = Dir::new();
    for wrong in ["--allow-user=nobody-of-this-name", "--sockets=x", "x"] {
        let mut capsd = Command::new(env!("CARGO_BIN_EXE_capsd"));
        let socket = format!("--socket={}", dir.0.join("caps.sock").display());
        let key = format!("--key={}", dir.0.join("token.key").display());
        let output = capsd.args([&socket, &key, wrong]).output().unwrap();
        assert!(!output.status.success(), "{wrong}");
        assert!(!output.stderr.is_empty(), "{wrong}");
    }
}
