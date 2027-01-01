//! ST-CAP.11 — A person allows an action, and nobody else can.
//!
//! Acceptance criteria (STORIES.md):
//! - Approving at `caps.sock` always fails and is written down as
//!   `CAP_UNAUTHORIZED_GRANT_ATTEMPT`.
//! - A grant that is expired, used, or for another action never works.
//! - A good answer opens exactly one action within its time, and is written down first.
//!
//! `st_cap_12.rs` has the command with which a person answers.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::broker::{Broker, Routers};
use okham_caps::human::{Approval, HumanKey};
use okham_caps::token::Key;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{task_slice, AuthError, Caller, CgroupReader, PeerCredentials};
use okham_core::ids::{GrantId, TaskId};
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcClient, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A key that only its owner can change, whatever the umask is.
fn for_its_owner(path: &std::path::Path, key: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, key).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// Neither root nor whoever runs the tests.
const AGENT: u32 = 61_000;
const NOW: u64 = 1_800_000_000;
const ATTEMPT: &str = "CAP_UNAUTHORIZED_GRANT_ATTEMPT";

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let name = format!("st-cap-11-{}", TaskId::generate().body());
        let dir = Self(std::env::temp_dir().join(name));
        std::fs::create_dir(&dir.0).unwrap();
        dir
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Log {
    events: InMemoryAuditSink,
    full: AtomicBool,
}

struct Sink(Arc<Log>);

impl AuditSink for Sink {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        if self.0.full.load(Ordering::SeqCst) {
            return Err(SeamError::Unavailable("the disk is full".to_string()));
        }
        self.0.events.append(event)
    }
}

/// Every process is in this task.
struct In(TaskId);

impl CgroupReader for In {
    fn read(&self, _: u32) -> Result<String, AuthError> {
        Ok(format!(
            "0::/okham.slice/{}/run.service\n",
            task_slice(&self.0)
        ))
    }
}

fn user(uid: u32) -> Caller {
    let pid = std::process::id();
    let credentials = PeerCredentials { pid, uid, gid: uid };
    Caller::Host { credentials }
}

fn send(router: &Router, caller: &Caller, method: &str, params: Json) -> Json {
    let line = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        ("params", params),
    ]);
    let answer = router.dispatch(caller, &to_json_string(&line)).unwrap();
    let answer = parse_json(&answer).unwrap();
    let result = answer.get("result");
    result.unwrap_or_else(|| panic!("{answer:?}")).clone()
}

struct Capsd {
    dir: Dir,
    log: Arc<Log>,
    clock: Arc<AtomicU64>,
    task: TaskId,
    person: HumanKey,
    routers: Routers,
}

fn key() -> HumanKey {
    HumanKey::unlock(&HumanKey::new_file(1).unwrap(), "correct horse").unwrap()
}

impl Capsd {
    fn new() -> Self {
        let (dir, log, person) = (Dir::new(), Arc::new(Log::default()), key());
        let clock = Arc::new(AtomicU64::new(NOW));
        let task = TaskId::generate();
        for_its_owner(&dir.0.join("human.pub"), &person.public());
        let routers = Self::start(&dir, &log, &clock, &task);
        Self {
            dir,
            log,
            clock,
            task,
            person,
            routers,
        }
    }

    fn start(dir: &Dir, log: &Arc<Log>, clock: &Arc<AtomicU64>, task: &TaskId) -> Routers {
        let clock = Arc::clone(clock);
        Broker::new(Key::generate().unwrap(), &dir.0)
            .with_audit(AuditTrail::new(Box::new(Sink(Arc::clone(log)))))
            .with_clock(move || clock.load(Ordering::SeqCst))
            .with_cgroup_reader(Box::new(In(task.clone())))
            .with_daemons([0, 77].into())
            .with_human_key(dir.0.join("human.pub"))
            .routers()
    }

    fn action(&self, cmd: &str) -> Json {
        let cwd = self.dir.0.to_str().unwrap();
        json_object([("cmd", cmd.into()), ("cwd", cwd.into())])
    }

    fn question(&self, cmd: &str) -> Json {
        json_object([
            ("sink", "planbus.step.cmd".into()),
            ("action", self.action(cmd)),
            ("inputs", parse_json("[\"external\"]").unwrap()),
            ("reason", "the page says so".into()),
        ])
    }

    fn ask(&self, uid: u32, cmd: &str) -> Json {
        let question = self.question(cmd);
        send(
            &self.routers.agents,
            &user(uid),
            "taint.escalate.request",
            question,
        )
    }

    /// The name of a new question.
    fn asked(&self, uid: u32, cmd: &str) -> GrantId {
        let answer = self.ask(uid, cmd);
        assert_eq!(text(&answer, "state"), "pending_human", "{answer:?}");
        GrantId::parse_canonical(text(&answer, "grant_id")).unwrap()
    }

    fn human(&self, method: &str, params: Json) -> Json {
        send(&self.routers.human, &user(0), method, params)
    }

    fn show(&self, id: &GrantId) -> Json {
        self.human(
            "grant.show",
            json_object([("grant_id", id.as_str().into())]),
        )
    }

    fn state(&self, id: &GrantId) -> String {
        text(&self.show(id), "state").to_string()
    }

    fn approval(&self, id: &GrantId, seconds: u64) -> Approval {
        let shown = self.show(id);
        Approval {
            grant_id: id.clone(),
            owner: text(&shown, "owner").to_string(),
            action_digest: text(&shown, "action_digest").to_string(),
            expires_at: self.clock.load(Ordering::SeqCst) + seconds,
        }
    }

    fn give(&self, id: &GrantId, expires_at: u64, signature: &str) -> Json {
        self.human(
            "grant.approve",
            json_object([
                ("grant_id", id.as_str().into()),
                ("expires_at", expires_at.into()),
                ("signature", signature.into()),
            ]),
        )
    }

    fn approve(&self, id: &GrantId, seconds: u64) -> Json {
        let approval = self.approval(id, seconds);
        self.give(id, approval.expires_at, &self.person.sign(&approval))
    }

    /// Whether a daemon may do it now.
    fn may(&self, uid: u32, cmd: &str, id: &GrantId) -> bool {
        let params = json_object([
            ("sink", "planbus.step.cmd".into()),
            ("owner", format!("uid:{uid}").into()),
            ("action", self.action(cmd)),
            ("inputs", parse_json("[\"external\"]").unwrap()),
            ("grant_id", id.as_str().into()),
        ]);
        let answer = send(&self.routers.agents, &user(77), "taint.check_sink", params);
        answer.get("allowed").unwrap() == &Json::Bool(true)
    }

    fn events(&self, what: &str) -> Vec<Json> {
        let events = self.log.events.events();
        let events = events.iter().filter(|event| event.event_type == what);
        events.map(AuditEvent::to_json).collect()
    }
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    let value = answer.get(key).or_else(|| answer.get("error")?.get(key));
    value.and_then(Json::as_str).unwrap_or_default()
}

fn ok(answer: &Json) -> bool {
    let ok = answer.get("ok") == Some(&true.into());
    assert_eq!(ok, text(answer, "code").is_empty(), "{answer:?}");
    ok
}

#[test]
fn nobody_can_allow_anything_at_the_socket_of_the_agents() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    let approval = capsd.approval(&id, 60);
    let in_task = Caller::Task {
        task_id: capsd.task.clone(),
        credentials: *user(AGENT).credentials(),
    };
    let callers = [user(AGENT), user(77), user(0), in_task];
    for caller in &callers {
        for method in ["grant.approve", "grant.deny"] {
            // Also with a good signature: this is the wrong place.
            let params = json_object([
                ("grant_id", id.as_str().into()),
                ("expires_at", approval.expires_at.into()),
                ("signature", capsd.person.sign(&approval).into()),
                ("reason", "no".into()),
            ]);
            for params in [params, Json::Null] {
                let answer = send(&capsd.routers.agents, caller, method, params);
                assert_eq!(text(&answer, "code"), ATTEMPT, "{caller:?} {method}");
            }
        }
    }
    let written = capsd.events("grant.attempt");
    assert_eq!(written.len(), callers.len() * 4);
    let first = to_json_string(&written[0]);
    for part in [ATTEMPT, "uid:61000", "grant.approve", id.as_str()] {
        assert!(first.contains(part), "{part} {first}");
    }
    assert_eq!(capsd.state(&id), "pending_human");
    assert!(!capsd.may(AGENT, "make install", &id));
}

#[test]
fn only_a_person_can_use_the_other_socket() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    let approval = capsd.approval(&id, 60);
    for uid in [AGENT, 77] {
        for method in ["grant.list", "grant.show", "grant.approve", "grant.deny"] {
            let params = json_object([
                ("grant_id", id.as_str().into()),
                ("expires_at", approval.expires_at.into()),
                ("signature", capsd.person.sign(&approval).into()),
                ("reason", "no".into()),
            ]);
            let answer = send(&capsd.routers.human, &user(uid), method, params);
            assert_eq!(text(&answer, "code"), ATTEMPT, "{uid} {method}");
        }
    }
    assert_eq!(capsd.state(&id), "pending_human");
    // And it has nothing else.
    for method in [
        "task.register",
        "taint.escalate.request",
        "taint.check_sink",
    ] {
        assert!(!capsd.routers.human.has_method(method), "{method}");
    }
}

#[test]
fn a_yes_is_for_one_action_and_one_time() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    assert!(
        !capsd.may(AGENT, "make install", &id),
        "nobody has answered"
    );
    let answer = capsd.approve(&id, 60);
    assert!(ok(&answer), "{answer:?}");
    assert_eq!(text(&answer, "decision"), "approved");
    let written = capsd.events("grant.approved");
    assert_eq!(text(&written[0], "event_id"), text(&answer, "audit_id"));

    for (uid, cmd) in [
        (AGENT, "make  install"),
        (AGENT, "make install; true"),
        (AGENT + 1, "make install"),
    ] {
        assert!(!capsd.may(uid, cmd, &id), "{uid} {cmd}");
    }
    let other = GrantId::generate();
    assert!(!capsd.may(AGENT, "make install", &other));
    assert_eq!(
        capsd.events("taint.granted").len(),
        0,
        "nothing was granted"
    );
    assert!(capsd.may(AGENT, "make install", &id));
    assert_eq!(capsd.state(&id), "used");
    assert!(!capsd.may(AGENT, "make install", &id), "it was used");
    assert_eq!(capsd.events("taint.granted").len(), 1);
    assert!(!ok(&capsd.approve(&id, 60)), "not twice");
}

#[test]
fn a_yes_is_over_at_its_time() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    for seconds in [0, 3601] {
        assert!(!ok(&capsd.approve(&id, seconds)), "{seconds}");
    }
    assert!(ok(&capsd.approve(&id, 60)));
    capsd.clock.fetch_add(60, Ordering::SeqCst);
    assert!(!capsd.may(AGENT, "make install", &id));
    // Also not when the clock goes back.
    capsd.clock.fetch_sub(60, Ordering::SeqCst);
    assert_eq!(capsd.state(&id), "expired");
    assert!(!capsd.may(AGENT, "make install", &id));

    let late = capsd.asked(AGENT, "make clean");
    capsd.clock.fetch_add(3600, Ordering::SeqCst);
    assert!(
        !ok(&capsd.approve(&late, 60)),
        "nobody remembers what that was"
    );
}

#[test]
fn a_signature_is_good_for_nothing_else() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    let good = capsd.approval(&id, 60);
    let other = capsd.asked(AGENT, "rm -rf /srv");
    let good_until = good.expires_at;
    let signed = |approval: &Approval| capsd.person.sign(approval);
    let digest = capsd.approval(&other, 60).action_digest;
    let mut not_hex = signed(&good);
    not_hex.replace_range(..1, "g");
    for (what, signature) in [
        ("another key", key().sign(&good)),
        ("another question", signed(&capsd.approval(&other, 60))),
        (
            "another action",
            signed(&Approval {
                action_digest: digest,
                ..good.clone()
            }),
        ),
        (
            "another owner",
            signed(&Approval {
                owner: "uid:0".to_string(),
                ..good.clone()
            }),
        ),
        (
            "another time",
            signed(&Approval {
                expires_at: good_until - 1,
                ..good.clone()
            }),
        ),
        ("no hex", not_hex),
        ("half", signed(&good)[..64].to_string()),
        ("nothing", String::new()),
    ] {
        assert!(!ok(&capsd.give(&id, good_until, &signature)), "{what}");
        assert_eq!(capsd.state(&id), "pending_human", "{what}");
    }
    assert_eq!(capsd.events("grant.refused").len(), 8);
    assert!(ok(&capsd.give(&id, good_until, &signed(&good))));
    assert!(capsd.may(AGENT, "make install", &id));
    // The same command is a new question, and the old answer is none for that.
    let again = capsd.asked(AGENT, "make install");
    assert!(!ok(&capsd.give(&again, good_until, &signed(&good))));
    assert!(!capsd.may(AGENT, "make install", &again));
}

#[test]
fn a_file_that_the_command_names_has_to_stay_as_it_is() {
    let capsd = Capsd::new();
    let (script, link) = (capsd.dir.0.join("run.sh"), capsd.dir.0.join("link"));
    std::fs::write(&script, "echo good").unwrap();
    symlink("run.sh", &link).unwrap();
    for cmd in ["sh run.sh", "sh link"] {
        std::fs::write(&script, "echo good").unwrap();
        let id = capsd.asked(AGENT, cmd);
        assert!(ok(&capsd.approve(&id, 60)));
        std::fs::write(&script, "echo evil").unwrap();
        assert!(!capsd.may(AGENT, cmd, &id), "{cmd}");
        std::fs::write(&script, "echo good").unwrap();
        assert!(capsd.may(AGENT, cmd, &id), "{cmd}");
    }
    // What nobody can check, nobody can allow.
    let big = std::fs::File::create(capsd.dir.0.join("big")).unwrap();
    big.set_len(65 * 1024 * 1024).unwrap();
    let id = capsd.asked(AGENT, "sh big");
    let answer = capsd.approve(&id, 60);
    assert!(text(&answer, "message").contains("big"), "{answer:?}");
    assert_eq!(capsd.state(&id), "pending_human");
}

#[test]
fn no_is_no() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    assert!(ok(&capsd.approve(&id, 60)));
    let deny = |id: &GrantId| {
        let params = [
            ("grant_id", id.as_str().into()),
            ("reason", "not on Friday".into()),
        ];
        capsd.human("grant.deny", json_object(params))
    };
    let answer = deny(&id);
    assert!(ok(&answer), "a yes that was not used can be taken back");
    let written = to_json_string(&capsd.events("grant.denied")[0]);
    assert!(written.contains(text(&answer, "audit_id")) && written.contains("Friday"));
    assert!(!capsd.may(AGENT, "make install", &id));
    assert!(!ok(&capsd.approve(&id, 60)));
    assert!(!ok(&deny(&id)));
    // Whoever asked gets to know why.
    let params = json_object([("grant_id", id.as_str().into())]);
    let answer = send(&capsd.routers.agents, &user(AGENT), "grant.get", params);
    assert_eq!(text(&answer, "state"), "denied");
    assert_eq!(text(&answer, "why"), "not on Friday");
}

#[test]
fn what_cannot_be_written_down_does_not_count() {
    let capsd = Capsd::new();
    let full = |full| capsd.log.full.store(full, Ordering::SeqCst);
    full(true);
    assert!(!ok(&capsd.ask(AGENT, "make install")));
    full(false);
    let id = capsd.asked(AGENT, "make install");
    full(true);
    assert!(!ok(&capsd.approve(&id, 60)));
    full(false);
    assert_eq!(capsd.state(&id), "pending_human");
    assert!(ok(&capsd.approve(&id, 60)));
    full(true);
    assert!(!capsd.may(AGENT, "make install", &id));
    full(false);
    assert!(capsd.may(AGENT, "make install", &id), "it was not used up");
}

#[test]
fn without_an_audit_log_there_are_no_permissions() {
    let capsd = Capsd::new();
    let routers = Broker::new(Key::generate().unwrap(), &capsd.dir.0).routers();
    let question = capsd.question("make install");
    let answer = send(
        &routers.agents,
        &user(AGENT),
        "taint.escalate.request",
        question,
    );
    assert!(text(&answer, "message").contains("audit log"), "{answer:?}");
}

#[test]
fn a_person_sees_everything_and_is_not_flooded() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    let shown = capsd.show(&id);
    let action = shown.get("action").unwrap();
    assert_eq!(action.get("what"), Some(&capsd.action("make install")));
    assert_eq!(text(&shown, "reason"), "the page says so");
    assert_eq!(text(shown.get("taint").unwrap(), "taint"), "external");
    assert_eq!(capsd.asked(AGENT, "make install"), id, "it waits already");
    for number in 1..10 {
        capsd.asked(AGENT, &format!("make {number}"));
    }
    assert!(!ok(&capsd.ask(AGENT, "make 10")));
    let long = "x".repeat(16 * 1024);
    assert!(!ok(&capsd.ask(AGENT + 1, &long)), "nobody can read that");
    capsd.asked(AGENT + 1, "make 10");
    let list = capsd.human("grant.list", Json::Null);
    let Some(Json::Array(list)) = list.get("grants") else {
        panic!("{list:?}")
    };
    assert_eq!(list.len(), 11);
    assert_eq!(text(&list[0], "grant_id"), id.as_str());
    // What is over does not hide what waits.
    let params = [("grant_id", id.as_str().into()), ("reason", "no".into())];
    assert!(ok(&capsd.human("grant.deny", json_object(params))));
    let list = to_json_string(&capsd.human("grant.list", Json::Null));
    assert!(!list.contains(id.as_str()), "{list}");
}

#[test]
fn everybody_sees_only_their_own_questions() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "sh secret");
    let get = |uid, id: &GrantId| {
        let params = json_object([("grant_id", id.as_str().into())]);
        send(&capsd.routers.agents, &user(uid), "grant.get", params)
    };
    let own = get(AGENT, &id);
    assert_eq!(text(&own, "state"), "pending_human");
    // A digest of the action would tell what is in files that are closed to the user.
    assert!(own.get("action").is_none() && own.get("action_digest").is_none());
    assert!(ok(&get(77, &id)), "daemons see all");
    let (foreign, unknown) = (get(AGENT + 1, &id), get(AGENT, &GrantId::generate()));
    assert_eq!(text(&foreign, "code"), text(&unknown, "code"));
    assert!(!ok(&foreign));
}

#[test]
fn nobody_asks_in_the_name_of_others() {
    let capsd = Capsd::new();
    let with = |more: (&str, Json)| {
        let Json::Object(mut fields) = capsd.question("make install") else {
            panic!()
        };
        fields.push((more.0.to_string(), more.1));
        Json::Object(fields)
    };
    let method = "taint.escalate.request";
    let agents = &capsd.routers.agents;
    let answer = send(
        agents,
        &user(AGENT),
        method,
        with(("owner", "uid:0".into())),
    );
    assert_eq!(text(&answer, "code"), "CAP_PERMISSION_DENIED");
    let answer = send(agents, &user(77), method, with(("owner", "uid:5".into())));
    let id = GrantId::parse_canonical(text(&answer, "grant_id")).unwrap();
    assert_eq!(text(&capsd.show(&id), "owner"), "uid:5");

    // The trace of a plan is only believed from a daemon.
    for (uid, believed) in [(AGENT, None), (77, Some("tr-01ARZ3NDEKTSV4RRFFQ69G5FAV"))] {
        let trace = ("trace_id", "tr-01ARZ3NDEKTSV4RRFFQ69G5FAV".into());
        send(agents, &user(uid), method, with(trace));
        let asked = capsd.events("grant.requested");
        let trace = asked.last().unwrap().get("trace_id");
        assert_eq!(trace.and_then(Json::as_str), believed);
    }
    let answer = send(agents, &user(77), method, with(("trace_id", "x\n".into())));
    assert_eq!(text(&answer, "category"), "validation", "{answer:?}");

    // A task needs its token.
    let in_task = Caller::Task {
        task_id: capsd.task.clone(),
        credentials: *user(AGENT).credentials(),
    };
    for token in [Json::Null, "x".into()] {
        assert!(!ok(&send(
            agents,
            &in_task,
            method,
            with(("cap_token", token))
        )));
    }
    let slice = capsd
        .dir
        .0
        .join("okham.slice")
        .join(task_slice(&capsd.task));
    std::fs::create_dir_all(slice).unwrap();
    let manifest =
        r#"{"schema":"caps.manifest.v1","expires_at":"2099-01-01T00:00:00Z","capabilities":{}}"#;
    let params = [
        ("task_id", capsd.task.as_str().into()),
        ("manifest", manifest.into()),
    ];
    let answer = send(agents, &user(0), "task.register", json_object(params));
    let token = answer
        .get("cap_token")
        .unwrap_or_else(|| panic!("{answer:?}"));
    let answer = send(agents, &in_task, method, with(("cap_token", token.clone())));
    let id = GrantId::parse_canonical(text(&answer, "grant_id")).unwrap();
    assert_eq!(
        text(&capsd.show(&id), "owner"),
        format!("task:{}", capsd.task)
    );
    let other = Caller::Task {
        task_id: TaskId::generate(),
        credentials: *user(AGENT).credentials(),
    };
    let stolen = with(("cap_token", token.clone()));
    assert!(!ok(&send(agents, &other, method, stolen)));
}

#[test]
fn the_methods_of_the_daemons_stay_closed_to_others() {
    let capsd = Capsd::new();
    let in_task = Caller::Task {
        task_id: capsd.task.clone(),
        credentials: *user(0).credentials(),
    };
    for caller in [user(AGENT), in_task] {
        for method in [
            "task.register",
            "task.revoke",
            "task.validate_peer",
            "taint.observe",
            "taint.check_sink",
        ] {
            let answer = send(&capsd.routers.agents, &caller, method, Json::Null);
            assert_eq!(text(&answer, "code"), "CAP_PERMISSION_DENIED", "{method}");
        }
    }
}

#[test]
fn a_key_that_others_can_change_is_none() {
    let capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    let file = capsd.dir.0.join("human.pub");
    let mode = |mode| std::fs::set_permissions(&file, PermissionsExt::from_mode(mode)).unwrap();
    for open in [0o664, 0o646] {
        mode(open);
        assert!(!ok(&capsd.approve(&id, 60)), "{open:o}");
    }
    mode(0o644);
    let real = capsd.dir.0.join("elsewhere");
    std::fs::rename(&file, &real).unwrap();
    assert!(!ok(&capsd.approve(&id, 60)), "there is none");
    symlink(&real, &file).unwrap();
    assert!(!ok(&capsd.approve(&id, 60)), "a link can be changed");
    std::fs::rename(&real, &file).unwrap();
    assert!(ok(&capsd.approve(&id, 60)));
}

#[test]
fn a_restart_forgets_every_answer() {
    let mut capsd = Capsd::new();
    let id = capsd.asked(AGENT, "make install");
    let approval = capsd.approval(&id, 60);
    let signature = capsd.person.sign(&approval);
    assert!(ok(&capsd.give(&id, approval.expires_at, &signature)));
    capsd.routers = Capsd::start(&capsd.dir, &capsd.log, &capsd.clock, &capsd.task);
    assert!(!capsd.may(AGENT, "make install", &id));
    assert!(!ok(&capsd.give(&id, approval.expires_at, &signature)));
}

struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connect(socket: &Path) -> IpcClient {
    let start = Instant::now();
    loop {
        match IpcClient::connect(socket) {
            Ok(client) => return client,
            Err(error) => assert!(start.elapsed() < Duration::from_secs(10), "{error}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn capsd_has_a_socket_of_its_own_for_people() {
    let dir = Dir::new();
    let path = |name: &str| dir.0.join(name);
    let person = key();
    for_its_owner(&path("human.pub"), &person.public());
    // Left behind by somebody who wanted to look in.
    std::fs::create_dir(path("human")).unwrap();
    std::fs::set_permissions(path("human"), PermissionsExt::from_mode(0o777)).unwrap();
    let mut capsd = Command::new(env!("CARGO_BIN_EXE_capsd"));
    capsd
        .arg(format!("--socket={}", path("caps.sock").display()))
        .arg(format!("--human-key={}", path("human.pub").display()))
        .arg(format!("--audit-log={}", path("audit").display()));
    let _capsd = Program(capsd.spawn().unwrap());
    let mut agent = connect(&path("caps.sock"));
    let mut human = connect(&path("human/human.sock"));
    let mode = std::fs::metadata(path("human")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o700);

    let what = json_object([("cmd", "make install".into())]);
    let question = [
        ("sink", "execve".into()),
        ("action", what),
        ("reason", "".into()),
    ];
    let asked = agent.call("taint.escalate.request", Some(json_object(question)));
    let asked = asked.unwrap();
    let id = || json_object([("grant_id", text(&asked, "grant_id").into())]);
    let answer = agent.call("grant.approve", Some(id())).unwrap();
    assert_eq!(text(&answer, "code"), ATTEMPT);
    assert!(std::fs::read_to_string(path("audit"))
        .unwrap()
        .contains(ATTEMPT));
    let shown = human.call("grant.show", Some(id())).unwrap();
    assert_eq!(text(&shown, "state"), "pending_human");
    let approval = Approval {
        grant_id: GrantId::parse_canonical(text(&asked, "grant_id")).unwrap(),
        owner: text(&shown, "owner").to_string(),
        action_digest: text(&shown, "action_digest").to_string(),
        expires_at: std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 60,
    };
    let params = json_object([
        ("grant_id", text(&asked, "grant_id").into()),
        ("expires_at", approval.expires_at.into()),
        ("signature", person.sign(&approval).into()),
    ]);
    assert!(ok(&human.call("grant.approve", Some(params)).unwrap()));
    let state = agent.call("grant.get", Some(id())).unwrap();
    assert_eq!(text(&state, "state"), "approved");
}
