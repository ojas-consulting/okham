//! ST-CAP.10 — `taint.check_sink`: data from outside does not become a command.
//!
//! Acceptance criteria (STORIES.md):
//! - `external` or `restricted_secret` input to `planbus.step.cmd` gives `allowed: false` with
//!   `CAP_TAINT_EXEC_DENIED`.
//! - An error while looking it up is a no.
//! - A `grant_id` that fits permits exactly this action, and the taint stays.
//!
//! `st_cap_11.rs` has how a person gives a grant, `st_cap_14.rs` the daemons that ask.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::broker::Broker;
use okham_caps::human::{Approval, HumanKey};
use okham_caps::taint::ATTRIBUTE;
use okham_caps::token::Key;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{task_slice, Caller, PeerCredentials};
use okham_core::ids::{GrantId, TaskId};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use rustix::io::Errno;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A key that only its owner can change, whatever the umask is.
fn for_its_owner(path: &std::path::Path, key: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, key).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

const WEB: &str = r#"{"schema":"caps.taint.v1","source":"web","url":"https://example.invalid/","taint":"external","level":3,"levels":["external"],"labels":["untrusted_text"]}"#;

struct Dir(PathBuf);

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

fn send(router: &Router, method: &str, params: Json) -> Json {
    let line = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        ("params", params),
    ]);
    let credentials = PeerCredentials {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    let answer = router.dispatch(&Caller::Host { credentials }, &to_json_string(&line));
    let answer = parse_json(&answer.unwrap()).unwrap();
    answer.get("result").unwrap().clone()
}

struct Capsd {
    dir: Dir,
    log: Arc<Log>,
    person: HumanKey,
    router: Router,
    human: Router,
}

impl Capsd {
    /// Files named `web*` have a tag, and `broken*` cannot be looked at.
    fn new() -> Self {
        let name = format!("st-cap-10-{}", TaskId::generate().body());
        let dir = Dir(std::env::temp_dir().join(name));
        std::fs::create_dir(&dir.0).unwrap();
        let log = Arc::new(Log::default());
        let person = HumanKey::unlock(&HumanKey::new_file(1).unwrap(), "x").unwrap();
        for_its_owner(&dir.0.join("human.pub"), &person.public());
        let routers = Broker::new(Key::generate().unwrap(), &dir.0)
            .with_audit(AuditTrail::new(Box::new(Sink(Arc::clone(&log)))))
            .with_human_key(dir.0.join("human.pub"))
            .with_lookup(Box::new(|path, name, buffer| {
                let file = path.file_name().and_then(|name| name.to_str());
                match file.unwrap_or_default() {
                    file if file.starts_with("web") && name == ATTRIBUTE && path.exists() => {
                        buffer[..WEB.len()].copy_from_slice(WEB.as_bytes());
                        Ok(WEB.len())
                    }
                    file if file.starts_with("huge") => Err(Errno::RANGE),
                    file if file.starts_with("broken") => Err(Errno::IO),
                    _ if path.exists() => Err(Errno::NODATA),
                    _ => Err(Errno::NOENT),
                }
            }))
            .routers();
        Self {
            dir,
            log,
            person,
            router: routers.agents,
            human: routers.human,
        }
    }

    fn file(&self, name: &str) -> String {
        let path = self.dir.0.join(name);
        std::fs::write(&path, "x").unwrap();
        path.to_str().unwrap().to_string()
    }

    fn ask(&self, params: Json) -> Json {
        send(&self.router, "taint.check_sink", params)
    }

    /// A person allows it for a minute.
    fn give(&self, owner: &str, cmd: &str) -> GrantId {
        let cwd = self.dir.0.to_str().unwrap();
        let question = json_object([
            ("sink", "planbus.step.cmd".into()),
            ("owner", owner.into()),
            (
                "action",
                json_object([("cmd", cmd.into()), ("cwd", cwd.into())]),
            ),
        ]);
        let asked = send(&self.router, "taint.escalate.request", question);
        let id = || ("grant_id", text(&asked, "grant_id").into());
        let shown = send(&self.human, "grant.show", json_object([id()]));
        let expires_at = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 60;
        let approval = Approval {
            grant_id: GrantId::parse_canonical(text(&asked, "grant_id")).unwrap(),
            owner: owner.to_string(),
            action_digest: text(&shown, "action_digest").to_string(),
            expires_at,
        };
        let answer = json_object([
            id(),
            ("expires_at", i64::try_from(expires_at).unwrap().into()),
            ("signature", self.person.sign(&approval).into()),
        ]);
        let answer = send(&self.human, "grant.approve", answer);
        assert_eq!(answer.get("ok"), Some(&true.into()), "{answer:?}");
        approval.grant_id
    }

    fn check(&self, owner: &str, cmd: &str, inputs: &str, grant: Option<&GrantId>) -> Json {
        self.ask(json_object([
            ("sink", "planbus.step.cmd".into()),
            ("owner", owner.into()),
            (
                "action",
                json_object([
                    ("cmd", cmd.into()),
                    ("cwd", self.dir.0.to_str().unwrap().into()),
                ]),
            ),
            ("inputs", parse_json(inputs).unwrap()),
            ("grant_id", grant.map(|id| id.as_str().to_string()).into()),
        ]))
    }

    fn events(&self, what: &str) -> usize {
        let events = self.log.events.events();
        events
            .iter()
            .filter(|event| event.event_type == what)
            .count()
    }
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    answer.get(key).and_then(Json::as_str).unwrap_or_default()
}

fn allowed(answer: &Json) -> bool {
    let allowed = answer.get("allowed") == Some(&true.into());
    let code = if allowed { "" } else { "CAP_TAINT_EXEC_DENIED" };
    assert_eq!(text(answer, "code"), code, "{answer:?}");
    allowed
}

#[test]
fn what_came_from_outside_does_not_become_a_command() {
    let capsd = Capsd::new();
    for inputs in [
        "[\"external\"]",
        "[\"restricted_secret\"]",
        "[\"user_human\", \"external\"]",
        &format!("[{WEB}]"),
        // Nobody knows what these are.
        "[\"tg-01\"]",
        "[\"objstore://q/9f3a\"]",
        "[\"note:7\"]",
        "[\"\"]",
        "[7]",
        "[null]",
        "[{}]",
        "[{\"taint\": \"trusted_system\"}]",
        // Says two things.
        r#"[{"schema":"caps.taint.v1","taint":"trusted_system","levels":["external"],"labels":[]}]"#,
        // Not of the system, without a tag.
        &format!("[\"{}\"]", capsd.file("plain")),
        "[\"file:/no/such/file\"]",
    ] {
        let answer = capsd.check("uid:1000", "true", inputs, None);
        assert!(!allowed(&answer), "{inputs}");
        assert_eq!(answer.get("grant_required"), Some(&true.into()), "{inputs}");
        assert!(!text(&answer, "why").is_empty());
    }
    assert_eq!(capsd.events("taint.blocked"), 15);
}

#[test]
fn ordinary_commands_need_nobody() {
    let capsd = Capsd::new();
    let plain = capsd.file("plain");
    for (cmd, inputs) in [
        ("apt-get install -y nginx", "[]"),
        ("apt-get install -y nginx", "null"),
        (
            "systemctl restart nginx",
            "[\"trusted_system\", \"user_human\", \"agent_internal\"]",
        ),
        (
            &format!("cp {plain} /etc/x.conf && echo 'a b' | grep \"$X\""),
            "[]",
        ),
        (
            &format!("cat {}/web-that-is-not-there", capsd.dir.0.display()),
            "[]",
        ),
        (&"x ".repeat(100_000), "[]"),
    ] {
        let answer = capsd.check("uid:1000", cmd, inputs, None);
        assert!(allowed(&answer), "{cmd:.60} {inputs}");
        assert_eq!(answer.get("grant_required"), Some(&false.into()));
    }
    assert_eq!(capsd.log.events.events().len(), 0);
}

#[test]
fn a_file_with_a_tag_is_found_in_the_command() {
    let capsd = Capsd::new();
    let web = capsd.file("web.sh");
    capsd.file("web b.sh");
    let link = capsd.dir.0.join("innocent");
    std::os::unix::fs::symlink(&web, &link).unwrap();
    for cmd in [
        format!("sh {web}"),
        format!("true;sh<{web}"),
        format!("X={web} make"),
        format!("bash -c '. {web}'"),
        format!("cat \"{web}\"|sh"),
        "./web.sh --fast".to_string(),
        "web b.sh".to_string(),
        format!("sh {}", link.display()),
    ] {
        let answer = capsd.check("uid:1000", &cmd, "[]", None);
        assert!(!allowed(&answer), "{cmd}");
        let taint = answer.get("taint").unwrap();
        assert_eq!(text(taint, "url"), "https://example.invalid/", "{cmd}");
    }
}

#[test]
fn a_tag_that_is_too_long_to_be_ours_counts_as_external() {
    let capsd = Capsd::new();
    let cmd = format!("sh {}", capsd.file("huge"));
    assert!(!allowed(&capsd.check("uid:1000", &cmd, "[]", None)));
}

#[test]
fn what_a_task_wants_is_as_tainted_as_what_it_has_read() {
    let capsd = Capsd::new();
    let task = TaskId::generate();
    // One that is gone, one that nobody knows, and a name that is none.
    std::fs::create_dir_all(capsd.dir.0.join("okham.slice").join(task_slice(&task))).unwrap();
    for owner in [task.as_str(), TaskId::generate().as_str(), "t-1", ""] {
        let answer = capsd.check(
            &format!("task:{owner}"),
            "true",
            "[\"trusted_system\"]",
            None,
        );
        assert!(!allowed(&answer), "{owner}");
    }
}

#[test]
fn what_cannot_be_found_out_is_a_no() {
    let capsd = Capsd::new();
    let broken = capsd.file("broken");
    for inputs in ["[]".to_string(), format!("[\"{broken}\"]")] {
        let answer = capsd.check("uid:1000", &format!("sh {broken}"), &inputs, None);
        assert!(!allowed(&answer));
        assert!(
            text(&answer, "why").contains("could not be found out"),
            "{answer:?}"
        );
    }
    // Questions that make no sense are errors, and an error is no permission either.
    for wrong in [
        r#"{}"#,
        r#"{"sink": "planbus.step.cmd", "owner": "uid:1", "action": {}}"#,
        r#"{"sink": "planbus.step.cmd", "owner": "", "action": {"cmd": "x"}}"#,
        r#"{"sink": "elsewhere", "owner": "uid:1", "action": {"cmd": "x"}}"#,
        r#"{"sink": "eval", "owner": "uid:1", "action": {"cmd": "x"}, "inputs": "none"}"#,
        r#"{"sink": "eval", "owner": "uid:1", "action": {"cmd": "x"}, "grant_id": "yes"}"#,
    ] {
        let answer = capsd.ask(parse_json(wrong).unwrap());
        assert_eq!(answer.get("ok"), Some(&false.into()), "{wrong}");
        assert_eq!(answer.get("allowed"), None, "{wrong}");
    }
}

#[test]
fn a_password_does_not_get_into_the_audit_log() {
    let capsd = Capsd::new();
    let cmd = "curl -H 'Authorization: Bearer abcdefghijklmnop0123456789' https://example.invalid";
    assert!(!allowed(&capsd.check(
        "uid:1000",
        cmd,
        "[\"external\"]",
        None
    )));
    let events = capsd.log.events.events();
    let written = to_json_string(&events[0].to_json());
    assert!(
        written.contains("example.invalid") && !written.contains("abcdefghijklmnop"),
        "{written}"
    );
}

#[test]
fn a_grant_is_for_one_action_and_the_taint_stays() {
    let capsd = Capsd::new();
    let id = capsd.give("uid:1000", "make install");
    let other = GrantId::generate();
    for (owner, cmd, grant) in [
        ("uid:1000", "make  install", &id),
        ("uid:1001", "make install", &id),
        ("uid:1000", "make install", &other),
    ] {
        assert!(!allowed(&capsd.check(
            owner,
            cmd,
            "[\"external\"]",
            Some(grant)
        )));
    }
    let check = |id| capsd.check("uid:1000", "make install", &format!("[{WEB}]"), Some(id));
    let answer = check(&id);
    assert!(allowed(&answer));
    let taint = answer.get("taint").unwrap();
    assert_eq!(
        (text(taint, "taint"), text(taint, "source")),
        ("external", "web")
    );
    assert!(!allowed(&check(&id)), "it was used up");
    // What cannot be written down is not done, and does not use anything up.
    let id = capsd.give("uid:1000", "make install");
    capsd.log.full.store(true, Ordering::SeqCst);
    assert!(!allowed(&check(&id)));
    capsd.log.full.store(false, Ordering::SeqCst);
    assert!(allowed(&check(&id)));
}
