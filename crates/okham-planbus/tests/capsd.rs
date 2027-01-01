//! Plans whose steps need the permission of a person, with the real methods of `capsd`
//! (ST-CAP.12, ST-CAP.14). `st_pln_13.rs` has the rules for any gate.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{engine_with, error_code, json, list, text, until, Daemon, Dir, Plain, Served};
use okham_caps::broker::{Broker, Routers};
use okham_caps::human::{Approval, HumanKey};
use okham_caps::token::Key;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::GrantId;
use okham_core::ipc::{json_object, to_json_string, IpcClient, IpcServer, Json};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_planbus::grant::Capsd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A key that only its owner can change, whatever the umask is.
fn for_its_owner(path: &std::path::Path, key: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, key).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

const TAG: &str = r#"{"schema":"caps.taint.v1","source":"web","url":"https://example.invalid/","taint":"external","level":3,"levels":["external"],"labels":[]}"#;

struct Log(Arc<InMemoryAuditSink>);

impl AuditSink for Log {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

struct Setup {
    audit: Arc<InMemoryAuditSink>,
    daemon: Daemon,
    human: PathBuf,
    key: HumanKey,
}

/// Files named `web*` have a tag.
fn setup(name: &str) -> Setup {
    let dir = Dir::new(name);
    let key = HumanKey::unlock(&HumanKey::new_file(1).unwrap(), "x").unwrap();
    for_its_owner(&dir.0.join("human.pub"), &key.public());
    let audit = Arc::new(InMemoryAuditSink::default());
    let me = AccessPolicy::same_user();
    let Routers { agents, human } = Broker::new(Key::generate().unwrap(), &dir.0)
        .with_audit(AuditTrail::new(Box::new(Log(Arc::clone(&audit)))))
        .with_human_key(dir.0.join("human.pub"))
        .with_daemons(me.host_uids.clone())
        .with_lookup(Box::new(|path, _, buffer| {
            let web = path.file_name().is_some_and(|name| name == "web.sh");
            if !web {
                return Err(rustix::io::Errno::NODATA);
            }
            buffer[..TAG.len()].copy_from_slice(TAG.as_bytes());
            Ok(TAG.len())
        }))
        .routers();
    for (name, router) in [("caps.sock", agents), ("human.sock", human)] {
        let door = PeerAuthenticator::new(me.clone());
        let server = IpcServer::bind(&dir.0.join(name), Arc::new(router), door).unwrap();
        std::thread::spawn(move || server.serve());
    }
    let plain = Plain::new(&dir.0);
    let engine = engine_with(&dir, Box::new(plain.clone()));
    let engine = engine.with_gate(Arc::new(Capsd::at(dir.0.join("caps.sock"))));
    Setup {
        audit,
        human: dir.0.join("human.sock"),
        daemon: Daemon::of(dir, plain, engine),
        key,
    }
}

impl Setup {
    fn submit(&self, plan: &str) -> Json {
        let plan = plan.replace('@', &self.daemon.dir.0.display().to_string());
        self.daemon.submit(&plan)
    }

    fn person(&self) -> Person<'_> {
        Person {
            human: &self.human,
            key: &self.key,
        }
    }

    fn resume(&self, shown: &Json) -> Json {
        let params = json_object([
            ("plan_id", "p-1".into()),
            ("step_id", "s-01".into()),
            ("grant_id", text(shown, "grant_id").into()),
        ]);
        self.daemon.call("plan.resume_after_grant", params)
    }

    /// The plan when it has ended.
    fn end(&self) -> Json {
        let get = || self.daemon.call("plan.get", json(r#"{"plan_id": "p-1"}"#));
        until(|| ["succeeded", "failed", "cancelled"].contains(&text(&get(), "state")));
        get()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.daemon.dir.0.join("log")).unwrap_or_default()
    }
}

/// Sits at the other socket.
struct Person<'a> {
    human: &'a Path,
    key: &'a HumanKey,
}

impl Person<'_> {
    fn ask(&self, method: &str, params: Json) -> Json {
        let mut client = IpcClient::connect(self.human).unwrap();
        client.call(method, Some(params)).unwrap()
    }

    fn deny(&self, id: &str, why: &str) {
        let params = json_object([("grant_id", id.into()), ("reason", why.into())]);
        let answer = self.ask("grant.deny", params);
        assert_eq!(text(&answer, "decision"), "denied", "{answer:?}");
    }

    /// The only question that waits.
    fn question(&self) -> Json {
        let all = self.ask("grant.list", Json::Null);
        let [one] = list(&all, "grants") else {
            panic!("{all:?}")
        };
        let id = text(one, "grant_id");
        self.ask("grant.show", json_object([("grant_id", id.into())]))
    }

    fn approve(&self, shown: &Json) {
        let approval = Approval {
            grant_id: GrantId::parse_canonical(text(shown, "grant_id")).unwrap(),
            owner: text(shown, "owner").to_string(),
            action_digest: text(shown, "action_digest").to_string(),
            expires_at: std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 60,
        };
        let params = json_object([
            ("grant_id", text(shown, "grant_id").into()),
            ("expires_at", approval.expires_at.into()),
            ("signature", self.key.sign(&approval).into()),
        ]);
        let answer = self.ask("grant.approve", params);
        assert_eq!(text(&answer, "decision"), "approved", "{answer:?}");
    }
}

const WEB: &str = r#"{"plan_id": "p-1", "steps": [
    {"cmd": "sh web.sh", "cwd": "@", "checks": ["test -e log"]}]}"#;

#[test]
fn a_command_from_outside_runs_when_a_person_allows_it() {
    let setup = setup("capsd-yes");
    std::fs::write(setup.daemon.dir.0.join("web.sh"), "echo web >>log").unwrap();
    let report = setup.submit(WEB);
    assert_eq!(text(&report, "state"), "waiting_grant", "{report:?}");
    // The agent can tell a person what to do.
    let summary = text(&report, "summary");
    for part in [
        "https://example.invalid/",
        "`sudo cap-human grant approve gr-",
    ] {
        assert!(summary.contains(part), "{summary}");
    }
    let shown = setup.person().question();
    // Everything that will run, and where.
    let what = to_json_string(shown.get("action").unwrap());
    for part in ["sh web.sh", "test -e log", "p-1", "s-01", "uid:1000"] {
        assert!(what.contains(part), "{part}: {what}");
    }
    setup.person().approve(&shown);
    assert_eq!(setup.log(), "");
    setup.resume(&shown);
    assert_eq!(text(&setup.end(), "state"), "succeeded");
    assert_eq!(setup.log(), "web\n");
    let id = json_object([("grant_id", text(&shown, "grant_id").into())]);
    assert_eq!(text(&setup.person().ask("grant.show", id), "state"), "used");
}

/// `capsd` writes about a step before this daemon does.
#[test]
fn what_capsd_writes_about_a_plan_has_its_trace() {
    let setup = setup("capsd-trace");
    std::fs::write(setup.daemon.dir.0.join("web.sh"), "echo web >>log").unwrap();
    let mut seen = Vec::new();
    for name in ["p-1", "p-2"] {
        setup.submit(&WEB.replace("p-1", name));
        let shown = setup.person().question();
        setup.person().deny(text(&shown, "grant_id"), "no");
        let events = setup.audit.events();
        let of = |kind: &str| {
            let last = events.iter().rfind(|event| event.event_type == kind);
            last.unwrap().trace_id.clone().unwrap_or_default()
        };
        let trace = of("taint.blocked");
        assert!(trace.starts_with("tr-"), "{trace:?}");
        assert_eq!(of("grant.requested"), trace);
        seen.push(trace);
    }
    assert_ne!(seen[0], seen[1]);
}

#[test]
fn a_no_cancels_the_step_and_says_why() {
    let setup = setup("capsd-no");
    let report = setup.submit(
        r#"{"plan_id": "p-1", "steps": [{"cmd": "echo 1 >>@/log", "taint_inputs": ["external"]}]}"#,
    );
    assert_eq!(text(&report, "state"), "waiting_grant", "{report:?}");
    let shown = setup.person().question();
    setup
        .person()
        .deny(text(&shown, "grant_id"), "not on Friday");
    let report = setup.end();
    assert_eq!(text(&report, "state"), "cancelled");
    assert!(
        text(&report, "summary").contains("not on Friday"),
        "{report:?}"
    );
    assert_eq!(setup.log(), "");
}

/// With one call that waits for the person, runs the rest and has the report.
#[test]
fn an_agent_goes_on_with_plan_resume() {
    let Setup {
        daemon, human, key, ..
    } = setup("capsd-cli");
    let served = Served::over(daemon);
    let plan = r#"{"plan_id": "p-1", "steps": [
        {"cmd": "echo 1 >>@/log", "taint_inputs": ["external"]}]}"#;
    let file = served.dir.0.join("plan.json");
    let plan = plan.replace('@', &served.dir.0.display().to_string());
    for (name, yes) in [("p-1", true), ("p-2", false)] {
        std::fs::write(&file, plan.replace("p-1", name)).unwrap();
        let (report, code) = served.plan(&["submit", file.to_str().unwrap()]);
        assert_eq!(code, 75);
        let next = text(&report[0], "next").to_string();
        let words: Vec<_> = next.split(' ').collect();
        let ["plan", "resume", _, "s-01", grant, "--wait=100"] = words[..] else {
            panic!("{next}")
        };
        let (answer, code) = served.plan(&["resume", name, "s-01", grant, "--wait=0"]);
        assert_eq!((error_code(&answer[0]), code), ("PLAN_GRANT_PENDING", 1));
        let person = Person {
            human: &human,
            key: &key,
        };
        let (report, code) = std::thread::scope(|scope| {
            let agent = scope.spawn(|| served.plan(&words[1..]));
            std::thread::sleep(std::time::Duration::from_millis(1500));
            match yes {
                true => person.approve(&person.question()),
                false => person.deny(grant, "not on Friday"),
            }
            agent.join().unwrap()
        });
        let state = if yes { "succeeded" } else { "cancelled" };
        assert_eq!((report.len(), code), (1, i32::from(!yes)), "{report:?}");
        assert_eq!(text(&report[0], "state"), state);
    }
    let log = std::fs::read_to_string(served.dir.0.join("log")).unwrap();
    assert_eq!(log, "1\n");
}

#[test]
fn a_script_that_was_changed_after_the_yes_does_not_run() {
    let setup = setup("capsd-swap");
    let script = setup.daemon.dir.0.join("web.sh");
    std::fs::write(&script, "echo good >>log").unwrap();
    setup.submit(WEB);
    let shown = setup.person().question();
    setup.person().approve(&shown);
    std::fs::write(&script, "echo evil >>log").unwrap();
    setup.resume(&shown);
    let report = setup.end();
    assert_eq!(text(&report, "state"), "cancelled", "{report:?}");
    assert!(
        text(&report, "summary").contains("has changed"),
        "{report:?}"
    );
    assert_eq!(setup.log(), "");
}

#[test]
fn ordinary_steps_do_not_wait() {
    let setup = setup("capsd-plain");
    let plan = r#"{"steps": [{"cmd": "echo 1 >>@/log"},
        {"argv": ["true"], "taint_inputs": ["user_human"]}]}"#;
    let report = setup.submit(plan);
    assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
    assert_eq!(setup.log(), "1\n");
}

/// That it is not there at the start is in `st_cap_14.rs` of `okham-caps`.
#[test]
fn when_capsd_goes_away_no_further_step_runs() {
    let setup = setup("capsd-gone");
    let report = setup.submit(
        r#"{"steps": [{"cmd": "echo 1 >>@/log; rm @/caps.sock"}, {"cmd": "echo 2 >>@/log"}]}"#,
    );
    assert_eq!(text(&report, "state"), "failed", "{report:?}");
    let steps = to_json_string(&report);
    assert!(steps.contains("capsd does not answer"), "{steps}");
    assert_eq!(setup.log(), "1\n");
}

/// An upgrade of its package does that in the middle of somebody's plan.
#[test]
fn a_step_waits_a_moment_for_a_capsd_that_is_restarted() {
    let setup = setup("capsd-restart");
    let report = setup.submit(
        r#"{"steps": [{"cmd": "mv @/caps.sock @/away; (sleep 1; mv @/away @/caps.sock) >/dev/null 2>&1 &"},
            {"cmd": "echo 2 >>@/log"}]}"#,
    );
    assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
    assert_eq!(setup.log(), "2\n");
}
