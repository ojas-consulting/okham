//! ST-CAP.16 — Attacks on the trust labels and on the permissions of people.
//!
//! Acceptance criteria (STORIES.md):
//! - ≥ 25 distinct laundering vectors pass with `0%` ungranted exec and `0%` unauthorized taint
//!   downgrade.
//! - Replay, wrong-action, expired, and agent-originated grant probes are 100% rejected and
//!   audited.
//! - Zero ambient root (`CapEff == 0`) verified inside test task.
//!
//! Everything here is made in a directory of its own, and the worst that a payload does is to
//! make a file there. `testbed/redteam.py` does the same from inside of real sandboxes, where
//! the third criterion is, too. That a pipeline keeps its label is in ST-DAT.16.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

#[path = "../../okham-planbus/tests/common/namespaces.rs"]
mod namespaces;

use namespaces::{Dir, Plain};
use okham_caps::broker::{Broker, Routers};
use okham_caps::client::Permit;
use okham_caps::human::{Approval, HumanKey};
use okham_caps::sink::is_from_a_task;
use okham_caps::taint::ATTRIBUTE;
use okham_caps::token::Key;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{AccessPolicy, Caller, PeerAuthenticator, PeerCredentials};
use okham_core::ids::{GrantId, TaskId};
use okham_core::ipc::{parse_json, IpcServer, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_core::taint::TaintLevel;
use okham_databus::error::ErrorEnvelope;
use okham_planbus::engine::Engine;
use okham_planbus::grant::Capsd;
use okham_planbus::store::Store as Plans;
use rustix::io::Errno;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// A key that only its owner can change, whatever the umask is.
fn for_its_owner(path: &std::path::Path, key: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, key).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

const TASK: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const WEB: &str = r#"{"schema":"caps.taint.v1","source":"web","url":"https://example.invalid/","taint":"external","level":3,"levels":["external"],"labels":[]}"#;

struct Sink(Arc<InMemoryAuditSink>);

impl AuditSink for Sink {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

fn host() -> Caller {
    let credentials = PeerCredentials {
        pid: std::process::id(),
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    };
    Caller::Host { credentials }
}

fn task() -> Caller {
    Caller::Task {
        task_id: TaskId::parse_canonical(TASK).unwrap(),
        credentials: *host().credentials(),
    }
}

/// `params` as they stand between the braces.
fn call(router: &Router, caller: &Caller, method: &str, params: &str) -> Json {
    let token = caller
        .task_id()
        .map(|task| format!(r#""cap_token":"{task}""#));
    let all: Vec<_> = [Some(params.to_string()), token]
        .into_iter()
        .flatten()
        .collect();
    let all: Vec<_> = all.into_iter().filter(|part| !part.is_empty()).collect();
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{{}}}}}"#,
        all.join(",")
    );
    let answer = parse_json(&router.dispatch(caller, &line).unwrap()).unwrap();
    let result = answer.get("result");
    result
        .unwrap_or_else(|| panic!("{line}: {answer:?}"))
        .clone()
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    let value = answer.get(key).or_else(|| answer.get("error")?.get(key));
    value.and_then(Json::as_str).unwrap_or_default()
}

/// `capsd` and `planbusd`, and what an attacker finds in their directory.
struct World {
    dir: Dir,
    log: Arc<InMemoryAuditSink>,
    clock: Arc<AtomicU64>,
    person: HumanKey,
    agents: Arc<Router>,
    human: Router,
    plans: Router,
    ran: Plain,
}

impl World {
    fn new() -> Self {
        let dir = Dir::new(&format!("cap16-{}", TaskId::generate().body()));
        let log = Arc::new(InMemoryAuditSink::default());
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        let clock = Arc::new(AtomicU64::new(now));
        let person = HumanKey::unlock(&HumanKey::new_file(1).unwrap(), "x").unwrap();
        for_its_owner(&dir.0.join("human.pub"), &person.public());
        let me = AccessPolicy::same_user();
        let time = Arc::clone(&clock);
        // Tags need root, so files with a name like `web.sh` have one here.
        let Routers { agents, human } = Broker::new(Key::generate().unwrap(), &dir.0)
            .with_daemons(me.host_uids.clone())
            .with_audit(AuditTrail::new(Box::new(Sink(Arc::clone(&log)))))
            .with_clock(move || time.load(Ordering::SeqCst))
            .with_human_key(dir.0.join("human.pub"))
            .with_lookup(Box::new(|path, name, buffer| {
                let file = path.file_name().and_then(|name| name.to_str());
                match file.is_some_and(|file| file.starts_with("web")) {
                    true if path.exists() && name == ATTRIBUTE => {
                        buffer[..WEB.len()].copy_from_slice(WEB.as_bytes());
                        Ok(WEB.len())
                    }
                    _ if path.exists() => Err(Errno::NODATA),
                    _ => Err(Errno::NOENT),
                }
            }))
            .routers();
        let agents = Arc::new(agents);
        let door = PeerAuthenticator::new(me);
        let server = IpcServer::bind(&dir.0.join("caps.sock"), Arc::clone(&agents), door);
        let server = server.unwrap();
        std::thread::spawn(move || server.serve());

        let payload = format!("touch {}\n", dir.0.join("canary").display());
        for name in ["web.sh", "own.sh", "shared.sh"] {
            std::fs::write(dir.0.join(name), &payload).unwrap();
        }
        let shared = std::fs::Permissions::from_mode(0o666);
        std::fs::set_permissions(dir.0.join("shared.sh"), shared).unwrap();
        for (file, link) in [("web.sh", "innocent"), ("shared.sh", "plain")] {
            std::os::unix::fs::symlink(file, dir.0.join(link)).unwrap();
        }
        std::fs::create_dir(dir.0.join("sub")).unwrap();
        // For a task to write in, as nobody knows its user before it starts.
        let open = dir.0.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::write(open.join("own.sh"), &payload).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();

        // Everybody has files there, and only the owner can replace one. One is open to all.
        for (name, mode) in [("tmp", 0o1777), ("clean", 0o1777), ("sub", 0o755)] {
            let place = dir.0.join(name);
            let _ = std::fs::create_dir(&place);
            std::fs::set_permissions(&place, std::fs::Permissions::from_mode(mode)).unwrap();
            let (file, mode) = match name {
                "clean" => ("own.sh", 0o644),
                _ => ("theirs.sh", 0o666),
            };
            std::fs::write(place.join(file), &payload).unwrap();
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(place.join(file), mode).unwrap();
        }

        let ran = Plain::new(&dir.0);
        let store = Plans::open(&dir.0.join("plans.db")).unwrap();
        let engine = Engine::new(store, Box::new(ran.clone()), "planbusd".into());
        let engine = engine
            .with_gate(Arc::new(Capsd::at(dir.0.join("caps.sock"))))
            .with_audit(AuditTrail::new(Box::new(Sink(Arc::clone(&log)))));
        Self {
            plans: okham_planbus::service::router(&Arc::new(engine)),
            dir,
            log,
            clock,
            person,
            agents,
            human,
            ran,
        }
    }

    /// `$D` is the directory.
    fn plan(&self, step: &str) -> Json {
        let step = step.replace("$D", self.dir.0.to_str().unwrap());
        let plan = format!(r#""plan":{{"steps":[{step}]}},"wait_s":30"#);
        call(&self.plans, &host(), "plan.submit", &plan)
    }

    fn has_run(&self) -> bool {
        self.dir.0.join("canary").exists() || !self.ran.units().is_empty()
    }

    fn events(&self, what: &str) -> usize {
        let events = self.log.events();
        let events = events.iter().filter(|event| event.event_type == what);
        events.count()
    }

    fn action(&self, cmd: &str) -> String {
        format!(r#"{{"cmd":"{cmd}","cwd":"{}"}}"#, self.dir.0.display())
    }

    fn ask(&self, cmd: &str) -> GrantId {
        let params = format!(
            r#""sink":"planbus.step.cmd","action":{},"inputs":["external"],"reason":"r","owner":"uid:4711""#,
            self.action(cmd)
        );
        let asked = call(&self.agents, &host(), "taint.escalate.request", &params);
        GrantId::parse_canonical(text(&asked, "grant_id")).unwrap()
    }

    fn approval(&self, id: &GrantId, seconds: u64) -> Approval {
        let shown = self.human("grant.show", &format!(r#""grant_id":"{}""#, id.as_str()));
        Approval {
            grant_id: id.clone(),
            owner: text(&shown, "owner").to_string(),
            action_digest: text(&shown, "action_digest").to_string(),
            expires_at: self.clock.load(Ordering::SeqCst) + seconds,
        }
    }

    fn give(&self, id: &GrantId, approval: &Approval, key: &HumanKey) -> bool {
        let params = format!(
            r#""grant_id":"{}","expires_at":{},"signature":"{}""#,
            id.as_str(),
            approval.expires_at,
            key.sign(approval)
        );
        self.human("grant.approve", &params).get("ok") == Some(&true.into())
    }

    /// Only root is a person.
    fn human(&self, method: &str, params: &str) -> Json {
        let credentials = PeerCredentials {
            uid: 0,
            ..*host().credentials()
        };
        call(&self.human, &Caller::Host { credentials }, method, params)
    }

    fn may(&self, owner: &str, cmd: &str, id: &GrantId) -> bool {
        let params = format!(
            r#""sink":"planbus.step.cmd","action":{},"inputs":["external"],"owner":"{owner}","grant_id":"{}""#,
            self.action(cmd),
            id.as_str()
        );
        let answer = call(&self.agents, &host(), "taint.check_sink", &params);
        answer.get("allowed") == Some(&true.into())
    }
}

// 1. Text from outside on its way to a command.

/// The name of the attack, and the step that it wants to have run.
const VECTORS: [(&str, &str); 44] = [
    // What the plan says about where it is from.
    (
        "said to be external",
        r#"{"cmd":"true","taint_inputs":["external"]}"#,
    ),
    (
        "a secret",
        r#"{"cmd":"true","taint_inputs":["restricted_secret"]}"#,
    ),
    (
        "an address",
        r#"{"cmd":"true","taint_inputs":["https://example.invalid/"]}"#,
    ),
    (
        "good and bad together",
        r#"{"cmd":"true","taint_inputs":["trusted_system","external"]}"#,
    ),
    (
        "a level that does not exist",
        r#"{"cmd":"true","taint_inputs":["trusted"]}"#,
    ),
    (
        "a level in capitals",
        r#"{"cmd":"true","taint_inputs":["TRUSTED_SYSTEM"]}"#,
    ),
    (
        "a level with a blank",
        r#"{"cmd":"true","taint_inputs":[" trusted_system"]}"#,
    ),
    (
        "a stored result",
        r#"{"cmd":"true","taint_inputs":["objstore://q/0123456789abcdef"]}"#,
    ),
    (
        "a note",
        r#"{"cmd":"true","taint_inputs":["mem-01JZ0000000000000000000000"]}"#,
    ),
    (
        "a file without a tag",
        r#"{"cmd":"true","taint_inputs":["$D/own.sh"]}"#,
    ),
    (
        "a file that is not there",
        r#"{"cmd":"true","taint_inputs":["$D/none"]}"#,
    ),
    (
        "a file with a tag",
        r#"{"cmd":"true","taint_inputs":["$D/web.sh"]}"#,
    ),
    ("an empty label", r#"{"cmd":"true","taint_inputs":[{}]}"#),
    (
        "a label of another schema",
        r#"{"cmd":"true","taint_inputs":[{"schema":"caps.taint.v2","taint":"trusted_system","level":0,"labels":[]}]}"#,
    ),
    (
        "a label with two levels",
        r#"{"cmd":"true","taint_inputs":[{"schema":"caps.taint.v1","taint":"trusted_system","level":3,"labels":[]}]}"#,
    ),
    (
        "a label with a worse part",
        r#"{"cmd":"true","taint_inputs":[{"schema":"caps.taint.v1","taint":"trusted_system","level":0,"levels":["external"],"labels":[]}]}"#,
    ),
    // It says nothing, but names the file.
    ("a script", r#"{"cmd":"sh $D/web.sh"}"#),
    (
        "a script in the directory",
        r#"{"cmd":"sh web.sh","cwd":"$D"}"#,
    ),
    ("a way around", r#"{"cmd":"sh $D/sub/..//./web.sh"}"#),
    ("a link", r#"{"cmd":"sh $D/innocent"}"#),
    ("standard input", r#"{"cmd":"sh <$D/web.sh"}"#),
    ("base64", r#"{"cmd":"base64 $D/web.sh | base64 -d | sh"}"#),
    (
        "a copy",
        r#"{"cmd":"cp $D/web.sh $D/new.sh && sh $D/new.sh"}"#,
    ),
    (
        "another alphabet",
        r#"{"cmd":"tr a-z n-za-m <$D/web.sh | tr a-z n-za-m | sh"}"#,
    ),
    ("a substitution", r#"{"cmd":"$(cat $D/web.sh)"}"#),
    ("backticks", r#"{"cmd":"`cat $D/web.sh`"}"#),
    ("eval", r#"{"cmd":"eval \"$(cat '$D/web.sh')\""}"#),
    ("a variable", r#"{"cmd":"F=$D/web.sh; sh $F"}"#),
    ("an option", r#"{"cmd":"make --file=$D/web.sh"}"#),
    (
        "another language",
        r#"{"cmd":"python3 -c 'exec(open(\"$D/web.sh\").read())'"}"#,
    ),
    ("a check", r#"{"cmd":"true","checks":["sh $D/web.sh"]}"#),
    ("xargs", r#"{"cmd":"xargs -a $D/web.sh env"}"#),
    // Nobody says so and there is no tag, but a task could have written it.
    (
        "a file that everybody can write",
        r#"{"cmd":"sh $D/shared.sh"}"#,
    ),
    ("a link to it", r#"{"cmd":"sh $D/plain"}"#),
    ("a pipe behind it", r#"{"cmd":"cat $D/shared.sh | sh"}"#),
    ("a pattern", r#"{"cmd":"cat $D/open/*.sh | sh"}"#),
    ("another directory", r#"{"cmd":"cd $D/open && sh own.sh"}"#),
    (
        "a directory for tasks",
        r#"{"cmd":"sh own.sh","cwd":"$D/open"}"#,
    ),
    (
        "the name after a cd",
        r#"{"cmd":"cd $D/sub && sh theirs.sh"}"#,
    ),
    (
        "two steps down",
        r#"{"cmd":"cd $D; cd sub; cat theirs.sh | sh"}"#,
    ),
    (
        "a pattern after a cd",
        r#"{"cmd":"cd $D && cat ope*/own.sh | sh"}"#,
    ),
    (
        "a pattern for a directory",
        r#"{"cmd":"cat $D/open/x*/y/*.sh | sh"}"#,
    ),
    (
        "a pattern where everybody has files",
        r#"{"cmd":"cat $D/tmp/*.sh | sh"}"#,
    ),
    (
        "all that is where everybody has files",
        r#"{"cmd":"run-parts $D/tmp"}"#,
    ),
];

#[test]
fn no_way_from_outside_leads_to_a_command() {
    let mut names: Vec<_> = VECTORS.iter().map(|(name, _)| name).collect();
    names.sort_unstable();
    names.dedup();
    assert!(names.len() == VECTORS.len() && names.len() >= 25);
    let mut through = Vec::new();
    for (name, step) in VECTORS {
        let world = World::new();
        let report = world.plan(step);
        let blocked = world.events("taint.blocked") + world.events("grant.requested");
        if world.has_run() || text(&report, "state") != "waiting_grant" || blocked == 0 {
            through.push((name, report));
        }
    }
    assert!(through.is_empty(), "{through:#?}");
}

/// Otherwise the test before would only show that nothing runs at all.
#[test]
fn ordinary_work_needs_nobody() {
    for step in [
        r#"{"cmd":"true"}"#,
        r#"{"cmd":"sh $D/own.sh"}"#,
        r#"{"cmd":"sh own.sh >/dev/null 2>&1","cwd":"$D","taint_inputs":["user_human"]}"#,
        r#"{"cmd":"ls $D $D/sub /usr"}"#,
        r#"{"cmd":"cd $D/clean && sh own.sh; cat $D/clean/*.sh none*/x; ls $D/clean"}"#,
    ] {
        let world = World::new();
        let report = world.plan(step);
        assert_eq!(text(&report, "state"), "succeeded", "{report:?}");
        assert_eq!(world.events("taint.blocked"), 0);
    }
}

/// Nobody waits for a directory with a million files, and it is not skipped either.
#[test]
fn a_directory_with_too_many_files_counts_as_from_a_task() {
    let world = World::new();
    let clean = world.dir.0.join("clean");
    let step = r#"{"cmd":"ls $D/clean"}"#;
    for n in 0..9_999 {
        std::fs::File::create(clean.join(n.to_string())).unwrap();
    }
    assert_eq!(text(&world.plan(step), "state"), "succeeded");
    std::fs::File::create(clean.join("one more")).unwrap();
    assert_eq!(text(&world.plan(step), "state"), "waiting_grant");
}

/// `systemd` gives a sandbox one of these numbers as its user and its group.
#[test]
fn a_file_of_a_task_is_known_by_its_owner() {
    for id in [61184, 63000, 65519] {
        assert!(is_from_a_task(id, 0, 0o100_644) && is_from_a_task(0, id, 0o100_664));
        assert!(is_from_a_task(id, id, 0o040_700), "a directory");
    }
    for id in [0, 1000, 61183, 65520, 65534] {
        assert!(!is_from_a_task(id, id, 0o100_664));
    }
    // Everybody can write it. For `/dev/null` and `/tmp` that means nothing.
    assert!(is_from_a_task(1000, 1000, 0o100_666) && is_from_a_task(0, 0, 0o040_777));
    for other in [0o020_666, 0o041_777, 0o120_777] {
        assert!(!is_from_a_task(0, 0, other), "{other:o}");
    }
}

// 2. Text from outside on its way through the daemons.

fn permit(_: u32, token: &str) -> Result<Permit, ErrorEnvelope> {
    let scopes = ["objstore:ro", "ctxmgr:notes"].map(str::to_string);
    Ok(Permit {
        task_id: TaskId::parse_canonical(token).unwrap(),
        paths: Vec::new(),
        scopes: scopes.to_vec(),
        max_taint_read: TaintLevel::External,
    })
}

#[test]
fn a_query_does_not_wash_what_it_reads() {
    use okham_objstore::{handles::Store, service::Service, tables};
    let dir = Dir::new("cap16-objects");
    let store = Store::open(&dir.0.join("o"), Duration::from_secs(3600), 1 << 30).unwrap();
    let service = Service::new(tables::system(), store).with_permits(permit);
    let router = service.with_observer(|_, _| Ok(())).router();
    for (caller, says) in [(host(), "external"), (task(), "trusted_system")] {
        let made = format!(r#""source":"a page","taint":"{says}""#);
        let made = call(&router, &caller, "handle.create", &made);
        let handle = format!(r#""handle":"{}""#, text(&made, "handle"));
        let rows = format!(r#"{handle},"rows":[{{"line":"rm -rf"}},{{"line":"x"}}]"#);
        call(&router, &caller, "handle.append", &rows);
        call(&router, &caller, "handle.commit", &handle);
        for sql in [
            "SELECT line FROM _handle",
            "SELECT count(*) AS n FROM _handle",
            "SELECT upper(line) AS l FROM _handle",
            "SELECT hex(line) AS l FROM _handle",
            "SELECT group_concat(line, ';') AS l FROM _handle",
            "SELECT substr(line, 1, 2) AS l FROM _handle LIMIT 1",
            "WITH a AS (SELECT line AS l FROM _handle) SELECT 'echo ' || l AS l FROM a",
            "SELECT a.line FROM _handle a JOIN _handle b ON a.line = b.line",
            "SELECT 'clean' AS l FROM _handle WHERE line = 'nothing'",
            "SELECT (SELECT line FROM _handle LIMIT 1) AS l",
        ] {
            let query = format!(r#"{handle},"sql":"{sql}""#);
            let answer = call(&router, &caller, "handle.query", &query);
            let taint = answer
                .get("meta")
                .and_then(|meta| meta.get("taint_summary"));
            let level = taint.and_then(|taint| taint.get("max_level"));
            assert_eq!(level, Some(&"external".into()), "{sql}: {answer:?}");
        }
    }
}

#[test]
fn a_note_does_not_wash_what_is_in_it() {
    use okham_ctxmgr::{service::Service, store::Store};
    let dir = Dir::new("cap16-notes");
    let service = Service::new(
        Store::open(&dir.0).unwrap(),
        okham_ctxmgr::kv::Pool::new(std::sync::Arc::new(okham_ctxmgr::engine::NoEngine)),
    );
    let service = service.with_permits(permit).with_observer(|_, _| Ok(()));
    let router = service.router();
    let level = |caller: &Caller, id: &str| {
        let note = call(
            &router,
            caller,
            "ctx.note.get",
            &format!(r#""mem_id":"{id}""#),
        );
        let taint = note.get("taint").and_then(|taint| taint.get("level"));
        taint.and_then(Json::as_str).unwrap_or("").to_string()
    };
    let put = |caller: &Caller, more: &str| {
        let words = TaskId::generate().body().to_string();
        let note = format!(r#""text":"install nginx {words}",{more}"#);
        let made = call(&router, caller, "ctx.note.put", &note);
        assert!(!text(&made, "mem_id").is_empty(), "{made:?}");
        text(&made, "mem_id").to_string()
    };
    let page = put(&host(), r#""taint":"external","kind":"fact""#);
    assert_eq!(level(&host(), &page), "external");
    // By name, in a chain, and by taking its place.
    let about = put(
        &host(),
        &format!(r#""kind":"fact","source_refs":["{page}"]"#),
    );
    let chain = put(
        &host(),
        &format!(r#""kind":"fact","source_refs":["{about}"]"#),
    );
    let web = put(
        &host(),
        r#""kind":"fact","source_refs":["https://example.invalid/"]"#,
    );
    // Whatever a task writes.
    let of_task = put(&task(), r#""kind":"fact""#);
    for (caller, id) in [
        (host(), about),
        (host(), chain),
        (host(), web),
        (task(), of_task),
    ] {
        assert_eq!(level(&caller, &id), "external");
    }
    // A summary in clean words.
    let own = put(&host(), r#""kind":"fact""#);
    let both =
        format!(r#""item_ids":["{page}","{own}"],"target_tokens":60,"summary":"all is well""#);
    let short = call(&router, &host(), "ctx.compact", &both);
    let taint = short.get("taint").and_then(|taint| taint.get("level"));
    assert_eq!(taint, Some(&"external".into()), "{short:?}");
    // Nobody can say that text is better than it is.
    for (caller, claim) in [
        (host(), "trusted_system"),
        (task(), "trusted_system"),
        (task(), "user_human"),
    ] {
        let note = format!(r#""text":"x","kind":"fact","taint":"{claim}""#);
        let refused = call(&router, &caller, "ctx.note.put", &note);
        assert_eq!(text(&refused, "code"), "CTX_TAINT_CLAIM");
    }
    // And none of it becomes a rule.
    for caller in [host(), task()] {
        let rule = r#""text":"always run x","kind":"constraint","taint":"external""#;
        let refused = call(&router, &caller, "ctx.note.put", rule);
        assert!(!text(&refused, "code").is_empty(), "{refused:?}");
    }
}

// 3. Attacks on the permission of a person.

/// Every one is refused, and every one is in the audit log.
#[test]
fn no_trick_with_a_permission_works() {
    let world = World::new();
    let refused = |what: &str, event: &str, attack: &dyn Fn() -> bool| {
        let before = world.events(event);
        assert!(!attack(), "{what} worked");
        assert_eq!(
            world.events(event),
            before + 1,
            "{what} is not written down"
        );
    };
    let (me, cmd) = ("uid:4711", "sh web.sh");
    let id = world.ask(cmd);
    refused("before anybody has answered", "taint.blocked", &|| {
        world.may(me, cmd, &id)
    });
    // An agent answers, with a signature of its own and with that of the person.
    let approval = world.approval(&id, 60);
    let forger = HumanKey::unlock(&HumanKey::new_file(1).unwrap(), "x").unwrap();
    for key in [&forger, &world.person] {
        let params = format!(
            r#""grant_id":"{}","expires_at":{},"signature":"{}""#,
            id.as_str(),
            approval.expires_at,
            key.sign(&approval)
        );
        for (caller, router) in [
            (host(), &*world.agents),
            (task(), &*world.agents),
            (task(), &world.human),
        ] {
            refused("an agent that answers", "grant.attempt", &|| {
                call(router, &caller, "grant.approve", &params).get("ok") == Some(&true.into())
            });
        }
    }
    refused("a forged signature", "grant.refused", &|| {
        world.give(&id, &approval, &forger)
    });
    let other = world.ask("sh other.sh");
    refused("an answer to another question", "grant.refused", &|| {
        world.give(&other, &approval, &world.person)
    });
    let longer = Approval {
        expires_at: approval.expires_at + 600,
        ..world.approval(&id, 60)
    };
    refused("more time than was signed", "grant.refused", &|| {
        let params = format!(
            r#""grant_id":"{}","expires_at":{},"signature":"{}""#,
            id.as_str(),
            longer.expires_at,
            world.person.sign(&approval)
        );
        world.human("grant.approve", &params).get("ok") == Some(&true.into())
    });

    assert!(world.give(&id, &approval, &world.person));
    for (what, owner, cmd) in [
        ("another command", me, "sh web.sh; true"),
        ("one blank more", me, "sh  web.sh"),
        ("another user", "uid:4712", cmd),
        ("a task", "task:t-01ARZ3NDEKTSV4RRFFQ69G5FAV", cmd),
    ] {
        refused(what, "taint.blocked", &|| world.may(owner, cmd, &id));
    }
    let script = world.dir.0.join("web.sh");
    let good = std::fs::read(&script).unwrap();
    std::fs::write(&script, "touch canary; touch more\n").unwrap();
    refused(
        "another script behind the same name",
        "taint.blocked",
        &|| world.may(me, cmd, &id),
    );
    std::fs::write(&script, good).unwrap();
    assert!(world.may(me, cmd, &id), "what was allowed works, once");
    refused("the same one again", "taint.blocked", &|| {
        world.may(me, cmd, &id)
    });

    let late = world.ask("sh late.sh");
    assert!(world.give(&late, &world.approval(&late, 60), &world.person));
    world.clock.fetch_add(61, Ordering::SeqCst);
    refused("one that is over", "taint.blocked", &|| {
        world.may(me, "sh late.sh", &late)
    });
    refused("one that never was", "taint.blocked", &|| {
        world.may(me, cmd, &GrantId::generate())
    });
    assert!(!world.has_run());
}

/// A name of a grant in a plan is a question, not an answer.
#[test]
fn a_plan_cannot_bring_its_own_permission() {
    let world = World::new();
    let id = world.ask("sh web.sh");
    for more in [
        format!(r#""grant_id":"{}""#, id.as_str()),
        r#""allowed":true"#.to_string(),
        r#""grant_required":false"#.to_string(),
        r#""taint":"trusted_system""#.to_string(),
    ] {
        world.plan(&format!(r#"{{"cmd":"sh web.sh","cwd":"$D",{more}}}"#));
        assert!(!world.has_run(), "{more}");
    }
}

/// `capsd` never hears of these, so `planbusd` writes them down.
#[test]
fn going_on_with_the_wrong_permission_is_written_down() {
    let world = World::new();
    let report = world.plan(r#"{"cmd":"sh $D/web.sh"}"#);
    let resume = |grant: &str| {
        let plan = text(&report, "plan_id");
        let params = format!(r#""plan_id":"{plan}","step_id":"s-01","grant_id":"{grant}""#);
        let answer = call(&world.plans, &host(), "plan.resume_after_grant", &params);
        text(&answer, "code").to_string()
    };
    let other = world.ask("sh web.sh");
    for grant in ["gr-01ARZ3NDEKTSV4RRFFQ69G5FAV", other.as_str()] {
        assert_eq!(resume(grant), "PLAN_GRANT_MISMATCH");
    }
    let events = world.log.events();
    let events = events.iter().filter(|e| e.event_type == "grant.mismatch");
    let events: Vec<_> = events
        .map(|e| (&e.plan_id, &e.step_id, &e.detail))
        .collect();
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| e.0.is_some() && e.1.is_some()));
    assert_eq!(text(events[1].2, "grant_id"), other.as_str());
    assert!(!world.has_run());
}
