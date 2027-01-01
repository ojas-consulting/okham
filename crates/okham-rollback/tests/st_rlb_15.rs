//! ST-RLB.15 — `rollbackd` and its client.
//!
//! Acceptance criteria (STORIES.md):
//! - `planbusd` executes the existing Phase 2 plan test suite unmodified against
//!   `RollbackCloneBackend`.
//! - The daemon starts cleanly on btrfs, zfs, or explicitly flagged overlayfs degraded mode.
//! - `health` reports the backend name, `degraded`, pool free %, and the active clone count.
//!
//! This file has the daemon on a machine in a directory, behind a real socket. The Phase 2
//! suite is in `testbed/phase2-on-rollbackd`, and what plans do with it in the test of the
//! same name in `okham-planbus`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/copies.rs"]
mod copies;
mod world;

use copies::namespaces::Plain;
use copies::{open, request, sh, Place};
use okham_core::audit_sink::LocalJsonlAuditSink;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::{CloneId, SnapshotId};
use okham_core::ipc::{json_object, to_json_string, IpcClient, IpcServer, Json, Router};
use okham_core::seams::{CloneBackend, CloneDiff, SeamError};
use okham_ctxmgr::outdated::Undone;
use okham_databus::registry::Registry;
use okham_databus::wrap::Spill;
use okham_planbus::engine::Engine;
use okham_planbus::rollback::{wire, NoUndo, RollbackCloneBackend, Undo};
use okham_planbus::runner::User;
use okham_planbus::store::{PlanState, Store as Plans};
use okham_rollback::driver::StorageDriver;
use okham_rollback::herald::{self, Herald};
use okham_rollback::runner::System;
use okham_rollback::scope::Scopes;
use okham_rollback::service::Service;
use okham_rollback::store::Store;
use okham_rollback::undo::{Conflicts, Keeper};
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use world::World;

/// A daemon in this process, and who talks to it.
struct Daemon {
    service: Arc<Service>,
    socket: PathBuf,
}

fn shelf() -> okham_rollback::clones::Shelf {
    Arc::new(|_: &str| Err::<Box<dyn Spill>, _>("no place".to_string()))
}

impl Daemon {
    fn start(service: Service, dir: &Path) -> Self {
        let service = Arc::new(service);
        let socket = dir.join("rollback.sock");
        let allowed = PeerAuthenticator::new(AccessPolicy::same_user());
        let server = IpcServer::bind(&socket, Arc::new(service.router()), allowed).unwrap();
        std::thread::spawn(move || server.serve());
        Self { service, socket }
    }

    /// Snapshots of a machine in a directory. Its clones are not used.
    fn of(world: &World, place: &Place) -> Self {
        let clones = place.again().unwrap();
        let driver = Arc::new(world.driver());
        let service = Service::new(driver, Some(world.keeper()), clones, shelf(), &world.0);
        Self::start(service.unwrap(), &world.0)
    }

    /// Clones in real namespaces, and snapshots of the directory that they are made of.
    fn track(place: &Place) -> Self {
        let scopes = Scopes::new(vec![place.driver.tree()]).unwrap();
        let store = Store::open(&place.dir.0.join("meta.db")).unwrap();
        let driver = Arc::clone(&place.driver) as Arc<dyn StorageDriver>;
        let keeper = Keeper::new(Arc::clone(&driver), Arc::new(System), scopes, store);
        // What the test itself writes is no change of the system.
        let pids = place.dir.0.join("pids");
        fs::create_dir_all(&pids).unwrap();
        let runner = Plain::new(&pids);
        let clones = open(&place.dir, &runner, Some(&place.driver), &place.rows).unwrap();
        let own = [
            "pids",
            "system",
            "copies",
            "rollback.sock",
            "meta.db",
            "meta.db-wal",
            "meta.db-shm",
        ];
        let own = own.map(|name| place.top().join(name)).to_vec();
        let clones = clones.ignoring(own);
        let service = Service::new(driver, Some(keeper), clones, shelf(), &place.dir.0);
        Self::start(service.unwrap(), &place.dir.0)
    }

    fn call(&self, method: &str, params: Json) -> Json {
        let mut client = IpcClient::connect(&self.socket).unwrap();
        client.call(method, Some(params)).unwrap()
    }

    /// An answer that is no failure.
    fn good(&self, method: &str, params: Json) -> Json {
        let answer = self.call(method, params);
        let text = to_json_string(&answer);
        assert_eq!(answer.get("ok"), Some(&true.into()), "{method}: {text}");
        answer
    }

    /// The code of a failure, and what it says.
    fn bad(&self, method: &str, params: Json) -> (String, String) {
        let answer = self.call(method, params);
        let registry = Registry::load(None).unwrap();
        let schema = registry.get("databus.error.v1").unwrap();
        schema.check(&answer).unwrap();
        let error = answer.get("error").unwrap();
        (text(error, "code"), text(error, "message"))
    }

    fn snapshot(&self) -> String {
        text(
            &self.good("snapshot.create", json_object([])),
            "snapshot_id",
        )
    }

    fn clones(&self) -> RollbackCloneBackend {
        RollbackCloneBackend::new(&self.socket)
    }
}

fn text(json: &Json, key: &str) -> String {
    let text = json.get(key).and_then(Json::as_str);
    text.unwrap_or_else(|| panic!("no {key} in {}", to_json_string(json)))
        .to_string()
}

fn number(json: &Json, key: &str) -> i64 {
    let number = json.get(key).and_then(Json::as_i64);
    number.unwrap_or_else(|| panic!("no {key} in {}", to_json_string(json)))
}

fn id(id: &str) -> Json {
    json_object([("snapshot_id", id.into())])
}

/// Not in `/tmp`, which nothing is ever promoted to.
fn place(name: &str) -> Place {
    Place::below(Path::new(env!("CARGO_TARGET_TMPDIR")), name)
}

// 1. Snapshots.

#[test]
fn a_change_is_seen_and_taken_back_over_the_socket() {
    let (world, place) = (World::new("s15-undo"), Place::new("s15-undo"));
    let daemon = Daemon::of(&world, &place);
    let wanted = json_object([
        ("owner", "uid:1000".into()),
        ("plan_id", "p-web".into()),
        ("step_id", "s-01".into()),
        ("kind", "pre_step".into()),
    ]);
    let made = daemon.good("snapshot.create", wanted);
    let snapshot = text(&made, "snapshot_id");
    assert_eq!(text(&made, "backend"), "btrfs");
    assert!(made.get("created_at").is_some());
    world.write("etc/hosts", "two");

    let diff = json_object([
        ("base_id", snapshot.as_str().into()),
        ("target_id", "live".into()),
    ]);
    let diff = daemon.good("snapshot.diff", diff);
    let diff = to_json_string(diff.get("diff").unwrap());
    assert!(diff.contains("/etc/hosts"), "{diff}");

    let undone = daemon.good("snapshot.restore", id(&snapshot));
    assert_eq!(world.read("etc/hosts"), "one");
    let undone = undone.get("undo").unwrap();
    let registry = Registry::load(None).unwrap();
    let schema = registry.get("rollback.undo.v1").unwrap();
    schema.check(undone).unwrap();
    assert_eq!(undone.get("complete"), Some(&true.into()));
}

/// The list is short: whoever wants all of a record asks for one.
#[test]
fn snapshots_are_listed_by_plan_and_the_newest_ones_are_named() {
    let (world, place) = (World::new("s15-list"), Place::new("s15-list"));
    let daemon = Daemon::of(&world, &place);
    for (owner, plan) in [("uid:1", "p-a"), ("uid:2", "p-a"), ("uid:1", "p-b")] {
        let wanted = [("owner", owner.into()), ("plan_id", plan.into())];
        daemon.good("snapshot.create", json_object(wanted));
    }
    let listed = |params: Json| {
        let answer = daemon.good("snapshot.list", params);
        let Some(Json::Array(all)) = answer.get("snapshots").cloned() else {
            panic!("no list")
        };
        (all, number(&answer, "total"))
    };
    let (all, total) = listed(json_object([]));
    assert_eq!((all.len(), total), (3, 3));
    let (all, _) = listed(json_object([("plan_id", "p-a".into())]));
    assert_eq!(all.len(), 2);
    let one = [("plan_id", "p-a".into()), ("owner", "uid:2".into())];
    assert_eq!(listed(json_object(one)).0.len(), 1);
    let (all, total) = listed(json_object([("limit", 1_u32.into())]));
    assert_eq!((all.len(), total), (1, 3));
    assert_eq!(text(&all[0], "plan_id"), "p-b");
    let registry = Registry::load(None).unwrap();
    let schema = registry.get("rollback.snapshot.v1").unwrap();
    schema.check(&all[0]).unwrap();
}

#[test]
fn outcomes_and_pins_are_kept_and_clean_up_heeds_them() {
    let (world, place) = (World::new("s15-gc"), Place::new("s15-gc"));
    let daemon = Daemon::of(&world, &place);
    let (first, second) = (daemon.snapshot(), daemon.snapshot());
    // Nobody waits a week here.
    let policy = r#"{"keep_last_n_per_task": 20, "passed_ttl_s": 0, "failed_ttl_s": 0,
        "speculative_ttl_s": 0, "high_watermark_pct": 85, "low_watermark_pct": 70,
        "protect_pinned": true, "protect_pending_merge": true}"#;
    let policy = okham_core::ipc::parse_json(policy).unwrap();
    daemon.good("gc.policy.set", policy.clone());
    let ids = vec![Json::from(first.as_str()), second.as_str().into()];
    let mark = json_object([
        ("snapshot_ids", Json::Array(ids)),
        ("check_outcome", "passed".into()),
    ]);
    let marked = daemon.good("snapshot.mark", mark);
    assert!(marked.get("expires_at").is_some());
    let pin = [
        ("snapshot_id", first.as_str().into()),
        ("pinned", true.into()),
    ];
    daemon.good("snapshot.pin", json_object(pin));

    let dry = daemon.good("gc.run", json_object([("dry_run", true.into())]));
    assert!(to_json_string(&dry).contains(&second), "{dry:?}");
    assert_eq!(world.copies(), 2);
    let gone = to_json_string(&daemon.good("gc.run", json_object([])));
    assert!(gone.contains(&second) && !gone.contains(&first), "{gone}");
    assert_eq!(world.copies(), 1);

    // The next daemon has the same policy.
    let next = Service::new(
        Arc::new(world.driver()),
        Some(world.keeper()),
        place.again().unwrap(),
        shelf(),
        &world.0,
    );
    assert_eq!(next.unwrap().policy().unwrap().to_json(), policy);
    let shown = daemon.good("gc.policy.get", json_object([]));
    assert_eq!(shown.get("policy"), Some(&policy));
}

#[test]
fn what_others_changed_meanwhile_is_a_refusal_with_a_name() {
    let (world, place) = (World::new("s15-others"), Place::new("s15-others"));
    let daemon = Daemon::of(&world, &place);
    let before = daemon.snapshot();
    world.write("etc/hosts", "of the step");
    world.write("srv/site", "of the step");
    let after = daemon.snapshot();
    world.write("etc/hosts", "of somebody");
    let window = |keep: bool| {
        json_object([
            ("snapshot_id", before.as_str().into()),
            ("after_id", after.as_str().into()),
            ("keep_changed", keep.into()),
        ])
    };
    let (code, why) = daemon.bad("snapshot.restore", window(false));
    assert_eq!(code, "RLB_CHANGED");
    assert!(why.contains("/etc/hosts"), "{why}");
    assert_eq!(world.read("srv/site"), "of the step");
    let undone = daemon.good("snapshot.restore", window(true));
    assert_eq!(world.read("srv/site"), "one");
    assert_eq!(world.read("etc/hosts"), "of somebody");
    let undone = undone.get("undo").unwrap();
    assert_eq!(undone.get("complete"), Some(&false.into()));
}

#[test]
fn who_took_something_back_is_written_down() {
    let (world, place) = (World::new("s15-audit"), Place::new("s15-audit"));
    let log = place.dir.0.join("audit.jsonl");
    let sink = LocalJsonlAuditSink::open(&log, 1 << 20).unwrap();
    let service = Service::new(
        Arc::new(world.driver()),
        Some(world.keeper()),
        place.again().unwrap(),
        shelf(),
        &world.0,
    );
    let audit = Arc::new(AuditTrail::new(Box::new(sink)));
    let daemon = Daemon::start(service.unwrap().with_audit(audit), &world.0);
    let of = [
        ("kind", "pre_step".into()),
        ("plan_id", "p-7".into()),
        ("step_id", "s-02".into()),
    ];
    let snapshot = daemon.good("snapshot.create", json_object(of));
    let snapshot = text(&snapshot, "snapshot_id");
    assert_eq!(fs::read_to_string(&log).unwrap(), "");
    daemon.good("snapshot.restore", id(&snapshot));
    let gone = SnapshotId::generate();
    daemon.bad("snapshot.restore", id(gone.as_str()));
    let log = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(lines[0].contains("rollback.restored") && lines[0].contains(&snapshot));
    // What it belongs to, and who wanted it.
    for part in [
        r#""plan_id":"p-7""#,
        r#""step_id":"s-02""#,
        r#""owner":"uid:"#,
    ] {
        assert!(lines[0].contains(part), "{part}: {log}");
    }
    assert!(lines[1].contains(gone.as_str()) && lines[1].contains("RLB_NOT_FOUND"));
}

/// What the memory of agents was told, and whether it says that it understood.
struct Memory {
    told: Arc<Mutex<Vec<Undone>>>,
    good: Arc<AtomicBool>,
}

fn memory(socket: &Path) -> Memory {
    let memory = Memory {
        told: Arc::default(),
        good: Arc::new(AtomicBool::new(true)),
    };
    let (told, good) = (Arc::clone(&memory.told), Arc::clone(&memory.good));
    let mut router = Router::new();
    router.register("ctx.invalidate_events", move |_, params| {
        let undone = Undone::from_json(params.get("undone").unwrap()).unwrap();
        told.lock().unwrap().push(undone);
        let good = good.load(Ordering::Relaxed);
        Ok(json_object([("ok", good.into())]))
    });
    let allowed = PeerAuthenticator::new(AccessPolicy::same_user());
    let server = IpcServer::bind(socket, Arc::new(router), allowed).unwrap();
    std::thread::spawn(move || server.serve());
    memory
}

/// For ST-CTX.7: what an agent noted about a state that is gone is wrong.
#[test]
fn the_memory_is_told_of_every_undo_also_if_it_was_away() {
    let (world, place) = (World::new("s15-told"), Place::new("s15-told"));
    let socket = place.dir.0.join("ctxmgr.sock");
    let service = Service::new(
        Arc::new(world.driver()),
        Some(world.keeper()),
        place.again().unwrap(),
        shelf(),
        &world.0,
    );
    let herald = Herald::new(&place.dir.0, &socket);
    let daemon = Daemon::start(service.unwrap().with_herald(herald), &world.0);
    let undo = |new: &str| {
        world.write("etc/hosts", "one");
        let wanted = [("owner", "uid:1".into()), ("plan_id", "p-a".into())];
        let made = daemon.good("snapshot.create", json_object(wanted));
        world.write("etc/hosts", new);
        daemon.good("snapshot.restore", id(&text(&made, "snapshot_id")));
        assert_eq!(world.read("etc/hosts"), "one");
        made
    };
    // Nobody is there. That is no reason not to undo.
    let first = undo("two");
    let waiting = place.dir.0.join("untold.jsonl");
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&waiting).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600, "it has names of files");

    // It does not understand it, and is asked again later.
    let memory = memory(&socket);
    memory.good.store(false, Ordering::Relaxed);
    daemon.service.tend();
    assert_eq!(memory.told.lock().unwrap().len(), 1);
    memory.good.store(true, Ordering::Relaxed);
    memory.told.lock().unwrap().clear();
    daemon.service.tend();
    daemon.service.tend();
    {
        let told = memory.told.lock().unwrap();
        assert_eq!(told.len(), 1, "once");
        assert_eq!(told[0].snapshot_id.as_str(), text(&first, "snapshot_id"));
        assert_eq!(told[0].since, text(&first, "created_at"));
        assert!(told[0].at > told[0].since);
        assert_eq!(told[0].plan_id.as_ref().unwrap().as_str(), "p-a");
        assert_eq!(told[0].files, ["/etc/hosts"]);
        assert!(!told[0].more);
    }
    assert!(!waiting.exists());

    // When it is there it knows before the undo is answered.
    let second = undo("three");
    let told = memory.told.lock().unwrap().clone();
    assert_eq!(told.len(), 2);
    assert_eq!(told[1].snapshot_id.as_str(), text(&second, "snapshot_id"));
}

/// Nobody may ever ask for them. Then the file must not grow for ever.
#[test]
fn news_that_nobody_wants_do_not_pile_up() {
    let dir = World::new("s15-pile");
    let socket = dir.0.join("ctxmgr.sock");
    let herald = Herald::new(&dir.0, &socket);
    let mut keeper = dir.keeper();
    let mut ids = Vec::new();
    for number in 0..130 {
        dir.write("etc/hosts", "one");
        let snapshot = dir.snapshot(&mut keeper);
        dir.write("etc/hosts", &format!("number {number}"));
        let about = herald::about(keeper.store(), &snapshot).unwrap();
        let undone = keeper.undo(&snapshot, None, Conflicts::Refuse).unwrap();
        herald.undone(&undone, &about);
        ids.push(snapshot);
    }
    let text = fs::read_to_string(dir.0.join("untold.jsonl")).unwrap();
    assert!(text.lines().count() <= 100, "{}", text.lines().count());
    let memory = memory(&socket);
    herald.tell();
    let told = memory.told.lock().unwrap();
    // The old ones have become one that says at least as much.
    assert!(told[0].more && told[0].snapshot_id == ids[0]);
    assert_eq!(told.last().unwrap().snapshot_id, ids[129]);
}

/// Whoever may not become root cannot have a plan do it for them.
#[test]
fn an_undo_for_a_user_takes_back_only_their_files_and_no_service() {
    let (world, place) = (World::new("s15-user"), Place::new("s15-user"));
    let daemon = Daemon::of(&world, &place);
    let own = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&world.0).unwrap());
    world.unit("web.service", "inactive");
    let before = daemon.snapshot();
    world.write("srv/site", "two");
    world.systemctl("start", "web.service");
    let after = daemon.snapshot();
    world.log();
    let undo = |uid: u32| {
        let params = json_object([
            ("snapshot_id", before.as_str().into()),
            ("after_id", after.as_str().into()),
            ("only_uid", uid.into()),
        ]);
        let answer = daemon.good("snapshot.restore", params);
        let undone = answer.get("undo").unwrap().clone();
        assert_eq!(undone.get("complete"), Some(&false.into()));
        to_json_string(undone.get("left").unwrap())
    };
    let left = undo(own + 1);
    assert_eq!(world.read("srv/site"), "two");
    assert!(left.contains("1 files that belong to others"), "{left}");
    assert!(!left.contains("srv/site"), "{left}");
    let left = undo(own);
    assert_eq!(world.read("srv/site"), "one");
    assert!(left.contains("web.service"), "{left}");
    assert_eq!(world.log(), Vec::<String>::new());
}

#[test]
fn mistakes_are_refused_with_a_code_and_change_nothing() {
    let (world, place) = (World::new("s15-wrong"), Place::new("s15-wrong"));
    let daemon = Daemon::of(&world, &place);
    let nobody = SnapshotId::generate();
    let missing = daemon.bad("snapshot.restore", id(nobody.as_str()));
    assert_eq!(missing.0, "RLB_NOT_FOUND");
    let usage = |method: &str, params: &str| {
        let params = okham_core::ipc::parse_json(params).unwrap();
        let (code, why) = daemon.bad(method, params);
        assert_eq!(code, "RLB_USAGE", "{method}: {why}");
        why
    };
    usage("snapshot.restore", "{}");
    usage("snapshot.restore", r#"{"snapshot_id": "../../etc"}"#);
    // A misspelled word must not make an undo take back more than was asked for.
    let snapshot = daemon.snapshot();
    let odd = format!(r#"{{"snapshot_id": "{snapshot}", "after": "{nobody}"}}"#);
    assert!(usage("snapshot.restore", &odd).contains("after"));
    usage("snapshot.create", r#"{"kind": "whatever"}"#);
    usage("snapshot.create", r#"{"plan_id": 7}"#);
    usage(
        "snapshot.mark",
        r#"{"snapshot_ids": [], "check_outcome": "good"}"#,
    );
    usage("gc.policy.set", r#"{"passed_ttl_s": 1}"#);
    usage("clone.exec", r#"{"clone_id": "clone-x", "argv": ["true"]}"#);
    assert_eq!(world.copies(), 1);
}

#[test]
fn a_full_disk_has_a_code_of_its_own() {
    let (world, place) = (World::new("s15-full"), Place::new("s15-full"));
    let daemon = Daemon::of(&world, &place);
    world.write("usr/big", &"x".repeat(100_000));
    world.disk(100_500);
    let (code, _) = daemon.bad("snapshot.create", json_object([]));
    assert_eq!(code, "RLB_POOL_FULL");
}

// 2. Health.

#[test]
fn health_names_the_backend_the_room_and_the_clones() {
    let place = place("s15-health");
    place.driver.free.store(38, Ordering::Relaxed);
    let daemon = Daemon::track(&place);
    let health = || daemon.call("health", json_object([]));
    let first = health();
    assert_eq!(text(&first, "daemon"), "rollbackd");
    assert_eq!(text(&first, "backend"), "btrfs");
    assert_eq!(first.get("degraded"), Some(&false.into()));
    let quota = |health: &Json, key: &str| health.get("quotas").unwrap().get(key).cloned();
    assert_eq!(quota(&first, "pool_free_pct"), Some(Json::Number(38.0)));
    assert_eq!(quota(&first, "clones_active"), Some(Json::Number(0.0)));
    let clones = daemon.clones();
    let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
    assert_eq!(quota(&health(), "clones_active"), Some(Json::Number(1.0)));
    clones.destroy(&clone).unwrap();
    assert_eq!(quota(&health(), "clones_active"), Some(Json::Number(0.0)));
    assert_eq!(number(&health(), "errors"), 0);
}

/// It must not look dead while it does something long.
#[test]
fn health_answers_while_a_command_runs() {
    let place = place("s15-busy");
    let daemon = Daemon::track(&place);
    let clones = daemon.clones();
    let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
    let command = place.command("sleep 60");
    std::thread::scope(|scope| {
        let running = scope.spawn(|| clones.exec(&clone, &command));
        std::thread::sleep(Duration::from_millis(500));
        let since = Instant::now();
        let health = daemon.call("health", json_object([]));
        assert_eq!(number(&health, "queue_depth"), 1);
        assert!(since.elapsed() < Duration::from_secs(1));
        // Whoever destroys a clone does not wait for its command.
        clones.destroy(&clone).unwrap();
        assert!(since.elapsed() < Duration::from_secs(20));
        let _ = running.join().unwrap();
    });
}

// 3. Clones through the client.

#[test]
fn a_clone_works_over_the_socket_as_it_does_without() {
    let place = place("s15-clone");
    let daemon = Daemon::track(&place);
    let (clones, before) = (daemon.clones(), place.state());
    let made = clones.create(&request(None)).unwrap();
    assert!(!made[0].degraded);
    let clone = &made[0].clone_id;
    let line = "echo new >tree/new; echo other >tree/keep; rm tree/gone; echo said; exit 3";
    let done = clones.exec(clone, &place.command(line)).unwrap();
    assert_eq!((done.exit_code, done.output.as_str()), (3, "said\n"));
    assert_eq!(place.state(), before);
    let diff = clones.diff(clone).unwrap();
    let tree = place.driver.tree();
    assert_eq!(diff.added, [tree.join("new")]);
    assert_eq!(diff.modified, [tree.join("keep")]);
    assert_eq!(diff.removed, [tree.join("gone")]);
    assert_eq!(diff.versions.len(), 2);
    assert!(!clones.promoted(clone).unwrap());
    clones.destroy(clone).unwrap();
    let gone = clones.destroy(clone).unwrap_err();
    assert_eq!(gone, SeamError::UnknownClone(clone.clone()));
    assert_eq!(place.left(), 0);
}

/// 20,000 files are more than one frame, and not every name is text.
#[test]
fn a_long_difference_arrives_whole_and_with_its_exact_names() {
    let place = place("s15-long");
    let daemon = Daemon::track(&place);
    let clones = daemon.clones();
    let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
    let name = "a-name-that-makes-the-list-of-all-of-them-longer-than-one-frame-can-be";
    let line =
        format!("cd tree; seq -f '{name}-%.0f' 20000 | xargs touch; touch \"$(printf 'x\\377')\"");
    let done = clones.exec(&clone, &place.command(&line)).unwrap();
    assert_eq!(done.exit_code, 0, "{}", done.output);
    let diff = clones.diff(&clone).unwrap();
    assert_eq!(diff.added.len(), 20_001);
    assert_eq!(diff.versions.len(), 20_001);
    let odd = place.driver.tree().join(OsStr::from_bytes(b"x\xff"));
    assert!(diff.added.contains(&odd));
    clones.destroy(&clone).unwrap();
}

#[test]
fn every_failure_of_a_clone_is_the_same_on_both_sides() {
    let clone = CloneId::generate();
    for error in [
        SeamError::UnknownClone(clone.clone()),
        SeamError::InvalidRequest("a".to_string()),
        SeamError::Unsupported("b".to_string()),
        SeamError::Stale("c".to_string()),
        SeamError::Unavailable("d".to_string()),
    ] {
        let sent = wire::failure(&error).to_json();
        assert_eq!(wire::seam_error(&sent, &clone), Some(error));
    }
    // Nobody listens there.
    let nowhere = RollbackCloneBackend::new(Path::new("/nonexistent/rollback.sock"));
    let error = nowhere.destroy(&clone).unwrap_err();
    assert!(matches!(error, SeamError::Unavailable(_)), "{error:?}");
}

#[test]
fn what_is_promoted_is_real_and_can_be_taken_back() {
    let place = place("s15-promote");
    let daemon = Daemon::track(&place);
    let clones = daemon.clones();
    let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
    clones
        .exec(&clone, &place.command("echo better >tree/keep"))
        .unwrap();
    clones.promotable(&clone).unwrap();
    let safety = clones.promote(&clone, Path::new("/")).unwrap().unwrap();
    assert_eq!(sh("cat tree/keep", &place.top()), "better\n");
    assert!(clones.promoted(&clone).unwrap());
    clones.destroy(&clone).unwrap();
    daemon.good("snapshot.restore", id(safety.as_str()));
    assert_eq!(sh("cat tree/keep", &place.top()), "orig\n");
}

/// ADR-47: what ran ahead of time counts only if it would do the same now.
#[test]
fn a_clone_is_not_promoted_if_anything_has_changed_or_would_be_missing() {
    let place = place("s15-stale");
    let daemon = Daemon::track(&place);
    let clones = daemon.clones();
    let after = |line: &str, meanwhile: &str| {
        let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
        let done = clones.exec(&clone, &place.command(line)).unwrap();
        assert_eq!(done.exit_code, 0, "{}", done.output);
        sh(meanwhile, &place.top());
        let state = place.state();
        let asked = clones.promotable(&clone).unwrap_err();
        let promoted = clones.promote(&clone, Path::new("/")).unwrap_err();
        assert_eq!(asked, promoted);
        assert_eq!(place.state(), state);
        clones.destroy(&clone).unwrap();
        promoted
    };
    // Another file than the one that the clone changed.
    let error = after("echo a >tree/keep", "echo theirs >tree/sub/a");
    let SeamError::Stale(why) = error else {
        panic!("{error:?}")
    };
    assert!(why.contains("tree/sub/a"), "{why}");
    // `/run` of the clone is its own.
    let error = after("echo a >tree/keep; touch /run/x", "true");
    assert!(matches!(error, SeamError::Unsupported(_)), "{error:?}");
}

#[test]
fn a_clone_that_nobody_needs_any_more_is_removed() {
    let place = place("s15-reap");
    let daemon = Daemon::track(&place);
    let mut short = request(None);
    short.ttl = Duration::ZERO;
    daemon.clones().create(&short).unwrap();
    assert!(place.left() > 0);
    daemon.service.tend();
    assert_eq!(place.left(), 0);
}

#[test]
fn a_difference_survives_the_wire_in_parts() {
    let mut diff = CloneDiff::default();
    for n in 0..50 {
        diff.added.push(format!("/added/{n}").into());
        diff.versions.insert(format!("/added/{n}").into(), n);
        diff.removed.push(format!("/removed/{n}").into());
    }
    for limit in [100, 1_000, 1_000_000] {
        let (mut whole, mut from, mut parts) = (CloneDiff::default(), Some(0), 0);
        while let Some(start) = from {
            let part = wire::diff(&diff, start, limit);
            assert!(to_json_string(&part).len() < limit + 200);
            from = wire::add_diff(&mut whole, &part).unwrap();
            parts += 1;
        }
        assert_eq!(whole, diff);
        assert_eq!(parts == 1, limit == 1_000_000);
    }
}

// 4. The program.

struct Program(Child, PathBuf);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = fs::remove_dir_all(&self.1);
    }
}

fn rollbackd(name: &str, options: &[&str]) -> Program {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let dir = dir.join(format!("{name}-{}", SnapshotId::generate()));
    fs::create_dir_all(&dir).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_rollbackd"))
        .arg(format!("--socket={}", dir.join("rollback.sock").display()))
        .arg(format!("--state-dir={}", dir.display()))
        .arg(format!("--pool={}", dir.join("pool").display()))
        .args(options)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Program(child, dir)
}

#[test]
fn without_undo_the_program_starts_only_if_somebody_says_so() {
    let mut program = rollbackd("s15-flagged", &["--backend=overlayfs"]);
    let socket = program.1.join("rollback.sock");
    let since = Instant::now();
    let mut client = loop {
        match IpcClient::connect(&socket) {
            Ok(client) => break client,
            Err(error) => assert!(since.elapsed() < Duration::from_secs(10), "{error}"),
        }
        assert!(program.0.try_wait().unwrap().is_none(), "it ended");
        std::thread::sleep(Duration::from_millis(10));
    };
    let health = client.call("health", None).unwrap();
    assert_eq!(text(&health, "backend"), "overlayfs");
    assert_eq!(health.get("degraded"), Some(&true.into()));
    let none = RollbackCloneBackend::new(&socket).ready();
    assert!(matches!(none, Err(NoUndo::Unsupported(_))), "{none:?}");
    let answer = client
        .call("snapshot.create", Some(json_object([])))
        .unwrap();
    let error = answer.get("error").unwrap();
    assert_eq!(text(error, "code"), "RLB_UNSUPPORTED");
    assert!(text(error, "message").contains("btrfs or ZFS"));

    // Nobody has mounted anything of a file system there.
    let mut refused = rollbackd("s15-unflagged", &["--root=/proc"]);
    assert!(!refused.0.wait().unwrap().success());
    let mut why = String::new();
    BufReader::new(refused.0.stderr.take().unwrap())
        .read_line(&mut why)
        .unwrap();
    assert!(why.contains("--backend=overlayfs"), "{why}");
}

#[test]
fn an_unknown_option_is_a_mistake() {
    for option in ["--backend=ext4", "--what=1", "nonsense"] {
        let mut program = rollbackd("s15-option", &[option]);
        assert!(!program.0.wait().unwrap().success(), "{option}");
    }
}

/// Early in the boot, when no other daemon runs.
#[test]
fn a_start_only_to_recover_ends_by_itself() {
    let options = ["--backend=overlayfs", "--recover"];
    let mut program = rollbackd("s15-recover", &options);
    assert!(program.0.wait().unwrap().success());
}

// 5. Plans that are undone by it.

/// `planbusd` with this daemon. `@` in a plan is the root of the machine.
struct Planner {
    engine: Arc<Engine>,
    root: String,
}

impl Planner {
    fn new(world: &World, daemon: &Daemon) -> Self {
        let jobs = world.0.join("jobs");
        fs::create_dir_all(&jobs).unwrap();
        let plans = Plans::open(&world.0.join("plans.db")).unwrap();
        let engine = Engine::new(plans, Box::new(Plain::new(&jobs)), "planbusd".into());
        Self {
            engine: Arc::new(engine.with_undo(Arc::new(daemon.clones()))),
            root: world.at("").display().to_string(),
        }
    }

    fn run(&self, plan: &str) -> okham_planbus::store::PlanRow {
        let plan = plan.replace('@', &self.root);
        let plan = okham_core::ipc::parse_json(&plan).unwrap();
        let key = self.engine.submit("uid:0", ROOT, &plan).unwrap();
        self.engine.get(&key, Duration::from_secs(60)).unwrap()
    }
}

const ROOT: User = User { uid: 0, gid: 0 };

#[test]
fn a_step_whose_check_fails_leaves_exactly_what_was_there() {
    let (world, place) = (World::new("s15-plan"), Place::new("s15-plan"));
    let daemon = Daemon::of(&world, &place);
    let planner = Planner::new(&world, &daemon);
    let before = world.listing();
    let row = planner.run(
        r#"{"steps": [{"cmd": "echo two >@/etc/hosts; mkdir @/etc/new; echo x >@/etc/new/a",
            "checks": ["false"], "rollback_on_fail": true}]}"#,
    );
    assert_eq!(row.state, PlanState::Failed);
    let result = to_json_string(&row.steps[0].result);
    assert!(row.steps[0].is_undone(), "{result}");
    assert_eq!(world.listing(), before);
    let registry = Registry::load(None).unwrap();
    let schema = registry.get("rollback.undo.v1").unwrap();
    schema
        .check(row.steps[0].result.get("undo").unwrap())
        .unwrap();
    // It knows whose these states are, and that they can go some day.
    let listed = || daemon.good("snapshot.list", json_object([("owner", "uid:0".into())]));
    let end = Instant::now() + Duration::from_secs(5);
    while to_json_string(&listed()).contains("\"pending\"") {
        assert!(Instant::now() < end, "{}", to_json_string(&listed()));
        std::thread::sleep(Duration::from_millis(10));
    }
    let listed = to_json_string(&listed());
    for word in ["pre_step", "post_step", "\"failed\"", "s-01"] {
        assert!(listed.contains(word), "no {word} in {listed}");
    }
}

#[test]
fn a_whole_plan_is_taken_back_unless_somebody_else_was_there() {
    let (world, place) = (World::new("s15-cancel"), Place::new("s15-cancel"));
    let daemon = Daemon::of(&world, &place);
    let planner = Planner::new(&world, &daemon);
    let before = world.listing();
    let plan = r#"{"steps": [{"cmd": "echo two >@/etc/hosts"},
        {"cmd": "echo three >@/etc/hosts; echo x >@/etc/new"}]}"#;
    let row = planner.run(plan);
    let (row, left) = planner.engine.take_back(&row.key, ROOT).unwrap();
    assert_eq!(left, [""; 0]);
    assert!(row.steps.iter().all(|step| step.is_undone()));
    assert_eq!(world.listing(), before);

    let row = planner.run(plan);
    world.write("etc/hosts", "of somebody");
    let (row, left) = planner.engine.take_back(&row.key, ROOT).unwrap();
    assert!(left[0].contains("/etc/hosts"), "{left:?}");
    assert!(!row.steps.iter().any(|step| step.is_undone()));
    assert_eq!(world.read("etc/hosts"), "of somebody");
    assert_eq!(world.read("etc/new"), "x\n");
}

#[test]
fn whoever_does_not_answer_is_told_from_whoever_cannot() {
    let gone = RollbackCloneBackend::new(Path::new("/nowhere/rollback.sock"));
    let gone = gone.ready().unwrap_err();
    assert!(matches!(gone, NoUndo::Gone(_)), "{gone:?}");
    let (world, place) = (World::new("s15-ready"), Place::new("s15-ready"));
    assert_eq!(Daemon::of(&world, &place).clones().ready(), Ok(()));
}

/// Whoever says that all is as before has to have said why.
#[test]
fn an_answer_that_contradicts_itself_is_no_undo() {
    let undo = |complete: bool, left: &[&str]| {
        let left: Vec<String> = left.iter().map(|left| left.to_string()).collect();
        let undo = json_object([
            ("complete", complete.into()),
            ("reboot_required", false.into()),
            ("left", left.into()),
        ]);
        wire::read_undone(&undo).map(|undone| undone.complete())
    };
    assert_eq!(undo(true, &[]), Some(true));
    assert_eq!(undo(false, &["a mount"]), Some(false));
    assert_eq!(undo(true, &["a mount"]), None);
    assert_eq!(undo(false, &[]), None);
    assert_eq!(wire::read_undone(&json_object([])), None);
}

/// On a full btrfs the kernel kills a program that writes to a mapped file (ST-AUD.12).
#[test]
fn the_database_of_a_daemon_is_not_mapped_into_memory() {
    let dir = copies::namespaces::Dir::new("s15-alone");
    let file = dir.0.join("alone.db");
    let mapped = || {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines().any(|line| line.ends_with("alone.db-shm"))
    };
    let store = Store::open(&file).unwrap();
    assert!(mapped(), "this test would not see it");
    drop(store);
    let store = Store::open_alone(&file).unwrap();
    assert!(!mapped());
    drop(store);
    // What was written that way is there for others afterwards.
    Store::open(&file).unwrap();
}
