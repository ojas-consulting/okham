//! ST-RLB.16 — the `rb` program.
//!
//! Acceptance criteria (STORIES.md):
//! - All subcommands round-trip cleanly against `rollbackd` and pass `databus validate`.
//! - `rb gc run --dry-run` prints candidates without modifying snapshots.
//! - `rb snap restore` warns clearly when `reboot_required: true`.
//!
//! The daemon is in this process, on a machine in a directory, behind a real socket.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/copies.rs"]
mod copies;
mod world;

use copies::namespaces::Plain;
use copies::{open, Place};
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::{CloneId, SnapshotId, TaskId};
use okham_core::ipc::{json_object, parse_json, IpcClient, IpcServer, Json, Router};
use okham_databus::registry::Registry;
use okham_databus::wrap::Spill;
use okham_rollback::cli;
use okham_rollback::clones::Shelf;
use okham_rollback::driver::StorageDriver;
use okham_rollback::overlay::Overlay;
use okham_rollback::runner::System;
use okham_rollback::scope::Scopes;
use okham_rollback::service::Service;
use okham_rollback::store::Store;
use okham_rollback::undo::Keeper;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use world::World;

/// `rb` with a daemon.
struct Rb(PathBuf);

/// What one call printed.
struct Said {
    code: i32,
    out: String,
    err: String,
}

fn shelf() -> Shelf {
    Arc::new(|_: &str| Err::<Box<dyn Spill>, _>("no place".to_string()))
}

fn serve(router: Router, dir: &Path) -> Rb {
    let socket = dir.join("rollback.sock");
    let allowed = PeerAuthenticator::new(AccessPolicy::same_user());
    let server = IpcServer::bind(&socket, Arc::new(router), allowed).unwrap();
    std::thread::spawn(move || server.serve());
    Rb(socket)
}

impl Rb {
    /// Snapshots of a machine in a directory. Its clones are not used.
    fn of(world: &World, place: &Place) -> Self {
        let clones = place.again().unwrap();
        let driver = Arc::new(world.driver());
        let service = Service::new(driver, Some(world.keeper()), clones, shelf(), &world.0);
        serve(Arc::new(service.unwrap()).router(), &world.0)
    }

    /// Clones in real namespaces, and snapshots of the directory that they are made of.
    fn with_clones(place: &Place) -> Self {
        let scopes = Scopes::new(vec![place.driver.tree()]).unwrap();
        let store = Store::open(&place.dir.0.join("meta.db")).unwrap();
        let driver = Arc::clone(&place.driver) as Arc<dyn StorageDriver>;
        let keeper = Keeper::new(Arc::clone(&driver), Arc::new(System), scopes, store);
        let pids = place.dir.0.join("pids");
        fs::create_dir_all(&pids).unwrap();
        let runner = Plain::new(&pids);
        let clones = open(&place.dir, &runner, Some(&place.driver), &place.rows).unwrap();
        let service = Service::new(driver, Some(keeper), clones, shelf(), &place.dir.0);
        serve(Arc::new(service.unwrap()).router(), &place.dir.0)
    }

    fn run(&self, line: &str) -> Said {
        self.with(line, false)
    }

    fn with(&self, line: &str, full: bool) -> Said {
        let mut args = vec![format!("--socket={}", self.0.display())];
        args.extend(line.split(' ').map(str::to_string));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli::run(&args, full, &mut out, &mut err);
        Said {
            code,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    }

    /// One line of this schema, and nothing went wrong.
    fn good(&self, line: &str, schema: &str) -> Json {
        let said = self.run(line);
        assert_eq!(
            (said.code, said.err.as_str()),
            (0, ""),
            "{line}: {}",
            said.out
        );
        said.is(schema, 1);
        parse_json(said.out.trim_end()).unwrap()
    }

    /// The code of an error, and the exit code.
    fn bad(&self, line: &str) -> (String, i32) {
        let said = self.run(line);
        said.is("databus.error.v1", 1);
        let error = parse_json(said.out.trim_end()).unwrap();
        (text(error.get("error").unwrap(), "code"), said.code)
    }

    fn snapshot(&self) -> String {
        text(&self.good("snap create", SNAPSHOT), "snapshot_id")
    }
}

impl Said {
    /// As `databus validate --schema=...` looks at it.
    fn is(&self, schema: &str, lines: u64) {
        let registry = Registry::load(None).unwrap();
        let valid = registry.validate(schema, &mut Cursor::new(&self.out));
        assert_eq!(valid.expect(&self.out), lines, "{}", self.out);
    }
}

const SNAPSHOT: &str = "rollback.snapshot.v1";
const CLONE: &str = "rollback.clone.v1";
const DIFF: &str = "rollback.diff.v1";
const UNDO: &str = "rollback.undo.v1";
const POLICY: &str = "rollback.gc_policy.v1";

fn text(json: &Json, key: &str) -> String {
    let text = json.get(key).and_then(Json::as_str);
    text.unwrap_or_else(|| panic!("no {key} in {json:?}"))
        .to_string()
}

fn number(json: &Json, key: &str) -> i64 {
    let number = json.get(key).and_then(Json::as_i64);
    number.unwrap_or_else(|| panic!("no {key} in {json:?}"))
}

// 1. Snapshots.

#[test]
fn a_change_is_shown_and_taken_back() {
    let (world, place) = (World::new("s16-undo"), Place::new("s16-undo"));
    let rb = Rb::of(&world, &place);
    let made = rb.good("snap create --label=before-nginx --pin", SNAPSHOT);
    assert_eq!(text(&made, "label"), "before-nginx");
    assert_eq!(made.get("pinned"), Some(&true.into()));
    let id = text(&made, "snapshot_id");
    world.write("etc/hosts", "two");
    let diff = rb.good(&format!("snap diff {id}"), DIFF);
    assert_eq!(text(&diff, "to"), "live");
    let second = rb.snapshot();
    let between = rb.good(&format!("snap diff {id} {second}"), DIFF);
    assert_eq!(between.get("list"), diff.get("list"));
    assert_eq!(rb.good(&format!("snap diff {id} live"), DIFF), diff);

    let undone = rb.good(&format!("snap restore {id} --force --keep-changed"), UNDO);
    assert_eq!(undone.get("complete"), Some(&true.into()));
    assert_eq!(world.read("etc/hosts"), "one");
}

/// It goes back to an old state, with all that anybody did since.
#[test]
fn nothing_is_taken_back_before_somebody_has_seen_what_that_is() {
    let (world, place) = (World::new("s16-force"), Place::new("s16-force"));
    let rb = Rb::of(&world, &place);
    let id = rb.snapshot();
    world.write("etc/hosts", "two");
    let said = rb.run(&format!("snap restore {id}"));
    assert_eq!(said.code, 3);
    said.is(DIFF, 1);
    assert!(said.out.contains("/etc/hosts"), "{}", said.out);
    assert!(said.err.contains("Nothing was changed"), "{}", said.err);
    let again = format!("rb snap restore {id} --force");
    assert!(said.err.contains(&again), "{}", said.err);
    assert_eq!(world.read("etc/hosts"), "two");
}

#[test]
fn what_changed_between_two_states_is_taken_back_without_the_rest() {
    let (world, place) = (World::new("s16-after"), Place::new("s16-after"));
    let rb = Rb::of(&world, &place);
    let before = rb.snapshot();
    world.write("etc/hosts", "of the step");
    world.write("srv/site", "of the step");
    let after = rb.snapshot();
    world.write("etc/hosts", "of somebody");
    let window = format!("snap restore {before} --after={after}");
    assert_eq!(rb.bad(&window), ("RLB_CHANGED".to_string(), 1));
    assert_eq!(world.read("srv/site"), "of the step");
    // What is not complete is no success, and it is told what is left.
    let said = rb.run(&format!("{window} --keep-changed"));
    said.is(UNDO, 1);
    assert_eq!(said.code, 1);
    assert_eq!(world.read("srv/site"), "one");
    assert_eq!(world.read("etc/hosts"), "of somebody");
}

#[test]
fn a_restore_that_waits_for_the_next_boot_says_so() {
    let (world, place) = (World::new("s16-boot"), Place::new("s16-boot"));
    let rb = Rb::of(&world, &place);
    let id = rb.snapshot();
    world.write("etc/hosts", "two");
    world.trouble(1, world::Trouble::Busy);
    let said = rb.run(&format!("snap restore {id} --force"));
    said.is(UNDO, 1);
    let undone = parse_json(said.out.trim_end()).unwrap();
    assert_eq!(undone.get("reboot_required"), Some(&true.into()));
    assert_eq!(said.code, 3);
    assert!(said.err.starts_with("rb: REBOOT REQUIRED."), "{}", said.err);
    assert_eq!(world.read("etc/hosts"), "two");
}

#[test]
fn the_list_is_a_short_table_or_every_field() {
    let (world, place) = (World::new("s16-list"), Place::new("s16-list"));
    let rb = Rb::of(&world, &place);
    let none = rb.run("snap list");
    assert_eq!(
        none.out,
        "{\"schema\":\"rollback.snapshot.v1\",\"rows\":0}\n"
    );
    none.is("databus.short.v1", 1);
    let ids: Vec<String> = (0..4).map(|_| rb.snapshot()).collect();
    let said = rb.run("snap list");
    said.is("databus.short.v1", 1);
    assert!(ids.iter().all(|id| said.out.contains(id)), "{}", said.out);
    // A name, a time and what is different: nobody reads the rest.
    assert!(said.out.len() < 400 + 4 * 80, "{}", said.out);
    // What is left out is counted.
    let cut = rb.run("snap list --limit=3");
    assert!(!cut.out.contains(&ids[0]) && cut.out.contains(&ids[3]));
    assert!(cut.out.contains("\"total\":4"), "{}", cut.out);
    assert!(!said.out.contains("total"), "{}", said.out);

    let full = rb.with("snap list --limit=3", true);
    full.is(SNAPSHOT, 3);
    assert!(full.out.contains("\"scopes\""), "{}", full.out);
    assert!(full.err.contains("3 of 4"), "{}", full.err);
    for none in ["--plan=p-none", &format!("--task={}", TaskId::generate())] {
        let said = rb.run(&format!("snap list {none}"));
        assert!(said.out.contains("\"rows\":0"), "{}", said.out);
    }
    let time = said.out.split("\"20").nth(1).unwrap();
    assert_eq!(time.find('"'), Some("26-12-27T00:00:00Z".len()), "{time}");
}

#[test]
fn a_name_is_short_and_can_have_any_letter() {
    let (world, place) = (World::new("s16-label"), Place::new("s16-label"));
    let rb = Rb::of(&world, &place);
    let label = "a\n\"b\"\u{1b}[31mü";
    let made = rb.good(&format!("snap create --label={label}"), SNAPSHOT);
    assert_eq!(text(&made, "label"), label);
    rb.good(
        &format!("snap create --label={}", "ü".repeat(100)),
        SNAPSHOT,
    );
    for wrong in [String::new(), "x".repeat(101)] {
        let refused = rb.bad(&format!("snap create --label={wrong}"));
        assert_eq!(refused, ("RLB_USAGE".to_string(), 2));
    }
    assert_eq!(world.copies(), 2);
}

/// The clean-up may not take it before the plan has said what became of the step.
#[test]
fn a_snapshot_of_a_step_waits_for_its_outcome() {
    let (world, place) = (World::new("s16-step"), Place::new("s16-step"));
    let rb = Rb::of(&world, &place);
    let mut client = IpcClient::connect(&rb.0).unwrap();
    let step = json_object([("kind", "pre_step".into())]);
    let made = client.call("snapshot.create", Some(step)).unwrap();
    let id = text(&made, "snapshot_id");
    for what in ["pin", "unpin"] {
        let step = rb.good(&format!("snap {what} {id}"), SNAPSHOT);
        assert_eq!(text(&step, "check_outcome"), "pending");
        assert!(step.get("expires_at").is_none());
    }
}

#[test]
fn a_pin_is_put_on_and_taken_off() {
    let (world, place) = (World::new("s16-pin"), Place::new("s16-pin"));
    let rb = Rb::of(&world, &place);
    let id = rb.snapshot();
    let pinned = rb.good(&format!("snap pin {id}"), SNAPSHOT);
    assert_eq!(text(&pinned, "snapshot_id"), id);
    assert_eq!(pinned.get("pinned"), Some(&true.into()));
    let free = rb.good(&format!("snap unpin {id}"), SNAPSHOT);
    assert_eq!(free.get("pinned"), Some(&false.into()));
    // Its time begins when nobody holds it any more.
    let kept = rb.good("snap create --pin", SNAPSHOT);
    assert!(kept.get("expires_at").is_none());
    let line = format!("snap unpin {}", text(&kept, "snapshot_id"));
    assert!(rb.good(&line, SNAPSHOT).get("expires_at").is_some());
    let gone = SnapshotId::generate();
    let missing = rb.bad(&format!("snap pin {gone}"));
    assert_eq!(missing, ("RLB_NOT_FOUND".to_string(), 1));
}

/// Nobody would ever say what became of it, so it would stay until the disk is full.
#[test]
fn a_snapshot_by_hand_expires_unless_it_is_pinned() {
    let (world, place) = (World::new("s16-expire"), Place::new("s16-expire"));
    let rb = Rb::of(&world, &place);
    let made = rb.good("snap create", SNAPSHOT);
    assert!(made.get("expires_at").is_some_and(|at| !at.is_null()));
    rb.good("gc policy set passed_ttl_s=0", POLICY);
    let pinned = rb.good("snap create --pin", SNAPSHOT);
    let old = rb.snapshot();
    let gone = rb.good("gc run", "rollback.gc.v1");
    let gone = format!("{gone:?}");
    assert!(gone.contains(&old), "{gone}");
    assert!(!gone.contains(&text(&pinned, "snapshot_id")), "{gone}");
}

// 2. Clean-up and state.

#[test]
fn a_dry_run_of_the_clean_up_names_what_would_go_and_removes_nothing() {
    let (world, place) = (World::new("s16-gc"), Place::new("s16-gc"));
    let rb = Rb::of(&world, &place);
    rb.good("gc policy set passed_ttl_s=0", POLICY);
    let id = rb.snapshot();
    let dry = rb.good("gc run --dry-run", "rollback.gc.v1");
    assert_eq!(dry.get("would_delete"), Some(&vec![Json::from(id)].into()));
    assert_eq!(world.copies(), 1);
    rb.good("gc run", "rollback.gc.v1");
    assert_eq!(world.copies(), 0);
}

#[test]
fn a_policy_is_shown_and_changed_in_one_field() {
    let (world, place) = (World::new("s16-policy"), Place::new("s16-policy"));
    let rb = Rb::of(&world, &place);
    let old = rb.good("gc policy show", POLICY);
    let new = rb.good("gc policy set failed_ttl_s=60 protect_pinned=false", POLICY);
    assert_eq!(number(&new, "failed_ttl_s"), 60);
    assert_eq!(new.get("protect_pinned"), Some(&false.into()));
    assert_eq!(new.get("passed_ttl_s"), old.get("passed_ttl_s"));
    assert_eq!(rb.good("gc policy show", POLICY), new);
    for wrong in [
        "failed_ttl=60",
        "failed_ttl_s=soon",
        "failed_ttl_s",
        "low_watermark_pct=99",
    ] {
        let refused = rb.bad(&format!("gc policy set {wrong}"));
        assert_eq!(refused, ("RLB_USAGE".to_string(), 2), "{wrong}");
    }
    assert_eq!(rb.bad("gc policy set").1, 2);
    assert_eq!(rb.good("gc policy show", POLICY), new);
}

#[test]
fn status_says_in_one_line_how_it_is() {
    let (world, place) = (World::new("s16-status"), Place::new("s16-status"));
    let rb = Rb::of(&world, &place);
    rb.snapshot();
    let status = rb.good("status", "rollback.status.v1");
    assert_eq!(text(&status, "backend"), "btrfs");
    assert_eq!(status.get("degraded"), Some(&false.into()));
    assert_eq!(number(&status, "snapshots"), 1);
    assert_eq!(number(&status, "clones_active"), 0);
    assert!((1..=100).contains(&number(&status, "pool_free_pct")));
}

#[test]
fn without_undo_the_status_says_so_and_the_rest_is_refused() {
    let place = Place::with("s16-ext4", false);
    let pids = place.top().join("pids");
    fs::create_dir_all(&pids).unwrap();
    let clones = open(&place.dir, &Plain::new(&pids), None, &place.rows).unwrap();
    // What the test itself writes is no change of the system.
    let own = [
        pids,
        place.top().join("system"),
        place.top().join("rollback.sock"),
    ];
    let clones = clones.ignoring(own.to_vec());
    let clones = Arc::new(clones);
    let driver = Overlay::new(Arc::clone(&clones) as _, &place.dir.0);
    let service = Service::new(Arc::new(driver), None, clones, shelf(), &place.dir.0);
    let rb = serve(Arc::new(service.unwrap()).router(), &place.dir.0);
    let status = rb.good("status", "rollback.status.v1");
    assert_eq!(status.get("degraded"), Some(&true.into()));
    assert!(text(&status, "note").contains("btrfs or ZFS"));
    assert!(status.get("snapshots").is_none());
    // What becomes real cannot be taken back, and that is said before and after.
    // Files count as changed since if they are only a moment older than the clone.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let made = rb.good("clone create", CLONE);
    assert_eq!(made.get("degraded"), Some(&true.into()));
    let clone = text(&made, "clone_id");
    let empty = rb.run(&format!("clone promote {clone}"));
    assert!(empty.out.contains("nothing has run in"), "{}", empty.out);
    let new = place.top().join("other/new");
    rb.good(
        &format!("clone exec {clone} -- cp /etc/hostname {}", new.display()),
        CLONE,
    );
    assert!(!new.exists());
    let real = rb.good(&format!("clone promote {clone}"), CLONE);
    assert!(new.exists());
    assert_eq!(real.get("degraded"), Some(&true.into()));
    for line in ["snap create", "snap list", "gc run", "gc policy show"] {
        assert_eq!(rb.bad(line), ("RLB_UNSUPPORTED".to_string(), 1), "{line}");
    }
}

/// Whoever looks only at the exit code would think that there is room now.
#[test]
fn what_the_clean_up_could_not_remove_is_no_success() {
    let (world, place) = (World::new("s16-held"), Place::new("s16-held"));
    let rb = Rb::of(&world, &place);
    rb.good("gc policy set passed_ttl_s=0", POLICY);
    let id = rb.snapshot();
    world.hold(&SnapshotId::parse(&id).unwrap(), true);
    let said = rb.run("gc run");
    said.is("rollback.gc.v1", 1);
    assert_eq!(said.code, 1);
    assert!(said.out.contains("\"left\""), "{}", said.out);
}

// 3. Clones.

#[test]
fn a_clone_is_made_looked_at_and_becomes_the_system() {
    // Not in `/tmp`, which nothing is ever promoted to.
    let place = Place::below(Path::new(env!("CARGO_TARGET_TMPDIR")), "s16-clone");
    let rb = Rb::with_clones(&place);
    let said = rb.run("clone create --count=2 --ttl=600");
    said.is(CLONE, 2);
    let made: Vec<Json> = said.out.lines().map(|l| parse_json(l).unwrap()).collect();
    let (one, two) = (text(&made[0], "clone_id"), text(&made[1], "clone_id"));
    let same = rb.good(&format!("clone diff {one}"), DIFF);
    assert_eq!(number(same.get("files").unwrap(), "added"), 0);

    let tree = place.driver.tree();
    let new = tree.join("new");
    let line = format!(
        "clone exec {one} -- cp --no-clobber {}/keep {}",
        tree.display(),
        new.display()
    );
    let ran = rb.good(&line, CLONE);
    assert_eq!(number(&ran, "exit_code"), 0);
    assert!(text(&ran, "diff_handle").starts_with("objstore://"));
    let failed = rb.run(&format!("clone exec {one} -- cat /nonexistent"));
    failed.is(CLONE, 1);
    assert_eq!(failed.code, 1);
    assert!(failed.out.contains("No such file"), "{}", failed.out);
    let diff = rb.good(&format!("clone diff {one}"), DIFF);
    assert_eq!(number(diff.get("files").unwrap(), "added"), 1, "{diff:?}");
    assert!(text(&diff, "from").starts_with("snap-"));
    assert_eq!(text(&diff, "to"), one);
    assert!(!new.exists());

    let promoted = rb.good(&format!("clone promote {one}"), CLONE);
    assert_eq!(promoted.get("promoted"), Some(&true.into()));
    let safety = text(&promoted, "pre_promote_snapshot_id");
    assert_eq!(fs::read_to_string(&new).unwrap(), "orig\n");
    // With both an undo takes back this and nothing else.
    let after = text(&promoted, "after_id");
    assert!(promoted.get("became").is_some());
    assert!(rb.run("snap list").out.contains(&safety));
    rb.good(&format!("snap restore {safety} --after={after}"), UNDO);
    assert!(!new.exists());
    for clone in [&one, &two] {
        let gone = rb.good(&format!("clone destroy {clone}"), CLONE);
        assert_eq!(gone.get("destroyed"), Some(&true.into()));
    }
    let missing = rb.bad(&format!("clone diff {one}"));
    assert_eq!(missing, ("RLB_UNKNOWN_CLONE".to_string(), 1));
}

/// It is real then, but not everything that was tried is.
#[test]
fn a_promotion_that_leaves_something_out_is_no_success() {
    let place = Place::below(Path::new(env!("CARGO_TARGET_TMPDIR")), "s16-aside");
    let rb = Rb::with_clones(&place);
    let clone = text(&rb.good("clone create", CLONE), "clone_id");
    let keep = place.driver.tree().join("keep");
    rb.good(
        &format!("clone exec {clone} -- cp /etc/hostname /dev/shm/s16"),
        CLONE,
    );
    rb.good(
        &format!("clone exec {clone} -- truncate -s 1 {}", keep.display()),
        CLONE,
    );
    let said = rb.run(&format!("clone promote {clone}"));
    said.is(CLONE, 1);
    assert_eq!(said.code, 1, "{}", said.out);
    assert!(said.out.contains("\"left\""), "{}", said.out);
    assert_eq!(fs::read(keep).unwrap(), b"o");
    rb.good(&format!("clone destroy {clone}"), CLONE);
}

#[test]
fn the_options_of_a_clone_are_those_that_were_asked_for() {
    let place = Place::below(Path::new(env!("CARGO_TARGET_TMPDIR")), "s16-options");
    let rb = Rb::with_clones(&place);
    let routed = rb.bad("clone create --net=routed");
    assert_eq!(routed, ("RLB_UNSUPPORTED".to_string(), 1));
    let short = text(&rb.good("clone create --ttl=1", CLONE), "clone_id");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // Every new one makes those go whose time is over.
    let next = text(&rb.good("clone create --net=none", CLONE), "clone_id");
    assert_eq!(
        rb.bad(&format!("clone diff {short}")).0,
        "RLB_UNKNOWN_CLONE"
    );
    // What comes after the clone is for the command, `--help` too.
    let help = rb.good(&format!("clone exec {next} -- cat --help"), CLONE);
    assert!(text(&help, "output").contains("Concatenate"), "{help:?}");
    rb.good(&format!("clone destroy {next}"), CLONE);
}

#[test]
fn a_clone_can_begin_with_a_snapshot() {
    let place = Place::below(Path::new(env!("CARGO_TARGET_TMPDIR")), "s16-base");
    let rb = Rb::with_clones(&place);
    let base = rb.snapshot();
    fs::write(place.driver.tree().join("later"), "x").unwrap();
    let made = rb.good(&format!("clone create --base={base}"), CLONE);
    let clone = text(&made, "clone_id");
    let copy = place.driver.place(&clone).unwrap();
    assert!(copy.join("keep").exists() && !copy.join("later").exists());
    let diff = rb.good(&format!("clone diff {clone}"), DIFF);
    assert_eq!(text(&diff, "from"), base);
    rb.good(&format!("clone destroy {clone}"), CLONE);
}

// 4. Mistakes.

#[test]
fn a_mistake_is_named_and_nothing_is_sent() {
    let nobody = Rb("/nonexistent/rollback.sock".into());
    let (clone, snapshot) = (CloneId::generate(), SnapshotId::generate());
    for line in [
        "snap",
        "snap lst",
        "snap restore",
        "snap restore snap-1 --force",
        "snap restore --forse",
        "snap list --limit=many",
        "snap list extra",
        "snap list -- extra",
        "snap create --pin=yes",
        "snap create --count=2",
        "snap diff live",
        "clone create --count=0",
        "clone create --net=all",
        "clone promote",
        &format!("clone exec {clone}"),
        &format!("snap restore {snapshot} --force --after={snapshot}"),
        &format!("snap restore {snapshot} --keep-changed"),
        "gc",
        "gc run --force",
        "status now",
        &format!("clone promote {clone} --dry-run"),
    ] {
        assert_eq!(nobody.bad(line), ("RLB_USAGE".to_string(), 2), "{line}");
    }
    assert_eq!(
        nobody.bad("status"),
        ("RLB_BACKEND_UNAVAILABLE".to_string(), 1)
    );
    let unknown = nobody.run("snap restore --forse");
    assert!(unknown.out.contains("no option --forse"), "{}", unknown.out);
    let help = nobody.run("--help");
    assert_eq!(help.code, 0);
    assert!(help.out.contains("rb snap restore"), "{}", help.out);
}

/// An answer that is not understood is no success.
#[test]
fn an_odd_answer_is_an_error() {
    let place = Place::new("s16-odd");
    let mut router = Router::new();
    router.register("snapshot.restore", |_, _| Ok(Json::Object(Vec::new())));
    let rb = serve(router, &place.dir.0);
    let id = SnapshotId::generate();
    let odd = rb.bad(&format!("snap restore {id} --force"));
    assert_eq!(odd, ("RLB_FAILED".to_string(), 1));
}
