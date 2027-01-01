//! ST-RLB.18 — a power loss at every point, and 1,000 steps on a small disk.
//!
//! Acceptance criteria (STORIES.md):
//! - All 3 injected checkpoint kills recover to exact pre-promote or promoted state on restart.
//! - 1,000-step soak stays bounded under `85%` watermark with discarded clones reaped ≤ `60 s`.
//! - Zero pinned snapshots are lost during soak eviction.
//!
//! The kills hit a real `rollbackd` on btrfs and on ZFS, and the steps run there and on a machine
//! in a directory. A crash at every single rename is in the tests of ST-RLB.8, 9 and 12, and
//! `OKHAM_SYSTEM_TESTS=1` turns what would be skipped into a failure.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/copies.rs"]
mod copies;
#[path = "common/daemon.rs"]
mod daemon;
#[path = "common/pools.rs"]
mod pools;
mod world;

use copies::Place;
use daemon::{both, does, request, say, traces};
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::{CloneId, SnapshotId};
use okham_core::ipc::{json_object, to_json_string, IpcClient, IpcServer, Json};
use okham_core::schema::Timestamp;
use okham_core::seams::CloneBackend;
use okham_databus::wrap::Spill;
use okham_rollback::driver::StorageDriver;
use okham_rollback::policy::GcPolicy;
use okham_rollback::service::Service;
use okham_rollback::snapshot::CheckOutcome;
use okham_rollback::store::Filter;
use okham_rollback::store::{State, Store, StoreError};
use okham_rollback::undo::Keeper;
use pools::{run, Machine};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, Instant};
use world::World;

/// Every step writes this many bytes.
const STEP: usize = 1_000;

/// A daemon in this process, for a machine in a directory.
struct Daemon {
    service: Arc<Service>,
    socket: PathBuf,
}

fn call(socket: &Path, method: &str, params: Json) -> Json {
    let mut client = IpcClient::connect(socket).unwrap();
    let answer = client.call(method, Some(params)).unwrap();
    let text = to_json_string(&answer);
    assert_eq!(answer.get("ok"), Some(&true.into()), "{method}: {text}");
    answer
}

impl Daemon {
    fn of(world: &World, keeper: Keeper, place: &Place) -> Self {
        let shelf = Arc::new(|_: &str| Err::<Box<dyn Spill>, _>("no place".to_string()));
        let clones = place.again().unwrap();
        let service = Service::new(
            Arc::new(world.driver()),
            Some(keeper),
            clones,
            shelf,
            &world.0,
        );
        let service = Arc::new(service.unwrap());
        let socket = world.0.join("rollback.sock");
        let allowed = PeerAuthenticator::new(AccessPolicy::same_user());
        let server = IpcServer::bind(&socket, Arc::new(service.router()), allowed).unwrap();
        std::thread::spawn(move || server.serve());
        Self { service, socket }
    }

    fn call(&self, method: &str, params: Json) -> Json {
        call(&self.socket, method, params)
    }

    /// What a dry run names.
    fn preview(&self) -> Vec<String> {
        let answer = self.call("gc.run", json_object([("dry_run", true.into())]));
        let gone = answer.get("gc").and_then(|gc| gc.get("would_delete"));
        let Some(Json::Array(gone)) = gone else {
            panic!("{}", to_json_string(&answer));
        };
        let id = |id: &Json| id.as_str().unwrap().to_string();
        gone.iter().map(id).collect()
    }
}

/// A step that writes one file anew. What was in it is only in the snapshot then.
fn step(world: &World, keeper: &mut Keeper, n: usize, outcome: CheckOutcome) -> SnapshotId {
    let id = world.snapshot(keeper);
    mark(keeper, &id, outcome, 0);
    world.write("srv/big", &format!("{n:0STEP$}"));
    id
}

fn mark(keeper: &mut Keeper, id: &SnapshotId, outcome: CheckOutcome, hours_ago: u64) {
    if outcome != CheckOutcome::Pending {
        let ago = hours_ago * 3_600_000_000_000;
        let at = Timestamp::from_parts(Timestamp::now().wall_ns() - ago, 0);
        let policy = GcPolicy::default();
        keeper.store().mark(id, outcome, &policy, at).unwrap();
    }
}

fn there(keeper: &mut Keeper) -> Vec<SnapshotId> {
    let all = keeper.store().list(&Filter::default()).unwrap();
    all.into_iter().map(|one| one.snapshot_id).collect()
}

fn used(world: &World) -> u8 {
    world.driver().usage().unwrap().used_pct()
}

/// A disk that is as full as this now, or up to one percent more. Nothing is set aside.
fn fill(world: &World, pct: u64) {
    world.disk(1 << 40);
    world.driver().reserve(0).unwrap();
    let usage = world.driver().usage().unwrap();
    world.disk((usage.total - usage.free) * 100 / pct);
}

// 1. What a clean-up costs those who wait.

#[test]
fn a_preview_with_nothing_to_remove_asks_nobody() {
    let world = World::new("s18-none");
    let mut keeper = world.keeper();
    for n in 0..3 {
        step(&world, &mut keeper, n, CheckOutcome::Passed);
    }
    assert_eq!(keeper.gc(true, Timestamp::now()).unwrap().gone, []);
    assert_eq!(world.asked(), [0; 0]);
}

#[test]
fn a_preview_on_a_full_disk_looks_at_no_more_than_it_needs() {
    let world = World::new("s18-few");
    let mut keeper = world.keeper();
    for n in 0..80 {
        step(&world, &mut keeper, n, CheckOutcome::Passed);
    }
    fill(&world, 86);
    let said = keeper.gc(true, Timestamp::now()).unwrap();
    let asked = world.asked();
    let looked: usize = asked.iter().sum();
    assert!(
        looked <= 4 * said.gone.len(),
        "{asked:?} {}",
        said.gone.len()
    );
    let done = keeper.gc(false, Timestamp::now()).unwrap();
    assert_eq!((said.gone, said.bytes), (done.gone, done.bytes));
}

#[test]
fn a_step_does_not_wait_for_a_preview() {
    let (world, place) = (World::new("s18-wait"), Place::new("s18-wait"));
    let mut keeper = world.keeper();
    let old = step(&world, &mut keeper, 1, CheckOutcome::Failed);
    mark(&mut keeper, &old, CheckOutcome::Failed, 48);
    let daemon = Daemon::of(&world, keeper, &place);
    let (socket, (done, wait)) = (daemon.socket.clone(), channel());
    let (tell, told) = channel();
    world.meanwhile(move || {
        std::thread::spawn(move || {
            call(&socket, "snapshot.create", json_object([]));
            done.send(()).unwrap();
        });
        let finished = wait.recv_timeout(Duration::from_secs(5)).is_ok();
        tell.send(finished).unwrap();
    });
    assert_eq!(daemon.preview(), [old.to_string()]);
    assert!(told.recv().unwrap(), "it waited");
}

#[test]
fn a_preview_does_not_name_what_went_meanwhile() {
    let (world, place) = (World::new("s18-gone"), Place::new("s18-gone"));
    let mut keeper = world.keeper();
    let old = step(&world, &mut keeper, 1, CheckOutcome::Failed);
    mark(&mut keeper, &old, CheckOutcome::Failed, 48);
    let daemon = Daemon::of(&world, keeper, &place);
    let socket = daemon.socket.clone();
    world.meanwhile(move || {
        let other = std::thread::spawn(move || call(&socket, "gc.run", json_object([])));
        let start = Instant::now();
        while !other.is_finished() && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    assert_eq!(daemon.preview(), [""; 0]);
    assert_eq!(world.copies(), 0);
}

// 2. Before the disk is full.

#[test]
fn the_daemon_cleans_up_before_a_step_has_to() {
    let (world, place) = (World::new("s18-early"), Place::new("s18-early"));
    let mut keeper = world.keeper();
    for n in 0..20 {
        step(&world, &mut keeper, n, CheckOutcome::Passed);
    }
    let daemon = Daemon::of(&world, keeper, &place);
    fill(&world, 78);
    daemon.service.tend();
    assert!(used(&world) >= 78, "not without need");
    fill(&world, 82);
    daemon.service.tend();
    assert!((60..=70).contains(&used(&world)), "{}", used(&world));
}

#[test]
fn a_snapshot_on_a_nearly_full_disk_wakes_the_clean_up() {
    let (world, place) = (World::new("s18-wake"), Place::new("s18-wake"));
    let mut keeper = world.keeper();
    for n in 0..20 {
        step(&world, &mut keeper, n, CheckOutcome::Passed);
    }
    let daemon = Daemon::of(&world, keeper, &place);
    let rested = |most: u64| {
        let start = Instant::now();
        daemon.service.rest(Duration::from_millis(most));
        start.elapsed()
    };
    fill(&world, 75);
    daemon.call("snapshot.create", json_object([]));
    assert!(rested(200) >= Duration::from_millis(200));
    fill(&world, 82);
    let service = Arc::clone(&daemon.service);
    let resting = std::thread::spawn(move || service.rest(Duration::from_secs(60)));
    std::thread::sleep(Duration::from_millis(200));
    assert!(!resting.is_finished());
    daemon.call("snapshot.create", json_object([]));
    let since = Instant::now();
    while !resting.is_finished() {
        assert!(since.elapsed() < Duration::from_secs(10), "it still rests");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Once is enough.
    assert!(rested(200) >= Duration::from_millis(200));
}

#[test]
fn a_thousand_steps_never_fill_the_disk_and_lose_nothing_that_is_pinned() {
    let (world, place) = (World::new("s18-soak"), Place::new("s18-soak"));
    let mut keeper = world.keeper();
    world.disk(1 << 40);
    let mut pinned = Vec::new();
    let mut most = 0;
    // The machine itself and 30 steps fill it.
    let empty = world.driver().usage().unwrap();
    world.disk((empty.total - empty.free) + 30 * STEP as u64);
    let daemon = Daemon::of(&world, world.keeper(), &place);
    let outcomes = [
        CheckOutcome::Passed,
        CheckOutcome::Failed,
        CheckOutcome::Discarded,
    ];
    for n in 0..1_000 {
        let made = daemon.call("snapshot.create", json_object([]));
        let id = made.get("snapshot_id").and_then(Json::as_str).unwrap();
        let id = SnapshotId::parse(id).unwrap();
        if n % 250 == 50 {
            keeper.store().pin(&id, true).unwrap();
            pinned.push(id);
        } else {
            mark(&mut keeper, &id, outcomes[n % 3], 0);
        }
        world.write("srv/big", &format!("{n:0STEP$}"));
        most = most.max(used(&world));
        // As its own thread does.
        daemon.service.rest(Duration::ZERO);
        daemon.service.tend();
    }
    println!("at most {most} %");
    assert!((75..85).contains(&most), "{most} %");
    let left = there(&mut keeper);
    assert!(pinned.iter().all(|id| left.contains(id)));
    assert_eq!(world.copies(), left.len());
    for id in &pinned {
        let dir = world.driver();
        let dir = dir.path_in(id.as_str(), "/srv".as_ref()).unwrap();
        assert!(dir.exists());
    }
}

// 3. A power loss for the daemon.

/// So many files change that every part of the work takes long enough to be hit.
const FILES: usize = 1_500;
/// For each checkpoint, at different moments after it.
const KILLS: usize = 6;

fn many(machine: &Machine, text: &str) {
    for n in 0..FILES {
        machine.write(&format!("srv/many/{}/{n}", n % 7), text);
    }
}

/// Kill the daemon a moment after its journal says `wanted`, while it does `method`. Gives back
/// what the journal says then, or nothing if it was too late.
fn kill_at(
    machine: &Machine,
    mut daemon: daemon::Daemon,
    (method, params): (&'static str, Json),
    wanted: State,
    moment: Duration,
) -> Option<State> {
    let file = machine.dir.join("state/meta.db");
    // The snapshot that is made before it has an entry of its own, with the same states.
    let state_in = |file: &Path| -> Result<Option<State>, StoreError> {
        let mut entries = Store::open(file)?.unfinished()?.into_iter();
        let entry = entries.find(|entry| entry.operation == method);
        Ok(entry.map(|entry| entry.state))
    };
    // The daemon has its database for itself, so this looks at a copy. One that was made in the
    // middle of a write says nothing, and the next one is made at once.
    let look = machine.dir.join("look.db");
    let state = || {
        for end in ["", "-wal"] {
            let name = |path: &Path| PathBuf::from(format!("{}{end}", path.display()));
            std::fs::copy(name(&file), name(&look)).ok()?;
        }
        state_in(&look).ok()?
    };
    assert_eq!(state(), None);
    let socket = daemon.socket.clone();
    let asked = std::thread::spawn(move || {
        let mut client = IpcClient::connect(&socket).unwrap();
        client.call(method, Some(params)).is_ok()
    });
    while state() != Some(wanted) && !asked.is_finished() {
        std::thread::sleep(Duration::from_micros(200));
    }
    std::thread::sleep(moment);
    daemon.child.kill().unwrap();
    daemon.child.wait().unwrap();
    let answered = asked.join().unwrap();
    let state = state_in(&file).unwrap();
    assert!(state.is_none() || !answered, "it answered before the end");
    state
}

/// Try it until the daemon was killed `KILLS` times at `wanted`.
fn kill_often(wanted: State, mut attempt: impl FnMut(Duration) -> Option<State>) {
    let mut hits = 0;
    for n in 0..60_u64 {
        let state = attempt(Duration::from_millis(n % 12 * 4));
        println!("{wanted:?}: {state:?}");
        hits += usize::from(state == Some(wanted));
        if hits == KILLS {
            return;
        }
    }
    panic!("{wanted:?} was hit {hits} times");
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn an_undo_that_is_killed_is_complete_or_never_was() {
    both("kill", 1024, |machine| {
        many(machine, "one");
        let old = machine.sum();
        for wanted in [State::Preparing, State::Swapping] {
            kill_often(wanted, |moment| {
                let daemon = daemon::Daemon::start(machine);
                let id = daemon.snapshot();
                machine.bad_step();
                many(machine, "two");
                let new = machine.sum();
                let undo = json_object([("snapshot_id", id.as_str().into())]);
                let call = ("snapshot.restore", undo);
                let state = kill_at(machine, daemon, call, wanted, moment);

                let daemon = daemon::Daemon::start(machine);
                let now = machine.sum();
                match state {
                    Some(State::Preparing) => assert_eq!(now, new, "nothing had begun"),
                    _ => assert_eq!(now, old, "it was not finished"),
                }
                // Whatever became of it, the way back still works.
                daemon.undo(&id, None);
                assert_eq!(machine.sum(), old);
                state
            });
        }
    });
}

/// What the volumes of a machine or of a clone have.
fn content(root: &Path, srv: &Path) -> String {
    let tar = "for dir in \"$0/etc\" \"$0/usr\" \"$1\"; do cd \"$dir\"; \
               tar --sort=name --format=posix --numeric-owner --xattrs --acls \
               --pax-option=delete=atime,delete=ctime -cf - . | sha256sum; done";
    let [root, srv] = [root, srv].map(|dir| dir.to_str().unwrap());
    run("sh", &["-ec", tar, root, srv])
}

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_promotion_that_is_killed_is_complete_or_never_was() {
    both("real", 1024, |machine| {
        many(machine, "one");
        let old = machine.sum();
        let volumes = || content(&machine.at(""), &machine.at("srv"));
        let before = volumes();
        for wanted in [State::Preparing, State::Promoting] {
            kill_often(wanted, |moment| {
                let daemon = daemon::Daemon::start(machine);
                let safety = daemon.snapshot();
                let clones = daemon.clones();
                let clone = clones.create(&request(None)).unwrap().remove(0).clone_id;
                does(
                    &clones,
                    &clone,
                    "rm /srv/site; echo x >/etc/of-the-clone; echo three >/etc/hosts; \
                     for file in /srv/many/*/*; do echo three >$file; done",
                );
                let place = if machine.zfs { "" } else { "@okham/clones/" };
                let parts = machine.driver().clone_volumes(&format!("{place}{clone}"));
                let parts = parts.unwrap();
                let part = |at: &str| {
                    let part = parts.iter().find(|(place, _)| place == Path::new(at));
                    part.unwrap().1.clone()
                };
                let new = content(&part("/"), &part("/srv"));
                assert_ne!(new, before);
                let params = || json_object([("clone_id", clone.as_str().into())]);
                let call = ("clone.promote", params());
                let state = kill_at(machine, daemon, call, wanted, moment);

                let daemon = daemon::Daemon::start(machine);
                let is_new = daemon.good("clone.promoted", params());
                let is_new = is_new.get("promoted") == Some(&true.into());
                assert_eq!(is_new, state != Some(State::Preparing));
                match is_new {
                    true => assert_eq!(volumes(), new, "it was not finished"),
                    false => assert_eq!(machine.sum(), old, "nothing had begun"),
                }
                // Only one that became the system outlives the daemon, so that one can ask.
                if is_new {
                    daemon.clones().destroy(&clone).unwrap();
                }
                assert_eq!(traces(machine), [""; 0]);
                daemon.undo(&safety, None);
                assert_eq!(machine.sum(), old);
                state
            });
        }
    });
}

// 4. A thousand steps on a real disk.

#[test]
#[ignore = "needs root, btrfs-progs and zfsutils-linux"]
fn a_thousand_steps_on_a_small_disk_never_fill_it() {
    const BIG: usize = 8 << 20;
    both("soak", 1024, |machine| {
        let daemon = daemon::Daemon::start(machine);
        let driver = machine.driver();
        let used = || {
            let usage = driver.usage().unwrap();
            100.0 - 100.0 * usage.free as f64 / usage.total as f64
        };
        let mut noise = std::fs::File::open("/dev/urandom").unwrap();
        let mut write = |n: usize| {
            let mut big = vec![0; BIG];
            noise.read_exact(&mut big).unwrap();
            big[..8].copy_from_slice(&n.to_le_bytes());
            let mut file = std::fs::File::create(machine.at("srv/big")).unwrap();
            // A full disk is an error here.
            file.write_all(&big).unwrap();
            file.sync_all().unwrap();
        };
        let (mut most, mut last, mut cleaned) = (0.0_f64, 0.0_f64, Vec::new());
        let (mut pinned, mut left_alone, mut late) = (Vec::new(), Vec::new(), 0.0_f64);
        let mut times = Vec::new();
        let home = machine.dir.join("state/clones");
        let mut look = |left_alone: &mut Vec<(CloneId, Instant)>| {
            left_alone.retain(|(clone, over): &(CloneId, Instant)| {
                late = late.max(over.elapsed().as_secs_f64());
                home.join(clone.as_str()).exists()
            });
        };
        write(0);
        for n in 1..=1_000 {
            let since = Instant::now();
            let id = daemon.snapshot();
            times.push(since.elapsed());
            let now = used();
            if now + 5.0 < last {
                cleaned.push(now);
            }
            if n % 100 == 50 {
                let pin = [("snapshot_id", id.as_str().into()), ("pinned", true.into())];
                daemon.good("snapshot.pin", json_object(pin));
                pinned.push((id.clone(), n - 1));
            }
            if n % 25 == 0 {
                // Somebody tries something, and never comes back.
                let mut short = request(None);
                short.ttl = Duration::from_secs(1);
                let clone = daemon.clones().create(&short).unwrap().remove(0).clone_id;
                left_alone.push((clone, Instant::now() + Duration::from_secs(1)));
            }
            write(n);
            last = used();
            most = most.max(last);
            if n % 40 == 0 {
                daemon.undo(&id, None);
                let big = std::fs::read(machine.at("srv/big")).unwrap();
                assert_eq!(big[..8], (n - 1).to_le_bytes(), "after the undo of {n}");
                write(n);
            }
            daemon.mark(&id, ["passed", "failed", "discarded"][n % 3]);
            look(&mut left_alone);
        }
        while !left_alone.is_empty() && Instant::now() < left_alone[0].1 + Duration::from_secs(90) {
            std::thread::sleep(Duration::from_millis(200));
            look(&mut left_alone);
        }
        assert_eq!(left_alone.len(), 0, "clones that nobody removed");
        times.sort();
        say(&format!(
            "{}: at most {most:.1} % full, after a clean-up at most {:.1} %, {} clean-ups, \
             clones went after at most {late:.0} s, snapshot p50 {:?}, p95 {:?}, max {:?}",
            if machine.zfs { "zfs" } else { "btrfs" },
            cleaned.iter().copied().fold(0.0, f64::max),
            cleaned.len(),
            times[499],
            times[949],
            times[999],
        ));
        assert!(most < 85.0, "{most} %");
        assert!(
            cleaned.len() > 5 && cleaned.iter().all(|pct| *pct < 71.0),
            "{cleaned:?}"
        );
        assert!(late <= 60.0, "{late} s");
        for (id, n) in &pinned {
            let big = driver.path_in(
                &driver.reference(&SnapshotId::parse(id).unwrap()),
                Path::new("/srv/big"),
            );
            assert_eq!(std::fs::read(big.unwrap()).unwrap()[..8], n.to_le_bytes());
        }
        driver.put_away();
        assert_eq!(traces(machine), [""; 0]);
        pinned.len()
    });
}
