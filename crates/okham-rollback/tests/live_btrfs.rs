//! ST-RLB.3 on a real btrfs in a file. This needs root, `btrfs-progs` and a loop device:
//!
//! ```text
//! cargo test -p okham-rollback --test live_btrfs -- --ignored --test-threads=1
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod changes;

use okham_core::ids::{CloneId, SnapshotId};
use okham_rollback::btrfs::Btrfs;
use okham_rollback::diff::Diff;
use okham_rollback::driver::{Backend, DriverError, StorageDriver};
use okham_rollback::runner::{Output, Runner, System};
use okham_rollback::scope::Scopes;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// The real programs. The call with the number in `fail` does not happen.
struct Failing {
    calls: AtomicUsize,
    fail: AtomicUsize,
}

impl Runner for Failing {
    fn run(&self, program: &str, args: &[OsString]) -> std::io::Result<Output> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        if call == self.fail.load(Ordering::Relaxed) {
            return Ok(Output {
                ok: false,
                out: Vec::new(),
                err: "ERROR: cannot snapshot: No space left on device".to_string(),
            });
        }
        System.run(program, args)
    }
}

/// A machine of its own: `/` is the subvolume `@rootfs`, and `/srv` is `@srv`.
struct Machine {
    dir: PathBuf,
    runner: Arc<Failing>,
}

impl Machine {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rlb3-{name}-{}", std::process::id()));
        for part in ["top", "root"] {
            fs::create_dir_all(dir.join(part)).unwrap();
        }
        let image = dir.join("image").display().to_string();
        fs::File::create(&image).unwrap().set_len(1 << 29).unwrap();
        run("mkfs.btrfs", &["-q", &image]);
        let runner = Arc::new(Failing {
            calls: AtomicUsize::new(0),
            fail: AtomicUsize::new(0),
        });
        let machine = Self { dir, runner };
        let top = machine.dir.join("top").display().to_string();
        run("mount", &["-o", "loop,subvolid=5", &image, &top]);
        let device = run("findmnt", &["-no", "SOURCE", &top]);
        for (subvolume, at) in [("@rootfs", ""), ("@srv", "/srv")] {
            run(
                "btrfs",
                &["-q", "subvolume", "create", &format!("{top}/{subvolume}")],
            );
            let at = format!("{}{at}", machine.dir.join("root").display());
            fs::create_dir_all(&at).unwrap();
            let option = format!("subvol={subvolume}");
            run("mount", &["-o", &option, device.trim(), &at]);
        }
        run("umount", &[&top]);
        for (path, text) in [
            ("etc/hosts", "one"),
            ("srv/app", "one"),
            ("root/notes", "one"),
            ("var/lib/okham/state", "one"),
        ] {
            machine.write(path, text);
        }
        machine
    }

    fn at(&self, path: &str) -> PathBuf {
        self.dir.join("root").join(path)
    }

    fn write(&self, path: &str, text: &str) {
        fs::create_dir_all(self.at(path).parent().unwrap()).unwrap();
        fs::write(self.at(path), text).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.at(path)).unwrap()
    }

    fn driver(&self) -> Btrfs {
        let (root, pool) = (self.dir.join("root"), self.dir.join("pool"));
        let runner = Arc::clone(&self.runner) as Arc<dyn Runner>;
        Btrfs::open(runner, &root, &pool, Scopes::default()).unwrap()
    }

    fn fail_next(&self, n: usize) {
        let calls = self.runner.calls.load(Ordering::Relaxed);
        self.runner.fail.store(calls + n, Ordering::Relaxed);
    }

    /// All subvolumes.
    fn subvolumes(&self) -> Vec<String> {
        let list = run(
            "btrfs",
            &["subvolume", "list", self.at("").to_str().unwrap()],
        );
        let path = |line: &str| line.split_once(" path ").unwrap().1.to_string();
        list.lines().map(path).collect()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        for part in ["pool", "top", "root/srv", "root"] {
            let _ = Command::new("umount")
                .args(["-R", "-q"])
                .arg(self.dir.join(part))
                .status();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn scopes(list: &[&str]) -> Vec<PathBuf> {
    list.iter().map(PathBuf::from).collect()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn a_snapshot_keeps_what_was_and_nobody_can_change_it() {
    let machine = Machine::new("keep");
    let driver = machine.driver();
    assert_eq!(
        (driver.backend(), driver.is_degraded()),
        (Backend::Btrfs, false)
    );
    let id = SnapshotId::generate();
    let reference = driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv", "/opt"]))
        .unwrap();
    assert_eq!(reference, format!("@okham/snaps/{id}"));
    machine.write("etc/hosts", "two");
    machine.write("srv/app", "two");
    let old = |path: &str| driver.path_in(&reference, Path::new(path)).unwrap();
    assert_eq!(read(&old("/etc/hosts")), "one");
    assert_eq!(read(&old("/srv/app")), "one");
    assert!(!old("/opt/x").exists());
    // Not even root can write to it.
    let error = fs::write(old("/etc/hosts"), "three").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ReadOnlyFilesystem);
    // Old programs with old holes must not be there for everybody.
    let pool = fs::metadata(machine.dir.join("pool/@okham")).unwrap();
    assert_eq!(pool.permissions().mode() & 0o777, 0o700);

    // Another start of the daemon finds the same.
    let again = machine.driver();
    let pool = machine.dir.join("pool").display().to_string();
    assert_eq!(run("findmnt", &["-n", &pool]).lines().count(), 1);
    let path = again.path_in(&reference, Path::new("/srv/app")).unwrap();
    assert_eq!(read(&path), "one");
    assert!(matches!(
        again.snapshot_create(&id, &scopes(&["/etc"])),
        Err(DriverError::Failed(_))
    ));
    assert_eq!(
        read(&path),
        "one",
        "a second one of this name takes nothing away"
    );

    driver.snapshot_delete(&reference).unwrap();
    assert_eq!(machine.subvolumes(), ["@rootfs", "@srv"]);
    let gone = Err(DriverError::NotFound(reference.clone()));
    assert_eq!(driver.snapshot_delete(&reference), gone);
    assert!(driver.path_in(&reference, Path::new("/etc")).is_err());
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn the_room_of_a_removed_snapshot_is_free_at_once() {
    let machine = Machine::new("settle");
    let driver = machine.driver();
    let srv = scopes(&["/srv"]);
    let mut all = Vec::new();
    for n in 0..6_u8 {
        fs::write(machine.at("srv/big"), vec![n; 20 << 20]).unwrap();
        all.push(
            driver
                .snapshot_create(&SnapshotId::generate(), &srv)
                .unwrap(),
        );
    }
    fs::write(machine.at("srv/big"), "small").unwrap();
    driver.settle().unwrap();
    for reference in all {
        let before = driver.usage().unwrap().free;
        let start = Instant::now();
        driver.snapshot_delete(&reference).unwrap();
        driver.settle().unwrap();
        // btrfs itself begins only after up to 30 seconds.
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        let freed = driver.usage().unwrap().free - before;
        assert!(freed >= 19 << 20, "{freed}");
    }
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn what_removing_a_few_of_many_would_free_is_found_out_quickly() {
    let machine = Machine::new("few");
    let driver = machine.driver();
    let srv = scopes(&["/srv"]);
    let mut all = Vec::new();
    for n in 0..24_u8 {
        // Every state has 4 MB of its own, and shares 8 MB with the next one.
        fs::write(machine.at("srv/own"), vec![n; 4 << 20]).unwrap();
        if n % 2 == 0 {
            fs::write(machine.at("srv/two"), vec![n; 8 << 20]).unwrap();
        }
        let id = SnapshotId::generate();
        all.push(driver.snapshot_create(&id, &srv).unwrap());
    }
    // A clone needs what it began with.
    let clone = driver.clone_create(&CloneId::generate(), Some(&all[20]));
    clone.unwrap();
    let mb = |some: &[usize]| {
        let some: Vec<String> = some.iter().map(|n| all[*n].clone()).collect();
        let calls = machine.runner.calls.load(Ordering::Relaxed);
        let free = driver.would_free(&some).unwrap();
        let calls = machine.runner.calls.load(Ordering::Relaxed) - calls;
        assert!(calls <= 5 + 3 * some.len(), "{calls}");
        free.iter().map(|bytes| bytes >> 20).collect::<Vec<_>>()
    };
    assert_eq!(mb(&[0]), [4]);
    assert_eq!(mb(&[5]), [4]);
    assert_eq!(mb(&[4, 5, 9, 8]), [4, 16, 20, 32]);
    assert_eq!(mb(&[20, 21]), [0, 4]);
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn only_volumes_with_scopes_are_kept() {
    let machine = Machine::new("some");
    let driver = machine.driver();
    let id = SnapshotId::generate();
    let reference = driver.snapshot_create(&id, &scopes(&["/srv"])).unwrap();
    assert_eq!(machine.subvolumes().len(), 3);
    let error = driver.path_in(&reference, Path::new("/etc")).unwrap_err();
    assert!(matches!(error, DriverError::NotFound(_)), "{error}");
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn when_one_part_fails_nothing_is_left() {
    let machine = Machine::new("half");
    let driver = machine.driver();
    machine.fail_next(2);
    let id = SnapshotId::generate();
    let error = driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv"]))
        .unwrap_err();
    assert!(matches!(error, DriverError::Full(_)), "{error}");
    assert_eq!(machine.subvolumes(), ["@rootfs", "@srv"]);
    // So the same name can be used again.
    driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv"]))
        .unwrap();
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn a_clone_can_be_changed_and_the_system_does_not_notice() {
    let machine = Machine::new("clone");
    let driver = machine.driver();
    machine.write("etc/shared", &"y".repeat(8 << 20));
    let id = SnapshotId::generate();
    let base = driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv"]))
        .unwrap();
    machine.write("etc/hosts", "two");
    for (base, expected) in [(None, "two"), (Some(base.as_str()), "one")] {
        let clone = driver.clone_create(&CloneId::generate(), base).unwrap();
        let hosts = driver.path_in(&clone, Path::new("/etc/hosts")).unwrap();
        assert_eq!(read(&hosts), expected);
        fs::write(&hosts, "x".repeat(8 << 20)).unwrap();
        assert_eq!(machine.read("etc/hosts"), "two");
        run("sync", &["-f", hosts.to_str().unwrap()]);
        // A program in the clone could have made one of its own.
        let own = driver.path_in(&clone, Path::new("/srv/own")).unwrap();
        run(
            "btrfs",
            &["-q", "subvolume", "create", own.to_str().unwrap()],
        );
        let freed = driver.clone_destroy(&clone).unwrap();
        assert!((8 << 20..9 << 20).contains(&freed), "{freed}");
        assert!(matches!(
            driver.clone_destroy(&clone),
            Err(DriverError::NotFound(_))
        ));
    }
    assert_eq!(machine.subvolumes().len(), 4, "two live and two kept");
    // Neither can be removed as the other.
    assert!(driver.clone_destroy(&base).is_err());
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn a_clone_becomes_the_system_at_the_next_mount() {
    let machine = Machine::new("swap");
    let driver = machine.driver();
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    let hosts = driver.path_in(&clone, Path::new("/etc/hosts")).unwrap();
    fs::write(&hosts, "two").unwrap();
    let done = driver.clone_promote(&clone, &scopes(&["/etc"])).unwrap();
    assert!(done.reboot_required);
    assert_eq!(
        machine.read("etc/hosts"),
        "one",
        "nothing changes under running programs"
    );
    // It is still what runs.
    let replaced = done.replaced.unwrap();
    let error = driver.clone_destroy(&replaced).unwrap_err();
    assert!(matches!(error, DriverError::Busy(_)), "{error}");
    let root = machine.at("").display().to_string();
    let device = run(
        "findmnt",
        &["-no", "SOURCE", "-v", root.trim_end_matches('/')],
    );
    // A service with a view of its own, as systemd starts many.
    let mut service = Command::new("unshare")
        .args(["-m", "--propagation", "private", "sleep", "60"])
        .spawn()
        .unwrap();
    let ours = fs::read_link("/proc/self/ns/mnt").unwrap();
    let theirs = PathBuf::from(format!("/proc/{}/ns/mnt", service.id()));
    while fs::read_link(&theirs).unwrap() == ours {
        std::thread::yield_now();
    }
    run("umount", &["-R", &root]);
    run("mount", &["-o", "subvol=@rootfs", device.trim(), &root]);
    assert_eq!(machine.read("etc/hosts"), "two");
    let busy = driver.clone_destroy(&replaced);
    service.kill().unwrap();
    service.wait().unwrap();
    assert!(matches!(busy, Err(DriverError::Busy(_))), "{busy:?}");
    driver.clone_destroy(&replaced).unwrap();
    assert_eq!(machine.subvolumes(), ["@srv", "@rootfs"]);
}

/// `/srv` as a subvolume that is mounted nowhere, as `systemd-tmpfiles` makes them.
#[test]
#[ignore = "needs root and btrfs-progs"]
fn a_volume_that_is_not_mounted_is_replaced_at_once() {
    let machine = Machine::new("nested");
    run("umount", &[machine.at("srv").to_str().unwrap()]);
    fs::remove_dir(machine.at("srv")).unwrap();
    run(
        "btrfs",
        &[
            "-q",
            "subvolume",
            "create",
            machine.at("srv").to_str().unwrap(),
        ],
    );
    machine.write("srv/app", "one");
    let driver = machine.driver();
    let id = SnapshotId::generate();
    let reference = driver.snapshot_create(&id, &scopes(&["/srv"])).unwrap();
    machine.write("srv/app", "two");
    let done = driver
        .snapshot_restore(&reference, &scopes(&["/srv"]))
        .unwrap();
    assert!(!done.reboot_required);
    assert_eq!(machine.read("srv/app"), "one");
    // What was replaced is not lost.
    let replaced = done.replaced.unwrap();
    let path = driver.path_in(&replaced, Path::new("/srv/app")).unwrap();
    assert_eq!(read(&path), "two");
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn what_no_snapshot_has_is_named_and_not_lost_in_a_swap() {
    let machine = Machine::new("inside");
    let driver = machine.driver();
    let all = scopes(&["/etc", "/srv", "/var/lib"]);
    assert_eq!(driver.uncovered(&all).unwrap(), scopes(&[]));
    for path in ["var/lib/machines", "var/lib/okham/rollback", "root/own"] {
        run(
            "btrfs",
            &[
                "-q",
                "subvolume",
                "create",
                machine.at(path).to_str().unwrap(),
            ],
        );
    }
    fs::create_dir(machine.at("srv/disk")).unwrap();
    run(
        "mount",
        &["-t", "tmpfs", "x", machine.at("srv/disk").to_str().unwrap()],
    );
    let named = scopes(&["/srv/disk", "/var/lib/machines"]);
    assert_eq!(driver.uncovered(&all).unwrap(), named);

    // An empty one is no loss. The others would be empty after the swap.
    machine.write("var/lib/machines/image", "one");
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    let error = driver
        .clone_promote(&clone, &scopes(&["/etc"]))
        .unwrap_err();
    assert!(
        matches!(&error, DriverError::Unsupported(why) if why.contains("/var/lib/machines")),
        "{error}"
    );
    fs::remove_file(machine.at("var/lib/machines/image")).unwrap();
    driver.clone_promote(&clone, &scopes(&["/etc"])).unwrap();
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn a_scope_that_btrfs_cannot_keep_is_refused() {
    let machine = Machine::new("other");
    let driver = machine.driver();
    let refused = |scope: &str, why: &str| {
        let id = SnapshotId::generate();
        let error = driver.snapshot_create(&id, &scopes(&["/etc", scope]));
        let error = error.unwrap_err();
        assert!(matches!(&error, DriverError::Unsupported(_)), "{error}");
        let text = error.to_string();
        assert!(text.contains(scope) && text.contains(why), "{text}");
        assert_eq!(machine.subvolumes(), ["@rootfs", "@srv"]);
    };
    // Another btrfs, which looks the same in every way but one.
    let other = machine.dir.join("other").display().to_string();
    fs::File::create(&other).unwrap().set_len(1 << 28).unwrap();
    run("mkfs.btrfs", &["-q", &other]);
    fs::create_dir_all(machine.at("opt")).unwrap();
    let opt = machine.at("opt").display().to_string();
    run("mount", &["-o", "loop", &other, &opt]);
    refused("/opt", "another file system");
    run("umount", &[&opt]);
    // A directory of a subvolume, mounted alone.
    machine.write("srv/part/x", "one");
    let part = machine.at("srv/part").display().to_string();
    run("mount", &["--bind", &part, &opt]);
    refused("/opt", "a part of a subvolume");
}

/// The snapshot has only what is under it.
#[test]
#[ignore = "needs root and btrfs-progs"]
fn a_scope_with_something_mounted_over_it_is_named() {
    let machine = Machine::new("over");
    fs::create_dir_all(machine.at("opt")).unwrap();
    let (etc, opt) = (machine.at("etc"), machine.at("opt"));
    run(
        "mount",
        &["--bind", etc.to_str().unwrap(), opt.to_str().unwrap()],
    );
    let uncovered = machine
        .driver()
        .uncovered(&scopes(&["/etc", "/opt", "/srv"]));
    assert_eq!(uncovered.unwrap(), scopes(&["/opt"]));
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn when_one_volume_cannot_be_replaced_none_is() {
    let machine = Machine::new("both");
    let driver = machine.driver();
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    for path in ["/etc/hosts", "/srv/app"] {
        fs::write(driver.path_in(&clone, Path::new(path)).unwrap(), "two").unwrap();
    }
    let srv = machine.at("srv").display().to_string();
    run("chattr", &["+i", &srv]);
    let failed = driver.clone_promote(&clone, &scopes(&["/etc", "/srv"]));
    run("chattr", &["-i", &srv]);
    assert!(failed.is_err());
    for path in ["/etc/hosts", "/srv/app"] {
        let path = driver.path_in(&clone, Path::new(path)).unwrap();
        assert_eq!(read(&path), "two", "the clone has its own place again");
    }
    driver
        .clone_promote(&clone, &scopes(&["/etc", "/srv"]))
        .unwrap();
    let path = driver.path_in(&clone, Path::new("/srv/app")).unwrap();
    assert_eq!(read(&path), "one");
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn the_pool_says_how_full_it_is() {
    let machine = Machine::new("usage");
    let driver = machine.driver();
    let before = driver.usage().unwrap();
    assert_eq!(before.total, 1 << 29);
    machine.write("srv/big", &"x".repeat(32 << 20));
    run("sync", &["-f", machine.at("srv").to_str().unwrap()]);
    let after = driver.usage().unwrap();
    let used = before.free - after.free;
    assert!((32 << 20..36 << 20).contains(&used), "{used}");
}

/// ST-RLB.7.
#[test]
#[ignore = "needs root and btrfs-progs"]
fn every_change_is_found_by_comparing_all_files() {
    let machine = Machine::new("changes");
    changes::prepare(&machine.at(""));
    let driver = machine.driver();
    let scopes = Scopes::default();
    let id = SnapshotId::generate();
    let before = driver.snapshot_create(&id, scopes.list()).unwrap();
    let find = |to: Option<&str>| Diff::between(&driver, &scopes, &before, to).unwrap();
    assert_eq!(find(None).files, []);
    let expected = changes::change(&machine.at(""));

    let found = find(None);
    assert_eq!(found.files, expected);
    assert_eq!(found.uncovered, [PathBuf::from("/srv/disk")]);
    // The same between two snapshots, whatever happens after the second.
    let id = SnapshotId::generate();
    let after = driver.snapshot_create(&id, scopes.list()).unwrap();
    machine.write("etc/hosts", "three");
    machine.write("etc/later", "one");
    assert_eq!(find(Some(&after)).files, expected);
    run("umount", &[&machine.at("srv/disk").display().to_string()]);
}
