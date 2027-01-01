//! ST-RLB.4 on a real pool in a file. This needs root and `zfsutils-linux`:
//!
//! ```text
//! cargo test -p okham-rollback --test live_zfs -- --ignored --test-threads=1
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod changes;

use okham_core::ids::{CloneId, SnapshotId};
use okham_rollback::diff::Diff;
use okham_rollback::driver::{Backend, Change, DriverError, StorageDriver};
use okham_rollback::runner::{Output, Runner, System};
use okham_rollback::scope::Scopes;
use okham_rollback::zfs::Zfs;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// The real programs. A call that begins with these words does not happen, once. And what was
/// called so far.
#[derive(Default)]
struct Failing(Mutex<Option<String>>, Mutex<Vec<String>>);

impl Runner for Failing {
    fn run(&self, program: &str, args: &[OsString]) -> std::io::Result<Output> {
        let words: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
        let mut fail = self.0.lock().unwrap();
        self.1.lock().unwrap().push(words.join(" "));
        if fail
            .as_ref()
            .is_some_and(|fail| words.join(" ").contains(fail))
        {
            *fail = None;
            return Ok(Output {
                ok: false,
                out: Vec::new(),
                err: "cannot create: out of space".to_string(),
            });
        }
        System.run(program, args)
    }
}

/// A machine of its own: `/` is the dataset `root`, and `/srv` is `srv`.
struct Machine {
    dir: PathBuf,
    pool: String,
    runner: Arc<Failing>,
}

impl Machine {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rlb4-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let image = dir.join("image").display().to_string();
        fs::File::create(&image).unwrap().set_len(1 << 29).unwrap();
        let machine = Self {
            pool: format!("okham{name}{}", std::process::id()),
            dir,
            runner: Arc::default(),
        };
        let pool = &machine.pool;
        run(
            "zpool",
            &[
                "create",
                "-O",
                "mountpoint=none",
                "-O",
                "compression=off",
                pool,
                &image,
            ],
        );
        for (set, at) in [("root", ""), ("srv", "/srv")] {
            let at = format!("mountpoint={}/root{at}", machine.dir.display());
            run("zfs", &["create", "-o", &at, &format!("{pool}/{set}")]);
        }
        for (path, text) in [
            ("etc/hosts", "one"),
            ("srv/app", "one"),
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

    fn driver(&self) -> Zfs {
        let (root, dir) = (self.dir.join("root"), self.dir.join("pool"));
        let runner = Arc::clone(&self.runner) as Arc<dyn Runner>;
        Zfs::open(runner, &root, &dir, Scopes::default()).unwrap()
    }

    fn fail(&self, words: &str) {
        *self.runner.0.lock().unwrap() = Some(words.to_string());
    }

    /// Everything in the pool, without its name.
    fn sets(&self) -> Vec<String> {
        let list = ["list", "-H", "-r", "-t", "all", "-o", "name", &self.pool];
        let list = run("zfs", &list);
        let sets = list.lines().skip(1);
        let sets = sets.map(|set| set[self.pool.len() + 1..].to_string());
        sets.filter(|set| set != "okham").collect()
    }

    /// As a boot does it.
    fn remount(&self) {
        let root = self.at("").display().to_string();
        run("umount", &["-R", root.trim_end_matches('/')]);
        run("zfs", &["mount", "-a"]);
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        // What a test mounted inside would keep the pool.
        let _ = Command::new("umount").arg(self.at("srv/disk")).output();
        let _ = Command::new("zpool")
            .args(["destroy", "-f", &self.pool])
            .status();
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
#[ignore = "needs root and zfsutils-linux"]
fn a_snapshot_keeps_what_was_and_nobody_can_change_it() {
    let machine = Machine::new("keep");
    let driver = machine.driver();
    assert_eq!(
        (driver.backend(), driver.is_degraded()),
        (Backend::Zfs, false)
    );
    let id = SnapshotId::generate();
    let reference = driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv", "/opt"]))
        .unwrap();
    assert_eq!(reference, id.as_str());
    machine.write("etc/hosts", "two");
    machine.write("srv/app", "two");
    let old = |path: &str| driver.path_in(&reference, Path::new(path)).unwrap();
    assert_eq!(read(&old("/etc/hosts")), "one");
    assert_eq!(read(&old("/srv/app")), "one");
    assert!(!old("/opt/x").exists());
    let error = fs::write(old("/etc/hosts"), "three").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ReadOnlyFilesystem);

    // Another start of the daemon finds the same.
    let again = machine.driver();
    let path = again.path_in(&reference, Path::new("/srv/app")).unwrap();
    assert_eq!(read(&path), "one");
    assert!(again.snapshot_create(&id, &scopes(&["/etc"])).is_err());
    assert_eq!(
        read(&path),
        "one",
        "a second one of this name takes nothing away"
    );

    driver.snapshot_delete(&reference).unwrap();
    assert_eq!(machine.sets(), ["root", "srv"]);
    let gone = Err(DriverError::NotFound(reference.clone()));
    assert_eq!(driver.snapshot_delete(&reference), gone);
    assert!(driver.path_in(&reference, Path::new("/etc")).is_err());
}

/// The list of all snapshots takes longer with every one that there is.
#[test]
#[ignore = "needs root and zfsutils-linux"]
fn zfs_is_not_asked_where_a_known_snapshot_is() {
    let machine = Machine::new("known");
    let driver = machine.driver();
    let id = SnapshotId::generate();
    let reference = driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv"]))
        .unwrap();
    let old = |path: &str| driver.path_in(&reference, Path::new(path));
    machine.fail("list");
    assert_eq!(read(&old("/etc/hosts").unwrap()), "one");
    assert_eq!(read(&old("/srv/app").unwrap()), "one");
    let dir = old("/srv").unwrap().display().to_string();
    run("umount", &[&dir]);
    assert_eq!(read(&old("/srv/app").unwrap()), "one");
    assert!(machine.runner.0.lock().unwrap().take().is_some());
    run("umount", &[&dir]);
    // Another one that is mounted there is not taken for it.
    let other = format!("{}/root@{id}", machine.pool);
    run("mount", &["-t", "zfs", &other, &dir]);
    assert!(old("/srv/app").is_err());
    run("umount", &[&dir]);
    // With another name of the dataset it has to be asked.
    let set = |name: &str| format!("{}/{name}", machine.pool);
    run("zfs", &["rename", &set("srv"), &set("srv2")]);
    assert_eq!(read(&old("/srv/app").unwrap()), "one");
    driver.snapshot_delete(&reference).unwrap();
    assert!(old("/etc").is_err());
    assert_eq!(machine.sets(), ["root", "srv2"]);
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn only_datasets_with_scopes_are_kept() {
    let machine = Machine::new("some");
    let driver = machine.driver();
    let id = SnapshotId::generate();
    let reference = driver.snapshot_create(&id, &scopes(&["/srv"])).unwrap();
    assert_eq!(machine.sets(), ["root", "srv", &format!("srv@{id}")]);
    let error = driver.path_in(&reference, Path::new("/etc")).unwrap_err();
    assert!(matches!(error, DriverError::NotFound(_)), "{error}");
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn when_one_part_fails_nothing_is_left() {
    let machine = Machine::new("half");
    let driver = machine.driver();
    let id = SnapshotId::generate();
    let both = scopes(&["/etc", "/srv"]);
    for step in ["snapshot", "set okham:at"] {
        machine.fail(step);
        let error = driver.snapshot_create(&id, &both).unwrap_err();
        assert!(matches!(error, DriverError::Full(_)), "{error}");
        assert_eq!(machine.sets(), ["root", "srv"], "{step}");
    }
    driver.snapshot_create(&id, &both).unwrap();
    let before = machine.sets();
    for step in ["clone -o", "/1", "destroy -d"] {
        machine.fail(step);
        assert!(
            driver.clone_create(&CloneId::generate(), None).is_err(),
            "{step}"
        );
        assert_eq!(machine.sets(), before, "{step}");
    }
}

/// A power loss came after the snapshot and before its datasets were told apart.
#[test]
#[ignore = "needs root and zfsutils-linux"]
fn half_a_snapshot_shows_nothing_and_can_be_removed() {
    let machine = Machine::new("torn");
    let driver = machine.driver();
    let all = scopes(&["/etc", "/srv"]);
    let id = SnapshotId::generate();
    let reference = driver.snapshot_create(&id, &all).unwrap();
    run(
        "zfs",
        &["inherit", "okham:at", &format!("{}/srv@{id}", machine.pool)],
    );
    let driver = machine.driver();
    for path in ["/etc/hosts", "/srv/app"] {
        let error = driver.path_in(&reference, Path::new(path)).unwrap_err();
        assert!(matches!(error, DriverError::Failed(_)), "{error}");
    }
    assert!(driver
        .clone_create(&CloneId::generate(), Some(&reference))
        .is_err());
    assert!(driver.snapshot_diff(&reference, None).is_err());
    driver.snapshot_delete(&reference).unwrap();
    assert_eq!(machine.sets(), ["root", "srv"]);
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn a_clone_can_be_changed_and_the_system_does_not_notice() {
    let machine = Machine::new("clone");
    let driver = machine.driver();
    machine.write("etc/shared", &"y".repeat(8 << 20));
    let id = SnapshotId::generate();
    let base = driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv"]))
        .unwrap();
    machine.write("etc/hosts", "two");
    let before = machine.sets();
    for (base, expected) in [(None, "two"), (Some(base.as_str()), "one")] {
        let clone = driver.clone_create(&CloneId::generate(), base).unwrap();
        let hosts = driver.path_in(&clone, Path::new("/etc/hosts")).unwrap();
        assert_eq!(read(&hosts), expected);
        fs::write(&hosts, "x".repeat(8 << 20)).unwrap();
        assert_eq!(machine.read("etc/hosts"), "two");
        run("sync", &[]);
        if base.is_some() {
            let needed = driver.snapshot_delete(id.as_str()).unwrap_err();
            assert!(matches!(needed, DriverError::Busy(_)), "{needed}");
        }
        let freed = driver.clone_destroy(&clone).unwrap();
        assert!((8 << 20..9 << 20).contains(&freed), "{freed}");
        assert!(matches!(
            driver.clone_destroy(&clone),
            Err(DriverError::NotFound(_))
        ));
        assert_eq!(machine.sets(), before);
    }
    // Neither can be removed as the other.
    assert!(driver.clone_destroy(&base).is_err());
}

/// `zfs destroy` would unmount it and remove it.
#[test]
#[ignore = "needs root and zfsutils-linux"]
fn a_clone_that_somebody_uses_stays() {
    let machine = Machine::new("used");
    let driver = machine.driver();
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    let elsewhere = machine.dir.join("elsewhere").display().to_string();
    fs::create_dir(&elsewhere).unwrap();
    let set = format!("{}/okham/{clone}/0", machine.pool);
    run("mount", &["-t", "zfs", &set, &elsewhere]);
    let error = driver.clone_destroy(&clone).unwrap_err();
    assert!(matches!(error, DriverError::Busy(_)), "{error}");
    assert_eq!(read(&Path::new(&elsewhere).join("etc/hosts")), "one");
    run("umount", &[&elsewhere]);
    // An open file is a use too.
    let hosts = driver.path_in(&clone, Path::new("/etc/hosts")).unwrap();
    let open = fs::File::open(hosts).unwrap();
    let error = driver.clone_destroy(&clone).unwrap_err();
    assert!(matches!(error, DriverError::Busy(_)), "{error}");
    drop(open);
    driver.clone_destroy(&clone).unwrap();
    assert_eq!(machine.sets(), ["root", "srv"]);
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn a_clone_becomes_the_system_at_the_next_mount() {
    let machine = Machine::new("swap");
    let driver = machine.driver();
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    for path in ["/etc/hosts", "/srv/app"] {
        fs::write(driver.path_in(&clone, Path::new(path)).unwrap(), "two").unwrap();
    }
    // This one was made meanwhile, and only the old system has it.
    let id = SnapshotId::generate();
    let later = driver.snapshot_create(&id, &scopes(&["/etc"])).unwrap();
    let done = driver.clone_promote(&clone, &scopes(&["/etc"])).unwrap();
    assert!(done.reboot_required);
    assert_eq!(
        machine.read("etc/hosts"),
        "one",
        "nothing changes under running programs"
    );
    let replaced = done.replaced.unwrap();
    let error = driver.clone_destroy(&replaced).unwrap_err();
    assert!(matches!(error, DriverError::Busy(_)), "{error}");
    machine.remount();
    assert_eq!(machine.read("etc/hosts"), "two");
    assert_eq!(machine.read("srv/app"), "one", "nobody asked for that");
    // The later snapshot is still there, and keeps the old system.
    let old = driver.path_in(&later, Path::new("/etc/hosts")).unwrap();
    assert_eq!(read(&old), "one");
    let error = driver.clone_destroy(&replaced).unwrap_err();
    assert!(matches!(error, DriverError::Busy(_)), "{error}");
    driver.snapshot_delete(&later).unwrap();
    driver.clone_destroy(&replaced).unwrap();
    assert_eq!(machine.sets(), ["root", "srv"]);
    // And all goes on as before.
    machine.remount();
    let id = SnapshotId::generate();
    driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv"]))
        .unwrap();
    assert_eq!(
        read(
            &driver
                .path_in(id.as_str(), Path::new("/etc/hosts"))
                .unwrap()
        ),
        "two"
    );
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn a_snapshot_is_restored_and_later_ones_stay() {
    let machine = Machine::new("back");
    let driver = machine.driver();
    let both = scopes(&["/etc", "/srv"]);
    let first = driver
        .snapshot_create(&SnapshotId::generate(), &both)
        .unwrap();
    machine.write("etc/hosts", "two");
    machine.write("srv/app", "two");
    let second = driver
        .snapshot_create(&SnapshotId::generate(), &both)
        .unwrap();
    machine.write("etc/hosts", "three");
    // Whoever goes back has looked into it before.
    for reference in [&first, &second] {
        let old = driver.path_in(reference, Path::new("/etc/hosts")).unwrap();
        assert!(old.exists());
    }
    let done = driver.snapshot_restore(&first, &both).unwrap();
    machine.remount();
    assert_eq!(
        (machine.read("etc/hosts"), machine.read("srv/app")),
        ("one".into(), "one".into())
    );
    let at =
        |reference: &str, path: &str| read(&driver.path_in(reference, Path::new(path)).unwrap());
    assert_eq!(at(&first, "/etc/hosts"), "one");
    assert_eq!(at(&second, "/srv/app"), "two");
    assert_eq!(
        at(&done.replaced.unwrap(), "/etc/hosts"),
        "three",
        "nothing is lost"
    );
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn when_one_dataset_cannot_be_replaced_none_is() {
    let machine = Machine::new("both");
    let driver = machine.driver();
    let both = scopes(&["/etc", "/srv"]);
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    for path in ["/etc/hosts", "/srv/app"] {
        fs::write(driver.path_in(&clone, Path::new(path)).unwrap(), "two").unwrap();
    }
    for words in [
        format!("rename -u -- {}/srv", machine.pool),
        format!("/1-new {}/srv", machine.pool),
        format!("canmount=on {}/srv", machine.pool),
    ] {
        machine.fail(&words);
        assert!(driver.clone_promote(&clone, &both).is_err(), "{words}");
        machine.remount();
        assert_eq!(machine.read("etc/hosts"), "one", "{words}");
        assert_eq!(machine.read("srv/app"), "one", "{words}");
    }
    driver.clone_promote(&clone, &both).unwrap();
    machine.remount();
    assert_eq!(machine.read("srv/app"), "two");
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn a_dataset_with_others_in_it_is_not_replaced() {
    let machine = Machine::new("child");
    let driver = machine.driver();
    run("zfs", &["create", &format!("{}/srv/data", machine.pool)]);
    machine.write("srv/data/x", "one");
    assert_eq!(
        driver.uncovered(&scopes(&["/etc", "/srv"])).unwrap(),
        scopes(&["/srv/data"])
    );
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    let error = driver
        .clone_promote(&clone, &scopes(&["/srv"]))
        .unwrap_err();
    assert!(
        matches!(&error, DriverError::Unsupported(why) if why.contains("srv/data")),
        "{error}"
    );
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn zfs_says_itself_what_changed() {
    let machine = Machine::new("changes");
    let driver = machine.driver();
    let all = scopes(&["/etc", "/srv"]);
    machine.write("etc/old name", "one");
    let first = driver
        .snapshot_create(&SnapshotId::generate(), &all)
        .unwrap();
    machine.write("etc/hosts", "two");
    machine.write("srv/new", "one");
    fs::remove_file(machine.at("etc/old name")).unwrap();
    let second = driver
        .snapshot_create(&SnapshotId::generate(), &all)
        .unwrap();
    machine.write("etc/later", "one");
    let file = |change: &Change| match change {
        Change::Added(path) | Change::Modified(path) | Change::Deleted(path) => {
            path.file_name().is_some()
                && !machine
                    .at("")
                    .join(path.strip_prefix("/").unwrap())
                    .is_dir()
        }
    };
    let diff = |later: Option<&str>| {
        let mut changes = driver.snapshot_diff(&first, later).unwrap();
        changes.retain(file);
        changes.sort_by_key(|change| format!("{change:?}"));
        changes
    };
    let mut expected = vec![
        Change::Added("/etc/later".into()),
        Change::Added("/srv/new".into()),
        Change::Deleted("/etc/old name".into()),
        Change::Modified("/etc/hosts".into()),
    ];
    assert_eq!(diff(None), expected);
    expected.remove(0);
    assert_eq!(diff(Some(&second)), expected);
}

#[test]
#[ignore = "needs root and zfsutils-linux"]
fn the_pool_says_how_full_it_is() {
    let machine = Machine::new("usage");
    let driver = machine.driver();
    let before = driver.usage().unwrap();
    assert!((300 << 20..1 << 29).contains(&before.total), "{before:?}");
    let mut noise = vec![0; 32 << 20];
    std::io::Read::read_exact(&mut fs::File::open("/dev/urandom").unwrap(), &mut noise).unwrap();
    fs::write(machine.at("srv/big"), noise).unwrap();
    run("sync", &[]);
    let used = before.free - driver.usage().unwrap().free;
    assert!((32 << 20..36 << 20).contains(&used), "{used}");
}

/// ST-RLB.7.
#[test]
#[ignore = "needs root and zfsutils-linux"]
fn every_change_is_found_with_the_help_of_zfs_and_without() {
    let machine = Machine::new("changes");
    changes::prepare(&machine.at(""));
    let driver = machine.driver();
    let scopes = Scopes::default();
    let id = SnapshotId::generate();
    let before = driver.snapshot_create(&id, scopes.list()).unwrap();
    let find = |to: Option<&str>| Diff::between(&driver, &scopes, &before, to).unwrap();
    assert_eq!(find(None).files, []);
    let expected = changes::change(&machine.at(""));
    // ZFS is asked, but not for long. When it does not answer, all files are compared.
    machine.fail("0.3 zfs diff");
    assert_eq!(find(None).files, expected);
    assert!(machine.runner.0.lock().unwrap().is_none(), "nobody asked");
    let found = find(None);
    assert_eq!(found.files, expected);
    assert_eq!(found.uncovered, [PathBuf::from("/srv/disk")]);
    // The same between two snapshots, whatever happens after the second.
    let id = SnapshotId::generate();
    let after = driver.snapshot_create(&id, scopes.list()).unwrap();
    machine.write("etc/hosts", "three");
    machine.write("etc/later", "one");
    assert_eq!(find(Some(&after)).files, expected);
    // ZFS names only one of the names of a file.
    fs::hard_link(machine.at("etc/hosts"), machine.at("srv/../etc/aaa")).unwrap();
    let files = find(None).files;
    for path in ["/etc/aaa", "/etc/later"] {
        assert!(files.contains(&Change::Added(path.into())), "{path}");
    }
    assert!(files.contains(&Change::Modified("/etc/hosts".into())));
    assert_eq!(files.len(), expected.len() + 2);
    run("umount", &[&machine.at("srv/disk").display().to_string()]);
}

/// With 750 snapshots `zfs` needed 73 ms to name them all, and everything did that several times.
#[test]
#[ignore = "needs root and zfsutils-linux"]
fn nothing_asks_for_all_snapshots_to_find_one() {
    let machine = Machine::new("many");
    let driver = machine.driver();
    let id = SnapshotId::generate();
    let snapshot = driver
        .snapshot_create(&id, &scopes(&["/etc", "/srv"]))
        .unwrap();
    machine.write("etc/hosts", "two");
    // It does not know the snapshot yet.
    let driver = machine.driver();
    let old = driver.path_in(&snapshot, Path::new("/srv/app")).unwrap();
    assert_eq!(read(&old), "one");
    assert_eq!(driver.snapshot_diff(&snapshot, None).unwrap().len(), 1);
    let clone = driver.clone_create(&CloneId::generate(), Some(&snapshot));
    driver.clone_destroy(&clone.unwrap()).unwrap();
    driver.snapshot_delete(&snapshot).unwrap();
    let missing = driver.snapshot_delete(&snapshot);
    assert!(matches!(missing, Err(DriverError::NotFound(_))));
    for call in machine.runner.1.lock().unwrap().iter() {
        let all = call.starts_with("list -r") && call.contains("-t snapshot");
        assert!(!all, "{call}");
    }
}

/// Every mount is a unit for systemd. With 500 of them everything took longer.
#[test]
#[ignore = "needs root and zfsutils-linux"]
fn a_snapshot_is_mounted_only_while_somebody_looks_into_it() {
    let machine = Machine::new("look");
    let driver = machine.driver();
    let id = SnapshotId::generate();
    let snapshot = driver.snapshot_create(&id, &scopes(&["/etc", "/srv"]));
    let snapshot = snapshot.unwrap();
    let clone = driver.clone_create(&CloneId::generate(), Some(&snapshot));
    let clone = clone.unwrap();
    let copy = driver.path_in(&clone, Path::new("/etc/hosts")).unwrap();
    let old = |path: &str| driver.path_in(&snapshot, Path::new(path)).unwrap();
    let look = driver.look();
    let hosts = old("/etc/hosts");
    let app = old("/srv/app");
    driver.put_away();
    assert_eq!((read(&hosts), read(&app)), ("one".into(), "one".into()));
    drop(look);
    driver.put_away();
    assert!(!hosts.exists() && !app.exists());
    assert!(!machine.dir.join("pool").join(&snapshot).exists());
    // A command could be running in the clone.
    assert_eq!(read(&copy), "one");
    assert_eq!(read(&old("/etc/hosts")), "one");
}
