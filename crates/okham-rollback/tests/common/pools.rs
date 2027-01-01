//! Machines with btrfs or ZFS in a file (ST-RLB.8, ST-RLB.17). They need root, `btrfs-progs`,
//! `zfsutils-linux` and a loop device.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use okham_rollback::btrfs::Btrfs;
use okham_rollback::driver::StorageDriver;
use okham_rollback::runner::{Output, Runner, System};
use okham_rollback::scope::Scopes;
use okham_rollback::store::Store;
use okham_rollback::undo::Keeper;
use okham_rollback::zfs::Zfs;
use rustix::fs::{setxattr, XattrFlags};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

pub fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// This machine, but it can seem to have started again.
#[derive(Default)]
pub struct Boots(pub AtomicUsize);

impl Runner for Boots {
    fn run(&self, program: &str, args: &[OsString]) -> io::Result<Output> {
        System.run(program, args)
    }
    fn boot(&self) -> io::Result<String> {
        Ok(self.0.load(Ordering::Relaxed).to_string())
    }
}

/// The volumes of a machine.
const VOLUMES: [(&str, &str); 4] = [
    ("root", ""),
    ("srv", "/srv"),
    ("audit", "/var/log/okham/audit"),
    ("rollback", "/var/lib/okham/rollback"),
];

/// A root file system of its own, with `/srv` and what is never undone on other volumes.
pub struct Machine {
    pub zfs: bool,
    pub name: String,
    pub dir: PathBuf,
    pub boots: Arc<Boots>,
}

impl Machine {
    /// With a disk of so many megabytes.
    pub fn new(zfs: bool, name: &str, size: u64) -> Self {
        let name = format!("rlb{name}{}", std::process::id());
        // A disk in memory would be faster than any real one.
        let dir = PathBuf::from("/var/tmp").join(&name);
        for part in ["top", "root"] {
            fs::create_dir_all(dir.join(part)).unwrap();
        }
        let image = dir.join("image").display().to_string();
        fs::File::create(&image)
            .unwrap()
            .set_len(size << 20)
            .unwrap();
        let machine = Self {
            zfs,
            name,
            dir,
            boots: Arc::default(),
        };
        let root = machine.dir.join("root").display().to_string();
        if zfs {
            let pool = &machine.name;
            let options = ["mountpoint=none", "acltype=posixacl", "xattr=sa"];
            let options = options.iter().flat_map(|option| ["-O", option]);
            let args: Vec<&str> = ["create"].into_iter().chain(options).collect();
            run("zpool", &[&args[..], &[pool, &image]].concat());
            for (set, at) in VOLUMES {
                let at = format!("mountpoint={root}{at}");
                run("zfs", &["create", "-o", &at, &format!("{pool}/{set}")]);
            }
        } else {
            run("mkfs.btrfs", &["-q", &image]);
            let top = machine.dir.join("top").display().to_string();
            run("mount", &["-o", "loop,subvolid=5", &image, &top]);
            let device = run("findmnt", &["-no", "SOURCE", &top]);
            for (name, at) in VOLUMES {
                let name = format!("@{name}");
                let volume = format!("{top}/{name}");
                run("btrfs", &["-q", "subvolume", "create", &volume]);
                let at = format!("{root}{at}");
                fs::create_dir_all(&at).unwrap();
                let option = format!("subvol={name}");
                run("mount", &["-o", &option, device.trim(), &at]);
            }
            run("umount", &[&top]);
        }
        for (path, text) in [
            ("etc/hosts", "one"),
            ("etc/app/old.conf", "one"),
            ("etc/secret", "one"),
            ("usr/bin/tool", "one"),
            ("srv/site", "one"),
            ("srv/data/a/b", "one"),
            ("var/lib/okham/state", "one"),
            ("var/log/okham/audit/seg.0", "one"),
        ] {
            machine.write(path, text);
        }
        fs::hard_link(machine.at("usr/bin/tool"), machine.at("usr/bin/tool2")).unwrap();
        symlink("hosts", machine.at("etc/app/link")).unwrap();
        machine.mode("etc/secret", 0o600);
        std::os::unix::fs::chown(machine.at("etc/secret"), Some(33), Some(33)).unwrap();
        machine.mode("etc/secret", 0o4750);
        let (secret, none) = (machine.at("etc/secret"), XattrFlags::empty());
        setxattr(secret, "user.note", b"one", none).unwrap();
        machine
    }

    /// As a new Debian is: what is never undone is in no volume of its own.
    pub fn without_volumes(&self) {
        for (name, at) in &VOLUMES[2..] {
            let at = self.dir.join("root").join(&at[1..]).display().to_string();
            match self.zfs {
                true => run("zfs", &["destroy", &format!("{}/{name}", self.name)]),
                false => run("umount", &[&at]),
            };
            fs::create_dir_all(at).unwrap();
        }
    }

    pub fn at(&self, path: &str) -> PathBuf {
        self.dir.join("root").join(path)
    }

    pub fn write(&self, path: &str, text: &str) {
        fs::create_dir_all(self.at(path).parent().unwrap()).unwrap();
        fs::write(self.at(path), text).unwrap();
    }

    pub fn read(&self, path: &str) -> String {
        fs::read_to_string(self.at(path)).unwrap()
    }

    pub fn mode(&self, path: &str, mode: u32) {
        fs::set_permissions(self.at(path), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Where all volumes are. Below `/run`, so that its mounts are not taken for those of
    /// the step.
    pub fn pool(&self) -> PathBuf {
        PathBuf::from("/run").join(&self.name)
    }

    pub fn driver(&self) -> Arc<dyn StorageDriver> {
        let pool = self.pool();
        let (root, runner) = (self.dir.join("root"), Arc::clone(&self.boots));
        let scopes = Scopes::default();
        if self.zfs {
            Arc::new(Zfs::open(runner, &root, &pool, scopes).unwrap())
        } else {
            Arc::new(Btrfs::open(runner, &root, &pool, scopes).unwrap())
        }
    }

    pub fn keeper(&self) -> Keeper {
        let store = Store::open(&self.dir.join("meta.db")).unwrap();
        let runner = Arc::clone(&self.boots) as Arc<dyn Runner>;
        Keeper::new(self.driver(), runner, Scopes::default(), store)
    }

    /// What `tar` says about every file of the scopes: content, owner, mode, times, links and
    /// attributes.
    pub fn sum(&self) -> String {
        let tar = "cd \"$0\" && tar --sort=name --format=posix --numeric-owner --xattrs \
                   --xattrs-include='*' --acls --pax-option=delete=atime,delete=ctime \
                   --exclude=var/lib/okham -cf - etc usr srv var/lib | sha256sum";
        run("sh", &["-c", tar, self.at("").to_str().unwrap()])
    }

    /// Every kind of change.
    pub fn bad_step(&self) {
        self.write("etc/hosts", "broken");
        self.write("etc/new/deep/file", "one");
        self.write("usr/bin/tool", "two");
        fs::remove_file(self.at("etc/app/old.conf")).unwrap();
        fs::remove_file(self.at("srv/site")).unwrap();
        fs::remove_dir_all(self.at("srv/data")).unwrap();
        self.write("srv/data", "now a file");
        fs::remove_file(self.at("etc/app/link")).unwrap();
        symlink("/etc/passwd", self.at("etc/app/link")).unwrap();
        self.mode("etc/app", 0o700);
        std::os::unix::fs::chown(self.at("etc/secret"), Some(0), Some(0)).unwrap();
        let (secret, none) = (self.at("etc/secret"), XattrFlags::empty());
        setxattr(secret, "user.note", b"two", none).unwrap();
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let quiet = |program: &str, args: &[&str]| {
            let _ = Command::new(program).args(args).output();
        };
        let root = self.dir.join("root").display().to_string();
        let pool = self.pool().display().to_string();
        quiet("umount", &[&format!("{root}/etc/hosts")]);
        quiet("umount", &["-R", &pool]);
        if self.zfs {
            quiet("zpool", &["destroy", "-f", &self.name]);
        }
        quiet("umount", &["-R", &root]);
        // Never into something that is still mounted.
        let mounts = run("cat", &["/proc/self/mounts"]);
        for (at, dir) in [(&pool, self.pool()), (&root, self.dir.clone())] {
            if !mounts.contains(at) {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }
}

/// What is missing on this machine for a pool in a file, if anything.
pub fn missing() -> Option<String> {
    let has = |program: &str| {
        let dirs = std::env::var_os("PATH").unwrap_or_default();
        // The path of a user who is not root lacks those with `sbin` in Debian.
        let more = ["/usr/sbin", "/sbin"].map(PathBuf::from);
        std::env::split_paths(&dirs)
            .chain(more)
            .any(|dir| dir.join(program).exists())
    };
    if !rustix::process::geteuid().is_root() {
        return Some("this is not root".to_string());
    }
    for (program, package) in [
        ("mkfs.btrfs", "btrfs-progs"),
        ("zpool", "zfsutils-linux"),
        ("ldd", "libc-bin"),
    ] {
        if !has(program) {
            return Some(format!("there is no {program}, install {package}"));
        }
    }
    for (path, what) in [
        ("/run/systemd/system", "systemd does not run"),
        ("/dev/loop-control", "there are no loop devices"),
        ("/dev/zfs", "the kernel module zfs is not loaded"),
    ] {
        if !PathBuf::from(path).exists() {
            return Some(what.to_string());
        }
    }
    None
}
