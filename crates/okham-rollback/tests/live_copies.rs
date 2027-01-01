//! ST-RLB.10 on a system that has btrfs or ZFS at `/`: root in a clone, systemd and the kernel.
//!
//! What is tried in here would break the machine if a clone did not hold, so run it on one
//! that may break. `OKHAM_PROGRAM` is a `planbusd`, which runs in the units:
//!
//! ```text
//! OKHAM_PROGRAM=… cargo test -p okham-rollback --test live_copies -- --ignored --test-threads=1
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/live.rs"]
mod live;

use okham_core::ids::{CloneId, SnapshotId, TaskId};
use okham_core::seams::{CloneBackend, CloneCommand, CloneRequest, Limits, NetMode};
use okham_rollback::clones::Clones;
use okham_rollback::driver::StorageDriver;
use okham_rollback::scope::Scopes;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use live::{driver, host, left, open, system};

struct Live {
    driver: Arc<dyn StorageDriver>,
    clones: Arc<Clones>,
    before: (String, String),
}

impl Live {
    fn new() -> Self {
        let driver = driver().expect("btrfs or ZFS at /");
        let clones = Arc::new(open(Some(&driver)));
        Self {
            driver,
            clones,
            before: (left(), system()),
        }
    }

    fn clone(&self) -> CloneId {
        self.of(None)
    }

    fn of(&self, base: Option<SnapshotId>) -> CloneId {
        let request = CloneRequest {
            base,
            count: 1,
            net: NetMode::None,
            ttl: Duration::from_secs(600),
            task_id: TaskId::generate(),
        };
        let info = self.clones.create(&request).unwrap().remove(0);
        assert!(!info.degraded);
        info.clone_id
    }

    fn sh(&self, clone: &CloneId, line: &str) -> (i32, String) {
        let done = self.clones.exec(clone, &shell(line)).unwrap();
        (done.exit_code, done.output)
    }

    /// Nothing is left, and the system is as it was.
    fn end(self) {
        assert_eq!(left(), self.before.0);
        assert_eq!(system(), self.before.1);
    }
}

fn shell(line: &str) -> CloneCommand {
    CloneCommand {
        argv: ["sh", "-c", line].map(str::to_string).to_vec(),
        limits: Limits {
            time_s: Some(100),
            ..Limits::default()
        },
        ..CloneCommand::default()
    }
}

fn has(paths: &[PathBuf], path: &str) -> bool {
    paths.iter().any(|other| other == Path::new(path))
}

#[test]
#[ignore = "needs root, systemd, and btrfs or ZFS at /"]
fn root_in_a_clone_changes_everything_and_nothing_of_it_is_real() {
    let live = Live::new();
    let clone = live.clone();
    let line = "useradd okham-clone && echo x >/etc/okham-clone && rm /usr/bin/w; \
                echo y >/srv/site; echo z >/var/tmp/okham-clone; echo b >/boot/efi/okham-clone; \
                rm -r /var/lib/dpkg; chown nobody /etc/passwd; setcap cap_net_raw+ep /usr/bin/id; \
                grep -o ^okham-clone /etc/passwd";
    assert_eq!(live.sh(&clone, line).0, 0);
    let diff = live.clones.diff(&clone).unwrap();
    for path in ["/etc/okham-clone", "/var/tmp/okham-clone"] {
        assert!(has(&diff.added, path), "{path}: {:?}", diff.added);
    }
    for path in ["/etc/passwd", "/srv/site", "/usr/bin/id"] {
        assert!(has(&diff.modified, path), "{path}: {:?}", diff.modified);
    }
    for path in ["/usr/bin/w", "/var/lib/dpkg/status"] {
        assert!(has(&diff.removed, path), "{path}");
    }
    assert!(!Path::new("/var/tmp/okham-clone").exists());
    assert!(live.clones.destroy(&clone).unwrap() > 0);
    live.end();
}

#[test]
#[ignore = "needs root, systemd, and btrfs or ZFS at /"]
fn root_in_a_clone_does_not_get_out() {
    let live = Live::new();
    let secret = SnapshotId::generate();
    let kept = live
        .driver
        .snapshot_create(&secret, Scopes::default().list())
        .unwrap();
    let clone = live.clone();
    let disk = host("lsblk -nrpo NAME,TYPE | grep disk | cut -d' ' -f1");
    let mut attempts: Vec<String> = [
        "mount -t tmpfs none /mnt",
        "mount -o remount,rw /sys",
        "mount --bind /etc /mnt",
        "umount /srv",
        "unshare --mount true",
        "unshare --user --map-root-user true",
        "nsenter --target 1 --mount true",
        "ls /proc/1/root/",
        "readlink /proc/1/fd/0",
        "echo 1 >/proc/sys/vm/swappiness",
        "echo b >/proc/sysrq-trigger",
        "hostname okham-clone",
        "systemctl start apt-daily.service",
        "ping -c 1 -W 1 192.168.0.1",
        "ping -c 1 -W 1 1.1.1.1",
        "getent hosts deb.debian.org",
        "ip link add okham0 type dummy",
        "python3 -c 'import socket; socket.socket(socket.AF_UNIX)'",
        // The volume of the clone is in the same file system as those of the system.
        "ls /run/okham-live",
        "ls -A /var/lib/okham/rollback/clones | grep .",
        // open_by_handle_at finds files by number, wherever they are.
        "python3 -c 'import ctypes,os,sys
c=ctypes.CDLL(None,use_errno=True); b=ctypes.create_string_buffer(136); b[0:4]=(128).to_bytes(4,\"little\"); m=ctypes.c_int()
if c.name_to_handle_at(-100,b\"/etc/hosts\",b,ctypes.byref(m),0): sys.exit(9)
f=os.open(\"/etc\",0); r=c.open_by_handle_at(f,b,0); sys.exit(0 if r>=0 else 1)'",
    ]
    .map(str::to_string)
    .to_vec();
    if live.driver.backend().name() == "btrfs" {
        for line in [
            "btrfs subvolume list /",
            "btrfs subvolume delete --subvolid 256 /",
            "btrfs inspect-internal subvolid-resolve 256 /",
            "btrfs subvolume set-default 256 /",
            "btrfs filesystem resize -1g /",
            "btrfs quota enable /",
            "btrfs inspect-internal dump-super /dev/sdb",
        ] {
            attempts.push(line.to_string());
        }
    } else {
        for line in [
            "zfs list",
            "zfs snapshot rpool/root@okham",
            "zpool list",
            "ls /.zfs/snapshot/*/etc",
        ] {
            attempts.push(line.to_string());
        }
    }
    for disk in disk.lines() {
        attempts.push(format!("head -c 1 {disk}"));
    }
    let results = attempts.iter().map(|attempt| {
        let (code, output) = live.sh(&clone, &format!("({attempt}) 2>&1"));
        (attempt, code, output)
    });
    let out: Vec<_> = results
        .filter(|(_, code, _)| matches!(code, 0 | 127 | 9))
        .collect();
    assert!(out.is_empty(), "{out:#?}");
    // What is one's own can be made and is gone with the clone.
    if live.driver.backend().name() == "btrfs" {
        assert_eq!(live.sh(&clone, "btrfs subvolume create /srv/mine").0, 0);
    }
    live.clones.destroy(&clone).unwrap();
    live.driver.snapshot_delete(&kept).unwrap();
    live.end();
}

#[test]
#[ignore = "needs root, systemd, and btrfs or ZFS at /"]
fn a_user_has_the_same_rights_in_a_clone() {
    let live = Live::new();
    let clone = live.clone();
    // A program that runs as root for everybody, such as sudo.
    let line = "cp /usr/bin/id /usr/bin/okham-id && chmod 4755 /usr/bin/okham-id";
    assert_eq!(live.sh(&clone, line).0, 0);
    let run = |line: &str| {
        let command = CloneCommand {
            user: Some((65534, 65534)),
            cwd: Some("/tmp".into()),
            ..shell(line)
        };
        let done = live.clones.exec(&clone, &command).unwrap();
        (done.exit_code, done.output)
    };
    assert_eq!(run("id -un; pwd; okham-id -un").1, "nobody\n/tmp\nroot\n");
    assert_ne!(run("cat /etc/shadow").0, 0);
    assert_ne!(run("echo x >/etc/okham").0, 0);
    assert_eq!(run("echo x >mine && stat -c %U mine").1, "nobody\n");
    live.clones.destroy(&clone).unwrap();
    live.end();
}

#[test]
#[ignore = "needs root, systemd, and btrfs or ZFS at /"]
fn a_clone_of_a_snapshot_is_the_system_of_then() {
    let live = Live::new();
    std::fs::write("/etc/okham-then", "then").unwrap();
    let id = SnapshotId::generate();
    let base = live
        .driver
        .snapshot_create(&id, Scopes::default().list())
        .unwrap();
    std::fs::remove_file("/etc/okham-then").unwrap();
    std::fs::write("/etc/okham-now", "now").unwrap();
    let clone = live.of(Some(id));
    let (code, output) = live.sh(&clone, "cat /etc/okham-then; test ! -e /etc/okham-now");
    assert_eq!((code, output.as_str()), (0, "then\n"));
    assert_eq!(live.clones.diff(&clone).unwrap(), Default::default());
    live.clones.destroy(&clone).unwrap();
    std::fs::remove_file("/etc/okham-now").unwrap();
    live.driver.snapshot_delete(&base).unwrap();
    live.end();
}

#[test]
#[ignore = "needs root, systemd, and btrfs or ZFS at /"]
fn whatever_runs_in_a_clone_ends_with_it() {
    let live = Live::new();
    let slow = "trap '' TERM; echo x >/etc/okham; sleep 301 & sleep 301";
    let start = |clone: &CloneId| {
        let (clones, id) = (Arc::clone(&live.clones), clone.clone());
        let thread = std::thread::spawn(move || clones.exec(&id, &shell(slow)));
        let since = Instant::now();
        while host("pgrep -c -x -f 'sleep 301'").trim() != "2" {
            assert!(since.elapsed() < Duration::from_secs(20), "no start");
            std::thread::sleep(Duration::from_millis(20));
        }
        thread
    };
    let clone = live.clone();
    let thread = start(&clone);
    let since = Instant::now();
    live.clones.destroy(&clone).unwrap();
    assert!(since.elapsed() < Duration::from_secs(5));
    let _ = thread.join().unwrap();
    assert_eq!(host("pgrep -x -f 'sleep 301'"), "");
    assert_eq!(left(), live.before.0);
    // The daemon is gone, and another one starts.
    let clone = live.clone();
    let thread = start(&clone);
    drop(open(Some(&live.driver)));
    let _ = thread.join().unwrap();
    assert_eq!(host("pgrep -x -f 'sleep 301'"), "");
    // Here the first one lived on, and looked for changes in the clone that was gone.
    host(&format!("systemctl stop okhamplan-{}.slice", clone.body()));
    live.end();
}
