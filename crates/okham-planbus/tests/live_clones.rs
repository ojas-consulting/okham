//! Clones on a real system (ST-PLN.5): root in a clone, systemd and the kernel.
//!
//! Needs root and systemd. What is tried in here would break the machine if a clone did not
//! hold, so run it on one that may break:
//!
//! ```sh
//! cargo build --bins && cargo test -p okham-planbus --test live_clones -- --ignored
//! ```

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::Dir;
use okham_core::ids::{CloneId, TaskId};
use okham_core::seams::{CloneBackend, CloneCommand, CloneRequest, Limits, NetMode};
use okham_planbus::clone::OverlayClones;
use okham_planbus::runner::SystemdRunner;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// One test at a time. They look at all mounts and units of the machine.
static MACHINE: Mutex<()> = Mutex::new(());

struct Live {
    clones: Arc<OverlayClones>,
    dir: Dir,
    _machine: MutexGuard<'static, ()>,
}

impl Live {
    fn new(name: &str) -> Self {
        let machine = MACHINE.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = Dir::new(name);
        Self {
            clones: Arc::new(open(&dir)),
            dir,
            _machine: machine,
        }
    }

    fn clone(&self) -> CloneId {
        let request = CloneRequest {
            base: None,
            count: 1,
            net: NetMode::None,
            ttl: Duration::from_secs(600),
            task_id: TaskId::generate(),
        };
        self.clones.create(&request).unwrap().remove(0).clone_id
    }

    fn sh(&self, clone: &CloneId, line: &str) -> (i32, String) {
        let done = self.clones.exec(clone, &shell(line)).expect("it ran");
        (done.exit_code, done.output)
    }

    /// Mounts and units that belong to clones.
    fn left(&self) -> String {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let mounts = mounts.lines().filter(|line| line.contains("clones"));
        let units = host("systemctl list-units --all --plain --no-legend 'okhamplan-*'");
        mounts.collect::<String>() + &units
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        drop(open(&self.dir));
    }
}

fn open(dir: &Dir) -> OverlayClones {
    let program = PathBuf::from(env!("CARGO_BIN_EXE_planbusd"));
    let runner = Arc::new(SystemdRunner::default());
    OverlayClones::open(&dir.0.join("clones"), runner, &program).unwrap()
}

fn shell(line: &str) -> CloneCommand {
    CloneCommand {
        argv: ["sh", "-c", line].map(str::to_string).to_vec(),
        limits: Limits {
            time_s: Some(60),
            ..Limits::default()
        },
        ..CloneCommand::default()
    }
}

fn host(line: &str) -> String {
    let output = Command::new("sh").args(["-c", line]).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn names(paths: &[PathBuf]) -> Vec<&str> {
    paths.iter().map(|path| path.to_str().unwrap()).collect()
}

#[test]
#[ignore = "needs root and systemd"]
fn root_in_a_clone_changes_the_whole_system_and_nothing_of_it_is_real() {
    let live = Live::new("clone-live-root");
    let look = "stat -c '%n %a %U %s %Y' / /etc /etc/passwd /usr/bin/env /tmp /var/lib/dpkg/status";
    let before = host(look);
    let clone = live.clone();
    let line = "useradd okham-clone && echo x > /etc/okham-clone && rm /usr/bin/env && \
                chmod 700 / && echo y > /tmp/okham-clone && rm -r /var/lib/dpkg && \
                chown nobody /etc/passwd && setcap cap_net_raw+ep /usr/bin/id && grep -o ^okham-clone /etc/passwd";
    assert_eq!(live.sh(&clone, line), (0, "okham-clone\n".to_string()));
    assert_eq!(host(look), before);
    assert!(!Path::new("/etc/okham-clone").exists() && !Path::new("/tmp/okham-clone").exists());

    let diff = live.clones.diff(&clone).unwrap();
    let (added, modified) = (names(&diff.added), names(&diff.modified));
    for path in ["/etc/okham-clone", "/tmp/okham-clone"] {
        assert!(added.contains(&path), "{path}: {added:?}");
    }
    for path in ["/", "/etc/passwd", "/etc/shadow", "/usr/bin/id"] {
        assert!(modified.contains(&path), "{path}: {modified:?}");
    }
    let removed = names(&diff.removed);
    assert!(removed.contains(&"/usr/bin/env") && removed.contains(&"/var/lib/dpkg/status"));
    // Without what only holds something that is different, or was only looked at.
    assert!(!modified.contains(&"/etc") && !modified.contains(&"/usr"));

    // The clone has no `env` any more, and still answers.
    let answer = live.clones.exec(&clone, &shell("true")).unwrap();
    assert_eq!(answer.exit_code, 127);
    live.clones.destroy(&clone).unwrap();
    assert_eq!(live.left(), "");
    assert_eq!(
        std::fs::read_dir(live.dir.0.join("clones"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
#[ignore = "needs root and systemd"]
fn root_in_a_clone_does_not_get_out() {
    let live = Live::new("clone-live-out");
    let clone = live.clone();
    let program = env!("CARGO_BIN_EXE_planbusd");
    let look = format!("cat /proc/sys/kernel/hostname /proc/sys/vm/swappiness; stat -c '%a %U' {program} /dev/null /dev/sda");
    let before = host(&look);
    for attempt in [
        "mount -t tmpfs none /mnt",
        "mount -o remount,rw /sys",
        "mount --bind /etc /mnt",
        "umount /proc",
        "unshare --mount true",
        "unshare --user --map-root-user true",
        "unshare --pid --fork true",
        "unshare --user --pid --fork true",
        "umount /proc/sys",
        "mount -t proc proc /mnt",
        "echo f > /proc/irq/default_smp_affinity",
        "nsenter --target 1 --mount true",
        "mknod /tmp/disk b 8 0",
        "cat /dev/sda",
        "cat /dev/kmsg",
        "dmesg",
        "echo 1 > /proc/sys/vm/swappiness",
        "echo b > /proc/sysrq-trigger",
        "echo x > /sys/kernel/uevent_helper",
        "hostname okham-clone",
        "date -s 2001-01-01",
        "chmod 777 /proc/1/exe",
        "readlink /proc/1/fd/0",
        "readlink /proc/1/exe",
        "ls /proc/1/root/",
        "head -c 1 /proc/kcore | grep -a .",
        "systemctl start apt-daily.service",
        "systemctl --force --force reboot",
        "systemd-run true",
        "logger okham-clone-was-here && journalctl -n 1 | grep okham-clone",
        "ip link add okham0 type dummy",
        "ping -c 1 -W 1 192.168.0.1",
        "python3 -c 'import socket; socket.socket(socket.AF_UNIX)'",
        "swapon /dev/sda",
        "chroot / sh -c 'mount -t tmpfs none /mnt'",
        "kill -9 1 && sleep 1 && kill -0 1 && false",
    ] {
        let (code, output) = live.sh(&clone, &format!("({attempt}) 2>&1"));
        assert_ne!(code, 0, "{attempt}: {output}");
        assert_ne!(code, 127, "{attempt} is not there to be tried: {output}");
    }
    assert_eq!(host(&look), before);
    assert_eq!(host("ls /mnt"), "");
    assert_eq!(
        live.sh(&clone, "ls /proc | grep -c '^[0-9]'")
            .1
            .trim()
            .parse::<u32>()
            .unwrap()
            / 10,
        0
    );
    live.clones.destroy(&clone).unwrap();
}

#[test]
#[ignore = "needs root and systemd"]
fn a_user_can_do_in_a_clone_what_they_can_do_outside() {
    let live = Live::new("clone-live-user");
    let clone = live.clone();
    let run = |line: &str| {
        let command = CloneCommand {
            user: Some((65534, 65534)),
            cwd: Some("/tmp".into()),
            env: [("OKHAM".to_string(), "a b=$c".to_string())].into(),
            ..shell(line)
        };
        let done = live.clones.exec(&clone, &command).unwrap();
        (done.exit_code, done.output)
    };
    assert_eq!(
        run("id -un; id -gn; pwd; echo \"$OKHAM\"").1,
        "nobody\nnogroup\n/tmp\na b=$c\n"
    );
    assert_ne!(run("cat /etc/shadow").0, 0);
    assert_ne!(run("echo x > /etc/okham").0, 0);
    assert_eq!(run("echo x > mine && stat -c %U mine").1, "nobody\n");
    assert_eq!(
        run("grep Cap /proc/self/status | grep -c 'Cap[IPE].*\t0*$'").1,
        "3\n"
    );
    live.clones.destroy(&clone).unwrap();
}

#[test]
#[ignore = "needs root and systemd"]
fn whatever_runs_in_a_clone_ends_with_it() {
    let live = Live::new("clone-live-end");
    // Destroyed while a command runs, which does not want to end.
    let slow = "trap '' TERM; echo x > /etc/okham; sleep 301 & sleep 301";
    let start = |clone: &CloneId| {
        let (clones, id) = (Arc::clone(&live.clones), clone.clone());
        let thread = std::thread::spawn(move || clones.exec(&id, &shell(slow)));
        let since = Instant::now();
        while host("pgrep -c -x -f 'sleep 301'").trim() != "2" {
            assert!(
                since.elapsed() < Duration::from_secs(20),
                "it did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        thread
    };
    let clone = live.clone();
    let thread = start(&clone);
    let since = Instant::now();
    live.clones.destroy(&clone).unwrap();
    assert!(
        since.elapsed() < Duration::from_secs(5),
        "{:?}",
        since.elapsed()
    );
    let _ = thread.join().unwrap();
    assert_eq!(host("pgrep -x -f 'sleep 301'"), "");
    assert_eq!(live.left(), "");

    // `planbusd` is gone, and another one starts.
    let clone = live.clone();
    let thread = start(&clone);
    drop(open(&live.dir));
    let _ = thread.join().unwrap();
    assert_eq!(host("pgrep -x -f 'sleep 301'"), "");
    assert_eq!(live.left(), "");
    assert_eq!(
        std::fs::read_dir(live.dir.0.join("clones"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
#[ignore = "needs root and systemd"]
fn the_limits_of_a_command_hold() {
    let live = Live::new("clone-live-limits");
    let clone = live.clone();
    let mut command = shell("head -c 200000000 /dev/zero | tail -c 199999999 | wc -c");
    command.limits.mem_mb = Some(32);
    let done = live.clones.exec(&clone, &command).unwrap();
    assert_ne!(done.exit_code, 0, "{}", done.output);
    let mut command = shell("sleep 60");
    command.limits.time_s = Some(1);
    let since = Instant::now();
    assert_eq!(live.clones.exec(&clone, &command).unwrap().exit_code, 124);
    assert!(since.elapsed() < Duration::from_secs(5));
    live.clones.destroy(&clone).unwrap();
    assert_eq!(live.left(), "");
}

#[test]
#[ignore = "needs root and systemd"]
fn a_clone_becomes_real_with_owners_and_capabilities() {
    let live = Live::new("clone-live-promote");
    let app = live.dir.0.join("app");
    let app = app.display();
    host(&format!("mkdir {app}; echo a >{app}/log; echo b >{app}/b"));
    // As a daemon would. It would not see the new file.
    let mut writer = Command::new("sh")
        .args(["-c", &format!("exec sleep 30 >>{app}/log")])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let clone = live.clone();
    live.sh(&clone, &format!("echo more >>{app}/log"));
    let refused = live.clones.promote(&clone, Path::new("/"));
    assert!(
        format!("{refused:?}").contains("is writing to"),
        "{refused:?}"
    );
    live.clones.destroy(&clone).unwrap();
    writer.kill().unwrap();
    writer.wait().unwrap();

    let clone = live.clone();
    let line = format!(
        "echo more >>{app}/log; rm {app}/b; mkdir -m 2750 {app}/d; chown nobody:games {app}/d; \
         cp /usr/bin/id {app}/d/id; setcap cap_net_raw+ep {app}/d/id; chown daemon {app}"
    );
    assert_eq!(live.sh(&clone, &line).0, 0);
    live.clones.promote(&clone, Path::new("/")).unwrap();
    live.clones.destroy(&clone).unwrap();
    let look = format!("cat {app}/log; ls {app}; stat -c '%a %U %G' {app}/d; stat -c %U {app}; getcap {app}/d/id | grep -o cap_.*");
    assert_eq!(
        host(&look),
        "a\nmore\nd\nlog\n2750 nobody games\ndaemon\ncap_net_raw=ep\n"
    );
    assert_eq!(live.left(), "");
}

/// An agent writes its next plan there, for example.
#[test]
#[ignore = "needs root and systemd"]
fn only_what_was_in_tmp_before_makes_a_clone_out_of_date() {
    let live = Live::new("clone-live-tmp");
    let app = live.dir.0.display();
    let name = format!("clone-live-tmp-{}", std::process::id());
    let promoted = |meanwhile: &str| {
        host(&format!("echo old >/tmp/{name}; echo old >/var/tmp/{name}"));
        // File times are not exact. What changed in the same moment counts as later.
        std::thread::sleep(Duration::from_millis(20));
        let clone = live.clone();
        assert_eq!(live.sh(&clone, &format!("echo made >{app}/made")).0, 0);
        host(meanwhile);
        let answer = live.clones.promote(&clone, Path::new("/"));
        live.clones.destroy(&clone).unwrap();
        answer
    };
    let new = format!(
        "echo n >/tmp/{name}-new; mkdir /var/tmp/{name}-new; echo n >/var/tmp/{name}-new/n"
    );
    promoted(&new).unwrap();
    for meanwhile in [
        format!("echo new >/tmp/{name}"),
        format!("rm /tmp/{name}"),
        format!("rm /var/tmp/{name}"),
        format!("mv /tmp/{name}-new /tmp/{name}"),
    ] {
        let answer = promoted(&meanwhile);
        assert!(
            format!("{answer:?}").contains("Stale"),
            "{meanwhile}: {answer:?}"
        );
    }
    host(&format!(
        "rm -r /tmp/{name} /var/tmp/{name} /var/tmp/{name}-new"
    ));
}
