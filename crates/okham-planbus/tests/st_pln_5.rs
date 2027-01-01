//! ST-PLN.5 — disposable clones of the system.
//!
//! Acceptance criteria (STORIES.md):
//! - Mutations inside a preview clone never modify the underlying lowerdir.
//! - `diff` reports added/modified/deleted upperdir paths accurately.
//! - `destroy` unmounts cleanly and removes upper/work dirs leaving zero leaks; reports
//!   `degraded: true`.
//!
//! The mounts are real: `unshare` gives the user of the test a namespace where they are
//! allowed. What only systemd and root can show is in `live_clones.rs`.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{Dir, Namespaces, Plain};
use okham_core::ids::{CloneId, SnapshotId, TaskId};
use okham_core::seams::{CloneBackend, CloneCommand, CloneRequest, Limits, NetMode, SeamError};
use okham_planbus::clone::OverlayClones;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

struct Place {
    dir: Dir,
    clones: OverlayClones,
}

impl Place {
    fn new(name: &str) -> Self {
        let dir = Dir::new(name);
        std::fs::create_dir_all(dir.0.join("tree/sub/deep")).unwrap();
        for (file, text) in [
            ("keep", "orig\n"),
            ("gone", "x"),
            ("same", "same"),
            ("mode", "m"),
            ("sub/a", "a"),
            ("sub/deep/b", "b"),
        ] {
            std::fs::write(dir.0.join("tree").join(file), text).unwrap();
        }
        let clones = open(&dir);
        Self { dir, clones }
    }

    fn tree(&self) -> PathBuf {
        self.dir.0.join("tree")
    }

    fn clone(&self) -> CloneId {
        let mut made = self.clones.create(&request(1)).expect("a clone");
        let info = made.remove(0);
        assert!(info.degraded);
        info.clone_id
    }

    /// Exit code and output of a line of shell in the tree.
    fn sh(&self, clone: &CloneId, line: &str) -> (i32, String) {
        let done = self
            .clones
            .exec(clone, &self.command(line))
            .expect("it ran");
        (done.exit_code, done.output)
    }

    fn command(&self, line: &str) -> CloneCommand {
        CloneCommand {
            argv: ["sh", "-c", line].map(str::to_string).to_vec(),
            cwd: Some(self.tree()),
            limits: Limits {
                time_s: Some(20),
                ..Limits::default()
            },
            ..CloneCommand::default()
        }
    }

    /// Everything about the tree on the host.
    fn state(&self) -> String {
        let find = "find . -printf '%p %y %m %s %T@ %l\\n' | sort; find . -type f | sort | xargs sha256sum";
        let output = std::process::Command::new("sh")
            .args(["-c", find])
            .current_dir(self.tree())
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    }

    fn left(&self) -> usize {
        std::fs::read_dir(self.dir.0.join("clones"))
            .unwrap()
            .count()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // Only root in a namespace can remove what overlayfs has made.
        drop(open(&self.dir));
    }
}

fn open(dir: &Dir) -> OverlayClones {
    let runner = Namespaces(Plain::new(&dir.0), dir.0.canonicalize().unwrap());
    let program = PathBuf::from(env!("CARGO_BIN_EXE_planbusd"));
    OverlayClones::open(&dir.0.join("clones"), Arc::new(runner), &program).unwrap()
}

fn request(count: u32) -> CloneRequest {
    CloneRequest {
        base: None,
        count,
        net: NetMode::None,
        ttl: Duration::from_secs(600),
        task_id: TaskId::generate(),
    }
}

/// Paths below `top`, without it.
fn names(top: &Path, paths: &[PathBuf]) -> Vec<String> {
    let name = |path: &PathBuf| path.strip_prefix(top).unwrap().display().to_string();
    paths.iter().map(name).collect()
}

// 1. The host stays as it is.

#[test]
fn what_happens_in_a_clone_stays_there() {
    let place = Place::new("clone-stays");
    let before = place.state();
    let clone = place.clone();
    let other = place.clone();
    let line = "echo changed > keep; echo new > add; rm gone; rm -r sub; chmod 600 mode; \
                mv same moved; ln -s /etc link; cat keep";
    assert_eq!(place.sh(&clone, line), (0, "changed\n".to_string()));
    assert_eq!(place.state(), before);
    // The next command in the same clone finds what the first one left, and no other does.
    assert_eq!(
        place.sh(&clone, "cat add; ls").1,
        "new\nadd\nkeep\nlink\nmode\nmoved\n"
    );
    assert_eq!(place.sh(&other, "cat keep gone").1, "orig\nx\n");
    assert_eq!(place.state(), before);
}

#[test]
fn a_clone_has_no_way_to_the_running_system() {
    let place = Place::new("clone-alone");
    let clone = place.clone();
    let has = |line: &str| place.sh(&clone, line).1;
    assert_eq!(has("ls /sys/class/net"), "lo\n");
    // Sockets of daemons are in there.
    assert_eq!(has("ls /run"), "lock\nokham\n");
    // Without a network it is no use to try again.
    assert_eq!(
        has("apt-config dump Acquire::Retries"),
        "Acquire::Retries \"0\";\n"
    );
    assert_eq!(has("ls /dev/shm"), "");
    let pids = has("ls /proc | grep -c '^[0-9]'");
    assert!(pids.trim().parse::<u32>().unwrap() < 8, "{pids}");
    // Nor to the changes of other clones, or its own from behind.
    let clones = place.dir.0.join("clones");
    assert_eq!(has(&format!("ls -A {}", clones.display())), "");
    assert_eq!(has("ls /dev/sda /dev/kmsg /dev/mem 2>/dev/null"), "");
    assert_eq!(
        has("echo x > /dev/null && head -c 1 /dev/zero | wc -c"),
        "1\n"
    );
}

#[test]
fn a_part_of_a_clone_cannot_be_promoted() {
    let place = Place::new("clone-promote");
    let before = place.state();
    let clone = place.clone();
    place.sh(&clone, "echo changed > keep");
    let refused = place.clones.promote(&clone, &place.tree());
    assert!(
        matches!(refused, Err(SeamError::Unsupported(_))),
        "{refused:?}"
    );
    assert_eq!(place.state(), before);
}

// 2. The difference.

#[test]
fn the_difference_is_exact() {
    let place = Place::new("clone-diff");
    let clone = place.clone();
    assert_eq!(place.clones.diff(&clone).unwrap(), Default::default());
    let line = "echo changed > keep; mkdir -p new/dir; echo n > new/dir/file; rm gone; \
                chmod 600 mode; rm sub/deep/b; ln -s x link; printf same > same; touch -d @5 same; \
                : >> sub/a";
    assert_eq!(place.sh(&clone, line).0, 0);
    let diff = place.clones.diff(&clone).unwrap();
    let top = place.tree();
    assert_eq!(
        names(&top, &diff.added),
        ["link", "new", "new/dir", "new/dir/file"]
    );
    // `sub/a` was only opened for writing, and `sub` only holds something that changed.
    assert_eq!(names(&top, &diff.modified), ["keep", "mode", "same"]);
    assert_eq!(names(&top, &diff.removed), ["gone", "sub/deep/b"]);
    assert!(diff.handle.is_none());
}

#[test]
fn a_directory_that_was_replaced_has_lost_what_was_in_it() {
    let place = Place::new("clone-opaque");
    let clone = place.clone();
    place.sh(
        &clone,
        "rm -r sub; mkdir sub; echo c > sub/c; rm keep; mkdir keep; echo k > keep/k",
    );
    let diff = place.clones.diff(&clone).unwrap();
    let top = place.tree();
    assert_eq!(names(&top, &diff.added), ["keep/k", "sub/c"]);
    assert_eq!(names(&top, &diff.modified), ["keep"]);
    assert_eq!(
        names(&top, &diff.removed),
        ["sub/a", "sub/deep", "sub/deep/b"]
    );
    // And one that is gone, with everything in it.
    let clone = place.clone();
    place.sh(&clone, "rm -r sub");
    let diff = place.clones.diff(&clone).unwrap();
    assert_eq!(
        names(&top, &diff.removed),
        ["sub", "sub/a", "sub/deep", "sub/deep/b"]
    );
}

#[test]
fn names_can_be_anything() {
    let place = Place::new("clone-names");
    let clone = place.clone();
    place.sh(
        &clone,
        "touch \"$(printf 'a\\nb')\" \"$(printf '\\377')\" ' '",
    );
    let diff = place.clones.diff(&clone).unwrap();
    use std::os::unix::ffi::OsStrExt;
    let bytes: Vec<_> = diff
        .added
        .iter()
        .map(|path| path.file_name().unwrap().as_bytes())
        .collect();
    assert_eq!(bytes, [&b" "[..], b"a\nb", b"\xff"]);
}

// 3. The end.

#[test]
fn nothing_is_left_of_a_clone() {
    let place = Place::new("clone-destroy");
    let clone = place.clone();
    place.sh(
        &clone,
        "head -c 300000 /dev/zero > big; mkdir locked; touch locked/x; chmod 0 locked",
    );
    assert_eq!(place.left(), 1);
    let freed = place.clones.destroy(&clone).unwrap();
    assert!((300_000..2_000_000).contains(&freed), "{freed}");
    assert_eq!(place.left(), 0);
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(!mounts.contains("clone-destroy"));
    let gone = Err(SeamError::UnknownClone(clone.clone()));
    assert_eq!(place.clones.destroy(&clone), gone);
    assert!(place.clones.exec(&clone, &place.command("true")).is_err());
    assert!(place.clones.diff(&clone).is_err());
}

#[test]
fn a_clone_does_not_outlive_its_time_or_the_daemon() {
    let place = Place::new("clone-ttl");
    let short = CloneRequest {
        ttl: Duration::ZERO,
        ..request(2)
    };
    let long = place.clone();
    place.clones.create(&short).unwrap();
    assert_eq!(place.clones.reap(), 2);
    assert_eq!(place.left(), 1);
    assert_eq!(place.sh(&long, "true").0, 0);
    // The next daemon knows nothing about it.
    let next = open(&place.dir);
    assert_eq!(place.left(), 0);
    assert!(next.diff(&long).is_err());
}

// 4. What can go wrong.

#[test]
fn what_cannot_be_had_is_refused_and_leaves_nothing() {
    let place = Place::new("clone-refuse");
    let snapshot = CloneRequest {
        base: Some(SnapshotId::generate()),
        ..request(1)
    };
    let routed = CloneRequest {
        net: NetMode::Routed,
        ..request(1)
    };
    for asked in [snapshot, routed] {
        let answer = place.clones.create(&asked);
        assert!(
            matches!(answer, Err(SeamError::Unsupported(_))),
            "{answer:?}"
        );
    }
    for count in [0, 1000] {
        let answer = place.clones.create(&request(count));
        assert!(
            matches!(answer, Err(SeamError::InvalidRequest(_))),
            "{answer:?}"
        );
    }
    assert_eq!(place.left(), 0);
}

#[test]
fn a_command_that_fails_is_an_answer_and_one_that_cannot_run_is_not() {
    let place = Place::new("clone-fail");
    let clone = place.clone();
    let (code, output) = place.sh(&clone, "echo why >&2; exit 7");
    assert_eq!((code, output.as_str()), (7, "why\n"));
    assert_eq!(place.sh(&clone, "kill -9 $$").0, 137);
    assert_eq!(place.sh(&clone, "no-such-program").0, 127);
    let nowhere = CloneCommand {
        cwd: Some("/no/such/dir".into()),
        ..place.command("true")
    };
    assert_ne!(place.clones.exec(&clone, &nowhere).unwrap().exit_code, 0);
    let empty = CloneCommand::default();
    assert!(matches!(
        place.clones.exec(&clone, &empty),
        Err(SeamError::InvalidRequest(_))
    ));
    // Without a clone behind it nothing runs at all, and never on the host.
    let id = clone.as_str();
    let dir = place.dir.0.join("clones").join(id);
    std::fs::rename(&dir, place.dir.0.join("aside")).unwrap();
    let answer = place.clones.exec(&clone, &place.command("echo x > keep"));
    assert!(
        matches!(answer, Err(SeamError::Unavailable(_))),
        "{answer:?}"
    );
    std::fs::rename(place.dir.0.join("aside"), &dir).unwrap();
    assert_eq!(
        std::fs::read_to_string(place.tree().join("keep")).unwrap(),
        "orig\n"
    );
}

#[test]
fn a_command_ends_with_its_time_and_the_clone_goes_on() {
    let place = Place::new("clone-time");
    let clone = place.clone();
    let mut slow = place.command("echo before > add; sleep 60");
    slow.limits.time_s = Some(1);
    assert_eq!(place.clones.exec(&clone, &slow).unwrap().exit_code, 124);
    assert_eq!(place.sh(&clone, "cat add").1, "before\n");
    // What a command leaves running ends with it.
    let start = std::time::Instant::now();
    assert_eq!(place.sh(&clone, "sleep 60 & echo x").0, 0);
    assert!(start.elapsed() < Duration::from_secs(10));
}
