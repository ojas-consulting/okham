//! ST-RLB.12 on a system that has btrfs or ZFS at `/`: real packages, systemd and the kernel.
//! It installs `jq` and takes that back. `OKHAM_PROGRAM` is a `planbusd`, which runs in the
//! units:
//!
//! ```text
//! OKHAM_PROGRAM=… cargo test -p okham-rollback --test live_race -- --ignored --test-threads=1
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/live.rs"]
mod live;

use live::{driver, host, left, open, program};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_planbus::plan::Plan;
use okham_planbus::runner::User;
use okham_rollback::clones::Clones;
use okham_rollback::race::{Approach, Ended, Race, Raced};
use okham_rollback::runner::System;
use okham_rollback::scope::Scopes;
use okham_rollback::snapshot::Kind;
use okham_rollback::store::Store;
use okham_rollback::undo::{Conflicts, Keeper, UndoError, Wanted};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Live {
    clones: Clones,
    keeper: Keeper,
    store: PathBuf,
    before: [String; 2],
}

/// The files that an undo covers, with their times, and what there is of clones.
fn state() -> [String; 2] {
    let files = "cd / && find etc usr opt srv var/lib -xdev -path var/lib/okham -prune -o \
                 -path var/lib/systemd -prune -o -printf '%m %U:%G %s %T@ %l %p\\n' | sort | \
                 sha256sum; sha256sum /var/lib/dpkg/status; dpkg --audit";
    [left(), host(files)]
}

impl Live {
    fn new() -> Self {
        let driver = driver().expect("btrfs or ZFS at /");
        let clones = open(Some(&driver));
        let store = std::env::temp_dir().join(format!("live-race-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&store);
        let list = Store::open(&store).unwrap();
        let keeper = Keeper::new(driver, Arc::new(System), Scopes::default(), list);
        Self {
            clones,
            keeper,
            store,
            before: state(),
        }
    }

    fn race(&mut self, approaches: &[(&str, &str)]) -> Raced {
        let approach = |(cmd, check): &(&str, &str)| {
            let cmd = to_json_string(&Json::from(*cmd));
            let check = to_json_string(&Json::from(*check));
            let plan = format!("{{\"steps\": [{{\"cmd\": {cmd}, \"checks\": [{check}]}}]}}");
            Approach {
                name: cmd,
                steps: Plan::read(&parse_json(&plan).unwrap()).unwrap().steps,
            }
        };
        let approaches: Vec<_> = approaches.iter().map(approach).collect();
        let race = Race {
            clones: &self.clones,
            program: &program(),
            user: User { uid: 0, gid: 0 },
            cancelled: &|| false,
        };
        let wanted = Wanted {
            kind: Kind::Manual,
            task_id: None,
            plan_id: None,
            step_id: None,
        };
        let raced = race
            .run(&mut self.keeper, "uid:0", wanted, &approaches)
            .unwrap();
        let answer = raced.answer(50, &|_| Err("no place".to_string()));
        println!("{}", to_json_string(&answer));
        raced
    }

    /// Nothing is left, and the system is as it was.
    fn end(self) {
        assert_eq!(state(), self.before);
        std::fs::remove_file(&self.store).unwrap();
    }
}

#[test]
#[ignore = "needs root, systemd, btrfs or ZFS at /, and the network"]
fn a_package_from_the_winner_works_and_goes_again() {
    let mut live = Live::new();
    let check = "echo '{\"a\":7}' | jq .a | grep -x 7";
    let since = Instant::now();
    let raced = live.race(&[
        ("apt-get install -y no-such-package", "true"),
        ("apt-get install -y jq; echo x >/srv/okham", check),
        ("sleep 300", "true"),
    ]);
    // The losers are gone, too.
    assert!(since.elapsed() < Duration::from_secs(60));
    assert_eq!(raced.winner, Some(1));
    assert_eq!(raced.tried[2].ended, Ended::Stopped);
    assert_eq!(raced.left, Vec::<String>::new());
    let promoted = raced.promoted.unwrap().unwrap();
    assert_eq!(promoted.left, Vec::<String>::new());
    assert!(promoted.became.packages.iter().any(|p| p.name == "jq"));
    assert_eq!(host(check), "7\n");
    // That is a volume of its own.
    assert_eq!(host("cat /srv/okham"), "x\n");
    assert_eq!(
        host("dpkg --audit; dpkg --verify jq; pgrep -x -f 'sleep 300'"),
        ""
    );
    assert_eq!(
        host("dpkg-query -W -f '${Status}' jq"),
        "install ok installed"
    );
    let now = left();
    assert!(
        !now.contains("clone-") && !now.contains("okhamplan"),
        "{now}"
    );
    let (safety, after) = (promoted.safety_id.unwrap(), promoted.after_id.unwrap());
    let undone = live.keeper.undo(&safety, Some(&after), Conflicts::Refuse);
    let undone = undone.unwrap();
    assert!(undone.complete(), "{:?}", undone.left);
    let driver = driver().unwrap();
    for id in [safety, after] {
        driver.snapshot_delete(&driver.reference(&id)).unwrap();
    }
    live.end();
}

#[test]
#[ignore = "needs root, systemd, btrfs or ZFS at /, and the network"]
fn a_winner_that_would_break_the_system_does_not_become_real() {
    let mut live = Live::new();
    for (cmd, words) in [
        ("echo x >/boot/okham; echo x >/etc/okham", "/boot/okham"),
        (
            "echo x >/boot/efi/okham; echo x >/etc/okham",
            "/boot/efi/okham",
        ),
    ] {
        let raced = live.race(&[(cmd, "true")]);
        let error = raced.promoted.unwrap().unwrap_err();
        assert!(
            matches!(&error, UndoError::Refused(why) if why.contains(words)),
            "{error}"
        );
    }
    // Somebody writes to a file of the system that the clone has changed.
    std::fs::write("/srv/okham-open", "one").unwrap();
    let file = std::fs::File::options()
        .append(true)
        .open("/srv/okham-open")
        .unwrap();
    let raced = live.race(&[("echo two >/srv/okham-open", "true")]);
    let error = raced.promoted.unwrap().unwrap_err();
    assert!(matches!(&error, UndoError::Busy(_)), "{error}");
    drop(file);
    std::fs::remove_file("/srv/okham-open").unwrap();
    // Only the time of that directory is another one now.
    live.before[1] = state()[1].clone();
    assert!(!PathBuf::from("/etc/okham").exists());
    live.end();
}
