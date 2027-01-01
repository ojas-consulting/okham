//! ST-RLB.11 on a real Debian: what `apt-get`, `dpkg`, `systemctl` and a copy say about the
//! same action, and that nothing of it happens. On btrfs, ZFS or ext4. `OKHAM_PROGRAM` is a
//! `planbusd`, which runs in the units:
//!
//! ```text
//! OKHAM_PROGRAM=… cargo test -p okham-rollback --test live_dry_run -- --ignored --test-threads=1
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/live.rs"]
mod live;

use live::{driver, host, left, open, program, system};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_planbus::plan::{Plan, Step};
use okham_planbus::runner::User;
use okham_rollback::clones::Clones;
use okham_rollback::dry_run::DryRun;
use okham_rollback::runner::System;

const ROOT: User = User { uid: 0, gid: 0 };

struct Live {
    clones: Clones,
    before: [String; 3],
}

/// The packages, the units, and all else.
fn state() -> [String; 3] {
    let known = "dpkg --print-foreign-architectures; sha256sum /var/lib/dpkg/status; \
                 systemctl list-unit-files --no-legend | sha256sum; \
                 systemctl show -p InvocationID ssh cron";
    [left(), system(), host(known)]
}

impl Live {
    fn new() -> Self {
        let clones = open(driver().as_ref());
        Self {
            clones,
            before: state(),
        }
    }

    fn ask(&self, cmd: &str, plan: bool) -> Json {
        let line = Json::Object(vec![("cmd".to_string(), cmd.into())]);
        let whole = format!("{{\"steps\": [{}]}}", to_json_string(&line));
        let step: Step = Plan::read(&parse_json(&whole).unwrap())
            .unwrap()
            .steps
            .remove(0);
        let dry = DryRun::new(&self.clones, &System, program());
        let answer = dry.run(&step, ROOT, plan, &|| false).unwrap();
        println!("{cmd}\n  {}", to_json_string(&answer));
        answer
    }

    fn end(self) {
        assert_eq!(state(), self.before);
    }
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    answer.get(key).and_then(Json::as_str).unwrap_or("")
}

#[test]
#[ignore = "needs root, systemd and a Debian"]
fn a_simulation_says_what_a_copy_says() {
    let live = Live::new();
    for (cmd, how) in [
        ("apt-get install jq", "apt-get -s"),
        (
            "apt install -y --no-install-recommends nginx-light",
            "apt -s",
        ),
        ("apt-get install -y --reinstall jq wget", "apt-get -s"),
        ("apt-get purge -y wget", "apt-get -s"),
        ("apt-get remove -y vim-tiny jq-", "apt-get -s"),
        ("apt-get upgrade -y", "apt-get -s"),
        ("dpkg --purge vim-tiny", "dpkg --dry-run"),
    ] {
        let (plan, copy) = (live.ask(cmd, true), live.ask(cmd, false));
        assert_eq!((text(&plan, "how"), text(&copy, "how")), (how, "clone"));
        assert_eq!(plan.get("ok"), copy.get("ok"), "{cmd}");
        let none = Json::Array(Vec::new());
        let of = |answer: &Json| answer.get("packages").unwrap_or(&none).clone();
        assert_eq!(of(&plan), of(&copy), "{cmd}");
    }
    live.end();
}

#[test]
#[ignore = "needs root, systemd and a Debian"]
fn what_fails_for_real_fails_here() {
    let live = Live::new();
    for cmd in [
        "apt-get install -y no-such-package",
        "apt-get remove -y dpkg",
        "apt-get install -y wget=0.1",
        "dpkg --remove libc6",
        // Its simulation says yes, but what it needs is missing.
        "dpkg -i /var/cache/apt/archives/jq_*.deb",
        // With packages in the answer it still says what went wrong.
        "apt-get remove -y vim-tiny; exit 3",
    ] {
        let answer = live.ask(cmd, true);
        assert_eq!(answer.get("ok"), Some(&Json::Bool(false)), "{cmd}");
        assert_eq!(text(&answer, "how"), "clone", "{cmd}");
        assert!(!text(&answer, "output").is_empty(), "{cmd}");
    }
    live.end();
}

#[test]
#[ignore = "needs root, systemd and a Debian"]
fn nothing_happens_for_real() {
    let live = Live::new();
    for cmd in [
        // Those do it for real, although they are asked not to.
        "systemctl --dry-run mask cron",
        "dpkg --dry-run --add-architecture i386",
        "apt-get -s -o APT::Get::Simulate=false -y remove wget",
        "apt-get -y install jq; touch /etc/okham-was-here",
        "systemctl stop ssh; systemctl disable cron",
        "systemctl reboot",
        "reboot -f",
        "rm -rf /etc /home /srv /var/lib/dpkg",
        "sed -i s/22/2222/ /etc/ssh/sshd_config && systemctl restart ssh",
        "useradd okham-was-here",
        "kill -9 $PPID $$",
        "(setsid sleep 1000 &) ; exit 9",
    ] {
        live.ask(cmd, true);
    }
    live.end();
}
