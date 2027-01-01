//! ST-RLB.11 — what an action would change, without doing it.
//!
//! Acceptance criteria (STORIES.md):
//! - Package install dry-run returns added/upgraded package preview without modifying
//!   `/var/lib/dpkg/status`.
//! - Config edit dry-run executes in a clone, returns structured diff handle, destroys clone,
//!   and leaves live checksums unchanged.
//! - Failures inside dry-run still clean up the clone unconditionally.
//!
//! What `apt-get` and `dpkg` say here is what those of Debian 13 said. `live_dry_run.rs` asks
//! the real ones.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

#[path = "common/copies.rs"]
mod copies;

use copies::namespaces::Namespaces;
use copies::{program, step, Place};
use okham_core::ipc::Json;
use okham_core::seams::SeamError;
use okham_databus::registry::Registry;
use okham_planbus::plan::{Run, Step};
use okham_planbus::runner::User;
use okham_rollback::clones::Clones;
use okham_rollback::dry_run::{native, DryRun};
use okham_rollback::runner::{Output, Runner};
use okham_rollback::scope::Scopes;
use std::ffi::OsString;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, Mutex};

const ROOT: User = User { uid: 0, gid: 0 };

const INSTALL: &str = "\
Reading package lists...
Building dependency tree...
Reading state information...
The following NEW packages will be installed:
  jq libjq1
The following packages will be upgraded:
  wget
1 upgraded, 2 newly installed, 0 to remove and 0 not upgraded.
Inst libjq1 (1.7.1-6+deb13u4 Debian:13.8/stable, Debian-Security:13/stable-security [amd64])
Inst jq (1.7.1-6+deb13u4 Debian:13.8/stable [amd64])
Inst wget [1.25.0-1] (1.25.0-2 Debian:13.8/stable [amd64])
Inst sed [4.9-2] (4.9-2 Debian:13.8/stable [amd64])
Conf libjq1 (1.7.1-6+deb13u4 Debian:13.8/stable, Debian-Security:13/stable-security [amd64])
Conf jq (1.7.1-6+deb13u4 Debian:13.8/stable [amd64])
Conf wget (1.25.0-2 Debian:13.8/stable [amd64])
Conf sed (4.9-2 Debian:13.8/stable [amd64])
";

/// Says always the same, and remembers what was asked.
struct Says {
    ok: bool,
    out: String,
    asked: Mutex<Vec<String>>,
}

impl Says {
    fn new(ok: bool, out: &str) -> Self {
        Self {
            ok,
            out: out.to_string(),
            asked: Mutex::default(),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Runner for Says {
    fn run(&self, program: &str, args: &[OsString]) -> io::Result<Output> {
        let args = args.iter().map(|arg| arg.to_str().unwrap());
        let words: Vec<&str> = std::iter::once(program).chain(args).collect();
        self.asked.lock().unwrap().push(words.join(" "));
        Ok(Output {
            ok: self.ok,
            out: self.out.clone().into_bytes(),
            err: String::new(),
        })
    }
}

fn preview(place: &Place, says: &Says, cmd: &str) -> Json {
    let step = step(place, cmd, "[]");
    let dry = DryRun::new(&place.clones, says, program());
    let answer = dry.run(&step, ROOT, true, &|| false).expect("an answer");
    let known = Registry::load(None).unwrap();
    let schema = known.get("rollback.preview.v1").expect("the schema");
    schema.check(&answer).expect("as the schema says");
    answer
}

fn list(answer: &Json, key: &str) -> Vec<String> {
    let text = |one: &Json| one.as_str().unwrap().to_string();
    match answer.get(key) {
        Some(Json::Array(all)) => all.iter().map(text).collect(),
        _ => Vec::new(),
    }
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    answer.get(key).and_then(Json::as_str).unwrap_or("")
}

fn count(answer: &Json, key: &str) -> i64 {
    let files = answer.get("files").expect("files");
    files.get(key).and_then(Json::as_i64).unwrap()
}

// 1. Those who can say it themselves.

#[test]
fn apt_says_itself_what_it_would_install() {
    let place = Place::new("rlb11-apt");
    let says = Says::new(true, INSTALL);
    let answer = preview(&place, &says, "sudo apt-get install -y jq wget");
    assert_eq!(
        list(&answer, "packages"),
        [
            "+jq 1.7.1-6+deb13u4",
            "+libjq1 1.7.1-6+deb13u4",
            "sed 4.9-2 again",
            "wget 1.25.0-1 -> 1.25.0-2",
        ]
    );
    assert_eq!(text(&answer, "how"), "apt-get -s");
    assert_eq!(answer.get("ok"), Some(&Json::Bool(true)));
    // It says what nobody has looked at, and claims nothing about files.
    assert!(text(&answer, "note").contains("scripts"), "{answer:?}");
    assert_eq!(answer.get("files"), None);
    // No copy was needed, and `apt-get` had no right to change anything.
    assert!(place.runner.units().is_empty());
    let asked = says.asked();
    let end = " apt-get -s -y install -y jq wget";
    assert!(asked.len() == 1 && asked[0].ends_with(end), "{asked:?}");
    let nobody = "setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs";
    assert!(asked[0].starts_with(nobody), "{asked:?}");
}

#[test]
fn what_would_be_removed_has_a_minus() {
    let place = Place::new("rlb11-remove");
    let out = "Remv nginx-light [1.26.3-3]\nPurg nginx [1.26.3-3] []\n";
    let answer = preview(&place, &Says::new(true, out), "apt-get purge -y nginx");
    assert_eq!(list(&answer, "packages"), ["-nginx", "-nginx-light"]);

    let out = "(Reading database ... 54242 files and directories currently installed.)\n\
               Would remove or purge vim-tiny (2:9.1.1230-2+deb13u2) ...\n";
    let answer = preview(&place, &Says::new(true, out), "dpkg -P vim-tiny");
    assert_eq!(list(&answer, "packages"), ["-vim-tiny"]);
    assert_eq!(text(&answer, "how"), "dpkg --dry-run");
}

#[test]
fn a_reboot_is_named_and_not_done() {
    let place = Place::new("rlb11-reboot");
    let says = Says::new(true, "");
    let answer = preview(&place, &says, "systemctl reboot");
    assert_eq!(list(&answer, "services"), ["reboot"]);
    assert!(says.asked()[0].ends_with(" systemctl --dry-run reboot"));
}

#[test]
fn only_plain_commands_are_asked_themselves() {
    let of = |line: &str| native(&Run::Shell(line.to_string())).map(|argv| argv.join(" "));
    for (line, good) in [
        ("apt-get install nginx", "apt-get -s -y install nginx"),
        (
            "/usr/bin/apt-get install --yes a=1:2.0-1~x b/trixie c:i386",
            "apt-get -s -y install --yes a=1:2.0-1~x b/trixie c:i386",
        ),
        ("apt full-upgrade -y", "apt -s -y full-upgrade -y"),
        (
            "apt-get -y -o Dpkg::Options::=--force-confold upgrade",
            "apt-get -s -y -y -o Dpkg::Options::=--force-confold upgrade",
        ),
        ("dpkg --remove a b", "dpkg --dry-run --remove a b"),
        ("sudo systemctl poweroff", "systemctl --dry-run poweroff"),
    ] {
        assert_eq!(of(line).as_deref(), Some(good));
    }
    for line in [
        // More than one command, or words that a shell changes.
        "apt-get -y install jq; touch /etc/x",
        "apt-get -y install jq && reboot",
        "apt-get -y install jq > /etc/x",
        "apt-get -y install jq\ntouch /etc/x",
        "apt-get -y install $(touch /etc/x)",
        "apt-get -y install `id`",
        "apt-get -y install 'jq'",
        "apt-get -y install jq* ~/x",
        "APT_CONFIG=/tmp/x apt-get -y install jq",
        "sudo -E apt-get -y install jq",
        "sudo",
        "",
        // Options that turn the simulation off, or run something.
        "apt-get -y -o APT::Get::Simulate=false install jq",
        "apt-get -y -oAPT::Get::Simulate=false install jq",
        "apt-get -y --no-act=false install jq",
        "apt-get -y -c /tmp/x install jq",
        "apt-get -y install jq -o",
        // A file, whose scripts and needs `nobody` may not read.
        "apt-get -y install ./jq.deb",
        "apt-get -y install /tmp/jq.deb",
        // These have no simulation, or do it all the same.
        "apt-get -y update",
        "apt-get -y clean",
        "apt-get -y",
        "dpkg --add-architecture i386",
        "dpkg --configure -a",
        "dpkg -r a --add-architecture i386",
        "dpkg -r",
        "systemctl mask ssh",
        "systemctl reboot --force",
        // It says that all is well where the real one fails.
        "dpkg -i /tmp/jq.deb",
        "systemctl restart nosuch",
        "/tmp/apt-get -y install jq",
    ] {
        assert_eq!(of(line), None, "{line}");
    }
    let argv = |words: &[&str]| native(&Run::Argv(words.iter().map(|w| w.to_string()).collect()));
    assert!(argv(&["apt-get", "-y", "install", "jq"]).is_some());
    assert_eq!(argv(&["apt-get", "-y", "install", "jq vim"]), None);
}

// 2. All others in a copy.

#[test]
fn an_edit_happens_only_in_a_copy() {
    let place = Place::new("rlb11-edit");
    let before = place.state();
    let says = Says::new(true, "");
    let line = "echo Port 2222 >>tree/keep; rm tree/gone; echo new >tree/sub/b; echo done";
    let answer = preview(&place, &says, line);
    assert_eq!(text(&answer, "how"), "clone");
    let path = |name: &str| place.top().join(name).display().to_string();
    assert!(list(&answer, "added").contains(&path("tree/sub/b")));
    assert!(list(&answer, "modified").contains(&path("tree/keep")));
    assert_eq!(list(&answer, "removed"), [path("tree/gone")]);
    assert_eq!((count(&answer, "added"), count(&answer, "removed")), (1, 1));
    assert_eq!(text(&answer, "output"), "done\n");
    // The handle has every file.
    assert!(text(&answer, "handle").starts_with("objstore://"));
    let rows = place.rows.lock().unwrap();
    let has = |change: &str, name: &str| {
        rows.iter()
            .any(|row| text(row, "change") == change && text(row, "path") == path(name))
    };
    assert!(has("added", "tree/sub/b") && has("modified", "tree/keep"));
    assert!(has("deleted", "tree/gone"));
    drop(rows);
    assert_eq!((place.state(), place.left()), (before, 0));
    assert!(says.asked().is_empty());
}

#[test]
fn a_long_list_is_cut_and_stored() {
    let place = Place::new("rlb11-long");
    let line = "for n in $(seq 100 219); do echo x >tree/f$n; done";
    let answer = preview(&place, &Says::new(true, ""), line);
    let added = list(&answer, "added");
    assert_eq!((added.len(), count(&answer, "added")), (51, 120));
    assert_eq!(added[50], "... and 70 more");
    assert!(place.rows.lock().unwrap().len() >= 120);

    let two = |n| format!("Inst p{n} (1.0 Debian:13 [all])\nConf p{n} (1.0 Debian:13 [all])\n");
    let many = (0..70).map(two).collect::<Vec<_>>().concat();
    place.rows.lock().unwrap().clear();
    let answer = preview(&place, &Says::new(true, &many), "apt-get -y install all");
    let packages = list(&answer, "packages");
    assert_eq!((packages.len(), &*packages[50]), (51, "... and 20 more"));
    assert!(text(&answer, "more_packages").starts_with("objstore://"));
    let rows = place.rows.lock().unwrap();
    assert!(rows.len() == 70 && text(&rows[0], "package") == "+p0 1.0");
}

#[test]
fn long_output_is_cut_in_the_middle() {
    let place = Place::new("rlb11-output");
    let line = "for n in $(seq 1000); do echo line $n; done; exit 1";
    let answer = preview(&place, &Says::new(true, ""), line);
    let output = text(&answer, "output");
    assert!(output.len() < 2200, "{}", output.len());
    assert!(output.starts_with("line 1\n") && output.ends_with("line 1000\n"));
    assert!(answer.get("omitted_lines").and_then(Json::as_i64) > Some(700));
}

#[test]
fn a_list_that_is_not_stored_is_said_to_be_missing() {
    let place = Place::new("rlb11-shelf");
    let runner = Namespaces(place.runner.clone(), place.top());
    let shelf = |_: &str| Err("the disk is full".to_string());
    let home = place.dir.0.join("others");
    let driver = Some((
        Arc::clone(&place.driver) as Arc<dyn okham_rollback::driver::StorageDriver>,
        Scopes::default(),
    ));
    let clones = Clones::open(&home, Arc::new(runner), &program(), driver, Arc::new(shelf));
    let clones = clones.unwrap();
    let says = Says::new(true, "");
    let dry = DryRun::new(&clones, &says, program());
    let step = step(&place, "touch tree/new", "[]");
    let answer = dry.run(&step, ROOT, true, &|| false).unwrap();
    assert_eq!(list(&answer, "added").len(), 1);
    assert_eq!(answer.get("handle"), None);
    assert!(text(&answer, "note").contains("not stored"), "{answer:?}");
}

#[test]
fn services_are_named_because_none_runs_in_a_copy() {
    let place = Place::new("rlb11-services");
    let line = "echo x >>tree/keep && systemctl restart ssh";
    let answer = preview(&place, &Says::new(true, ""), line);
    assert_eq!(list(&answer, "services"), ["restart ssh"]);
}

#[test]
fn what_a_simulation_does_not_know_is_tried_in_a_copy() {
    let place = Place::new("rlb11-instead");
    let units = || place.runner.units().len();
    // It fails, or says what nobody here understands. So the copy has to say it.
    let half = "Conf jq (1.7 Debian:13 [amd64])\n";
    for says in [
        Says::new(false, ""),
        Says::new(true, half),
        Says::new(true, "Inst jq\n"),
    ] {
        let before = units();
        let answer = preview(&place, &says, "apt-get -y remove no-such-package-here");
        assert_eq!(says.asked().len(), 1);
        assert_eq!(text(&answer, "how"), "clone");
        assert!(units() > before);
    }
    let says = Says::new(true, INSTALL);
    let dry = DryRun::new(&place.clones, &says, program());
    let run = |step: &Step, user, native| {
        let answer = dry.run(step, user, native, &|| false).unwrap();
        text(&answer, "how").to_string()
    };
    let line = "apt-get -y remove no-such-package-here";
    let plain = step(&place, line, "[]");
    assert_eq!(run(&plain, ROOT, true), "apt-get -s");
    // The caller wants files too.
    assert_eq!(run(&plain, ROOT, false), "clone");
    // There is a check, and no simulation can say what comes out of that.
    let checked = step(&place, line, r#"["test -e tree/keep"]"#);
    assert_eq!(run(&checked, ROOT, true), "clone");
    // The real one fails, there is no such directory.
    let mut lost = plain.clone();
    lost.cwd = place.top().join("nowhere");
    let answer = dry.run(&lost, ROOT, true, &|| false).unwrap();
    assert_eq!(text(&answer, "how"), "clone");
    assert_eq!(answer.get("ok"), Some(&Json::Bool(false)));
    assert_eq!(says.asked().len(), 1);
    assert_eq!(place.left(), 0);
}

#[test]
fn a_user_without_rights_gets_no_yes_from_apt() {
    let of = |uid| User { uid, gid: uid };
    let place = Place::new("rlb11-user");
    let says = Says::new(true, INSTALL);
    let dry = DryRun::new(&place.clones, &says, program());
    let plain = step(&place, "apt-get -y install jq", "[]");
    // In these namespaces nobody can become another user, so the copy fails.
    let _ = dry.run(&plain, of(1000), true, &|| false);
    assert!(says.asked().is_empty());
    assert_eq!(place.left(), 0);
}

// 3. Whatever happens, the copy goes.

#[test]
fn a_copy_goes_even_when_the_action_fails() {
    let place = Place::new("rlb11-fails");
    let before = place.state();
    let says = Says::new(true, "");
    let answer = preview(&place, &says, "echo x >tree/keep; echo why >&2; exit 3");
    assert_eq!(answer.get("ok"), Some(&Json::Bool(false)));
    assert_eq!(text(&answer, "why"), "Exit code 3.");
    assert_eq!(text(&answer, "output"), "why\n");
    // What it did before that is said too.
    assert_eq!(list(&answer, "modified").len(), 1);
    assert_eq!((place.state(), place.left()), (before.clone(), 0));

    // It never ends, and leaves something behind.
    let mut endless = step(&place, "echo y >tree/keep; sleep 60 & sleep 60", "[]");
    endless.budget.time_s = 1;
    let dry = DryRun::new(&place.clones, &says, program());
    let answer = dry.run(&endless, ROOT, true, &|| false).unwrap();
    assert_eq!(text(&answer, "why"), "Exit code 124.");
    assert_eq!((place.state(), place.left()), (before, 0));
}

#[test]
fn a_copy_goes_even_when_this_program_fails() {
    let place = Place::new("rlb11-panic");
    let before = place.state();
    let says = Says::new(true, "");
    let dry = DryRun::new(&place.clones, &says, program());
    let edit = step(&place, "echo x >tree/keep", "[]");
    let broken = || dry.run(&edit, ROOT, true, &|| panic!("a bug"));
    assert!(catch_unwind(AssertUnwindSafe(broken)).is_err());
    assert_eq!((place.state(), place.left()), (before.clone(), 0));
    // Nobody wants it any more.
    let cancelled = dry.run(&edit, ROOT, true, &|| true);
    assert!(matches!(cancelled, Err(SeamError::Unavailable(_))));
    assert_eq!((place.state(), place.left()), (before.clone(), 0));
    // There is no room for a copy.
    *place.driver.broken.lock().unwrap() = true;
    assert!(dry.run(&edit, ROOT, true, &|| false).is_err());
    assert_eq!((place.state(), place.left()), (before, 0));
}

#[test]
fn a_copy_that_does_not_go_is_named() {
    let place = Place::new("rlb11-stays");
    let says = Says::new(true, "");
    let dry = DryRun::new(&place.clones, &says, program());
    let edit = step(&place, "echo x >tree/keep", "[]");
    // Something uses it for longer than anybody waits.
    let forever = usize::MAX;
    let order = std::sync::atomic::Ordering::Relaxed;
    place.driver.busy.store(forever, order);
    let answer = dry.run(&edit, ROOT, true, &|| false).unwrap();
    place.driver.busy.store(0, order);
    let note = text(&answer, "note");
    assert!(note.contains("clone-") && note.contains("still there"));
    assert!(place.left() > 0);
    // The next start removes it.
    drop(place.again().unwrap());
    assert_eq!(place.left(), 0);
}

#[test]
fn without_btrfs_or_zfs_a_layer_has_to_do() {
    let place = Place::with("rlb11-layer", false);
    let before = place.state();
    let answer = preview(&place, &Says::new(true, ""), "echo x >>tree/keep");
    assert_eq!(answer.get("degraded"), Some(&Json::Bool(true)));
    assert_eq!(list(&answer, "modified").len(), 1);
    assert_eq!((place.state(), place.left()), (before, 0));
    assert!(Path::new(&list(&answer, "modified")[0]).ends_with("tree/keep"));
}
