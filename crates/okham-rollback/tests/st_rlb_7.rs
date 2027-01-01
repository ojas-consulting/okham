//! ST-RLB.7 — what is different between two states.
//!
//! Acceptance criteria (STORIES.md):
//! - Diff detects added, modified, and deleted fixture files accurately.
//! - Diff with > 1,000 entries spills full payload to `objstore://q/...` and keeps inline
//!   summary compact.
//! - Uses native `zfs diff` fast path when available and tree walk fallback otherwise.
//!
//! `live_btrfs.rs` and `live_zfs.rs` do the third on the real file systems.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ipc::{to_json_string, Json};
use okham_databus::wrap::{Spill, Stored};
use okham_rollback::diff::{packages, Diff};
use okham_rollback::driver::Change;
use okham_rollback::facts::{on_demand, Facts, Unit};
use okham_rollback::scope::Scopes;
use okham_rollback::tree::{compare, refine, Pair};
use rustix::fs::{setxattr, XattrFlags};
use rustix::io::Errno;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::rc::Rc;

struct Dir(PathBuf);

impl Dir {
    /// The system in `old`, and the same again in `new`.
    fn new(name: &str) -> Self {
        let dir = Self(std::env::temp_dir().join(format!("rlb7-{name}-{}", std::process::id())));
        for (path, text) in [
            ("etc/hosts", "one"),
            ("etc/app/a", "one"),
            ("etc/app/b", "one"),
            ("srv/site", "one"),
            ("var/lib/okham/state", "one"),
        ] {
            dir.write(&format!("old/{path}"), text);
        }
        symlink("hosts", dir.0.join("old/etc/link")).unwrap();
        dir
    }

    fn copy(&self) {
        let mut copy = Command::new("cp");
        copy.arg("-a")
            .arg(self.0.join("old"))
            .arg(self.0.join("new"));
        assert!(copy.status().unwrap().success());
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn pairs(&self) -> Vec<Pair> {
        let pair = |scope: &PathBuf| Pair {
            scope: scope.clone(),
            old: self.0.join("old").join(scope.strip_prefix("/").unwrap()),
            new: self.0.join("new").join(scope.strip_prefix("/").unwrap()),
        };
        Scopes::default().list().iter().map(pair).collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn added(path: &str) -> Change {
    Change::Added(path.into())
}
fn modified(path: &str) -> Change {
    Change::Modified(path.into())
}
fn deleted(path: &str) -> Change {
    Change::Deleted(path.into())
}

#[test]
fn files_that_were_added_changed_or_removed_are_named() {
    let dir = Dir::new("files");
    dir.copy();
    assert_eq!(compare(&dir.pairs()).unwrap().changes, []);
    dir.write("new/etc/hosts", "two");
    dir.write("new/etc/dir/deep/file", "one");
    fs::remove_dir_all(dir.0.join("new/etc/app")).unwrap();
    dir.write("new/srv/ein name\nmit ü", "one");
    // Not our business.
    dir.write("new/var/lib/okham/state", "two");
    dir.write("new/root/x", "one");
    let expected = [
        deleted("/etc/app"),
        deleted("/etc/app/a"),
        deleted("/etc/app/b"),
        added("/etc/dir"),
        added("/etc/dir/deep"),
        added("/etc/dir/deep/file"),
        modified("/etc/hosts"),
        added("/srv/ein name\nmit ü"),
    ];
    assert_eq!(compare(&dir.pairs()).unwrap().changes, expected);
}

fn touch(args: &[&str], path: &PathBuf) {
    let touch = Command::new("touch").args(args).arg(path).status();
    assert!(touch.unwrap().success());
}

#[test]
fn what_is_not_in_the_content_counts_too() {
    let dir = Dir::new("meta");
    fs::set_permissions(dir.0.join("old/etc/app"), fs::Permissions::from_mode(0o755)).unwrap();
    dir.copy();
    let new = |path: &str| dir.0.join("new").join(path);
    fs::set_permissions(new("etc/app"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(new("etc/app/a"), fs::Permissions::from_mode(0o600)).unwrap();
    // The same size and the same time, but not the same.
    fs::write(new("etc/hosts"), "two").unwrap();
    touch(
        &["-r", dir.0.join("old/etc/hosts").to_str().unwrap()],
        &new("etc/hosts"),
    );
    // The same content, but written again later.
    touch(&["-d", "2001-01-01"], &new("etc/app/b"));
    fs::remove_file(new("etc/link")).unwrap();
    symlink("other", new("etc/link")).unwrap();
    let set = setxattr(new("srv/site"), "user.x", b"1", XattrFlags::empty());
    let mut expected = vec![
        modified("/etc/app"),
        modified("/etc/app/a"),
        modified("/etc/app/b"),
        modified("/etc/hosts"),
        modified("/etc/link"),
    ];
    // Not every file system can have it.
    if set != Err(Errno::NOTSUP) {
        expected.push(modified("/srv/site"));
    }
    assert_eq!(compare(&dir.pairs()).unwrap().changes, expected);
}

/// Both have to be undone: the one goes, the other comes back.
#[test]
fn a_file_that_became_a_directory_is_gone_and_new() {
    let dir = Dir::new("kind");
    dir.copy();
    fs::remove_file(dir.0.join("new/etc/hosts")).unwrap();
    dir.write("new/etc/hosts/a", "one");
    let expected = [
        deleted("/etc/hosts"),
        added("/etc/hosts"),
        added("/etc/hosts/a"),
    ];
    assert_eq!(compare(&dir.pairs()).unwrap().changes, expected);
}

/// What is behind the link belongs to somebody else.
/// Otherwise a change could be missing, and nobody would know.
#[test]
fn a_directory_that_cannot_be_read_is_an_error() {
    let dir = Dir::new("closed");
    for n in 0..50 {
        dir.write(&format!("old/usr/{n}/deep/file"), "one");
    }
    dir.copy();
    let closed = dir.0.join("new/etc/app");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let result = compare(&dir.pairs());
    // Root can read everything.
    let is_root = fs::read_dir(&closed).is_ok();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
    if !is_root {
        let error = result.unwrap_err();
        assert!(error.starts_with("/etc cannot be compared: "), "{error}");
    }
}

#[test]
fn a_directory_that_became_a_link_is_not_followed() {
    let dir = Dir::new("link");
    dir.copy();
    dir.write("new/root/other/a", "two");
    fs::remove_dir_all(dir.0.join("new/etc/app")).unwrap();
    symlink(dir.0.join("new/root/other"), dir.0.join("new/etc/app")).unwrap();
    let expected = [
        deleted("/etc/app"),
        added("/etc/app"),
        deleted("/etc/app/a"),
        deleted("/etc/app/b"),
    ];
    assert_eq!(compare(&dir.pairs()).unwrap().changes, expected);
    let said = [
        deleted("/etc/app/a"),
        deleted("/etc/app"),
        added("/etc/app"),
        deleted("/etc/app/b"),
    ];
    assert_eq!(
        refine(&dir.pairs(), &said).unwrap().unwrap().changes,
        expected
    );
}

#[test]
fn a_scope_that_came_or_went_is_named() {
    let dir = Dir::new("scope");
    dir.copy();
    fs::remove_dir_all(dir.0.join("new/srv")).unwrap();
    dir.write("new/opt/a", "one");
    let expected = [
        added("/opt"),
        added("/opt/a"),
        deleted("/srv"),
        deleted("/srv/site"),
    ];
    assert_eq!(compare(&dir.pairs()).unwrap().changes, expected);
}

/// ZFS names files where only a time is different, and not what is in a directory that moved.
#[test]
fn what_the_file_system_says_is_looked_at_again() {
    let dir = Dir::new("refine");
    dir.copy();
    fs::rename(dir.0.join("new/etc/app"), dir.0.join("new/etc/moved")).unwrap();
    dir.write("new/etc/hosts", "two");
    dir.write("new/var/lib/okham/state", "two");
    let said = [
        modified("/etc"),
        modified("/etc/hosts"),
        modified("/srv/site"),
        deleted("/etc/app"),
        added("/etc/moved"),
        modified("/var/lib/okham/state"),
        modified("/root/x"),
    ];
    let found = refine(&dir.pairs(), &said).unwrap().unwrap();
    assert_eq!(found, compare(&dir.pairs()).unwrap());
    assert_eq!(found.changes.len(), 7);
    // ZFS names only one of the names of a file. So all files have to be compared.
    fs::hard_link(dir.0.join("new/etc/hosts"), dir.0.join("new/etc/hosts2")).unwrap();
    assert_eq!(refine(&dir.pairs(), &said).unwrap(), None);
}

const STATUS: &str = "Package: jq
Status: install ok installed
Architecture: amd64
Version: 1.7

Package: nano
Status: install ok installed
Architecture: amd64
Version: 8.4
Description: small editor
 Version: 9 is not its version

Package: old
Status: deinstall ok config-files
Architecture: amd64
Version: 1
";

#[test]
fn packages_that_came_went_or_changed_are_named() {
    let dir = Dir::new("packages");
    dir.write("old/var/lib/dpkg/status", STATUS);
    dir.copy();
    let list = |old: &str, new: &str| {
        let status = |side: &str| dir.0.join(side).join("var/lib/dpkg/status");
        fs::write(status("old"), old).unwrap();
        fs::write(status("new"), new).unwrap();
        packages(
            &dir.0.join("old/var/lib/dpkg"),
            &dir.0.join("new/var/lib/dpkg"),
        )
        .unwrap()
    };
    let text = |old: &str, new: &str| {
        let all = list(old, new);
        all.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    assert!(text(STATUS, STATUS).is_empty());
    let new = STATUS.replace("Version: 1.7", "Version: 1.8").replace(
        "Package: nano\nStatus: install ok installed",
        "Package: nano\nStatus: deinstall ok config-files",
    )
        + "\nPackage: tree\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2\n\
           \nPackage: half\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 3\n";
    assert_eq!(
        text(STATUS, &new),
        ["+half 3 (unpacked)", "jq 1.7 -> 1.8", "-nano", "+tree 2"]
    );
    assert_eq!(text("", ""), Vec::<String>::new());
}

const RANGE: &str = "sysctl net.ipv4.ip_local_port_range";

fn facts(units: &[(&str, &str, &str)], listening: &[&str]) -> Facts {
    let unit = |(name, active, invocation): &(&str, &str, &str)| {
        let unit = Unit {
            active: (*active).to_string(),
            running: *active == "active",
            invocation: (!invocation.is_empty()).then(|| (*invocation).to_string()),
        };
        ((*name).to_string(), unit)
    };
    Facts {
        boot: "b1".to_string(),
        mono_us: 1000,
        units: units.iter().map(unit).collect(),
        listening: listening.iter().map(|text| (*text).to_string()).collect(),
        settings: BTreeMap::from([(RANGE.to_string(), "32768 60999".to_string())]),
        on_demand: BTreeSet::from(["hostnamed.service".to_string()]),
        nix: BTreeMap::from([("system".to_string(), "1 2 0 0 system-4-link".to_string())]),
    }
}

#[test]
fn services_and_ports_that_changed_are_named() {
    let before = facts(
        &[
            ("a.service", "active", "1"),
            ("b.service", "active", "2"),
            ("c.service", "active", "3"),
            ("d.service", "inactive", ""),
            ("e.service", "active", "5"),
            ("e.socket", "active", "51"),
            ("systemd-udevd.service", "active", "52"),
            ("job.service", "inactive", "6"),
            ("job2.service", "activating", "9"),
            ("session-1.scope", "active", "7"),
        ],
        &["tcp 0.0.0.0:22", "tcp 0.0.0.0:80"],
    );
    let after = facts(
        &[
            ("a.service", "active", "1"),
            ("b.service", "active", "20"),
            ("c.service", "failed", "3"),
            ("d.service", "active", "4"),
            ("e.service", "active", "5"),
            ("e.socket", "active", "51"),
            ("systemd-udevd.service", "active", "52"),
            ("job.service", "inactive", "60"),
            ("okhamplan-01.service", "active", "8"),
        ],
        &["tcp 0.0.0.0:22", "tcp 0.0.0.0:443"],
    );
    // Only the one that systemd changed after the first look was told to load again.
    let changed = |names: &[&str]| {
        assert_eq!(
            names,
            ["a.service", "e.service"],
            "the others are not the same any more"
        );
        let times = [
            ("a.service".to_string(), 999),
            ("e.service".to_string(), 1001),
        ];
        times.into_iter().collect::<BTreeMap<_, _>>()
    };
    let files = [
        added("/etc/systemd/system/multi-user.target.wants/d.service"),
        added("/usr/lib/systemd/system/d.service"),
        modified("/etc/systemd/system/a.service.d/limits.conf"),
        deleted("/etc/systemd/system/timers.target.wants/x.timer"),
        added("/etc/systemd/user/default.target.wants/u.service"),
    ];
    let units = Facts::units_changed(&before, &after, &files, &changed);
    let units: Vec<String> = units.iter().map(ToString::to_string).collect();
    assert_eq!(
        units,
        [
            "a.service: modified",
            "b.service: restarted",
            "c.service: failed",
            "d.service: added, enabled, started",
            "e.service: reloaded",
            "x.timer: disabled",
        ]
    );
    assert_eq!(
        Facts::ports_changed(&before, &after),
        ["-tcp 0.0.0.0:80", "+tcp 0.0.0.0:443"]
    );

    // After a boot everything runs anew, which says nothing.
    let mut later = after.clone();
    later.boot = "b2".to_string();
    let units = Facts::units_changed(&before, &later, &[], &|_| panic!("not asked"));
    let units: Vec<String> = units.iter().map(ToString::to_string).collect();
    assert_eq!(units, ["c.service: failed", "d.service: started"]);
}

/// Otherwise nothing could ever be called complete.
#[test]
fn what_comes_and_goes_by_itself_is_not_named() {
    let changed = |old: (&str, &str), new: (&str, &str)| {
        let one = |(active, invocation)| facts(&[("hostnamed.service", active, invocation)], &[]);
        let none = |_: &[&str]| BTreeMap::new();
        let units = Facts::units_changed(&one(old), &one(new), &[], &none);
        units.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let nothing: [&str; 0] = [];
    assert_eq!(changed(("active", "1"), ("inactive", "")), nothing);
    assert_eq!(changed(("inactive", ""), ("active", "1")), nothing);
    // These can be somebody's doing.
    let restarted = changed(("active", "1"), ("active", "2"));
    assert_eq!(restarted, ["hostnamed.service: restarted"]);
    let failed = changed(("active", "1"), ("failed", "1"));
    assert_eq!(failed, ["hostnamed.service: failed"]);

    // The kernel gives these to a client that asks for the time or a name.
    let after = ["udp 0.0.0.0:33409", "udp [::]:60999"];
    let ports = |list: &[&str]| Facts::ports_changed(&facts(&[], &[]), &facts(&[], list));
    assert_eq!(ports(&after), nothing);
    let gone = Facts::ports_changed(&facts(&[], &after), &facts(&[], &[]));
    assert_eq!(gone, nothing);
    let after = ["tcp 0.0.0.0:33409", "udp 0.0.0.0:53", "udp 0.0.0.0:61000"];
    assert_eq!(ports(&after).len(), 3);
}

#[test]
fn a_unit_that_somebody_can_enable_is_not_on_demand() {
    let dir = Dir::new("demand");
    let units = "old/usr/lib/systemd/system";
    for (name, text) in [
        ("hostnamed", "[Service]"),
        ("net", "[Service]\n[Install]\n"),
    ] {
        dir.write(&format!("{units}/{name}.service"), text);
    }
    symlink(
        "hostnamed.service",
        dir.0.join(units).join("dbus-h.service"),
    )
    .unwrap();
    for (name, unit) in [("h", "dbus-h"), ("n", "net"), ("x", "not-there")] {
        let text = format!("[D-BUS Service]\nName={name}\nSystemdService={unit}.service\n");
        let path = format!("old/usr/share/dbus-1/system-services/{name}.service");
        dir.write(&path, &text);
    }
    let found = on_demand(&dir.0.join("old"));
    assert_eq!(found, BTreeSet::from(["hostnamed.service".to_string()]));
}

#[test]
fn what_was_running_can_be_stored() {
    let facts = facts(
        &[("a.service", "active", "1"), ("d.service", "inactive", "")],
        &["tcp x"],
    );
    assert_eq!(Facts::from_json(&facts.to_json()).unwrap(), facts);
    assert!(Facts::from_json(&Json::Null).is_err());
    assert!(to_json_string(&facts.to_json()).len() < 300);
}

type Rows = Rc<RefCell<Vec<Json>>>;

struct Kept(Rows);

impl Spill for Kept {
    fn add(&mut self, rows: Vec<Json>) -> Result<(), String> {
        self.0.borrow_mut().extend(rows);
        Ok(())
    }
    fn finish(self: Box<Self>) -> Result<Stored, String> {
        let rows = self.0.borrow().len() as u64;
        Ok(Stored {
            handle: "objstore://q/0123456789ab".to_string(),
            rows,
        })
    }
}

fn many(count: usize) -> Diff {
    Diff {
        files: (0..count)
            .map(|n| added(&format!("/srv/data/file-{n:05}")))
            .collect(),
        ..Diff::default()
    }
}

#[test]
fn a_long_list_is_stored_and_the_answer_stays_short() {
    let rows = Rows::default();
    let open = |_: &str| Ok(Box::new(Kept(Rc::clone(&rows))) as Box<dyn Spill>);
    let long = many(1001).answer("snap-1", "live", 50, &open);
    assert_eq!(rows.borrow().len(), 1001, "all of it");
    assert_eq!(
        to_json_string(&rows.borrow()[0]),
        r#"{"change":"added","path":"/srv/data/file-00000"}"#
    );
    let handle = long.get("handle").and_then(Json::as_str);
    assert_eq!(handle, Some("objstore://q/0123456789ab"));
    let count = long
        .get("files")
        .and_then(|files| files.get("added"))
        .and_then(Json::as_i64);
    assert_eq!(count, Some(1001));
    assert_eq!(long.get("more").and_then(Json::as_i64), Some(951));
    let bytes = to_json_string(&long).len();
    assert!(bytes < 2000, "{bytes}");

    // A short one is all there, and nothing is stored.
    let refuse = |_: &str| panic!("nothing to store");
    let short = many(3).answer("snap-1", "live", 50, &refuse);
    assert_eq!(
        to_json_string(&short),
        r#"{"schema":"rollback.diff.v1","from":"snap-1","to":"live","files":{"added":3,"modified":0,"deleted":0},"list":["+/srv/data/file-00000","+/srv/data/file-00001","+/srv/data/file-00002"]}"#
    );
    // Without a store the answer says that something is missing.
    let fail = |_: &str| Err("objstored does not answer".to_string());
    let cut = many(60).answer("snap-1", "live", 50, &fail);
    let note = cut.get("note").and_then(Json::as_str).unwrap();
    assert!(note.contains("objstored does not answer"), "{note}");
    assert_eq!(cut.get("more").and_then(Json::as_i64), Some(10));
}

#[test]
fn a_directory_stands_for_what_is_in_it() {
    let diff = Diff {
        files: vec![
            modified("/etc"),
            modified("/etc/a"),
            added("/srv/new"),
            added("/srv/new/a"),
            added("/srv/new/b/c"),
            added("/srv/newer"),
            deleted("/srv/x"),
            added("/srv/x"),
            deleted("/srv/x/1"),
        ],
        ..Diff::default()
    };
    let open = |_: &str| Ok(Box::new(Kept(Rows::default())) as Box<dyn Spill>);
    let answer = diff.answer("snap-1", "live", 50, &open);
    assert_eq!(
        to_json_string(answer.get("list").unwrap()),
        r#"["~/etc","~/etc/a","+/srv/new (2 inside)","+/srv/newer","-/srv/x (1 inside)","+/srv/x"]"#
    );
    assert!(answer.get("handle").is_some(), "not all of it was said");
    let short = diff.answer("snap-1", "live", 3, &open);
    assert_eq!(
        short.get("more").and_then(Json::as_i64),
        Some(4),
        "{short:?}"
    );
}

/// Not only many entries make an answer long.
#[test]
fn long_names_and_many_packages_are_cut_too() {
    let rows = Rows::default();
    let open = |_: &str| Ok(Box::new(Kept(Rc::clone(&rows))) as Box<dyn Spill>);
    let name = "x".repeat(200);
    let status = (0..300).map(|n| {
        format!("Package: p{n:03}\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n\n")
    });
    let dir = Dir::new("cut");
    dir.write("old/dpkg/status", "");
    dir.write("new/dpkg/status", &status.collect::<String>());
    let diff = Diff {
        files: (0..49).map(|n| added(&format!("/srv/{name}{n}"))).collect(),
        packages: packages(&dir.0.join("old/dpkg"), &dir.0.join("new/dpkg")).unwrap(),
        ..Diff::default()
    };
    let answer = diff.answer("snap-1", "live", 50, &open);
    let bytes = to_json_string(&answer).len();
    assert!(bytes < 6000, "{bytes}");
    let Some(Json::Array(packages)) = answer.get("packages") else {
        panic!("no packages");
    };
    assert_eq!(packages.len(), 51);
    assert_eq!(packages[50].as_str(), Some("and 250 more"));
    assert_eq!(rows.borrow().len(), 299);
    let list = answer.get("list").and_then(|list| match list {
        Json::Array(list) => Some(list.len()),
        _ => None,
    });
    let more = answer.get("more").and_then(Json::as_i64);
    assert_eq!(list.unwrap() + usize::try_from(more.unwrap()).unwrap(), 49);
}

/// 300 files of a package say no more than its name.
#[test]
fn files_of_packages_are_counted_with_their_package() {
    let dir = Dir::new("owned");
    dir.write("old/var/lib/dpkg/status", "");
    dir.copy();
    dir.write(
        "new/var/lib/dpkg/status",
        "Package: jq\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.7\n",
    );
    dir.write(
        "new/var/lib/dpkg/info/jq.list",
        "/.\n/usr\n/usr/bin\n/usr/bin/jq\n/usr/share/man/jq.1\n",
    );
    dir.write("new/usr/bin/jq", "x");
    dir.write("new/usr/share/man/jq.1", "x");
    dir.write("new/etc/mine", "x");
    let (old, new) = (
        dir.0.join("old/var/lib/dpkg"),
        dir.0.join("new/var/lib/dpkg"),
    );
    let diff = Diff {
        files: vec![
            added("/etc/mine"),
            added("/usr/bin/jq"),
            added("/usr/share/man/jq.1"),
            added("/var/lib/dpkg/info/jq.list"),
            modified("/var/lib/dpkg/status"),
        ],
        packages: packages(&old, &new).unwrap(),
        units: Vec::new(),
        listening: vec!["+tcp 0.0.0.0:80".to_string()],
        uncovered: vec!["/srv/disk".into()],
        ..Diff::default()
    };
    let rows = Rows::default();
    let open = |_: &str| Ok(Box::new(Kept(Rc::clone(&rows))) as Box<dyn Spill>);
    assert_eq!(
        to_json_string(&diff.answer("snap-1", "snap-2", 50, &open)),
        r#"{"schema":"rollback.diff.v1","from":"snap-1","to":"snap-2","files":{"added":4,"modified":1,"deleted":0},"packages":["+jq 1.7: 2 files"],"listening":["+tcp 0.0.0.0:80"],"list":["+/etc/mine"],"package_data":2,"uncovered":["/srv/disk"],"handle":"objstore://q/0123456789ab"}"#
    );
    assert_eq!(rows.borrow().len(), 5);
    // Somebody who changes the list of packages by hand does not hide behind it.
    let by_hand = Diff {
        files: vec![modified("/var/lib/dpkg/status")],
        ..Diff::default()
    };
    let answer = by_hand.answer("snap-1", "snap-2", 50, &open);
    let list = to_json_string(answer.get("list").unwrap());
    assert_eq!(list, r#"["~/var/lib/dpkg/status"]"#);
}

#[test]
fn the_answers_are_what_the_schema_says() {
    let registry = okham_databus::registry::Registry::load(None).unwrap();
    let open = |_: &str| Ok(Box::new(Kept(Rows::default())) as Box<dyn Spill>);
    for diff in [many(0), many(3), many(2000)] {
        let mut text = to_json_string(&diff.answer("snap-1", "live", 50, &open));
        text.push('\n');
        let valid = registry.validate("rollback.diff.v1", &mut text.as_bytes());
        assert!(valid.is_ok(), "{text}");
    }
    let wrong = &mut b"{\"schema\":\"rollback.diff.v1\"}\n".as_slice();
    assert!(registry.validate("rollback.diff.v1", wrong).is_err());
}
