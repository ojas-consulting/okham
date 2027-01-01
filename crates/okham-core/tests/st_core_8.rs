//! ST-CORE.8 — `systemd` slice and split-privilege unit templates.
//!
//! Acceptance criteria (STORIES.md):
//! - `systemd-analyze verify` passes on all units, or this lint checks the
//!   required directives when it is not installed.
//! - `objstored`, `ctxmgrd` and `databus` run as a non-root `User=` with
//!   `NoNewPrivileges=yes` and an empty `CapabilityBoundingSet=`.
//! - Only `rollbackd`, `capsd` and `audit-bridge` declare capabilities. `planbusd` is
//!   root without any (DESIGN.md ADR-25).

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Daemon, socket name and state directory, from the table in DESIGN.md §2.4.1.
const UNPRIVILEGED: [(&str, Option<&str>, Option<&str>); 5] = [
    ("objstored", Some("objstore"), Some("okham/objstore")),
    ("databus", Some("databus"), None),
    ("ctxmgrd", Some("ctxmgr"), Some("okham/ctxmgr")),
    ("audit-ingestd", Some("audit-ingest"), None),
    ("audit-queryd", Some("audit"), None),
];
const PRIVILEGED: [(&str, Option<&str>, Option<&str>); 4] = [
    ("planbusd", Some("planbus"), Some("okham/planbus")),
    ("rollbackd", Some("rollback"), Some("okham/rollback")),
    ("capsd", Some("caps"), Some("okham/caps")),
    ("audit-bridge", None, None),
];

fn repo(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo(rel)).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The directives of one unit file. A repeated directive keeps every value.
struct Unit {
    name: String,
    directives: BTreeMap<String, Vec<String>>,
}

impl Unit {
    fn load(name: &str) -> Self {
        let mut directives: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for line in read(&format!("systemd/{name}")).lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';', '[']) {
                continue;
            }
            let (key, value) = line.split_once('=').expect("a directive");
            directives
                .entry(key.to_string())
                .or_default()
                .push(value.to_string());
        }
        Self {
            name: name.to_string(),
            directives,
        }
    }

    fn all(&self, key: &str) -> &[String] {
        self.directives.get(key).map_or(&[], Vec::as_slice)
    }

    fn one(&self, key: &str) -> &str {
        match self.all(key) {
            [value] => value,
            other => panic!("{}: expected one {key}=, found {other:?}", self.name),
        }
    }
}

fn service(daemon: &str) -> Unit {
    Unit::load(&format!("{daemon}.service"))
}

fn everyone() -> impl Iterator<Item = (&'static str, Option<&'static str>, Option<&'static str>)> {
    UNPRIVILEGED.into_iter().chain(PRIVILEGED)
}

#[test]
fn every_planned_unit_exists_and_nothing_else() {
    let mut expected: BTreeSet<_> = everyone().map(|(d, _, _)| format!("{d}.service")).collect();
    expected.insert("okham.slice".to_string());
    expected.insert("rollbackd-recover.service".to_string());
    let found: BTreeSet<_> = std::fs::read_dir(repo("systemd"))
        .expect("systemd directory")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn unprivileged_daemons_have_no_way_to_gain_privileges() {
    let mut users = BTreeSet::new();
    for (daemon, _, _) in UNPRIVILEGED {
        let unit = service(daemon);
        let user = unit.one("User");
        assert!(user.starts_with("okham-"), "{daemon} runs as {user}");
        assert!(users.insert(user.to_string()), "{user} runs two daemons");
        assert_eq!(unit.one("NoNewPrivileges"), "yes", "{daemon}");
        // Present and empty. Leaving it out would mean "all of them". Only who writes the audit
        // log marks its files as ones that only grow (ADR-95).
        let only = match daemon {
            "audit-ingestd" => "CAP_LINUX_IMMUTABLE",
            _ => "",
        };
        assert_eq!(unit.one("CapabilityBoundingSet"), only, "{daemon}");
        assert_eq!(unit.all("AmbientCapabilities").concat(), only, "{daemon}");
    }
}

#[test]
fn privileged_daemons_name_a_few_capabilities() {
    for (daemon, _, _) in PRIVILEGED {
        let unit = service(daemon);
        let set = unit.one("CapabilityBoundingSet").split_whitespace();
        let set: Vec<_> = set.collect();
        // capsd only makes and checks tokens so far, and planbusd only asks systemd to start
        // units. Being root is enough for that.
        let least = usize::from(!["capsd", "planbusd"].contains(&daemon));
        // An undo gives files back whatever they had, and looks who uses them (ADR-65).
        let most = if daemon == "rollbackd" { 9 } else { 4 };
        assert!((least..=most).contains(&set.len()), "{daemon}: {set:?}");
        for capability in &set {
            // Rules out `~CAP_X`, which means everything except CAP_X.
            assert!(capability.starts_with("CAP_"), "{daemon}: {capability}");
        }
        assert_eq!(unit.one("NoNewPrivileges"), "yes", "{daemon}");
    }
}

/// A database that starts on files that are half taken back is broken for good (ADR-65).
#[test]
fn an_interrupted_undo_is_finished_before_anything_else_starts() {
    let unit = service("rollbackd-recover");
    assert_eq!(unit.one("DefaultDependencies"), "no");
    let words = |key: &str| -> Vec<String> {
        let words = unit.all(key).iter().flat_map(|all| all.split_whitespace());
        words.map(str::to_string).collect()
    };
    assert!(words("Before").contains(&"sysinit.target".to_string()));
    assert!(words("After").contains(&"local-fs.target".to_string()));
    assert_eq!(words("WantedBy"), ["sysinit.target"]);
    assert_eq!(unit.one("Type"), "oneshot");
    let command = unit.one("ExecStart");
    assert!(command.starts_with("/usr/libexec/okham/rollbackd --recover"));
}

#[test]
fn every_service_is_supervised_and_confined() {
    for (daemon, _, state) in everyone() {
        let unit = service(daemon);
        for (key, value) in [
            ("Type", "notify"),
            ("Restart", "on-failure"),
            ("UMask", "0027"),
        ] {
            assert_eq!(unit.one(key), value, "{daemon}: {key}");
        }
        // These two work on the host's own files and mounts.
        let host_files = ["rollbackd", "capsd"].contains(&daemon);
        let read_only = unit.all("ProtectSystem").first().map(String::as_str);
        assert_eq!(read_only, (!host_files).then_some("strict"), "{daemon}");
        assert!(!unit.all("WatchdogSec").is_empty(), "{daemon}: no watchdog");
        assert_eq!(
            unit.all("StateDirectory").first().map(String::as_str),
            state,
            "{daemon}"
        );
        // okham.slice is for the agents' tasks. A daemon in there would share
        // their limits and be killed along with them.
        assert!(unit.all("Slice").is_empty(), "{daemon} sets Slice=");
        // Hides other users' processes, and with them the cgroup that says which
        // task a caller belongs to. Every caller would be refused.
        assert!(unit.all("ProtectProc").is_empty(), "{daemon}: ProtectProc=");
        let command = unit.one("ExecStart");
        assert!(
            command.starts_with(&format!("/usr/libexec/okham/{daemon}")),
            "{daemon}: {command}"
        );
    }
}

#[test]
fn each_daemon_binds_inside_a_directory_only_it_can_write() {
    // /run/okham itself belongs to root. If daemons could write there, one that
    // was broken into could take the socket name of another that is down.
    let tmpfiles = read("tmpfiles.d/okham.conf");
    let lines: Vec<Vec<_>> = tmpfiles
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert!(lines.contains(&vec!["d", "/run/okham", "0755", "root", "root", "-"]));

    for (daemon, socket, _) in everyone() {
        let Some(socket) = socket else { continue };
        let unit = service(daemon);
        assert_eq!(unit.one("RuntimeDirectory"), format!("okham/{socket}"));
        assert!(
            unit.one("ExecStart")
                .contains(&format!("--socket=/run/okham/{socket}/{socket}.sock")),
            "{daemon}"
        );
        // The path everybody knows from DESIGN.md is a link that root made.
        let link = format!("/run/okham/{socket}.sock");
        let target = format!("{socket}/{socket}.sock");
        assert!(
            lines.contains(&vec!["L+", &link, "-", "-", "-", "-", &target]),
            "no link from {link} to {target}"
        );
    }
}

#[test]
fn every_service_user_is_created() {
    let sysusers = read("sysusers.d/okham.conf");
    let created: BTreeSet<_> = sysusers
        .lines()
        .filter_map(|line| line.strip_prefix("u "))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for (daemon, _, _) in everyone() {
        let user = service(daemon).all("User").first().cloned();
        let user = user.unwrap_or_else(|| "root".to_string());
        assert!(user == "root" || created.contains(user.as_str()), "{user}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_analyze_accepts_every_unit() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    if Command::new("systemd-analyze")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("systemd-analyze is not installed; the lint tests above still ran");
        return;
    }
    // `verify` wants the programs to exist, so give it a root where they do.
    let root = std::env::temp_dir().join(format!("okham-st-core-8-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let units = root.join("usr/lib/systemd/system");
    let programs = root.join("usr/libexec/okham");
    std::fs::create_dir_all(&units).expect("mkdir");
    std::fs::create_dir_all(&programs).expect("mkdir");
    // Give files the mode a package would. systemd warns about world-writable units,
    // and that is what a checkout on a Windows drive looks like from Linux.
    let install = |path: &std::path::Path, text: &str, mode: u32| {
        std::fs::write(path, text).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    let mut names = vec!["okham.slice".to_string()];
    for (daemon, _, _) in everyone() {
        install(&programs.join(daemon), "#!/bin/sh\n", 0o755);
        names.push(format!("{daemon}.service"));
    }
    // Targets the units refer to; the real ones come with systemd.
    for target in ["sysinit", "basic", "shutdown", "multi-user", "slices"] {
        let text = format!("[Unit]\nDescription={target}\n");
        install(&units.join(format!("{target}.target")), &text, 0o644);
    }
    for name in &names {
        install(&units.join(name), &read(&format!("systemd/{name}")), 0o644);
    }
    for name in &names {
        let output = Command::new("systemd-analyze")
            .args(["verify", "--man=no", "--recursive-errors=no"])
            .arg(format!("--root={}", root.display()))
            .arg(name)
            .output()
            .expect("run systemd-analyze");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{name}: {stderr}");
        // A misspelled directive is only a warning to systemd: it is ignored.
        assert!(!stderr.contains(name.as_str()), "{name}: {stderr}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
