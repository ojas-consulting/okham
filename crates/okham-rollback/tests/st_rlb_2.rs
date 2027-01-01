//! ST-RLB.2 — which directories can be undone, and which never.
//!
//! Acceptance criteria (STORIES.md):
//! - Validator rejects scope configs overlapping `/var/log/okham/audit` or
//!   `/var/lib/okham/rollback`.
//! - Startup check warns/refuses non-degraded mode if `/var/log/okham/audit` shares a mutable
//!   snapshotted subvolume/dataset.
//! - Restoring a snapshot never touches excluded mount paths.
//!
//! `/var/lib` is a scope of the story and has the second one in it. So it is allowed, and
//! what belongs to okham is always left out of it. `live_scopes.rs` does the second point
//! with real subvolumes.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_rollback::driver::Backend;
use okham_rollback::scope::{Scopes, EXCLUDED};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn scopes(list: &[&str]) -> Result<Scopes, String> {
    Scopes::new(list.iter().map(PathBuf::from).collect())
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rlb2-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn make(&self, path: &str) {
        std::fs::create_dir_all(self.0.join(path)).unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_usual_scopes_are_those_of_the_design() {
    let usual = ["/etc", "/usr", "/opt", "/srv", "/var/lib", "/home/agent"];
    assert_eq!(Scopes::default(), scopes(&usual).unwrap());
    for path in ["/run", "/tmp", "/var/log/okham", "/var/lib/okham"] {
        assert!(EXCLUDED.contains(&path), "{path}");
    }
}

#[test]
fn a_scope_that_has_to_do_with_the_audit_log_or_the_snapshots_is_refused() {
    for scope in [
        "/var/log/okham/audit",
        "/var/log/okham/audit/2026",
        "/var/log/okham",
        "/var/log",
        "/var",
        "/",
        "/var/lib/okham/rollback",
        "/var/lib/okham/rollback/meta.db",
        "/var/lib/okham",
        "/run",
        "/run/okham",
        "/tmp/x",
        "/proc",
        "/dev",
    ] {
        let error = scopes(&["/etc", scope]).unwrap_err();
        assert!(error.contains(scope), "{scope}: {error}");
    }
}

#[test]
fn a_scope_that_is_no_plain_path_is_refused() {
    for scope in [
        "",
        "etc",
        "/etc/../var/log/okham/audit",
        "/etc/./x",
        "/etc//x",
        "/etc/",
    ] {
        assert!(scopes(&[scope]).is_err(), "{scope:?}");
    }
    assert!(scopes(&[]).is_err(), "nothing to undo");
    // Twice would mean to do it twice.
    assert!(scopes(&["/etc", "/etc"]).is_err());
    assert!(scopes(&["/usr", "/usr/share"]).is_err());
    assert!(scopes(&["/usr", "/usr-local"]).is_ok());
}

#[test]
fn what_is_excluded_is_never_covered() {
    let all = Scopes::default();
    for path in [
        "/etc",
        "/etc/hosts",
        "/var/lib/dpkg/status",
        "/var/lib/okham-x",
        "/home/agent/a",
    ] {
        assert!(all.covers(Path::new(path)), "{path}");
    }
    for path in [
        "/var/lib/okham",
        "/var/lib/okham/rollback/meta.db",
        "/var/lib/okham/planbus/state.db",
        "/var/log/okham/audit/audit.seg.1.jsonl",
        "/var/log/syslog",
        "/home/other/a",
        "/etcetera",
        "/etc/../var/lib/okham/x",
        "etc/hosts",
    ] {
        assert!(!all.covers(Path::new(path)), "{path}");
    }
}

#[test]
fn a_request_can_take_a_part_of_the_scopes_but_nothing_else() {
    let all = Scopes::default();
    let list = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
    let part = all.only(&list(&["/etc", "/srv/app"])).unwrap();
    assert!(part.covers(Path::new("/srv/app/x")) && !part.covers(Path::new("/srv/y")));
    assert_eq!(all.only(&[]).unwrap(), all, "nothing said is everything");
    for wrong in [
        "/root",
        "/var/lib/okham/rollback",
        "/var/log/okham/audit",
        "/etc/../root",
    ] {
        let error = all.only(&list(&["/etc", wrong])).unwrap_err();
        assert!(error.contains(wrong), "{error}");
    }
}

/// `/srv` could lead to the audit log, or away from the volume that is snapshotted.
#[test]
fn a_scope_that_leads_somewhere_else_is_refused() {
    let dir = Dir::new("link");
    for path in ["etc", "var/log/okham/audit", "data"] {
        dir.make(path);
    }
    symlink("var/log/okham", dir.0.join("srv")).unwrap();
    symlink("data", dir.0.join("home")).unwrap();
    dir.make("data/agent");
    assert!(
        scopes(&["/etc", "/opt"]).unwrap().check(&dir.0).is_ok(),
        "/opt may be missing"
    );
    for scope in ["/srv", "/home/agent"] {
        let error = scopes(&["/etc", scope]).unwrap().check(&dir.0).unwrap_err();
        assert!(error.contains(scope), "{error}");
    }
}

#[test]
fn what_shares_a_volume_with_the_scopes_is_named() {
    let dir = Dir::new("shared");
    for path in ["etc", "var/log/okham/audit"] {
        dir.make(path);
    }
    let shared = scopes(&["/etc", "/opt"]).unwrap().shared(&dir.0).unwrap();
    // The second one is not there yet, and would be made in the same volume.
    let expected = ["/var/log/okham/audit", "/var/lib/okham/rollback"];
    assert_eq!(shared, expected.map(PathBuf::from));
}

/// A swap of the volume would take the audit log back too. Copies to try things in do not
/// swap anything, so they are fine.
#[test]
fn full_undo_does_not_start_while_the_audit_log_shares_a_volume() {
    let dir = Dir::new("start");
    for path in ["etc", "var/log/okham/audit"] {
        dir.make(path);
    }
    let scopes = scopes(&["/etc"]).unwrap();
    for backend in [Backend::Btrfs, Backend::Zfs] {
        let error = scopes.ready(&dir.0, backend).unwrap_err();
        assert!(error.contains("/var/log/okham/audit"), "{error}");
        assert!(error.contains("/var/lib/okham/rollback"), "{error}");
    }
    assert_eq!(scopes.ready(&dir.0, Backend::Overlayfs), Ok(()));
    symlink("etc", dir.0.join("srv")).unwrap();
    let linked = Scopes::new(vec![PathBuf::from("/srv")]).unwrap();
    assert!(linked.ready(&dir.0, Backend::Overlayfs).is_err());
}
