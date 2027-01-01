//! An answer never looks complete when `objstored` could not see everything.
//!
//! systemd can give the daemon other folders than everybody else has, and `/proc` tells an
//! ordinary user less than root. Found when an agent believed that `/var/tmp` is empty.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::{list, text, Daemon};
use common::*;
use okham_core::ipc::Json;
use okham_objstore::engine::{Engine, Facts};
use okham_objstore::table::Value;
use okham_objstore::tables::files::{Dirs, Files};
use okham_objstore::tables::processes::Processes;
use okham_objstore::tables::sockets::Sockets;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

fn is_root() -> bool {
    let root = rustix::process::geteuid().is_root();
    if root {
        eprintln!("running as root, which may read everything: not checked");
    }
    root
}

/// A folder with `mine/file` and `real/file`, and tables that believe that `mine` is a
/// folder of their own, as `PrivateTmp=` makes `/tmp` one.
fn with_a_folder_of_its_own(name: &str) -> (Dir, Engine) {
    let dir = Dir::new(name);
    dir.file("mine/file", "x");
    dir.file("real/file", "x");
    let host = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    let init = dir.file("tables/init", host);
    let ours = format!(
        "{host}21 20 8:1 /var/tmp/systemd-private-1-objstored/tmp {}/mine rw - ext4 /dev/sda1 rw\n",
        dir.str()
    );
    let own = dir.file("tables/own", &ours);
    let files = Files::default().with_mounts(&own, &init);
    let engine = Engine::new(vec![Arc::new(files.clone()), Arc::new(Dirs::of(files))]);
    (dir, engine)
}

#[test]
fn a_folder_that_only_the_daemon_has_is_named_and_never_shown() {
    let (dir, engine) = with_a_folder_of_its_own("own-folder");
    let d = dir.str();
    symlink(format!("{d}/mine"), format!("{d}/link")).unwrap();
    for (table, condition) in [
        ("files", format!("dir = '{d}/mine'")),
        ("files", format!("path = '{d}/mine'")),
        ("files", format!("path = '{d}/mine/file'")),
        ("files", format!("path LIKE '{d}/mine/%'")),
        ("files", format!("path GLOB '{d}/mine/*'")),
        ("files", format!("dir = '{d}/link'")),
        ("files", format!("path = '{d}/link/file'")),
        ("dirs", format!("path = '{d}/mine'")),
    ] {
        let sql = format!("SELECT path FROM {table} WHERE {condition}");
        let (found, facts) = ask(&engine, &sql).unwrap();
        assert!(found.is_empty(), "{sql}: {found:?}");
        assert_eq!(facts.denied_paths, [format!("{d}/mine")], "{sql}");
    }
}

#[test]
fn what_is_beside_such_a_folder_is_there_and_the_gap_is_named() {
    let (dir, engine) = with_a_folder_of_its_own("beside");
    let d = dir.str();
    let sql = format!("SELECT path FROM files WHERE path LIKE '{d}/%' AND name = 'file'");
    let (found, facts) = ask(&engine, &sql).unwrap();
    assert_eq!(found, [[Value::from(format!("{d}/real/file"))]]);
    assert_eq!(facts.denied_paths, [format!("{d}/mine")]);
    // Where it cannot matter there is no word about it.
    let sql = format!("SELECT path FROM files WHERE dir = '{d}/real'");
    let (found, facts) = ask(&engine, &sql).unwrap();
    assert_eq!((found.len(), facts.denied), (1, 0));
}

/// The names of the columns with a gap, and for how many rows.
fn gaps(facts: &Facts) -> Vec<(&str, u64)> {
    let gaps = facts.unreadable.iter();
    gaps.map(|gap| (gap.column.as_str(), gap.rows)).collect()
}

#[test]
fn a_working_directory_that_may_not_be_read_is_not_simply_missing() {
    if is_root() {
        return;
    }
    let engine = engine(Processes::default());
    let ask = |sql: &str| ask(&engine, sql).unwrap();
    let (found, facts) = ask("SELECT cwd FROM processes WHERE pid = 1");
    assert_eq!(found, [[Value::Null]]);
    assert_eq!(gaps(&facts), [("processes.cwd", 1)]);
    // The search that finds nothing is where it does the most harm.
    let (found, facts) = ask("SELECT pid FROM processes WHERE cwd = '/no/such/place'");
    assert!(found.is_empty());
    assert!(gaps(&facts)[0].1 >= 1, "{facts:?}");
    let own = format!(
        "SELECT cwd FROM processes WHERE pid = {}",
        std::process::id()
    );
    assert_eq!(gaps(&ask(&own).1), []);
    assert_eq!(
        gaps(&ask("SELECT name FROM processes").1),
        [],
        "nobody asked"
    );
}

#[test]
fn a_socket_of_an_unknown_process_says_so() {
    if is_root() {
        return;
    }
    let engine = engine(Sockets::default());
    let (found, facts) = ask(
        &engine,
        "SELECT pid FROM sockets WHERE family = 'unix' AND state = 'LISTEN' AND pid IS NULL AND inode > 0",
    )
    .unwrap();
    assert!(!found.is_empty(), "systemd always listens somewhere");
    let gaps = gaps(&facts);
    assert_eq!(gaps[0].0, "sockets.pid");
    assert!(gaps[0].1 >= found.len() as u64);
}

#[test]
fn a_file_that_may_not_be_read_has_no_digest_and_says_why() {
    if is_root() {
        return;
    }
    let dir = Dir::new("digest-gap");
    let secret = dir.file("secret", "x");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    dir.file("open", "x");
    let engine = engine(Files::default());
    let sql = format!("SELECT sha256 FROM files WHERE path LIKE '{}/%'", dir.str());
    assert_eq!(gaps(&ask(&engine, &sql).unwrap().1), [("files.sha256", 1)]);
}

#[test]
fn a_directory_that_may_not_be_read_is_named_when_its_entries_are_counted() {
    if is_root() {
        return;
    }
    let dir = Dir::new("count-gap");
    dir.file("closed/file", "x");
    let closed = dir.0.join("closed");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let engine = engine(Dirs::default());
    let sql = format!(
        "SELECT entry_count FROM dirs WHERE path = '{}'",
        closed.display()
    );
    let (found, facts) = ask(&engine, &sql).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(found, [[Value::Null]]);
    assert_eq!(facts.denied_paths, [closed.to_str().unwrap()]);
}

#[test]
fn the_answer_of_the_daemon_tells_it_in_words() {
    if is_root() {
        return;
    }
    let daemon = Daemon::start("gaps");
    let (_, answer) = daemon.obj(&["SELECT pid FROM processes WHERE cwd = '/no/such/place'"]);
    let meta = answer.get("meta").unwrap();
    let gaps = list(meta, "unreadable_columns");
    assert_eq!(text(&gaps[0], "column"), "processes.cwd");
    assert!(gaps[0].get("rows").and_then(Json::as_i64).unwrap() >= 1);
    let note = text(meta, "note");
    assert!(note.contains("processes.cwd"), "{note}");
    assert!(
        note.contains("readlink /proc/PID/cwd"),
        "what works instead: {note}"
    );
}

/// The unit must not take away what it is asked for. Whoever hardens it further has to
/// decide here whether the answers stay true.
#[test]
fn the_unit_hides_no_folder_that_people_ask_about() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../systemd/objstored.service"
    );
    let unit = std::fs::read_to_string(Path::new(file)).unwrap();
    let set = |line: &str| unit.lines().any(|found| found == line);
    for hides in [
        "PrivateTmp=yes",
        "ProtectHome=yes",
        "ProtectHome=tmpfs",
        "ProtectKernelModules=yes",
    ] {
        assert!(!set(hides), "{hides} makes answers wrong");
    }
    for keeps in [
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
    ] {
        assert!(set(keeps), "{keeps} is gone");
    }
}
