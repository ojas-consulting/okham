//! Changes that are easy to get wrong, for the tests on real file systems (ST-RLB.7).

use okham_rollback::driver::Change;
use rustix::fs::{setxattr, XattrFlags};
use std::fs;
use std::path::Path;
use std::process::Command;

fn write(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// What has to be there before the snapshot.
pub fn prepare(root: &Path) {
    for path in [
        "etc/moved/a",
        "etc/moved/b/c",
        "etc/swap1/x",
        "etc/swap2/y",
        "etc/gone",
        "etc/mode",
        "etc/attribute",
        "etc/touched/a",
        "etc/again",
        "srv/data/a",
        "srv/disk/under",
    ] {
        write(root, path, "one");
    }
    let mut time = Command::new("cp");
    time.arg("-a")
        .arg(root.join("etc/again"))
        .arg(root.join("../time"));
    assert!(time.status().unwrap().success());
}

/// Change them, and say what a comparison has to find.
pub fn change(root: &Path) -> Vec<Change> {
    let at = |path: &str| root.join(path);
    // A directory that was moved, with another one in its place.
    fs::rename(at("etc/moved"), at("etc/to")).unwrap();
    write(root, "etc/to/b/c", "two");
    write(root, "etc/moved/new", "one");
    // Two that changed their places. Nobody touched what is in them.
    fs::rename(at("etc/swap1"), at("etc/swap")).unwrap();
    fs::rename(at("etc/swap2"), at("etc/swap1")).unwrap();
    fs::rename(at("etc/swap"), at("etc/swap2")).unwrap();
    fs::remove_file(at("etc/gone")).unwrap();
    write(root, "etc/hosts", "two");
    write(root, "etc/ein \\ name\nmit \u{fc}", "one");
    for (program, args, path) in [
        ("chmod", &["600"][..], "etc/mode"),
        ("mount", &["-t", "tmpfs", "tmpfs"], "srv/disk"),
    ] {
        let status = Command::new(program).args(args).arg(at(path)).status();
        assert!(status.unwrap().success(), "{program}");
    }
    let none = XattrFlags::empty();
    setxattr(at("etc/attribute"), "user.x", b"1", none).unwrap();
    write(root, "srv/disk/over", "one");
    write(root, "srv/data/b/c", "one");
    // The same as before in the end.
    write(root, "etc/touched/b", "one");
    fs::remove_file(at("etc/touched/b")).unwrap();
    write(root, "etc/again", "one");
    let touch = Command::new("touch")
        .arg("-r")
        .arg(at("../time"))
        .arg(at("etc/again"))
        .status();
    assert!(touch.unwrap().success());
    // In no scope.
    write(root, "root/notes", "two");
    write(root, "var/lib/okham/state", "two");
    vec![
        Change::Modified("/etc/attribute".into()),
        Change::Added("/etc/ein \\ name\nmit \u{fc}".into()),
        Change::Deleted("/etc/gone".into()),
        Change::Modified("/etc/hosts".into()),
        Change::Modified("/etc/mode".into()),
        Change::Deleted("/etc/moved/a".into()),
        Change::Deleted("/etc/moved/b".into()),
        Change::Deleted("/etc/moved/b/c".into()),
        Change::Added("/etc/moved/new".into()),
        Change::Deleted("/etc/swap1/x".into()),
        Change::Added("/etc/swap1/y".into()),
        Change::Added("/etc/swap2/x".into()),
        Change::Deleted("/etc/swap2/y".into()),
        Change::Added("/etc/to".into()),
        Change::Added("/etc/to/a".into()),
        Change::Added("/etc/to/b".into()),
        Change::Added("/etc/to/b/c".into()),
        Change::Added("/srv/data/b".into()),
        Change::Added("/srv/data/b/c".into()),
    ]
}
