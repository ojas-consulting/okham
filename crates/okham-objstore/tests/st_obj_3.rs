//! ST-OBJ.3 — `files` and `dirs`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_objstore::engine::Engine;
use okham_objstore::table::*;
use okham_objstore::tables::files::{Dirs, Files};
use okham_objstore::tables::packages::Packages;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn a_change_is_visible_at_once() {
    let dir = Dir::new("visible");
    let engine = engine(Files::default());
    let sql = format!(
        "SELECT name, size FROM files WHERE path LIKE '{}/%' ORDER BY name",
        dir.str()
    );
    assert!(rows(&engine, &sql).is_empty());
    dir.file("a.txt", "12345");
    assert_eq!(rows(&engine, &sql), [[Value::from("a.txt"), Value::Int(5)]]);
    dir.file("a.txt", "1");
    dir.file("sub/b", "");
    let found = rows(&engine, &sql);
    assert_eq!(found[0][1], Value::Int(1));
    assert_eq!(
        found
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["a.txt", "b", "sub"]
    );
}

#[test]
fn every_way_to_name_a_place_finds_the_same() {
    let dir = Dir::new("Scope_Case");
    for name in ["one.conf", "two.txt", "deep/er/three.conf"] {
        dir.file(name, "x");
    }
    let engine = engine(Files::default());
    let d = dir.str();
    let find = |condition: String| {
        let mut found = column(
            &engine,
            &format!("SELECT name FROM files WHERE type = 'file' AND {condition}"),
        );
        found.sort();
        found
    };
    let all = ["one.conf", "three.conf", "two.txt"];
    assert_eq!(find(format!("path LIKE '{d}/%'")), all);
    assert_eq!(
        find(format!("path LIKE '{}/%'", d.to_uppercase())),
        all,
        "LIKE ignores the case, so must the scan"
    );
    assert_eq!(
        find(format!("path LIKE '{d}/%.conf'")),
        ["one.conf", "three.conf"]
    );
    assert_eq!(
        find(format!("path GLOB '{d}/*.conf'")),
        ["one.conf", "three.conf"]
    );
    assert_eq!(find(format!("path GLOB '{d}/deep/*'")), ["three.conf"]);
    assert_eq!(find(format!("dir = '{d}'")), ["one.conf", "two.txt"]);
    assert_eq!(
        find(format!("path LIKE '{d}/%' AND name = 'two.txt'")),
        ["two.txt"]
    );
    assert_eq!(
        find(format!("path = '{d}/two.txt' OR path = '{d}/one.conf'")),
        ["one.conf", "two.txt"]
    );
    assert_eq!(
        find(format!(
            "path LIKE '{d}/%' AND (name = 'two.txt' OR name LIKE 'one%')"
        )),
        ["one.conf", "two.txt"]
    );
}

#[test]
fn metadata_is_that_of_the_file() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let dir = Dir::new("meta");
    let path = dir.file("f", "hello");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    symlink("f", dir.0.join("link")).unwrap();
    symlink(&dir.0, dir.0.join("loop")).unwrap();
    let engine = engine(Files::default());
    let sql = format!(
        "SELECT type, mode, uid, ino, dir, mtime, age_s < 60, sha256, taint_origin FROM files WHERE path = '{}'",
        path.display()
    );
    let row = rows(&engine, &sql).remove(0);
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(
        row[..5],
        [
            "file".into(),
            "0640".into(),
            meta.uid().into(),
            meta.ino().into(),
            dir.str().into()
        ]
    );
    let mtime = row[5].as_str().unwrap();
    assert!(mtime.len() == 20 && mtime.ends_with('Z'), "{mtime}");
    assert_eq!(row[6], Value::Int(1));
    assert_eq!(
        row[7],
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into()
    );
    assert_eq!(row[8], Value::Null);
    let types = column(
        &engine,
        &format!(
            "SELECT type FROM files WHERE path LIKE '{}/%' ORDER BY name",
            dir.str()
        ),
    );
    assert_eq!(
        types,
        ["file", "symlink", "symlink"],
        "links are shown, not followed"
    );
}

#[test]
fn contents_are_only_read_for_a_digest() {
    let request = |used: Vec<&str>, path: &str| Request {
        terms: vec![Term {
            column: "path".to_string(),
            op: Op::Eq,
            value: path.into(),
        }],
        used: used.into_iter().map(str::to_string).collect(),
        ..Request::default()
    };
    // Reading this pipe would wait for ever; a regular file has an access time.
    let dir = Dir::new("lazy");
    let path = dir.file("f", "hello");
    let scan = Arc::new(Scan::new(Instant::now() + Duration::from_secs(5)));
    let text = path.to_str().unwrap();
    let digest = |used| {
        let row = Files::default()
            .rows(&request(used, text), &scan)
            .ok()
            .unwrap()
            .next()
            .unwrap();
        row[12].clone()
    };
    assert_eq!(digest(vec!["path"]), Value::Null);
    assert!(digest(vec!["sha256"]).as_str().is_some());
}

#[test]
fn what_cannot_be_read_is_counted() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("denied");
    dir.file("closed/secret", "x");
    let closed = dir.0.join("closed");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&closed).is_ok();
    let (found, facts) = ask(
        &engine(Files::default()),
        &format!("SELECT path FROM files WHERE path LIKE '{}/%'", dir.str()),
    )
    .unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        eprintln!("running as root, which may read everything: not checked");
        return;
    }
    assert_eq!((found.len(), facts.denied), (1, 1));
    let closed = format!("{}/closed", dir.str());
    assert_eq!(facts.denied_paths, [closed], "which one, not only how many");
}

#[test]
fn a_file_knows_the_package_it_came_from() {
    let info = Dir::new("dpkg-info");
    let root = Dir::new("dpkg-root");
    let file = root.file("etc/tool.conf", "x");
    info.file("tool:amd64.list", &format!("/.\n{}\n", file.display()));
    let files = Files::with_dpkg_info(&info.0);
    let sql = format!(
        "SELECT name, producer FROM files WHERE path LIKE '{}/%' AND type = 'file'",
        root.str()
    );
    root.file("etc/own.conf", "x");
    let mut found = rows(&engine(files), &sql);
    found.sort_by_key(|row| row[0].as_str().unwrap().to_string());
    assert_eq!(
        found,
        [
            ["own.conf".into(), Value::Null],
            ["tool.conf".into(), "package:tool".into()]
        ]
    );
}

#[test]
fn a_file_that_two_packages_ship_belongs_to_the_one_that_diverted_it() {
    let dpkg = Dir::new("dpkg-diverted");
    let root = Dir::new("diverted-root");
    let mut diversions = String::new();
    // Many, so that the order of the lists cannot give the right answer by chance.
    for number in 0..20 {
        let file = root.file(&format!("help{number}"), "x");
        let tiny = root.file(&format!("help{number}.tiny"), "x");
        diversions += &format!("{}\n{}\nfull{number}\n", file.display(), tiny.display());
        for package in ["full", "tiny"] {
            let list = format!("info/{package}{number}.list");
            dpkg.file(&list, &format!("{}\n", file.display()));
        }
    }
    dpkg.file("diversions", &diversions);
    let files = Files::with_dpkg_info(&dpkg.0.join("info"));
    let sql = format!(
        "SELECT name, producer FROM files WHERE dir = '{}' AND type = 'file'",
        root.str()
    );
    let found = rows(&engine(files), &sql);
    assert_eq!(found.len(), 40);
    for row in found {
        let (name, producer) = (row[0].as_str().unwrap(), row[1].as_str().unwrap());
        let number = name.trim_start_matches("help").trim_end_matches(".tiny");
        let package = if name.ends_with(".tiny") {
            "tiny"
        } else {
            "full"
        };
        assert_eq!(producer, format!("package:{package}{number}"), "{name}");
    }
}

#[test]
fn directories_with_their_size() {
    let dir = Dir::new("dirs");
    for name in ["full/1", "full/2", "full/3", "one/1"] {
        dir.file(name, "");
    }
    let sql = format!(
        "SELECT path, entry_count FROM dirs WHERE path LIKE '{}/%' ORDER BY entry_count DESC",
        dir.str()
    );
    let found = rows(&engine(Dirs::default()), &sql);
    assert_eq!(found[0][1], Value::Int(3));
    assert_eq!(found.len(), 2);
}

#[test]
fn proc_is_read_only_when_it_is_named() {
    let engine = engine(Files::default());
    assert!(
        rows(
            &engine,
            "SELECT path FROM files WHERE path LIKE '/proc/%' AND max_depth = 2 LIMIT 3"
        )
        .len()
            == 3
    );
    let (found, _) = ask(
        &engine,
        "SELECT path FROM files WHERE max_depth = 2 AND path GLOB '*' AND dir = '/proc/self'",
    )
    .unwrap();
    assert!(!found.is_empty());
    let below = column(
        &engine,
        "SELECT count(*) FROM files WHERE max_depth = 2 AND path LIKE '%/proc/%'",
    );
    assert_eq!(below, ["0"]);
}

#[test]
fn a_link_is_followed_when_it_is_named() {
    // On Debian /bin is a link to /usr/bin. Finding nothing in /bin would be wrong.
    let dir = Dir::new("named-link");
    dir.file("real/tool", "x");
    std::os::unix::fs::symlink("real", dir.0.join("bin")).unwrap();
    let engine = engine(Files::default());
    let d = dir.str();
    for condition in [
        format!("path LIKE '{d}/bin/%'"),
        format!("dir = '{d}/bin'"),
        format!("path GLOB '{d}/bin/*'"),
    ] {
        let found = column(
            &engine,
            &format!("SELECT path FROM files WHERE type = 'file' AND {condition}"),
        );
        assert_eq!(found, [format!("{d}/bin/tool")], "{condition}");
    }
    let once = column(
        &engine,
        &format!("SELECT path FROM files WHERE type = 'file' AND path LIKE '{d}/%'"),
    );
    assert_eq!(once, [format!("{d}/real/tool")]);
}

#[test]
fn files_and_the_packages_they_belong_to() {
    let dir = Dir::new("join");
    let mut status = String::new();
    for n in 0..600 {
        dir.file(&format!("tree/f{n}"), "x");
        let line = format!("{}/tree/f{n}\n", dir.str());
        dir.file(&format!("dpkg/info/p{n}.list"), &line);
        status += &format!("Package: p{n}\nStatus: install ok installed\nVersion: {n}\n\n");
    }
    dir.file("tree/own", "");
    dir.file("dpkg/status", &status);
    let engine = Engine::new(vec![
        Arc::new(Files::with_dpkg_info(&dir.0.join("dpkg/info"))),
        Arc::new(Packages::with_dpkg(&dir.0.join("dpkg"))),
    ]);
    let tree = format!("{}/tree", dir.str());
    // Without an index SQLite reads one table again for every row of the other.
    for on in [
        "f.producer = 'package:' || p.name",
        "p.name = substr(f.producer, 9)",
        "p.name = replace(f.producer, 'package:', '') COLLATE NOCASE",
    ] {
        let start = std::time::Instant::now();
        let one = format!(
            "SELECT p.version FROM files f JOIN packages p ON {on} WHERE f.path = '{tree}/f7'"
        );
        assert_eq!(column(&engine, &one), ["7"], "{on}");
        let all = format!(
            "SELECT count(*), sum(CAST(p.version AS INTEGER)) FROM packages p JOIN files f ON {on} \
             WHERE f.path LIKE '{tree}/%'"
        );
        let found = rows(&engine, &all);
        assert_eq!(found, [[Value::Int(600), Value::Int(179_700)]], "{on}");
        let without = format!(
            "SELECT f.name FROM files f LEFT JOIN packages p ON {on} \
             WHERE f.dir = '{tree}' AND p.name IS NULL"
        );
        assert_eq!(column(&engine, &without), ["own"], "{on}");
        assert!(start.elapsed().as_secs() < 5, "{on}: {:?}", start.elapsed());
    }
}
