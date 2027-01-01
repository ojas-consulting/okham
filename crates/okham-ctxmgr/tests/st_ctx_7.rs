//! ST-CTX.7 — a note does not outlive what it is about.
//!
//! - Modifying a watched config path marks notes referencing that URI `stale` on next sync cycle.
//! - Rolling back from `snap-2` to `snap-1` automatically invalidates notes stamped with
//!   `snap-2`, excluding them from the next `ctx.assemble`.
//! - Returns accurate `invalidated_count`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;
use common::{fact, objstored_with, Dir};
use okham_core::ids::{MemoryId, SnapshotId, TaskId};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::schema::Timestamp;
use okham_core::taint::{Taint, TaintLevel};
use okham_ctxmgr::assemble::Need;
use okham_ctxmgr::compact::Compact;
use okham_ctxmgr::item::Kind;
use okham_ctxmgr::outdated::{Feed, Undone};
use okham_ctxmgr::shelf::Objstore;
use okham_ctxmgr::store::{NewNote, Store};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::Duration;

const ME: &str = "uid:1000";

struct World {
    dir: Dir,
    store: Store,
}

impl World {
    fn new() -> Self {
        let dir = Dir::new("ctx7");
        for sub in ["etc/nginx", "dpkg/info", "raw", "notes"] {
            fs::create_dir_all(dir.path.join(sub)).unwrap();
        }
        let store = Store::open(&dir.path.join("notes")).unwrap();
        let mut world = Self { dir, store };
        world.packages(&[("nginx", "1.0"), ("curl", "8.0")]);
        for name in ["etc/nginx/nginx.conf", "etc/hosts", "etc/fstab"] {
            fs::write(world.at(name), "old").unwrap();
        }
        world.start("raw");
        // Files that are as old as the notes are not known to be older.
        sleep(Duration::from_millis(50));
        world
    }

    /// A new `objstored`, which has not watched anything yet.
    fn start(&mut self, state: &str) {
        fs::create_dir_all(self.at(state)).unwrap();
        let socket = objstored_with(&self.at(state), &self.at("dpkg"));
        let feed = Objstore::new(&socket);
        self.store.follow(Box::new(feed), &self.at("dpkg"));
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.path.join(name)
    }

    fn file(&self, name: &str) -> String {
        format!("file:{}", self.at(name).display())
    }

    fn packages(&self, all: &[(&str, &str)]) {
        let entry = |(name, version): &(&str, &str)| {
            fs::write(self.at(&format!("dpkg/info/{name}.list")), version).unwrap();
            format!(
                "Package: {name}\nStatus: install ok installed\nArchitecture: amd64\n\
                 Version: {version}\nMaintainer: x\nDescription: x\n\n"
            )
        };
        let text: String = all.iter().map(entry).collect();
        fs::write(self.at("dpkg/new"), text).unwrap();
        fs::rename(self.at("dpkg/new"), self.at("dpkg/status")).unwrap();
    }

    fn note(&mut self, text: &str, sources: &[String]) -> MemoryId {
        let mut note = fact(text);
        note.source_refs = sources.to_vec();
        self.put(&note)
    }

    fn put(&mut self, note: &NewNote) -> MemoryId {
        self.store.put(ME, note).unwrap().mem_id
    }

    /// Whether it still holds, for whoever asks for notes.
    fn holds(&mut self, id: &MemoryId) -> bool {
        let need = Need {
            query: Some("note".to_string()),
            budget_tokens: 8000,
            ..Need::default()
        };
        let text = self.store.get(ME, id).unwrap().content;
        let bundle = to_json_string(&self.store.assemble(ME, &need).unwrap());
        let fresh = self.store.get(ME, id).unwrap().fresh;
        assert_eq!(
            bundle.contains(&to_json_string(&text.into())),
            fresh,
            "{bundle}"
        );
        fresh
    }

    fn why(&self, id: &MemoryId) -> String {
        self.store.get(ME, id).unwrap().stale_why.unwrap()
    }
}

/// The kernel tells `objstored` a moment later.
fn a_moment() {
    sleep(Duration::from_millis(100));
}

#[test]
fn a_change_of_the_file_makes_the_note_stale_and_no_other() {
    let mut world = World::new();
    let conf = world.file("etc/nginx/nginx.conf");
    let about_file = world.note("note one", &[conf.clone()]);
    let about_dir = world.note("note two", &[world.file("etc/nginx")]);
    let both = world.note("note three", &[world.file("etc/hosts"), conf.clone()]);
    let hosts = world.note("note four", &[world.file("etc/hosts")]);
    let nothing = world.note("note five", &[]);
    assert_eq!(world.store.sync().unwrap().outdated, 0);
    assert!(world.holds(&about_file));

    fs::write(world.at("etc/nginx/nginx.conf"), "new").unwrap();
    a_moment();
    assert_eq!(world.store.sync().unwrap().outdated, 3);
    assert_eq!(world.store.sync().unwrap().outdated, 0);
    for id in [&about_file, &about_dir, &both] {
        assert!(!world.holds(id));
    }
    assert!(world.why(&about_file).contains("nginx.conf"));
    assert!(world.holds(&hosts) && world.holds(&nothing));

    // Nobody has asked about this file before.
    let fstab = world.note("note six", &[world.file("etc/fstab")]);
    assert!(world.holds(&fstab));
    fs::write(world.at("etc/fstab"), "new").unwrap();
    a_moment();
    assert!(!world.holds(&fstab));
    // Whoever asks does not have to wait for the next round.
    fs::remove_file(world.at("etc/hosts")).unwrap();
    a_moment();
    assert!(!world.holds(&hosts));
}

/// That is what an agent does all the time: it changes a file and notes what it did.
/// It must not sound as if the note were the answer: a model that got a note about one house
/// answered with it for another.
#[test]
fn an_answer_says_which_notes_were_just_checked() {
    fn said(world: &mut World) -> Option<String> {
        let need = Need {
            query: Some("port".to_string()),
            budget_tokens: 1000,
            ..Need::default()
        };
        let bundle = world.store.assemble(ME, &need).unwrap();
        let said = bundle.get("current").and_then(Json::as_str);
        said.map(str::to_string)
    }
    let mut world = World::new();
    assert_eq!(said(&mut world), None);
    let (conf, hosts) = (world.file("etc/nginx/nginx.conf"), world.file("etc/hosts"));
    world.note("port 1 is in a file", &[conf.clone()]);
    // Of these nobody knows whether they still hold.
    world.note("port 2 is only said", &[]);
    world.note("port 3 is in a wide place", &["file:/var".to_string()]);
    let handle = "objstore://q/0000000000000000".to_string();
    world.note("port 4 is half known", &[hosts.clone(), handle]);
    // And this one is from outside, whatever file it was in.
    let mut page = fact("port 5 is on a page");
    page.source_refs = vec![hosts.clone()];
    page.taint = Taint::from_level(TaintLevel::External);
    world.put(&page);
    let first = said(&mut world).unwrap();
    assert!(first.contains("note 1 "), "{first}");
    assert!(
        first.contains("nothing else") && !first.contains("nswer"),
        "{first}"
    );
    world.note("port 6 is of a package", &["package:nginx".to_string()]);
    let both = said(&mut world).unwrap();
    assert!(both.contains("notes 1, 6 "), "{both}");
    assert!(both.len() < 140, "{both}");

    fs::write(world.at("etc/nginx/nginx.conf"), "new").unwrap();
    a_moment();
    let rest = said(&mut world).unwrap();
    assert!(rest.contains("note 6 "), "{rest}");
}

/// Agents write `file:///etc/x` too. Taken as it is, nobody would ever look at that file.
#[test]
fn a_file_is_the_same_file_however_it_is_written() {
    let mut world = World::new();
    let path = world.at("etc/nginx/nginx.conf").display().to_string();
    let ways = [
        format!("file://{path}"),
        format!("file:/{path}/"),
        format!("file:{}", path.replace("/etc/", "/./etc//")),
    ];
    let ids = ways
        .clone()
        .map(|way| world.note(&format!("note {way}"), &[way]));
    for id in &ids {
        let refs = world.store.get(ME, id).unwrap().source_refs;
        assert_eq!(refs, [format!("file:{path}")]);
    }
    assert_eq!(world.store.sync().unwrap().outdated, 0);
    fs::write(&path, "new").unwrap();
    a_moment();
    world.store.sync().unwrap();
    for id in &ids {
        assert!(!world.holds(id));
    }

    let mut astray = fact("note astray");
    astray.source_refs = vec!["file:/etc/../etc/hosts".to_string()];
    let error = world.store.put(ME, &astray).unwrap_err();
    assert!(error.message.contains(".."), "{}", error.message);
}

#[test]
fn a_note_that_was_written_after_the_change_holds() {
    let mut world = World::new();
    let hosts = world.file("etc/hosts");
    let before = world.note("note before", &[hosts.clone()]);
    fs::write(world.at("etc/hosts"), "new").unwrap();
    sleep(Duration::from_millis(30));
    let after = world.note("note after", &[hosts]);
    a_moment();
    assert!(world.holds(&after));
    assert!(!world.holds(&before));
}

#[test]
fn a_package_and_a_unit_can_change_too() {
    let mut world = World::new();
    let nginx = world.note("note nginx", &["package:nginx".to_string()]);
    let curl = world.note("note curl", &["package:curl".to_string()]);
    assert!(world.holds(&nginx) && world.holds(&curl));
    world.packages(&[("nginx", "2.0"), ("curl", "8.0")]);
    assert!(!world.holds(&nginx));
    assert!(world.holds(&curl));
    world.packages(&[("nginx", "2.0")]);
    assert!(!world.holds(&curl));
}

#[test]
fn an_undo_takes_the_notes_about_the_undone_state_with_it() {
    let mut world = World::new();
    let task = TaskId::generate();
    let old = world.note("note old", &[world.file("etc/hosts")]);
    sleep(Duration::from_millis(5));
    let one = SnapshotId::generate();
    let since = Timestamp::now().to_rfc3339();
    sleep(Duration::from_millis(5));
    let two = SnapshotId::generate();

    let mut stamped = fact("note of the second state");
    stamped.snapshot_epoch = Some(two);
    let stamped = world.put(&stamped);
    let mut first = fact("note of the first state");
    first.snapshot_epoch = Some(one.clone());
    let first = world.put(&first);
    let changed = world.note("note file", &[world.file("etc/hosts")]);
    let package = world.note("note package", &["package:nginx".to_string()]);
    let unit = world.note("note unit", &["unit:nginx.service".to_string()]);
    let elsewhere = world.note("note fstab", &[world.file("etc/fstab")]);
    let mut loose = fact("note that says not what it is about");
    loose.task_id = Some(task.clone());
    let loose_fact = world.put(&loose);
    loose.text = "note a decision".to_string();
    loose.kind = Kind::Decision;
    let decision = world.put(&loose);
    let foreign = world.note("note of somebody else", &[]);
    let at = Timestamp::now().to_rfc3339();
    sleep(Duration::from_millis(5));
    let later = world.note("note after the undo", &[world.file("etc/hosts")]);

    let undone = Undone {
        snapshot_id: one,
        since,
        at,
        task_id: Some(task),
        plan_id: None,
        files: vec![world.at("etc/hosts").display().to_string()],
        packages: vec!["nginx".to_string()],
        units: vec!["nginx.service".to_string()],
        more: false,
    };
    let read = Undone::from_json(&undone.to_json()).unwrap();
    assert_eq!(read, undone);
    assert_eq!(world.store.undone(&undone).unwrap(), 5);
    for id in [&stamped, &changed, &package, &unit, &loose_fact] {
        assert!(
            !world.holds(id),
            "{}",
            world.store.get(ME, id).unwrap().content
        );
        assert!(world.why(id).contains("undone"));
    }
    for id in [&old, &first, &elsewhere, &decision, &foreign, &later] {
        assert!(
            world.holds(id),
            "{}",
            world.store.get(ME, id).unwrap().content
        );
    }
    // Told twice, as after a crash.
    assert_eq!(world.store.undone(&undone).unwrap(), 0);

    // A list that was too long: whatever is about a file, a package or a unit.
    let undone = Undone {
        files: Vec::new(),
        more: true,
        at: Timestamp::now().to_rfc3339(),
        ..undone
    };
    assert_eq!(world.store.undone(&undone).unwrap(), 2);
    assert!(!world.holds(&elsewhere) && !world.holds(&later));
    assert!(world.holds(&old));
}

/// One file of twelve has changed. The other eleven facts are still true.
#[test]
fn what_still_holds_of_a_summary_comes_back() {
    let mut world = World::new();
    let mut ids = Vec::new();
    for name in ["etc/nginx/nginx.conf", "etc/hosts", "etc/fstab"] {
        ids.push(world.note(&format!("note about {name}"), &[world.file(name)]));
    }
    let what = Compact {
        ids: ids.clone(),
        target_tokens: 200,
        ..Compact::default()
    };
    let done = world.store.compact(ME, &what).unwrap();
    assert!(world.holds(&done.mem_id) && !world.holds(&ids[1]));
    fs::write(world.at("etc/hosts"), "new").unwrap();
    a_moment();
    assert!(!world.holds(&done.mem_id));
    assert!(world.holds(&ids[0]) && world.holds(&ids[2]));
    assert!(!world.holds(&ids[1]));
    assert!(world.why(&ids[1]).contains("hosts"));
}

#[test]
fn a_note_that_was_made_of_another_goes_with_it() {
    let mut world = World::new();
    let one = world.note("note one", &[world.file("etc/hosts")]);
    let two = world.note("note two", &[one.as_str().to_string()]);
    let three = world.note("note three", &[two.as_str().to_string()]);
    fs::write(world.at("etc/hosts"), "new").unwrap();
    a_moment();
    assert_eq!(world.store.sync().unwrap().outdated, 3);
    assert!(!world.holds(&three));
}

/// Says what it is told to say, late.
#[derive(Debug, Clone, Default)]
struct Late(Arc<Mutex<Vec<Json>>>);

impl Feed for Late {
    fn since(&self, _: Option<&str>, _: &[String]) -> Result<Json, String> {
        let events = std::mem::take(&mut *self.0.lock().unwrap());
        Ok(json_object([
            ("ok", true.into()),
            ("next_cursor", "a-1".into()),
            ("events", Json::Array(events)),
        ]))
    }
}

#[test]
fn news_that_come_late_are_compared_with_the_file() {
    let mut world = World::new();
    let feed = Late::default();
    let dpkg = world.at("dpkg");
    world.store.follow(Box::new(feed.clone()), &dpkg);
    world.store.sync().unwrap();
    let tell = |path: &str, what: &str| {
        feed.0.lock().unwrap().push(json_object([
            ("table", "files".into()),
            ("path", path.into()),
            ("what", what.into()),
        ]));
    };
    let path = |world: &World, name: &str| world.at(name).display().to_string();

    let before = world.note("note before", &[world.file("etc/hosts")]);
    sleep(Duration::from_millis(30));
    fs::write(world.at("etc/hosts"), "new").unwrap();
    sleep(Duration::from_millis(30));
    let after = world.note("note after", &[world.file("etc/hosts")]);
    tell(&path(&world, "etc/hosts"), "changed");
    assert!(!world.holds(&before) && world.holds(&after));

    // The whole directory is gone, and nobody names the files in it.
    let conf = world.note("note conf", &[world.file("etc/nginx/nginx.conf")]);
    sleep(Duration::from_millis(30));
    fs::rename(world.at("etc/nginx"), world.at("etc/apache")).unwrap();
    tell(&path(&world, "etc/nginx"), "gone");
    assert!(!world.holds(&conf) && world.holds(&after));
    // That something in the directory changed says nothing about another file.
    tell(&path(&world, "etc"), "changed");
    assert!(world.holds(&after));
}

/// Nobody has watched then. So the files themselves have to say when they were changed.
#[test]
fn what_changed_while_objstored_or_ctxmgrd_was_away_is_found() {
    let mut world = World::new();
    let hosts = world.note("note hosts", &[world.file("etc/hosts")]);
    let conf = world.note("note conf", &[world.file("etc/nginx")]);
    let fstab = world.note("note fstab", &[world.file("etc/fstab")]);
    let nginx = world.note("note nginx", &["package:nginx".to_string()]);
    let curl = world.note("note curl", &["package:curl".to_string()]);
    assert!(world.holds(&hosts));
    sleep(Duration::from_millis(30));
    fs::write(world.at("etc/nginx/nginx.conf"), "new").unwrap();
    fs::remove_file(world.at("etc/hosts")).unwrap();
    fs::write(world.at("dpkg/info/nginx.list"), "2.0").unwrap();
    world.start("raw2");
    assert_eq!(world.store.sync().unwrap().outdated, 3);
    assert!(!world.holds(&hosts) && !world.holds(&conf) && !world.holds(&nginx));
    assert!(world.holds(&fstab) && world.holds(&curl));

    // The memory starts again, and the same objstored was there all the time.
    world.store = Store::open(&world.at("notes")).unwrap();
    fs::write(world.at("etc/fstab"), "new").unwrap();
    a_moment();
    let feed = Objstore::new(&world.at("raw2").join("s"));
    let dpkg = world.at("dpkg");
    world.store.follow(Box::new(feed), &dpkg);
    assert!(!world.holds(&fstab));
}

#[test]
fn without_objstored_the_memory_looks_itself() {
    let mut world = World::new();
    let hosts = world.note("note hosts", &[world.file("etc/hosts")]);
    let fstab = world.note("note fstab", &[world.file("etc/fstab")]);
    let nobody = Objstore::new(&world.at("no-such-socket"));
    let dpkg = world.at("dpkg");
    world.store.follow(Box::new(nobody), &dpkg);
    sleep(Duration::from_millis(30));
    fs::write(world.at("etc/hosts"), "new").unwrap();
    let synced = world.store.sync().unwrap();
    assert_eq!(synced.outdated, 1);
    assert!(synced.trouble.unwrap().contains("objstored"));
    assert!(!world.holds(&hosts) && world.holds(&fstab));
}

/// A note about `/var` would be out of date all the time, and all of `/var` be watched.
#[test]
fn what_nobody_can_watch_is_named() {
    let mut world = World::new();
    let root = world.note(
        "note root",
        &["file:/".to_string(), "file:/var".to_string()],
    );
    let synced = world.store.sync().unwrap();
    assert_eq!(synced.unwatched, ["/", "/var"]);
    assert!(world.holds(&root));
}
