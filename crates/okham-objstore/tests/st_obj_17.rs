//! ST-OBJ.17 — what has changed since the last question.
//!
//! - Modifying a watched config file advances the cursor and delivers the changed path within
//!   `500 ms`.
//! - Filtering by `path_prefixes` or `tables` omits unrelated events.
//! - Purged old cursor returns explicit gap indicator rather than silently skipping events.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use common::Dir;
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, IpcClient, Json, Router};
use okham_databus::registry::Registry;
use okham_objstore::changes::Feed;
use okham_objstore::{handles::Store, service::Service, tables};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const TASK: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";

/// A folder to watch, the service, and where the last answer ended.
struct World {
    dir: Dir,
    router: Router,
    cursor: Option<String>,
}

impl World {
    fn new(name: &str) -> Self {
        Self::keeping(name, 10_000)
    }

    fn keeping(name: &str, most: usize) -> Self {
        let dir = Dir::new(&format!("changes-{name}"));
        for sub in ["etc", "dpkg", "state"] {
            fs::create_dir(dir.0.join(sub)).unwrap();
        }
        fs::write(dir.0.join("dpkg/status"), status(&[("nginx", "1.0")])).unwrap();
        let store = Store::open(&dir.0.join("state"), Duration::from_secs(60), 1 << 30).unwrap();
        let router = Service::new(tables::system(), store)
            .with_permits(common::permits(&[]))
            .with_feed(Feed::new(&dir.0.join("dpkg")).keeping(most))
            .router();
        Self {
            dir,
            router,
            cursor: None,
        }
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.dir.0.join(rel)
    }

    fn call(&self, caller: &Caller, method: &str, params: Json) -> Json {
        let request = json_object([
            ("jsonrpc", "2.0".into()),
            ("id", 1.into()),
            ("method", method.into()),
            ("params", params),
        ]);
        let line = okham_core::ipc::to_json_string(&request);
        let answer = parse_json(&self.router.dispatch(caller, &line).unwrap()).unwrap();
        answer.get("result").unwrap().clone()
    }

    fn params(&self, prefixes: &[&str]) -> Vec<(&'static str, Json)> {
        let prefixes: Vec<String> = prefixes.iter().map(|rel| full(&self.at(rel))).collect();
        let mut params = vec![("path_prefixes", prefixes.into())];
        params.extend(self.cursor.clone().map(|cursor| ("cursor", cursor.into())));
        params
    }

    /// Ask, and go on from there the next time.
    fn since(&mut self, prefixes: &[&str]) -> Json {
        let answer = self.call(&host(), "changes.since", object(self.params(prefixes)));
        assert_eq!(answer.get("ok"), Some(&true.into()), "{answer:?}");
        let schemas = Registry::load(None).unwrap();
        let schema = schemas.get("objstore.changes.v1").unwrap();
        assert!(schema.check(&answer).is_ok(), "{answer:?}");
        self.cursor = Some(text(&answer, "next_cursor"));
        answer
    }

    /// Ask until all of `wanted` were named, for half a second at most. Gives back all names.
    fn wait(&mut self, prefixes: &[&str], wanted: &[&str]) -> Vec<String> {
        let (start, mut seen) = (Instant::now(), Vec::new());
        loop {
            let answer = self.since(prefixes);
            assert!(answer.get("gaps").is_none(), "{answer:?}");
            seen.extend(self.names(&answer));
            if wanted
                .iter()
                .all(|name| seen.iter().any(|seen| seen == name))
            {
                return seen;
            }
            let late = start.elapsed() > Duration::from_millis(500);
            assert!(!late, "only {seen:?} of {wanted:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// `path` below the folder, or `uri`, with `-` in front if it is gone.
    fn names(&self, answer: &Json) -> Vec<String> {
        let name = |event: &Json| {
            let gone = event.get("what").and_then(Json::as_str) == Some("gone");
            let name = event.get("path").or_else(|| event.get("uri")).unwrap();
            let name = name.as_str().unwrap();
            let name = name
                .strip_prefix(&format!("{}/", full(&self.dir.0)))
                .unwrap_or(name);
            format!("{}{name}", if gone { "-" } else { "" })
        };
        list(answer, "events").iter().map(name).collect()
    }
}

fn object(fields: Vec<(&'static str, Json)>) -> Json {
    let own = |(key, value): (&str, Json)| (key.to_string(), value);
    Json::Object(fields.into_iter().map(own).collect())
}

fn full(path: &Path) -> String {
    path.to_str().unwrap().to_string()
}

fn host() -> Caller {
    let credentials = PeerCredentials {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    Caller::Host { credentials }
}

fn status(packages: &[(&str, &str)]) -> String {
    let one = |(name, version): &(&str, &str)| {
        format!("Package: {name}\nStatus: install ok installed\nVersion: {version}\nArchitecture: amd64\n\n")
    };
    packages.iter().map(one).collect()
}

/// As an editor does it.
fn replace(path: &Path, text: &str) {
    let new = path.with_extension("new");
    fs::write(&new, text).unwrap();
    fs::rename(new, path).unwrap();
}

fn settle() {
    std::thread::sleep(Duration::from_millis(100));
}

// 1. What is seen.

#[test]
fn a_changed_file_is_named_within_half_a_second() {
    let daemon = Daemon::start("changes-real");
    let conf = daemon.dir.0.join("app.conf");
    fs::write(&conf, "1").unwrap();
    let mut client = IpcClient::connect(&daemon.socket).unwrap();
    let mut cursor = Json::Null;
    let mut ask = |cursor: &mut Json| {
        let prefixes = vec![full(&conf)];
        let params = json_object([
            ("path_prefixes", prefixes.into()),
            ("cursor", cursor.clone()),
        ]);
        let answer = client.call("changes.since", Some(params)).unwrap();
        *cursor = answer.get("next_cursor").unwrap().clone();
        answer
    };
    assert!(list(&ask(&mut cursor), "events").is_empty());
    let first = cursor.clone();
    for round in 0..20 {
        match round % 2 {
            0 => fs::write(&conf, "2").unwrap(),
            _ => replace(&conf, "3"),
        }
        let start = Instant::now();
        let events = loop {
            let events = list(&ask(&mut cursor), "events");
            if !events.is_empty() {
                break events;
            }
            assert!(start.elapsed() < Duration::from_millis(500), "{round}");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(text(&events[0], "path"), full(&conf));
        assert_eq!(text(&events[0], "table"), "files");
        settle();
        ask(&mut cursor);
    }
    assert_ne!(cursor, first);
    // An old cursor that is still known gets the file once, however often it was changed.
    assert_eq!(list(&ask(&mut first.clone()), "events").len(), 1);
}

#[test]
fn everything_below_a_folder_is_watched_also_what_is_new() {
    let mut world = World::new("tree");
    fs::create_dir_all(world.at("etc/a/b")).unwrap();
    world.since(&["etc"]);
    fs::write(world.at("etc/a/b/deep"), "1").unwrap();
    world.wait(&["etc"], &["etc/a/b/deep"]);
    // The files can be there before anybody watches the new folder.
    fs::create_dir_all(world.at("etc/new/sub")).unwrap();
    fs::write(world.at("etc/new/sub/file"), "1").unwrap();
    world.wait(&["etc"], &["etc/new/sub/file"]);
    settle();
    fs::write(world.at("etc/new/sub/later"), "1").unwrap();
    world.wait(&["etc"], &["etc/new/sub/later"]);
    fs::rename(world.at("etc/new"), world.at("etc/moved")).unwrap();
    world.wait(&["etc"], &["-etc/new", "etc/moved", "etc/moved/sub/file"]);
    fs::write(world.at("etc/moved/sub/file"), "2").unwrap();
    world.wait(&["etc"], &["etc/moved/sub/file"]);
    fs::remove_file(world.at("etc/moved/sub/file")).unwrap();
    world.wait(&["etc"], &["-etc/moved/sub/file"]);
    // What is moved away is not here any more, also if it goes on changing.
    fs::rename(world.at("etc/moved"), world.at("away")).unwrap();
    world.wait(&["etc"], &["-etc/moved"]);
    fs::write(world.at("away/sub/later"), "3").unwrap();
    settle();
    let answer = world.since(&["etc"]);
    assert_eq!(world.names(&answer), [""; 0]);
}

#[test]
fn what_is_not_there_yet_or_goes_and_comes_back_is_seen() {
    let mut world = World::new("later");
    world.since(&["etc/app/app.conf"]);
    fs::create_dir(world.at("etc/app")).unwrap();
    fs::write(world.at("etc/app/app.conf"), "1").unwrap();
    world.wait(&["etc/app/app.conf"], &["etc/app/app.conf"]);
    settle();
    world.since(&["etc/app/app.conf"]);
    fs::remove_dir_all(world.at("etc/app")).unwrap();
    world.wait(&["etc/app/app.conf"], &["-etc/app/app.conf"]);
    settle();
    fs::create_dir(world.at("etc/app")).unwrap();
    fs::write(world.at("etc/app/app.conf"), "2").unwrap();
    world.wait(&["etc/app/app.conf"], &["etc/app/app.conf"]);
}

#[test]
fn a_link_stands_for_what_it_leads_to() {
    let mut world = World::new("link");
    fs::create_dir(world.at("real")).unwrap();
    fs::write(world.at("real/one"), "1").unwrap();
    fs::write(world.at("real/two"), "2").unwrap();
    symlink("../real/one", world.at("etc/middle")).unwrap();
    symlink("middle", world.at("etc/link")).unwrap();
    world.since(&["etc/link"]);
    fs::write(world.at("real/one"), "3").unwrap();
    assert_eq!(world.wait(&["etc/link"], &["etc/link"]), ["etc/link"]);
    fs::remove_file(world.at("etc/middle")).unwrap();
    symlink("../real/two", world.at("etc/middle")).unwrap();
    world.wait(&["etc/link"], &["etc/link"]);
    settle();
    world.since(&["etc/link"]);
    fs::write(world.at("real/two"), "4").unwrap();
    world.wait(&["etc/link"], &["etc/link"]);
}

#[test]
fn packages_are_named_that_came_went_or_are_another_version() {
    let mut world = World::new("packages");
    world.since(&["etc"]);
    let new = status(&[("curl", "8"), ("nginx", "1.1")]);
    replace(&world.at("dpkg/status"), &new);
    let mut seen = world.wait(&["etc"], &["package:nginx"]);
    seen.sort();
    assert_eq!(seen, ["package:curl", "package:nginx"]);
    replace(&world.at("dpkg/status"), &status(&[("curl", "8")]));
    assert_eq!(world.wait(&["etc"], &["-package:nginx"]).len(), 1);
    // The same again is no change.
    replace(&world.at("dpkg/status"), &status(&[("curl", "8")]));
    settle();
    assert!(world.names(&world.dir_since()).is_empty());
}

impl World {
    /// Ask once more without going on.
    fn dir_since(&self) -> Json {
        self.call(&host(), "changes.since", object(self.params(&["etc"])))
    }
}

#[test]
fn what_a_daemon_says_it_has_changed_is_named_as_well() {
    let mut world = World::new("told");
    world.since(&[]);
    let told = json_object([
        ("subject_uri", "file:/srv/not-watched".into()),
        ("relation", "modified_by".into()),
        ("object_uri", "plan:p-1".into()),
    ]);
    world.call(&host(), "provenance.record", told);
    let answer = world.since(&[]);
    assert_eq!(world.names(&answer), ["-/srv/not-watched"]);
}

// 2. Only what was asked for.

#[test]
fn only_what_was_asked_for_is_named() {
    let mut world = World::new("only");
    for name in ["app", "app.d", "other"] {
        fs::create_dir(world.at(&format!("etc/{name}"))).unwrap();
    }
    world.since(&["etc/app", "etc/app.d", "etc/other"]);
    let start = world.cursor.clone();
    for name in ["app", "app.d", "other"] {
        fs::write(world.at(&format!("etc/{name}/x")), "1").unwrap();
    }
    replace(&world.at("dpkg/status"), &status(&[("nginx", "2")]));
    settle();
    world.cursor.clone_from(&start);
    let answer = world.since(&["etc/app"]);
    let seen = world.names(&answer);
    assert_eq!(seen, ["etc/app/x", "package:nginx"], "not etc/app.d");
    let mut only = |tables: &[&str]| {
        world.cursor.clone_from(&start);
        let mut params = world.params(&["etc/app"]);
        let tables: Vec<String> = tables.iter().map(ToString::to_string).collect();
        params.push(("tables", tables.into()));
        world.names(&world.call(&host(), "changes.since", object(params)))
    };
    assert_eq!(only(&["files"]), ["etc/app/x"]);
    assert_eq!(only(&["packages"]), ["package:nginx"]);
}

#[test]
fn a_long_list_comes_in_parts() {
    let mut world = World::new("parts");
    world.since(&["etc"]);
    for n in 0..25 {
        fs::write(world.at(&format!("etc/{n}")), "1").unwrap();
    }
    settle();
    let mut seen = Vec::new();
    for (size, more) in [(10, true), (10, true), (5, false)] {
        let mut params = world.params(&["etc"]);
        params.push(("limit", 10.into()));
        let answer = world.call(&host(), "changes.since", object(params));
        assert_eq!(list(&answer, "events").len(), size);
        assert_eq!(answer.get("more").is_some(), more);
        world.cursor = Some(text(&answer, "next_cursor"));
        seen.extend(world.names(&answer));
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 25);
}

#[test]
fn no_change_falls_between_two_parts() {
    let mut world = World::new("between");
    world.since(&[]);
    let mut seen = Vec::new();
    for name in ["a", "b", "c"] {
        let told = json_object([
            ("subject_uri", format!("file:/srv/no/{name}").into()),
            ("relation", "modified_by".into()),
            ("object_uri", "plan:p-1".into()),
        ]);
        world.call(&host(), "provenance.record", told);
    }
    for _ in 0..3 {
        let mut params = world.params(&[]);
        params.push(("limit", 1.into()));
        let answer = world.call(&host(), "changes.since", object(params));
        seen.extend(world.names(&answer));
        world.cursor = Some(text(&answer, "next_cursor"));
    }
    assert_eq!(seen, ["-/srv/no/a", "-/srv/no/b", "-/srv/no/c"]);
}

// 3. What was missed is said.

fn gaps(answer: &Json) -> Vec<String> {
    match answer.get("gaps") {
        None => Vec::new(),
        Some(_) => list(answer, "gaps")
            .iter()
            .map(|gap| {
                assert!(!text(gap, "why").is_empty());
                let about = gap.get("path").or_else(|| gap.get("table"));
                about
                    .map_or("all", |about| about.as_str().unwrap())
                    .to_string()
            })
            .collect(),
    }
}

#[test]
fn a_cursor_that_is_too_old_gets_a_gap() {
    let mut world = World::keeping("purged", 5);
    world.since(&["etc"]);
    let old = world.cursor.clone();
    for n in 0..5 {
        fs::write(world.at(&format!("etc/{n}")), "1").unwrap();
    }
    settle();
    let answer = world.since(&["etc"]);
    assert_eq!(gaps(&answer), [""; 0], "all of it is still known");
    fs::write(world.at("etc/one-more"), "1").unwrap();
    settle();
    world.cursor = old;
    assert_eq!(gaps(&world.since(&["etc"])), ["all"]);
    assert_eq!(gaps(&world.since(&["etc"])), [""; 0], "only once");
}

#[test]
fn a_cursor_from_before_a_restart_gets_a_gap() {
    let mut one = World::new("before");
    one.since(&["etc"]);
    let mut two = World::new("after");
    two.cursor = one.cursor;
    assert_eq!(gaps(&two.since(&["etc"])), ["all"]);
}

#[test]
fn a_path_that_was_not_watched_until_now_gets_a_gap() {
    let mut world = World::new("new");
    fs::create_dir(world.at("etc/a")).unwrap();
    world.since(&["etc/a"]);
    fs::create_dir(world.at("etc/b")).unwrap();
    fs::write(world.at("etc/b/unseen"), "1").unwrap();
    let old = world.cursor.clone();
    let answer = world.since(&["etc/a", "etc/b"]);
    assert_eq!(gaps(&answer), [full(&world.at("etc/b"))]);
    assert_eq!(gaps(&world.since(&["etc/a", "etc/b"])), [""; 0]);
    // Whoever was slower has the same gap.
    world.cursor = old;
    assert_eq!(gaps(&world.since(&["etc/b"])).len(), 1);
}

#[test]
fn a_flood_on_one_file_takes_one_place() {
    let mut world = World::keeping("flood", 5);
    world.since(&["etc"]);
    fs::write(world.at("etc/quiet"), "1").unwrap();
    for n in 0..5_000 {
        fs::write(world.at("etc/loud"), n.to_string()).unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    let answer = world.since(&["etc"]);
    let mut seen = world.names(&answer);
    seen.sort();
    assert_eq!(
        (gaps(&answer), seen),
        (vec![], vec!["etc/loud".into(), "etc/quiet".into()])
    );
}

/// Every note of an agent can have a file of its own.
#[test]
fn thousands_of_paths_do_not_make_it_slow() {
    let mut world = World::new("thousands");
    let names: Vec<String> = (0..4_000).map(|n| format!("etc/{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    world.since(&names);
    for n in 0..2_000 {
        fs::write(world.at(&format!("etc/{}", n % 10)), "1").unwrap();
    }
    settle();
    let start = Instant::now();
    let answer = world.since(&names);
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "{:?}",
        start.elapsed()
    );
    assert_eq!((gaps(&answer).len(), world.names(&answer).len()), (0, 10));
}

fn unwatched(answer: &Json) -> Vec<String> {
    let list = answer.get("unwatched").map(|_| list(answer, "unwatched"));
    let paths = list.unwrap_or_default();
    paths.iter().map(|one| text(one, "path")).collect()
}

#[test]
fn what_cannot_be_watched_is_named() {
    let mut world = World::new("blind");
    fs::create_dir_all(world.at("etc/secret/below")).unwrap();
    let mode = |mode| {
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(world.at("etc/secret"), mode).unwrap();
    };
    mode(0o000);
    let is_root = fs::read_dir(world.at("etc/secret")).is_ok();
    let secret = full(&world.at("etc/secret"));
    let proc = json_object([("path_prefixes", vec!["/proc/version".to_string()].into())]);
    let proc = world.call(&host(), "changes.since", proc);
    assert_eq!(unwatched(&proc), ["/proc/version"]);
    if !is_root {
        assert_eq!(unwatched(&world.since(&["etc"])), [secret.clone()]);
        assert_eq!(unwatched(&world.since(&["etc"])), [secret], "every time");
        let file = world.since(&["etc/secret/below/file"]);
        assert_eq!(unwatched(&file), [full(&world.at("etc/secret/below/file"))]);
        assert_eq!(unwatched(&world.since(&["dpkg"])), [""; 0], "not asked for");
    }
    let mode = fs::Permissions::from_mode(0o755);
    fs::set_permissions(world.at("etc/secret"), mode).unwrap();
    if !is_root {
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(unwatched(&world.since(&["etc"])), [""; 0], "it can be now");
        fs::write(world.at("etc/secret/below/file"), "1").unwrap();
        world.wait(&["etc"], &["etc/secret/below/file"]);
    }
}

#[test]
fn more_folders_than_can_be_watched_are_not_watched_by_halves() {
    let mut world = World::new("many");
    for n in 0..30 {
        fs::create_dir(world.at(&format!("etc/{n}"))).unwrap();
    }
    let store = Store::open(&world.at("state"), Duration::from_secs(60), 1 << 30).unwrap();
    world.router = Service::new(tables::system(), store)
        .with_feed(Feed::new(&world.at("dpkg")).watching(25))
        .router();
    assert_eq!(unwatched(&world.since(&["etc"])), [full(&world.at("etc"))]);
    assert_eq!(
        unwatched(&world.since(&["etc/1"])),
        [""; 0],
        "there is room for this"
    );
}

// 4. Who may ask, and for what.

#[test]
fn a_task_may_not_ask_and_a_wrong_question_is_refused() {
    let world = World::new("refused");
    let task = Caller::Task {
        task_id: TaskId::parse_canonical(TASK).unwrap(),
        credentials: PeerCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        },
    };
    let code = |answer: &Json| text(answer.get("error").expect("refused"), "code");
    let answer = world.call(
        &task,
        "changes.since",
        json_object([("cap_token", TASK.into())]),
    );
    assert_eq!(code(&answer), "CAP_PERMISSION_DENIED");
    let one = |text: &str| Json::from(vec![text.to_string()]);
    for (key, value) in [
        ("cursor", Json::from("nonsense")),
        ("cursor", 5.into()),
        ("path_prefixes", one("etc")),
        ("path_prefixes", one("/etc/../root")),
        ("path_prefixes", "/etc".into()),
        ("tables", one("processes")),
        ("limit", 0.into()),
        ("prefixes", one("/etc")),
    ] {
        let answer = world.call(
            &host(),
            "changes.since",
            json_object([(key, value.clone())]),
        );
        assert_eq!(code(&answer), "OBJ_REQUEST_INVALID", "{key} {value:?}");
    }
}
