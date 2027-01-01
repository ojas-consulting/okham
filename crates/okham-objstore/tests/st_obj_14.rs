//! ST-OBJ.14 — from a thing back to what made it, and from there to all that it made.
//!
//! - 5-hop lineage chain (`file → dpkg → step → plan → cmd`) returns ordered nodes and edges.
//! - Cycle fixture terminates cleanly without infinite recursion and sets `truncated: true`
//!   when `max_depth` is hit.
//! - Ancestor and descendant queries match expected graph subsets.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::daemon::*;
use common::Dir;
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_objstore::handles::Store;
use okham_objstore::provenance::{Direction, Provenance, Search};
use okham_objstore::{service::Service, tables};
use std::time::{Duration, Instant};

const TASK: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER: &str = "t-01BX5ZZKBKACTAV9WEVGEMMVRZ";
const THIRD: &str = "t-01CX5ZZKBKACTAV9WEVGEMMVRZ";

struct Graph {
    dir: Dir,
    edges: Provenance,
}

impl Graph {
    fn new(name: &str, edges: &[(&str, &str, &str)]) -> Self {
        let dir = Dir::new(name);
        let graph = Self {
            edges: Provenance::new(&dir.0),
            dir,
        };
        for (subject, relation, object) in edges {
            graph.add(subject, relation, object, &[]);
        }
        graph
    }

    fn add(&self, subject: &str, relation: &str, object: &str, more: &[(&str, Json)]) {
        let mut fields = vec![
            ("subject_uri".to_string(), subject.into()),
            ("relation".to_string(), relation.into()),
            ("object_uri".to_string(), object.into()),
        ];
        fields.extend(
            more.iter()
                .map(|(key, value)| (key.to_string(), value.clone())),
        );
        self.edges.record(&Json::Object(fields)).unwrap();
    }

    /// Here dpkg knows one file.
    fn follow(&self, uri: &str, direction: Direction, max_depth: u32, task: Option<&str>) -> Json {
        let search = Search {
            uri,
            direction,
            max_depth,
            task,
        };
        let package = |path: &str| (path == "/etc/nginx/nginx.conf").then(|| "nginx".to_string());
        self.edges.lineage(&search, package).unwrap()
    }

    fn up(&self, uri: &str, max_depth: u32) -> Json {
        self.follow(uri, Direction::Ancestors, max_depth, None)
    }

    fn down(&self, uri: &str, max_depth: u32) -> Json {
        self.follow(uri, Direction::Descendants, max_depth, None)
    }
}

/// `0 file:/x` for every node.
fn nodes(answer: &Json) -> Vec<String> {
    let nodes = list(answer, "nodes");
    let node = |node: &Json| {
        format!(
            "{} {}",
            to_json_string(node.get("depth").unwrap()),
            text(node, "uri")
        )
    };
    nodes.iter().map(node).collect()
}

/// `file:/x created_by step:s-1` for every edge.
fn edges(answer: &Json) -> Vec<String> {
    let edges = list(answer, "edges");
    let edge = |edge: &Json| {
        ["subject_uri", "relation", "object_uri"]
            .map(|key| text(edge, key))
            .join(" ")
    };
    edges.iter().map(edge).collect()
}

fn truncated(answer: &Json) -> bool {
    answer.get("truncated") == Some(&true.into())
}

/// What a plan leaves behind that installs nginx and writes a page.
const INSTALL: [(&str, &str, &str); 5] = [
    ("package:nginx", "installed_by", "step:s-01"),
    ("step:s-01", "derived_from", "plan:p-123"),
    ("plan:p-123", "created_by", "cmd:apt-get install nginx"),
    ("file:/srv/page", "created_by", "step:s-02"),
    ("step:s-02", "derived_from", "plan:p-123"),
];

#[test]
fn a_file_leads_to_the_command_that_brought_it() {
    let graph = Graph::new("line-chain", &INSTALL);
    let answer = graph.up("file:/etc/nginx/nginx.conf", 5);
    assert_eq!(
        nodes(&answer),
        [
            "0 file:/etc/nginx/nginx.conf",
            "1 package:nginx",
            "2 step:s-01",
            "3 plan:p-123",
            "4 cmd:apt-get install nginx",
        ]
    );
    // The first one is what dpkg says, and nobody had to record it.
    assert_eq!(
        edges(&answer),
        [
            "file:/etc/nginx/nginx.conf installed_by package:nginx",
            "package:nginx installed_by step:s-01",
            "step:s-01 derived_from plan:p-123",
            "plan:p-123 created_by cmd:apt-get install nginx",
        ]
    );
    assert!(!truncated(&answer));
    assert!(
        !truncated(&graph.up("file:/etc/nginx/nginx.conf", 4)),
        "just enough"
    );
    let short = graph.up("file:/etc/nginx/nginx.conf", 2);
    assert_eq!((nodes(&short).len(), edges(&short).len()), (3, 2));
    assert!(truncated(&short));
}

#[test]
fn up_and_down_give_their_own_part() {
    let graph = Graph::new("line-parts", &INSTALL);
    let down = graph.down("plan:p-123", 5);
    assert_eq!(
        nodes(&down),
        [
            "0 plan:p-123",
            "1 step:s-01",
            "1 step:s-02",
            "2 file:/srv/page",
            "2 package:nginx",
        ]
    );
    assert_eq!(edges(&down).len(), 4, "not the command, which is above");
    let up = graph.up("file:/srv/page", 5);
    assert_eq!(
        nodes(&up),
        [
            "0 file:/srv/page",
            "1 step:s-02",
            "2 plan:p-123",
            "3 cmd:apt-get install nginx",
        ]
    );
    let nothing = graph.up("file:/srv/unknown", 5);
    assert_eq!(nodes(&nothing), ["0 file:/srv/unknown"]);
    assert_eq!((edges(&nothing).len(), truncated(&nothing)), (0, false));
}

#[test]
fn a_cycle_ends() {
    let ring: Vec<_> = (0..10)
        .map(|n| (format!("file:/{n}"), format!("file:/{}", (n + 1) % 10)))
        .collect();
    let ring: Vec<_> = ring
        .iter()
        .map(|(a, b)| (a.as_str(), "derived_from", b.as_str()))
        .collect();
    let graph = Graph::new("line-ring", &ring);
    for direction in [Direction::Ancestors, Direction::Descendants] {
        let part = graph.follow("file:/0", direction, 4, None);
        assert_eq!((nodes(&part).len(), truncated(&part)), (5, true));
        let start = Instant::now();
        let all = graph.follow("file:/0", direction, 50, None);
        assert!(start.elapsed() < Duration::from_secs(1));
        // Everything is there, each once, with the edge that closes the ring.
        assert_eq!((nodes(&all).len(), edges(&all).len()), (10, 10));
        assert!(!truncated(&all));
    }
    let own = Graph::new("line-self", &[("file:/a", "derived_from", "file:/a")]);
    let own = own.up("file:/a", 5);
    assert_eq!(
        (nodes(&own).len(), edges(&own).len(), truncated(&own)),
        (1, 1, false)
    );
}

#[test]
fn many_ways_and_many_things_stay_bounded() {
    // Every level doubles the ways to the next one: 2^40 in all.
    let graph = Graph::new("line-ways", &[]);
    for n in 0..40 {
        for side in ["a", "b"] {
            let (from, to) = (format!("file:/{n}"), format!("file:/{n}{side}"));
            graph.add(&from, "derived_from", &to, &[]);
            graph.add(&to, "derived_from", &format!("file:/{}", n + 1), &[]);
        }
    }
    let start = Instant::now();
    let answer = graph.up("file:/0", 50);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert!(truncated(&answer), "40 levels of two are 80 deep");

    let db = rusqlite::Connection::open(graph.dir.0.join("provenance.db")).unwrap();
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
         INSERT INTO provenance_edges (subject_uri, relation, object_uri, ts)
         SELECT 'file:/many/' || i, 'created_by', 'plan:p-big', '2026-12-26T00:00:00Z' FROM n",
    )
    .unwrap();
    let start = Instant::now();
    let answer = graph.down("plan:p-big", 5);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert!(truncated(&answer));
    assert!(to_json_string(&answer).len() < 64 * 1024);
    // Every edge that is shown has both its ends.
    let shown: Vec<_> = nodes(&answer)
        .iter()
        .map(|n| n.split_once(' ').unwrap().1.to_string())
        .collect();
    for edge in list(&answer, "edges") {
        assert!(
            shown.contains(&text(&edge, "subject_uri"))
                && shown.contains(&text(&edge, "object_uri"))
        );
    }
}

#[test]
fn an_edge_says_all_that_is_known_and_nothing_else() {
    let graph = Graph::new("line-labels", &[]);
    graph.add(
        "file:/a",
        "created_by",
        "snapshot:sn-01",
        &[
            ("cmd", "make a".into()),
            ("pid", 7.into()),
            ("taint_json", json_object([("level", "external".into())])),
            ("nix_ref", "/nix/store/abc-x".into()),
            ("ts", "2026-12-26T10:00:00Z".into()),
        ],
    );
    let answer = graph.up("file:/a", 5);
    assert_eq!(
        to_json_string(&list(&answer, "edges")[0]),
        r#"{"edge_id":1,"subject_uri":"file:/a","relation":"created_by","object_uri":"snapshot:sn-01","cmd":"make a","pid":7,"ts":"2026-12-26T10:00:00Z","taint":{"level":"external"},"nix_ref":"/nix/store/abc-x"}"#
    );
}

#[test]
fn a_task_sees_what_was_recorded_for_it() {
    let graph = Graph::new("line-task", &[]);
    graph.add(
        "file:/a",
        "created_by",
        "step:s-1",
        &[("task_id", TASK.into())],
    );
    graph.add(
        "step:s-1",
        "derived_from",
        "plan:p-1",
        &[("task_id", OTHER.into())],
    );
    graph.add("file:/b", "created_by", "step:s-1", &[]);
    // Between the same two things, but the command is not theirs to see.
    let other = [("task_id", OTHER.into()), ("cmd", "not yours".into())];
    graph.add("file:/a", "modified_by", "step:s-1", &other);
    let up = graph.follow("file:/a", Direction::Ancestors, 5, Some(TASK));
    assert_eq!(nodes(&up), ["0 file:/a", "1 step:s-1"]);
    assert!(!truncated(&up), "it must not know that there is more");
    assert_eq!(edges(&up), ["file:/a created_by step:s-1"]);
    let down = graph.follow("step:s-1", Direction::Descendants, 5, Some(TASK));
    assert_eq!(nodes(&down), ["0 step:s-1", "1 file:/a"]);
    // The packages are no secret.
    let conf = graph.follow(
        "file:/etc/nginx/nginx.conf",
        Direction::Ancestors,
        5,
        Some(TASK),
    );
    assert_eq!(nodes(&conf).len(), 2);

    let store = Store::open(&graph.dir.0, Duration::from_secs(3600), 1 << 30).unwrap();
    let router = Service::new(tables::system(), store)
        .with_permits(common::permits(&[]))
        .router();
    let answer = call(&router, THIRD, r#""uri":"file:/a""#);
    assert_eq!(nodes(&answer), ["0 file:/a"]);
    assert!(
        to_json_string(&answer).contains("this task"),
        "it says so: {answer:?}"
    );
}

fn call(router: &Router, task: &str, params: &str) -> Json {
    let caller = Caller::Task {
        task_id: TaskId::parse_canonical(task).unwrap(),
        credentials: PeerCredentials {
            pid: 1,
            uid: 1000,
            gid: 1000,
        },
    };
    let line = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"provenance.lineage","params":{{{params},"cap_token":"{task}"}}}}"#
    );
    let answer = parse_json(&router.dispatch(&caller, &line).unwrap()).unwrap();
    answer.get("result").unwrap().clone()
}

#[test]
fn the_command_follows_real_packages() {
    let daemon = Daemon::start("line-obj");
    let edges = Provenance::new(&daemon.dir.0.join("state"));
    let edge = json_object([
        ("subject_uri", "package:base-files".into()),
        ("relation", "installed_by".into()),
        ("object_uri", "plan:p-1".into()),
    ]);
    edges.record(&edge).unwrap();
    // A path alone is a file.
    for uri in ["file:/etc/debian_version", "/etc/debian_version"] {
        let (code, answer) = daemon.obj(&["lineage", uri]);
        assert_eq!(code, 0, "{answer:?}");
        assert_eq!(
            nodes(&answer),
            [
                "0 file:/etc/debian_version",
                "1 package:base-files",
                "2 plan:p-1"
            ]
        );
        let level = answer.get("meta").unwrap().get("taint_summary").unwrap();
        assert_eq!(text(level, "max_level"), "external");
    }
    let (_, answer) = daemon.obj(&["lineage", "/etc/debian_version", "--depth=1"]);
    assert!(truncated(&answer));
    let (_, answer) = daemon.obj(&["lineage", "plan:p-1", "--direction=descendants"]);
    assert_eq!(nodes(&answer), ["0 plan:p-1", "1 package:base-files"]);
    let (_, table) = daemon.obj_text(&["--format=table", "lineage", "/etc/debian_version"]);
    assert!(
        table.contains("installed_by") && !table.contains('{'),
        "{table}"
    );
    for (args, name) in [
        (vec!["lineage"], "OBJ_USAGE"),
        (vec!["lineage", "nginx"], "OBJ_REQUEST_INVALID"),
        (
            vec!["lineage", "/etc", "--direction=up"],
            "OBJ_REQUEST_INVALID",
        ),
        (
            vec!["lineage", "/etc", "--depth=1000"],
            "OBJ_REQUEST_INVALID",
        ),
        (vec!["lineage", "/etc", "--depth=x"], "OBJ_USAGE"),
    ] {
        let (code, answer) = daemon.obj(&args);
        assert_eq!(
            (code, text(answer.get("error").unwrap(), "code").as_str()),
            (2, name),
            "{args:?}"
        );
    }
}
