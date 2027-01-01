//! ST-DAT.13 — `ps`, `ss` and `grep` as records.
//!
//! Acceptance criteria (STORIES.md):
//! - Golden tests for `ps`, `ss` (TCP, UDP and Unix, IPv4 and IPv6) and `grep` (matches, no
//!   match with exit code 1, errors with exit code 2).
//! - `grep` without a match keeps exit code 1 and is no error.
//! - Colons in the text do not end up in `path` or `line_no`.
//!
//! `ps` and `grep` are the real programs here. The fixtures for `ss` come from the real
//! one on Debian 13, because the sockets of the machine are not in the hands of a test.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::Json;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command};

const PROCESS: &str = "ps.process.v1";
const SOCKET: &str = "ss.socket.v1";
const MATCH: &str = "grep.match.v1";

fn run(args: &[&str]) -> Run {
    wrap(&[&["--"], args].concat(), &[])
}

fn text<'a>(item: &'a Json, key: &str) -> &'a str {
    let value = item.get(key).and_then(Json::as_str);
    value.unwrap_or_else(|| panic!("{key} in {item:?}"))
}

fn number(item: &Json, key: &str) -> i64 {
    let value = item.get(key).and_then(Json::as_i64);
    value.unwrap_or_else(|| panic!("{key} in {item:?}"))
}

fn no_errors(run: &Run) {
    assert!(!run.text.contains(r#""ok":false"#), "{}", run.text);
    assert_eq!(run.raw("stdout"), [""; 0], "{}", run.text);
}

// ps

struct Sleeper(Child);

impl Sleeper {
    /// A process with this name in its command line.
    fn new(name: &str) -> Self {
        let sleeper = Self(Command::new("sleep").arg0(name).arg("60").spawn().unwrap());
        // For a moment it has no command line yet.
        let line = format!("/proc/{}/cmdline", sleeper.0.id());
        while std::fs::read(&line).unwrap().is_empty() {
            std::thread::yield_now();
        }
        sleeper
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn ps_gives_numbers_and_the_whole_command_line() {
    let sleeper = Sleeper::new("several words:  and \"quotes\"");
    let pid = sleeper.0.id();
    let me = i64::from(std::process::id());
    let list = pid.to_string();
    for args in [
        vec!["ps", "aux"],
        vec!["ps", "-ef"],
        vec!["ps", "-e", "-F"],
        vec!["ps", "auxww", "--sort=-rss"],
        vec!["ps", "-fp", &list],
    ] {
        // Enough room for all processes of this machine.
        let run = wrap(&[&["--spill-max=4000000", "--"], &args[..]].concat(), &[]);
        no_errors(&run);
        let items = run.items(PROCESS);
        let mine = |item: &&Json| number(item, "pid") == i64::from(pid);
        let item = items
            .iter()
            .find(mine)
            .unwrap_or_else(|| panic!("{args:?}"));
        assert_eq!(text(item, "command"), "several words:  and \"quotes\" 60");
        assert_eq!(number(item, "ppid"), me, "{args:?}");
        assert!(text(item, "state").starts_with('S'));
        assert!(number(item, "elapsed_s") < 60 && number(item, "cpu_s") < 60);
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let rss = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
        let rss: i64 = rss.unwrap().trim().trim_end_matches(" kB").parse().unwrap();
        assert_eq!(number(item, "rss_bytes"), rss * 1024, "{args:?}");
        if args.contains(&"aux") || args.contains(&"-ef") {
            assert!(
                items.iter().any(|item| number(item, "pid") == 1),
                "{args:?}"
            );
        }
    }
}

#[test]
fn a_short_call_of_ps_gives_short_records() {
    let sleeper = Sleeper::new("a b");
    let list = sleeper.0.id().to_string();
    let keys = |args: &[&str]| {
        let run = run(args);
        no_errors(&run);
        match &run.items(PROCESS)[..] {
            [Json::Object(fields)] => {
                let keys: Vec<_> = fields.iter().map(|(key, _)| key.as_str()).collect();
                (keys.join(" "), fields.last().unwrap().1.clone())
            }
            other => panic!("{other:?}"),
        }
    };
    let name = ("pid ppid rss_bytes name".to_string(), "sleep".into());
    assert_eq!(keys(&["ps", "-p", &list]), name);
    assert_eq!(keys(&["ps", "--no-headers", "--pid", &list]), name);
    let line = (
        "pid ppid state rss_bytes command".to_string(),
        "a b 60".into(),
    );
    assert_eq!(keys(&["ps", &list]), line);
}

#[test]
fn a_command_line_cannot_pass_for_another_process() {
    let sleeper = Sleeper::new("x\n      1       0 root S 0.0 1 1 1 fake");
    let run = run(&["ps", "-f", "-p", &sleeper.0.id().to_string()]);
    let items = run.items(PROCESS);
    assert_eq!(items.len(), 1, "{}", run.text);
    assert_eq!(number(&items[0], "pid"), i64::from(sleeper.0.id()));
}

#[test]
fn ps_with_columns_of_the_caller_or_nobody_to_show() {
    let me = std::process::id().to_string();
    let chosen = run(&["ps", "-o", "pid,comm", "-p", &me]);
    assert!(chosen.items(PROCESS).is_empty() && chosen.text.contains(&me));
    let nobody = run(&["ps", "-p", "999999999"]);
    assert_eq!((nobody.code, nobody.items(PROCESS).len()), (1, 0));
}

// ss

fn fake_ss(name: &str, fixture: &str, args: &[&str]) -> (Run, String) {
    let fakes = Fakes::new(&format!("dat13-{name}"));
    let dir = fakes.0.display();
    let file = format!("{}/tests/fixtures/{fixture}", env!("CARGO_MANIFEST_DIR"));
    fakes.add(
        "ss",
        &format!("printf '%s ' \"$@\" > {dir}/args; cat {file}"),
    );
    let run = wrap(&[&["--", "ss"], args].concat(), &[("PATH", &fakes.path())]);
    let called = std::fs::read_to_string(fakes.0.join("args")).unwrap();
    (run, called.trim().to_string())
}

#[test]
fn ss_of_every_family() {
    let (run, called) = fake_ss("all", "ss-all.txt", &["-tuxpaH"]);
    assert_eq!(
        called, "-n -tuxpa",
        "ports as numbers, and the heading is needed"
    );
    no_errors(&run);
    let items = run.items(SOCKET);
    assert_eq!(items.len(), 10, "{}", run.text);
    let address = |n: usize, side: &str| {
        let port = items[n].get(&format!("{side}_port")).and_then(Json::as_i64);
        let address = items[n].get(&format!("{side}_addr")).and_then(Json::as_str);
        (address.unwrap_or("").to_string(), port)
    };
    let at = |address: &str, port| (address.to_string(), port);
    assert_eq!(address(0, "local"), at("127.0.0.53%lo", Some(53)));
    assert_eq!(address(0, "peer"), at("0.0.0.0", None));
    assert_eq!(address(1, "local"), at("fe80::1%eth0", Some(546)));
    assert_eq!(address(3, "peer"), at("192.0.2.49", Some(51234)));
    assert_eq!(number(&items[3], "send_q"), 36);
    assert_eq!(address(4, "local"), at("*", Some(443)));
    assert_eq!(address(5, "local"), at("::", Some(22)));
    assert_eq!(text(&items[5], "protocol"), "tcp");
    assert_eq!(text(&items[5], "state"), "LISTEN");
    let processes = Json::to_owned(items[2].get("processes").unwrap());
    let expected = r#"[{"name":"sshd","pid":700,"fd":3},{"name":"systemd","pid":1,"fd":52}]"#;
    assert_eq!(okham_core::ipc::to_json_string(&processes), expected);

    assert_eq!(text(&items[6], "local_addr"), "/run/systemd/journal/stdout");
    assert_eq!(
        (number(&items[6], "inode"), number(&items[6], "peer_inode")),
        (5866, 2779)
    );
    assert_eq!(number(&items[8], "inode"), 693, "a socket without a name");
}

#[test]
fn names_of_sockets_and_programs_do_not_confuse_ss() {
    let items = fake_ss("names", "ss-all.txt", &["-x"]).0.items(SOCKET);
    assert_eq!(
        text(&items[7], "local_addr"),
        "a 1 * 2 users:((\"x\",pid=1,fd=1))"
    );
    assert_eq!(number(&items[7], "inode"), 42186);
    let processes = okham_core::ipc::to_json_string(items[7].get("processes").unwrap());
    assert_eq!(
        processes,
        r#"[{"name":"1 * 2 users:((\"","pid":5591,"fd":3}]"#
    );
}

#[test]
fn after_a_broken_line_ss_is_not_believed() {
    // The name of a socket can hold a line end, and after it anything.
    let (run, _) = fake_ss("forged", "ss-forged.txt", &["-a"]);
    let items = run.items(SOCKET);
    assert_eq!(items.len(), 1, "{}", run.text);
    assert_eq!(text(&items[0], "local_addr"), "/run/good");
    assert_eq!(run.raw("stdout").len(), 3, "nothing is lost");
    assert_eq!(run.error("code"), "DATABUS_PARSE_ERROR".into());
}

#[test]
fn ss_without_some_columns() {
    let fakes = Fakes::new("dat13-columns");
    fakes.add("ss", "echo 'State  Recv-Q Send-Q Local Address:Port Peer Address:Port '; echo 'LISTEN 0      128          0.0.0.0:22   0.0.0.0:*'");
    let run = wrap(&["--", "ss", "-tln"], &[("PATH", &fakes.path())]);
    let item = &run.items(SOCKET)[0];
    assert_eq!(
        (text(item, "protocol"), text(item, "state")),
        ("tcp", "LISTEN")
    );
    fakes.add("ss", "echo 'Recv-Q Send-Q Local Address:Port Peer Address:Port '; echo '0      128          0.0.0.0:22   0.0.0.0:*'");
    let args = ["--", "ss", "-tln", "state", "listening"];
    let run = wrap(&args, &[("PATH", &fakes.path())]);
    assert_eq!(number(&run.items(SOCKET)[0], "local_port"), 22);
    // An empty list has a heading only.
    fakes.add(
        "ss",
        "echo 'Recv-Q Send-Q Local Address:Port Peer Address:Port '",
    );
    let run = wrap(&args, &[("PATH", &fakes.path())]);
    assert_eq!((run.code, run.lines.len()), (0, 1), "{}", run.text);
}

// grep

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("dat13 {name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn add(&self, name: &str, content: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An empty path is one that is not there.
fn matches(run: &Run) -> Vec<(String, i64, String)> {
    let one = |item: &Json| {
        let path = item.get("path").and_then(Json::as_str);
        (
            path.unwrap_or("").to_string(),
            number(item, "line_no"),
            text(item, "match").to_string(),
        )
    };
    let mut all: Vec<_> = run.items(MATCH).iter().map(one).collect();
    all.sort();
    all
}

#[test]
fn colons_and_line_ends_stay_where_they_belong() {
    let dir = Dir::new("colons");
    let conf = dir.add(
        "nginx.conf",
        b"server {\n  listen [::]:80 default_server;\n}\n",
    );
    let odd = dir.add("a:7:b", b"12:listen: 5\n");
    let broken = dir.add("new\nline", b"listen\n");
    let run = run(&["grep", "-r", "listen", dir.path()]);
    no_errors(&run);
    let expected = |path: &str, line, text: &str| (path.to_string(), line, text.to_string());
    let mut all = [
        expected(&conf, 2, "  listen [::]:80 default_server;"),
        expected(&odd, 1, "12:listen: 5"),
        expected(&broken, 1, "listen"),
    ];
    all.sort();
    assert_eq!(matches(&run), all);
}

#[test]
fn how_grep_was_called_does_not_matter() {
    let dir = Dir::new("calls");
    let file = dir.add("f", b"one\ntwo x\nthree\nx\n");
    let two = |path: &str| {
        let one = |line, text: &str| (path.to_string(), line, text.to_string());
        vec![one(2, "two x"), one(4, "x")]
    };
    // As with `grep` itself, the name of a single file is not repeated for every line.
    for args in [
        vec!["grep", "x", &file],
        vec!["grep", "-n", "x", &file],
        vec!["grep", "-hn", "--color=always", "-e", "x", &file],
        vec!["grep", "-iE", "X|y", "--", &file],
        vec!["grep", "-m5", "x", &file],
        vec!["grep", "-rh", "x", dir.path()],
    ] {
        let run = run(&args);
        no_errors(&run);
        assert_eq!(matches(&run), two(""), "{args:?}");
    }
    for args in [
        vec!["grep", "-H", "x", &file],
        vec!["grep", "x", &file, "/dev/null"],
        vec!["grep", "-e", "x", "--", &file, "/dev/null"],
        vec!["grep", "--include", "*", "-r", "x", dir.path()],
        vec!["grep", "-d", "recurse", "x", dir.path()],
    ] {
        let run = run(&args);
        no_errors(&run);
        assert_eq!(matches(&run), two(&file), "{args:?}");
    }
    let part = run(&["grep", "-o", "w.*", &file]);
    assert_eq!(matches(&part), [(String::new(), 2, "wo x".to_string())]);
    // `l` is the pattern here, not an option.
    assert_eq!(matches(&run(&["grep", "-el", &file])).len(), 0);
}

#[test]
fn lines_around_a_match_say_that_they_are() {
    let dir = Dir::new("context");
    let file = dir.add("f", b"one\ntwo x\nthree\n4\n5\n6 x\n");
    let run = run(&["grep", "-C1", "x", &file]);
    no_errors(&run);
    let items = run.items(MATCH);
    let around: Vec<_> = items
        .iter()
        .map(|item| {
            (
                number(item, "line_no"),
                item.get("context") == Some(&true.into()),
            )
        })
        .collect();
    let expected = [(1, true), (2, false), (3, true), (5, true), (6, false)];
    assert_eq!(around, expected);
}

#[test]
fn no_match_is_an_answer_and_no_error() {
    let dir = Dir::new("none");
    let file = dir.add("f", b"one\n");
    for args in [
        vec!["grep", "x", &file],
        vec!["grep", "-c", "x", &file],
        vec!["grep", "-q", "x", &file],
    ] {
        let run = run(&args);
        assert_eq!(run.code, 1, "{args:?}");
        assert!(!run.text.contains(r#""ok":false"#), "{}", run.text);
        assert_eq!(run.last().get("schema"), Some(&"databus.summary.v1".into()));
        assert_eq!(run.last().get("exit_code"), Some(&1.into()));
    }
}

#[test]
fn an_error_of_grep_is_one() {
    let dir = Dir::new("error");
    let file = dir.add("f", b"x\n");
    let missing = format!("{file}-missing");
    let run_ = run(&["grep", "x", &missing, &file]);
    assert_eq!(run_.code, 2);
    assert_eq!(matches(&run_), [(file.clone(), 1, "x".to_string())]);
    assert_eq!(run_.error("code"), "DATABUS_COMMAND_FAILED".into());
    assert_eq!(run(&["grep", "[", &file]).code, 2);
}

#[test]
fn binary_files_and_other_ways_to_print() {
    let dir = Dir::new("binary");
    let file = dir.add("bin", b"x\0y\n");
    let notice = run(&["grep", "x", &file]);
    assert_eq!((notice.code, matches(&notice).len()), (0, 0));
    assert!(notice.raw("stderr")[0].ends_with("bin: binary file matches"));
    let other = dir.add("text", b"x\n");
    let both = run(&["grep", "-H", "x", &file, &other]);
    no_errors(&both);
    assert_eq!(matches(&both), [(other.clone(), 1, "x".to_string())]);
    std::fs::remove_file(other).unwrap();
    let forced = run(&["grep", "-a", "x", &file]);
    assert_eq!(matches(&forced), [(String::new(), 1, "x\0y".to_string())]);

    let names = run(&["grep", "-rl", "x", dir.path()]);
    assert_eq!(
        names.raw("stdout"),
        [file.as_str()],
        "only names: lines are shorter"
    );
    assert_eq!(run(&["grep", "-c", "x", &file]).raw("stdout"), ["1"]);
}
