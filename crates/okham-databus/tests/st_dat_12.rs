//! ST-DAT.12 — `ls`, `stat`, `df` and `find` as records.
//!
//! Acceptance criteria (STORIES.md):
//! - Golden tests for all four tools, with spaces and quotes in file names.
//! - Numeric fields are JSON numbers.
//! - A line in an unknown format stays a line in `raw.lines.v1`.
//!
//! The file names here are real files, listed by the real programs. The fixtures for `df`
//! come from the real program too, because a test cannot mount anything.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::Json;
use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const ENTRY: &str = "file.entry.v1";
const FILESYSTEM: &str = "df.filesystem.v1";

/// What a directory listing has to survive.
const NAMES: [&str; 10] = [
    "plain",
    "with space",
    " leading and trailing ",
    "it's \"quoted\"",
    "new\nline",
    "back\\slash",
    "caf\u{e9}",
    "\u{1b}[31mred",
    "a -> b",
    "-rw-r--r-- 1 root root 5 1700000000 fake",
];

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("dat12 {name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    /// One file for each of [`NAMES`], with sizes 0, 1, 2...
    fn with_names(name: &str) -> Self {
        let dir = Self::new(name);
        for (size, name) in NAMES.iter().enumerate() {
            std::fs::write(dir.0.join(name), vec![b'x'; size]).unwrap();
        }
        dir
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }

    fn join(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Run {
    wrap(&[&["--"], args].concat(), &[])
}

/// The records by path. Nothing may be left over as a line.
fn entries(run: &Run) -> BTreeMap<String, Json> {
    assert_eq!(run.raw("stdout"), [""; 0], "{}", run.text);
    let path = |item: &Json| item.get("path").unwrap().as_str().unwrap().to_string();
    let items = run.items(ENTRY);
    let all: BTreeMap<_, _> = items
        .iter()
        .map(|item| (path(item), item.clone()))
        .collect();
    assert_eq!(all.len(), items.len(), "{}", run.text);
    all
}

/// Compare a record with what the kernel says. A field may be missing, but not wrong.
fn check(item: &Json, path: &str, fields: &[&str]) {
    let real = std::fs::symlink_metadata(path).unwrap();
    let octal: i64 = format!("{:o}", real.mode() & 0o7777).parse().unwrap();
    for field in fields {
        let expected = match *field {
            "size" => real.size() as i64,
            "mode" => octal,
            "uid" => real.uid().into(),
            "gid" => real.gid().into(),
            "links" => real.nlink() as i64,
            "inode" => real.ino() as i64,
            "mtime" => real.mtime(),
            "atime" => real.atime(),
            "ctime" => real.ctime(),
            other => panic!("{other}"),
        };
        assert_eq!(item.get(field), Some(&expected.into()), "{field} of {path}");
    }
}

fn text(item: &Json, key: &str) -> String {
    let value = item.get(key).and_then(Json::as_str);
    value
        .unwrap_or_else(|| panic!("{key} in {item:?}"))
        .to_string()
}

#[test]
fn ls_gives_every_name_exactly() {
    let dir = Dir::with_names("ls");
    let run = run(&["ls", "-la", dir.path()]);
    let entries = entries(&run);
    assert_eq!(
        entries.len(),
        NAMES.len() + 2,
        "with . and ..: {}",
        run.text
    );
    for name in NAMES {
        let path = dir.join(name);
        check(&entries[&path], &path, &["size", "mode", "links", "mtime"]);
        assert_eq!(text(&entries[&path], "type"), "file");
    }
    assert_eq!(text(&entries[&dir.join(".")], "type"), "dir");
}

#[test]
fn stat_gives_every_name_exactly() {
    let dir = Dir::with_names("stat");
    let paths: Vec<String> = NAMES.iter().map(|name| dir.join(name)).collect();
    let mut args = vec!["stat"];
    args.extend(paths.iter().map(String::as_str));
    let entries = entries(&run(&args));
    assert_eq!(entries.len(), NAMES.len());
    let fields = [
        "size", "mode", "uid", "gid", "links", "inode", "mtime", "ctime",
    ];
    for path in &paths {
        check(&entries[path], path, &fields);
    }
}

#[test]
fn find_gives_every_name_exactly() {
    let dir = Dir::with_names("find");
    let paths = run(&["find", dir.path(), "-type", "f"]);
    let details = run(&["find", dir.path(), "-type", "f", "-ls"]);
    let (paths, details) = (entries(&paths), entries(&details));
    assert_eq!((paths.len(), details.len()), (NAMES.len(), NAMES.len()));
    for name in NAMES {
        let path = dir.join(name);
        // `find` prints a path and nothing else, and the reader pays for more.
        let only_path = Json::Object(vec![("path".to_string(), path.as_str().into())]);
        assert_eq!(paths[&path], only_path);
        let numbers = ["size", "mode", "links", "inode", "mtime"];
        check(&details[&path], &path, &numbers);
        assert!(details[&path].get("owner").is_some());
    }
}

#[test]
fn a_long_list_of_paths_is_hardly_longer_than_that_of_find() {
    let dir = Dir::new("bytes");
    for n in 0..100 {
        std::fs::write(dir.join(&format!("some file {n}")), "").unwrap();
    }
    let plain = std::process::Command::new("find").arg(dir.path()).output();
    let plain = plain.unwrap().stdout.len();
    let ours = run(&["find", dir.path()]).text.len();
    // Five characters for each of the 101 rows, and the envelopes.
    assert!(ours < plain + 5 * 101 + 500, "{plain} {ours}");
}

#[test]
fn links_and_special_files() {
    let dir = Dir::new("special");
    // Where the name ends and the target begins is not clear from the text alone.
    let link = dir.join("l -> k");
    symlink("a -> b", &link).unwrap();
    symlink("nowhere", dir.join("plain link")).unwrap();
    let sticky = dir.join("sticky");
    std::fs::create_dir(&sticky).unwrap();
    std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o3751)).unwrap();
    assert!(std::process::Command::new("mkfifo")
        .arg(dir.join("pipe"))
        .status()
        .unwrap()
        .success());

    for args in [
        vec!["ls", "-l", dir.path()],
        vec![
            "stat",
            &link,
            &dir.join("plain link"),
            &sticky,
            &dir.join("pipe"),
        ],
        vec!["find", dir.path(), "-mindepth", "1", "-ls"],
    ] {
        let entries = entries(&run(&args));
        assert_eq!(entries.len(), 4, "{args:?}");
        assert_eq!(text(&entries[&link], "type"), "symlink", "{args:?}");
        assert_eq!(text(&entries[&link], "target"), "a -> b", "{args:?}");
        assert_eq!(text(&entries[&dir.join("plain link")], "target"), "nowhere");
        check(&entries[&sticky], &sticky, &["mode"]);
        assert_eq!(text(&entries[&sticky], "type"), "dir", "{args:?}");
        assert_eq!(
            text(&entries[&dir.join("pipe")], "type"),
            "fifo",
            "{args:?}"
        );
    }
    for args in [vec!["ls", "-l", "/dev/null"], vec!["stat", "/dev/null"]] {
        let null = &entries(&run(&args))["/dev/null"];
        assert_eq!(text(null, "type"), "char", "{args:?}");
        assert_eq!(text(null, "device"), "1,3", "{args:?}");
    }
}

#[test]
fn ls_of_several_directories_gives_whole_paths() {
    let dir = Dir::new("many");
    std::fs::create_dir_all(dir.0.join("one/two words")).unwrap();
    std::fs::write(dir.0.join("one/two words/deep"), "").unwrap();
    // A directory whose name looks like a line of `ls -l`.
    let fake = "-rw-r--r-- 1 root root 5 1700000000 fake";
    std::fs::create_dir(dir.0.join("one").join(fake)).unwrap();
    std::fs::write(dir.0.join("one").join(fake).join("x"), "").unwrap();
    std::fs::write(dir.0.join("file"), "").unwrap();

    let all = entries(&run(&["ls", "-lR", dir.path()]));
    let expected = [
        "file".to_string(),
        "one".to_string(),
        format!("one/{fake}"),
        format!("one/{fake}/x"),
        "one/two words".to_string(),
        "one/two words/deep".to_string(),
    ];
    let expected: Vec<String> = expected.iter().map(|name| dir.join(name)).collect();
    assert_eq!(all.keys().cloned().collect::<Vec<_>>(), expected);

    let (one, file) = (dir.join("one/two words"), dir.join("file"));
    let some = entries(&run(&["ls", "-l", &file, &one]));
    let expected = [file.clone(), format!("{one}/deep")];
    assert_eq!(some.keys().cloned().collect::<Vec<_>>(), expected);
}

#[test]
fn options_that_only_change_the_look_change_nothing() {
    let dir = Dir::new("look");
    std::fs::write(dir.0.join("big"), vec![0; 3_000_000]).unwrap();
    std::fs::set_permissions(dir.0.join("big"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let big = dir.join("big");
    for args in [
        vec!["ls", "-lh", dir.path()],
        vec![
            "ls",
            "-laFh",
            "--color=always",
            "--time-style=long-iso",
            dir.path(),
        ],
        vec!["ls", "-l", "--full-time", "--si", "--", dir.path()],
        vec!["ls", "-ltr", &big],
    ] {
        let entries = entries(&run(&args));
        check(&entries[&big], &big, &["size", "mode", "mtime"]);
    }
    let numeric = &entries(&run(&["ls", "-ln", dir.path()]))[&big];
    check(numeric, &big, &["uid", "gid"]);
    let named = &entries(&run(&["ls", "-l", dir.path()]))[&big];
    assert!(!text(named, "owner").is_empty() && named.get("uid").is_none());
}

#[test]
fn what_the_caller_chose_to_print_stays() {
    let dir = Dir::with_names("chosen");
    let plain = dir.join("plain");
    let quoted = run(&["stat", "-c", "%s bytes", &plain]);
    assert_eq!(quoted.raw("stdout"), ["0 bytes"]);
    let printed = run(&["find", &plain, "-printf", "%f!\\n"]);
    assert_eq!(printed.raw("stdout"), ["plain!"]);
    let executed = run(&["find", &plain, "-exec", "echo", "ran", ";"]);
    assert_eq!(executed.raw("stdout"), ["ran"]);
    // Only names: lines are shorter than records.
    let names = run(&["ls", &plain]);
    assert_eq!(names.raw("stdout"), [plain.as_str()]);
    let help = run(&["ls", "-l", "--help"]);
    assert!(help.items(ENTRY).is_empty() && help.code == 0);
    assert!(!help.text.contains("DATABUS_PARSE_ERROR"), "{}", help.text);
}

#[test]
fn find_keeps_its_meaning() {
    let dir = Dir::with_names("meaning");
    std::fs::create_dir(dir.0.join("skip")).unwrap();
    std::fs::write(dir.0.join("skip/plain"), "").unwrap();
    let names = |args: &[&str]| -> Vec<String> {
        let run = run(&[&["find", dir.path()], args].concat());
        assert_eq!(run.items("raw.lines.v1").len(), 0, "{args:?}: {}", run.text);
        let short = |path: &String| path[dir.path().len()..].trim_start_matches('/').to_string();
        entries(&run).keys().map(short).collect()
    };
    // `-o` binds less than what follows it.
    let either = ["-name", "plain", "-o", "-name", "with space"];
    assert_eq!(names(&either), ["plain", "skip/plain", "with space"]);
    assert_eq!(names(&["-maxdepth", "1", "-name", "plain"]), ["plain"]);
    let pruned = ["-name", "skip", "-prune", "-o", "-name", "plain", "-print"];
    assert_eq!(names(&pruned), ["plain"]);
    let details = ["-name", "skip", "-prune", "-o", "-name", "plain", "-ls"];
    assert_eq!(names(&details), ["plain"]);
    assert_eq!(names(&["-name", "-print"]), [""; 0]);
    // Without a place to start, and with nothing but one.
    assert_eq!(entries(&run(&["find", dir.path()])).len(), NAMES.len() + 3);
    assert!(run(&["find", "-maxdepth", "0"]).items(ENTRY)[0].get("path") == Some(&".".into()));
}

#[test]
fn a_file_that_is_missing_does_not_hide_the_others() {
    let dir = Dir::with_names("missing");
    let (good, bad) = (dir.join("plain"), dir.join("gone"));
    for (program, option, code) in [("ls", "-l", 2), ("stat", "--", 1), ("find", "", 1)] {
        let args: Vec<&str> = [program, option, &bad, &good]
            .into_iter()
            .filter(|a| !a.is_empty())
            .collect();
        let run = run(&args);
        assert_eq!(run.code, code, "{program}");
        assert_eq!(
            entries(&run).keys().collect::<Vec<_>>(),
            [&good],
            "{program}"
        );
        assert!(run.raw("stderr")[0].contains("gone"), "{program}");
        assert!(!run.text.contains("DATABUS_PARSE_ERROR"), "{}", run.text);
    }
}

#[test]
fn an_empty_directory_is_no_error() {
    let dir = Dir::new("empty");
    for args in [
        vec!["ls", "-l", dir.path()],
        vec!["find", dir.path(), "-type", "f"],
    ] {
        let run = run(&args);
        assert_eq!((run.code, run.lines.len()), (0, 1), "{}", run.text);
    }
}

#[test]
fn df_has_bytes() {
    let real = run(&["df", "/"]);
    let items = real.items(FILESYSTEM);
    assert_eq!(items.len(), 1, "{}", real.text);
    assert_eq!(text(&items[0], "target"), "/");
    let number = |key: &str| items[0].get(key).and_then(Json::as_i64).expect(key);
    let (size, used, avail) = (
        number("size_bytes"),
        number("used_bytes"),
        number("avail_bytes"),
    );
    // The root of a container can be anything, but not a number of kilobytes.
    assert!(
        size > 100_000_000 && used <= size && avail <= size,
        "{}",
        real.text
    );
    assert!((0..=100).contains(&number("use_pct")));
    assert!(!text(&items[0], "fstype").is_empty());
}

#[test]
fn df_options_for_the_eye_change_nothing() {
    for options in [
        vec!["-h"],
        vec!["-hT"],
        vec!["-P"],
        vec!["-k", "-T"],
        vec!["--si"],
        vec!["-Pk"],
    ] {
        let run = run(&[&["df"], &options[..], &["/"]].concat());
        assert_eq!(run.code, 0, "{options:?} {}", run.text);
        let items = run.items(FILESYSTEM);
        assert_eq!(items.len(), 1, "{options:?}: {}", run.text);
        assert!(items[0].get("size_bytes").and_then(Json::as_i64).unwrap() > 100_000_000);
    }
}

/// Stand-in for `df` that prints a fixture.
fn fake_df(name: &str, fixture: &str) -> Run {
    let fakes = Fakes::new(&format!("dat12-{name}"));
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    fakes.add("df", &format!("cat {}", file.display()));
    wrap(&["--", "df"], &[("PATH", &fakes.path())])
}

#[test]
fn df_with_spaces_in_both_names() {
    let run = fake_df("spaces", "df-bytes.txt");
    let items = run.items(FILESYSTEM);
    let names: Vec<_> = items
        .iter()
        .map(|item| (text(item, "source"), text(item, "target")))
        .collect();
    let pair = |source: &str, target: &str| (source.to_string(), target.to_string());
    assert_eq!(
        names,
        [
            pair("/dev/sda1", "/"),
            pair("//nas/my share", "/mnt/our \"files\""),
            pair("proc", "/proc"),
        ]
    );
    assert_eq!(
        items[1].get("avail_bytes"),
        Some(&600_000_000_000_i64.into())
    );
    // `-` is not a number, and not 0 either.
    assert_eq!(items[2].get("use_pct"), Some(&Json::Null));
}

#[test]
fn an_unknown_format_stays_as_it_is() {
    let run = fake_df("unknown", "df-unknown.txt");
    assert_eq!(run.code, 0);
    assert_eq!(
        run.items(FILESYSTEM).len(),
        1,
        "what is clear is still a record: {}",
        run.text
    );
    assert_eq!(run.raw("stdout"), ["corrupted-unparseable-line"]);
    assert_eq!(run.error("code"), "DATABUS_PARSE_ERROR".into());

    let fakes = Fakes::new("dat12-other");
    for (program, arg) in [("ls", "-l"), ("stat", "x"), ("find", "x")] {
        fakes.add(program, "printf 'something\\nelse \\033[1mbold\\033[0m\\n'");
        let run = wrap(&["--", program, arg], &[("PATH", &fakes.path())]);
        assert_eq!(
            run.raw("stdout"),
            ["something", "else bold"],
            "{program}: {}",
            run.text
        );
        assert_eq!(run.error("code"), "DATABUS_PARSE_ERROR".into(), "{program}");
    }
}

#[test]
fn long_listings_are_stored_as_rows() {
    let dir = Dir::new("long");
    for n in 0..600 {
        std::fs::write(dir.0.join(format!("a file with number {n}")), "").unwrap();
    }
    // Nothing listens there, so the rest is lost and that has to be said.
    let run = wrap(
        &[
            "--objstore=/nowhere",
            "--",
            "find",
            dir.path(),
            "-type",
            "f",
        ],
        &[],
    );
    assert!(!run.items(ENTRY).is_empty());
    assert_eq!(run.error("code"), "DATABUS_SPILL_UNAVAILABLE".into());
    assert_eq!(
        run.error("details").get("lines_or_records"),
        Some(&600.into())
    );
}

/// `df` lines its columns up as a terminal shows them, where some characters are two wide and
/// some have no width.
#[test]
fn a_wide_name_does_not_move_the_columns_of_df() {
    let heading = "Type   1B-blocks  Used  Avail Use% Filesystem      Mounted on";
    let line = |source: &str, blanks: usize, target: &str| {
        let gap = " ".repeat(blanks);
        format!("tmpfs   3145728  4096 3141632   1% {source}{gap}{target}")
    };
    let fakes = Fakes::new("dat12-wide");
    let ask = |lines: &[String]| {
        let text = format!("{heading}\n{}\n", lines.join("\n"));
        std::fs::write(fakes.0.join("text"), text).unwrap();
        fakes.add("df", &format!("cat {}/text", fakes.0.display()));
        wrap(&["--", "df"], &[("PATH", &fakes.path())])
    };
    let good = [
        ("tmpfs", 11, "/srv/plain disk"),
        ("Gr\u{f6}\u{df}e", 11, "/srv/Gr\u{f6}\u{df}e"),
        ("src \u{65e5}\u{672c}", 8, "/srv/m \u{65e5}\u{672c}"),
        ("\u{65e5}\u{672c} a", 10, "/s disk"),
        ("e\u{301}", 15, "/srv/e\u{301} x"),
    ];
    let lines: Vec<_> = good.iter().map(|(s, n, t)| line(s, *n, t)).collect();
    let run = ask(&lines);
    let items = run.items("df.filesystem.v1");
    let names: Vec<_> = items
        .iter()
        .map(|item| {
            (
                item.get("source").unwrap().as_str().unwrap(),
                item.get("target").unwrap().as_str().unwrap(),
            )
        })
        .collect();
    let want: Vec<_> = good.iter().map(|(s, _, t)| (*s, *t)).collect();
    assert_eq!(names, want, "{}", run.text);
    // Here nobody can tell where the place begins, so it stays a line.
    let run = ask(&[line("\u{65e5} /x", 11, "/srv/a")]);
    assert_eq!(run.raw("stdout").len(), 1, "{}", run.text);
}
