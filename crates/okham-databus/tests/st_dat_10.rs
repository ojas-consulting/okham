//! ST-DAT.10 — tools with their own JSON output, and `jc` for some without.
//!
//! The outputs under `fixtures/` come from the real programs.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::Json;
use std::sync::atomic::{AtomicU32, Ordering};

/// Stand-in for `program` that prints a fixture and records how it was called.
fn fake(program: &str, fixture: &str) -> Fakes {
    // Each call gets its own: tests that run at the same time may need the same one.
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let n = COUNT.fetch_add(1, Ordering::Relaxed);
    let fakes = Fakes::new(&format!("dat10-{program}-{n}"));
    let file = format!("{}/tests/fixtures/{fixture}", env!("CARGO_MANIFEST_DIR"));
    fakes.add(
        program,
        &format!("echo \"$@\" > {}/args; cat {file}", fakes.0.display()),
    );
    fakes
}

fn run(fakes: &Fakes, args: &[&str]) -> (Run, String) {
    let run = wrap(&[&["--"], args].concat(), &[("PATH", &fakes.path())]);
    let called = std::fs::read_to_string(fakes.0.join("args")).unwrap_or_default();
    (run, called.trim().to_string())
}

fn text(item: &Json, key: &str) -> String {
    item.get(key)
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string()
}

#[test]
fn ip() {
    let (run, called) = run(&fake("ip", "ip-addr.json"), &["ip", "addr"]);
    assert_eq!(called, "-j addr");
    let items = run.items("ip.object.v1");
    assert_eq!(text(&items[0], "ifname"), "lo");
    assert_eq!(run.last().get("taint_max"), Some(&"external".into()));
}

#[test]
fn systemctl_lists() {
    let (run, called) = run(
        &fake("systemctl", "systemctl-units.json"),
        &["systemctl", "list-units", "--failed"],
    );
    assert!(
        called.contains("--output=json") && called.contains("--failed"),
        "{called}"
    );
    let items = run.items("systemd.unit.v1");
    assert_eq!(text(&items[0], "unit"), "nginx.service");
    assert_eq!(text(&items[0], "active"), "failed");
}

#[test]
fn systemctl_show_becomes_an_object() {
    let (run, called) = run(
        &fake("systemctl", "systemctl-show.txt"),
        &["systemctl", "show", "nginx"],
    );
    assert_eq!(called, "show nginx", "`show` has no JSON of its own");
    let items = run.items("systemd.properties.v1");
    assert_eq!(items.len(), 1);
    assert_eq!(text(&items[0], "ActiveState"), "failed");
    assert_eq!(
        text(&items[0], "Environment"),
        "A=1 B=2",
        "only the first = separates"
    );
}

#[test]
fn journalctl_keeps_what_matters() {
    let (run, called) = run(
        &fake("journalctl", "journal.jsonl"),
        &["journalctl", "-u", "nginx"],
    );
    assert!(
        called.contains("-o json") && called.contains("--output-fields="),
        "{called}"
    );
    let items = run.items("journal.entry.v1");
    assert_eq!(items.len(), 3, "{}", run.text);
    assert_eq!(text(&items[0], "ts"), "2026-12-23T13:36:37.123456Z");
    assert_eq!(text(&items[0], "unit"), "nginx.service");
    assert_eq!(items[0].get("pid"), Some(&71.into()));
    assert_eq!(
        text(&items[1], "message"),
        "caf\u{e9}",
        "a message as bytes is still text"
    );
    assert_eq!(
        run.last().get("taint_max"),
        Some(&"external".into()),
        "anyone can log anything"
    );
}

#[test]
fn lsblk_and_findmnt() {
    let (run_, called) = run(&fake("lsblk", "lsblk.json"), &["lsblk"]);
    assert_eq!(called, "-J");
    assert_eq!(text(&run_.items("lsblk.device.v1")[0], "name"), "vda");
    let (run_, called) = run(&fake("findmnt", "findmnt.json"), &["findmnt", "-t", "ext4"]);
    assert_eq!(called, "-J -t ext4");
    assert_eq!(text(&run_.items("findmnt.mount.v1")[0], "target"), "/");
}

#[test]
fn a_format_the_caller_chose_is_left_alone() {
    let (_, called) = run(
        &fake("journalctl", "journal.jsonl"),
        &["journalctl", "-o", "cat"],
    );
    assert_eq!(called, "-o cat");
    let (_, called) = run(
        &fake("systemctl", "systemctl-show.txt"),
        &["systemctl", "restart", "nginx"],
    );
    assert_eq!(
        called, "restart nginx",
        "a command that changes something gets no extra option"
    );
}

#[test]
fn broken_json_falls_back_to_lines_and_says_so() {
    let fakes = Fakes::new("dat10-broken");
    fakes.add("ip", "printf '[{\"ifname\":\"lo\"},\\nand then text\\n'");
    let (run, _) = run(&fakes, &["ip", "addr"]);
    assert_eq!(
        run.raw("stdout"),
        ["[{\"ifname\":\"lo\"},", "and then text"]
    );
    assert_eq!(run.error("code"), "DATABUS_PARSE_ERROR".into());
    assert_eq!(run.code, 0);
}

#[test]
fn jc_reads_what_has_no_json() {
    let fakes = fake("df", "df.txt");
    // Without `-i` it is ST-DAT.12.
    let (run_, _) = run(&fakes, &["df", "-i"]);
    if std::process::Command::new("jc")
        .arg("--version")
        .output()
        .is_err()
    {
        assert_eq!(run_.raw("stdout").len(), 3, "without jc it is plain lines");
        return;
    }
    let items = run_.items("jc.item.v1");
    assert_eq!(
        (items.len(), text(&items[0], "mounted_on")),
        (2, "/".to_string()),
        "{}",
        run_.text
    );
    assert_eq!(items[0].get("used"), Some(&9_345_208.into()));

    fakes.add("df", "echo nonsense");
    let (run_, _) = run(&fakes, &["df", "-i"]);
    assert_eq!(run_.raw("stdout"), ["nonsense"], "{}", run_.text);
}

#[test]
fn what_jc_would_get_wrong_stays_lines() {
    // It takes the units away: 264M, 4.0K and 1.2G became 264, 4 and 1.
    let sizes = "printf '264M\\t/usr/share\\n4.0K\\t/usr/lib64\\n1.2G\\t/usr\\n'";
    for (program, option) in [
        ("du", "-h"),
        ("du", "-sh"),
        ("du", "--human-readable"),
        ("du", "--si"),
        ("free", "-h"),
        ("free", "--human"),
        ("df", "-ih"),
    ] {
        let fakes = Fakes::new(&format!("dat10-units-{program}{option}"));
        fakes.add(program, sizes);
        let (run, _) = run(&fakes, &[program, option]);
        let want = ["264M\t/usr/share", "4.0K\t/usr/lib64", "1.2G\t/usr"];
        assert_eq!(run.raw("stdout"), want, "{program} {option}: {}", run.text);
    }
    // It leaves out the first line, and without a terminal the columns move.
    let fakes = Fakes::new("dat10-w");
    fakes.add("w", "echo ' 10:16 up 25 min, 1 user, load average: 0.54, 1.57, 1.42'; echo 'USER TTY FROM'; echo 'ann     10.0.0.1'");
    let (run, _) = run(&fakes, &["w"]);
    assert_eq!(run.raw("stdout").len(), 3, "{}", run.text);
}

#[test]
fn a_table_is_smaller_than_the_text_it_came_from() {
    let plain = run(
        &fake("systemctl", "systemctl-units.json"),
        &["systemctl", "list-units"],
    )
    .0;
    assert!(
        plain
            .text
            .contains(r#""columns":["unit","load","active","sub","description"]"#),
        "{}",
        plain.text
    );
}

#[test]
fn a_document_on_one_very_long_line_is_still_a_document() {
    let fakes = Fakes::new("dat10-long");
    let object = format!("{{\"ifname\":\"{}\u{20ac}\"}}", "x".repeat(200_001));
    std::fs::write(fakes.0.join("out"), format!("[{object},{object}]")).unwrap();
    fakes.add("ip", &format!("cat {}/out", fakes.0.display()));
    let (run, _) = run(&fakes, &["ip", "addr"]);
    let codes: Vec<_> = run
        .lines
        .iter()
        .filter_map(|l| l.get("error")?.get("code"))
        .collect();
    assert_eq!(
        codes,
        [&"DATABUS_SPILL_UNAVAILABLE".into()],
        "understood, only too long to show"
    );
}

#[test]
fn values_of_systemctl_without_names_are_lines_and_no_fault() {
    let fakes = Fakes::new("dat10-value");
    fakes.add("systemctl", "echo 788");
    for call in [
        ["show", "ssh", "-pMainPID", "--value"],
        ["show", "ssh", "-P", "MainPID"],
        ["show", "ssh", "-PMainPID", "--all"],
    ] {
        let run = wrap(
            &[&["--", "systemctl"], &call[..]].concat(),
            &[("PATH", &fakes.path())],
        );
        assert!(!run.text.contains("DATABUS_PARSE_ERROR"), "{}", run.text);
        assert!(run.text.contains("788"), "{}", run.text);
    }
}

#[test]
fn questions_about_the_tool_itself_are_passed_on_unchanged() {
    // `findmnt -J --verify` ends with 1 where `findmnt --verify` ends with 0.
    let fakes = Fakes::new("dat10-itself");
    for call in [
        "findmnt --verify",
        "findmnt -x --verbose",
        "findmnt --version",
        "systemctl --version",
        "systemctl --help",
        "journalctl --version",
        "lsblk --help",
        "ip --version",
        "df --version",
        "ps --version",
        "apt-get install --help",
    ] {
        let (name, options) = call.split_once(' ').unwrap();
        fakes.add(name, &format!("[ \"$*\" = '{options}' ] && echo asked"));
        let args: Vec<_> = call.split(' ').collect();
        let run = wrap(&[&["--"], &args[..]].concat(), &[("PATH", &fakes.path())]);
        assert_eq!(run.code, 0, "{call}: {}", run.text);
        assert!(run.text.contains("asked"), "{call}: {}", run.text);
        assert!(!run.text.contains("DATABUS_PARSE"), "{}", run.text);
    }
}

#[test]
fn jc_is_asked_only_for_calls_that_it_can_read() {
    let fakes = Fakes::new("dat10-calls");
    // For what it does not know, `jc` often answers with an empty object and no error.
    fakes.add("jc", "cat >/dev/null; echo '{}'");
    for call in [
        "id -u",
        "id -Gn",
        "id ann bob",
        "timedatectl show",
        "timedatectl list-timezones",
        "uptime -p",
        "lscpu -e",
        "sysctl -n vm.swappiness",
        "who -q",
        "vmstat -s",
        "vmstat -m",
        "du --time /etc",
        "du -0 /etc",
        "du -sm /etc",
        "df -m -i",
        "ss -m",
        "ss -s",
        "ls -lZ",
        // It is asked here. Its empty answer does not count.
        "id",
        "uptime",
        "du -s /etc",
    ] {
        let args: Vec<_> = call.split(' ').collect();
        fakes.add(args[0], "echo 'some words'");
        let run = wrap(&[&["--"], &args[..]].concat(), &[("PATH", &fakes.path())]);
        assert!(run.text.contains("some words"), "{call}: {}", run.text);
        assert!(!run.text.contains("jc.item.v1"), "{call}: {}", run.text);
        assert!(!run.text.contains("DATABUS_PARSE"), "{call}: {}", run.text);
    }
    fakes.add(
        "jc",
        "cat >/dev/null; echo '[{\"size\":4,\"name\":\"/etc\"}]'",
    );
    // Names with NUL in them, and a format that it does not know. Of `lsof` it loses whether a
    // socket is TCP or UDP. Of `last` it makes "still logged in" a time and a duration.
    for call in [
        "du -0 /etc",
        "du -s0 /etc",
        "lscpu",
        "lsof -nPi",
        "last -n 3",
        "last -F",
    ] {
        let args: Vec<_> = call.split(' ').collect();
        fakes.add(args[0], "echo 'some words'");
        let run = wrap(&[&["--"], &args[..]].concat(), &[("PATH", &fakes.path())]);
        assert!(run.text.contains("some words"), "{call}: {}", run.text);
    }
    fakes.add("du", "echo '4 /etc'");
    for call in [
        "du -s /etc",
        "du -ack --max-depth=1 /etc",
        "du --max-depth 1 /etc",
    ] {
        let args: Vec<_> = call.split(' ').collect();
        let run = wrap(&[&["--"], &args[..]].concat(), &[("PATH", &fakes.path())]);
        assert_eq!(run.items("jc.item.v1").len(), 1, "{call}: {}", run.text);
    }
}

/// The answer must hold what the command printed, whatever a parser makes of it.
#[test]
fn no_shim_and_no_parser_answers_with_nothing_if_something_was_printed() {
    let registry = include_str!("../../../share/compat/registry.json");
    let registry = okham_core::ipc::parse_json(registry).unwrap();
    let mut calls: Vec<String> = Vec::new();
    let mut shims = |json: &Json| {
        let Json::Array(entries) = json else {
            return;
        };
        for entry in entries {
            if let Some(name) = entry.get("name").and_then(Json::as_str) {
                calls.push(name.to_string());
            }
        }
    };
    match &registry {
        Json::Object(fields) => fields.iter().for_each(|(_, value)| shims(value)),
        list => shims(list),
    }
    assert!(calls.len() >= 14, "{calls:?}");
    for call in [
        "arp",
        "df -i",
        "du /etc",
        "free",
        "id",
        "last",
        "lsmod",
        "lsof",
        "mount",
        "netstat",
        "ps -o pid",
        "route",
        "sysctl -a",
        "timedatectl",
        "uptime",
        "vmstat",
        "who",
        "dpkg -l",
        "dpkg -i a.deb",
        "apt-get install -y a",
        "ip addr",
        "lsblk",
        "findmnt",
        "ls -l",
        "ps aux",
        "ss -tlnp",
        "grep -rn a /etc",
        "find /etc -ls",
        "stat /etc",
        "journalctl -n 5",
        "systemctl show a",
        "systemctl list-units",
        "systemctl list-timers",
    ] {
        calls.push(call.to_string());
    }
    let fakes = Fakes::new("dat10-nothing");
    for empty in ["{}", "[]", "[{}]", "null", "[null]", "[{\"a\":null}]", ""] {
        fakes.add("jc", &format!("cat >/dev/null; echo '{empty}'"));
        for call in &calls {
            let args: Vec<_> = call.split(' ').collect();
            for printed in ["some words", "{\"some\":\"words\"}", "[{}]", "{}"] {
                // For the readers of JSON only what the command itself prints is varied.
                if empty != "{}" && printed != "some words" {
                    continue;
                }
                fakes.add(args[0], &format!("echo '{printed}'"));
                for form in ["jsonl", "full", ""] {
                    let env = [("PATH", fakes.path()), ("OKHAM_OUTPUT", form.to_string())];
                    let env: Vec<_> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    let run = databus(&[&["wrap", "--"], &args[..]].concat(), &env);
                    let shown = run.text.replace('\\', "");
                    let mark = if printed.contains("some") {
                        "words"
                    } else {
                        "{}"
                    };
                    let said = shown.contains(mark)
                        && !shown.contains("\"data\":{}")
                        && !shown.contains("\"rows\":[[]]");
                    assert!(
                        said,
                        "{call} printed {printed}, jc {empty}, {form}: {}",
                        run.text
                    );
                }
            }
        }
    }
}

#[test]
fn sizes_in_kib_say_so() {
    let fakes = Fakes::new("dat10-kib");
    fakes.add(
        "jc",
        "cat >/dev/null; echo '[{\"size\":4,\"name\":\"/etc\"}]'",
    );
    // Whoever has another unit in the environment gets this one too.
    fakes.add("du", "echo \"4 /etc $DU_BLOCK_SIZE\"");
    fakes.add("free", "echo Mem: 4");
    fakes.add("id", "echo 'uid=0(root)'");
    for (call, unit) in [("du", Some("KiB")), ("free", Some("KiB")), ("id", None)] {
        let env = [("PATH", &*fakes.path()), ("DU_BLOCK_SIZE", "1M")];
        let run = wrap(&["--", call], &env);
        let item = &run.items("jc.item.v1")[0];
        assert_eq!(item.get("unit").and_then(Json::as_str), unit, "{call}");
    }
    fakes.add("jc", "cat >/dev/null; exit 1");
    let env = [("PATH", &*fakes.path()), ("DU_BLOCK_SIZE", "1M")];
    let run = wrap(&["--", "du"], &env);
    assert!(run.text.contains("4 /etc 1K"), "{}", run.text);
}

#[test]
fn the_times_of_timers_can_be_read() {
    let fakes = Fakes::new("dat10-timers");
    // As systemd 257 prints it: `left` is the time of the next run, not the time until then.
    fakes.add("systemctl", "echo '[{\"next\":1798538777437059,\"left\":1798538777437059,\"last\":1798452377436049,\"passed\":900022926,\"unit\":\"a.timer\",\"activates\":\"a.service\"},{\"next\":null,\"left\":null,\"last\":0,\"passed\":0,\"unit\":\"b.timer\",\"activates\":\"b.service\"}]'");
    let run = wrap(
        &["--", "systemctl", "list-timers"],
        &[("PATH", &fakes.path())],
    );
    let items = run.items("systemd.unit.v1");
    assert_eq!(
        items[0].get("next"),
        Some(&"2026-12-29T10:06:17.437059Z".into())
    );
    assert_eq!(
        items[0].get("last"),
        Some(&"2026-12-28T10:06:17.436049Z".into())
    );
    assert_eq!(items[0].get("activates"), Some(&"a.service".into()));
    for item in &items {
        assert!(item.get("left").is_none() && item.get("passed").is_none());
    }
    let is_null = |key| items[1].get(key).map_or(true, Json::is_null);
    assert!(is_null("next") && is_null("last"), "{}", run.text);
}

#[test]
fn findmnt_is_not_asked_for_a_list_because_that_changes_its_exit_code() {
    // `findmnt --list -t ext4` ends with 1 if there is none, and `findmnt -t ext4` with 0.
    let fakes = Fakes::new("dat10-findmnt");
    let tree = r#"{"filesystems":[{"target":"/","source":"a","children":[{"target":"/x","source":"b","children":[{"target":"/x/y","source":"c"}]},{"target":"/z","source":"d"}]}]}"#;
    let script =
        |printed: &str| format!("case \"$*\" in *--list*) exit 1;; esac; echo '{printed}'");
    fakes.add("findmnt", &script(tree));
    let run_ = |fakes: &Fakes| wrap(&["--", "findmnt"], &[("PATH", &fakes.path())]);
    let run = run_(&fakes);
    let items = run.items("findmnt.mount.v1");
    let targets: Vec<_> = items
        .iter()
        .filter_map(|i| i.get("target")?.as_str())
        .collect();
    assert_eq!(targets, ["/", "/x", "/x/y", "/z"], "{}", run.text);
    assert!(items.iter().all(|item| item.get("children").is_none()));
    fakes.add("findmnt", &script(r#"{"filesystems": []}"#));
    let run = run_(&fakes);
    assert_eq!((run.code, run.lines.len()), (0, 1), "{}", run.text);
    fakes.add("ip", "[ \"$*\" = -V ] && echo ip utility");
    let run = wrap(&["--", "ip", "-V"], &[("PATH", &fakes.path())]);
    assert_eq!(run.raw("stdout"), ["ip utility"], "{}", run.text);
}
