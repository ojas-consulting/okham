//! ST-AUD.6 — Build `auditd`/`audisp` kernel ingestion bridge
//!
//! TRD: `FR-AUD-001`
//!
//! - Fixture parser converts realistic `auditd` `SYSCALL`/`EXECVE`/`SOCKADDR` records into
//!   correlated JSON events with `pid`, `task_id`, `exe`, and `argv`.
//! - Rules filter strictly to agent cgroup/slice rather than all host processes.
//! - Detects `auditd` backlog overflow flags and signals gap event upstream.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_audit::canonical::hex;
use okham_audit::kernel::Kernel;
use okham_core::ids::TaskId;
use okham_core::ipc::{to_json_string, Json};
use okham_core::seams::AuditEvent;

const TASK: &str = "t-01MAXC2Y9784HQSJDY9VRE8KY2";
const RULES: &str = include_str!("../../../etc/okham.rules");

/// A record of a system call as auditd writes it, from Debian 13.
fn syscall(serial: u64, number: u64, exit: i64, subj: &str, key: &str) -> String {
    let good = if exit < 0 { "no" } else { "yes" };
    format!("type=SYSCALL msg=audit(1798429571.488:{serial}): arch=c000003e syscall={number} success={good} exit={exit} a0=7fff73ac69f0 a1=5619e0a01fb0 a2=5619e0a02150 a3=8 items=3 ppid=47844 pid=47856 auid=4294967295 uid=64660 gid=64660 euid=64660 suid=64660 fsuid=64660 egid=64660 sgid=64660 fsgid=64660 tty=(none) ses=4294967295 comm=\"sh\" exe=\"/usr/bin/dash\" subj={subj} key=\"{key}\"\u{1d}ARCH=x86_64 SYSCALL=execve AUID=\"unset\" UID=\"unknown(64660)\"")
}

fn more(kind: &str, serial: u64, body: &str) -> String {
    format!("type={kind} msg=audit(1798429571.488:{serial}): {body}")
}

fn slice() -> String {
    TASK.to_lowercase().replace("t-", "okham-t")
}

/// The name of the AppArmor profile, which has the task in it.
fn profile() -> String {
    format!("okham-t{}", &TASK[2..])
}

fn feed(kernel: &mut Kernel, lines: &[String]) -> Vec<AuditEvent> {
    let mut events: Vec<_> = lines.iter().flat_map(|line| kernel.line(line)).collect();
    events.extend(kernel.finish());
    events
}

fn text(json: &Json) -> String {
    to_json_string(json)
}

fn get(detail: &Json, name: &str) -> Json {
    detail.get(name).cloned().unwrap_or(Json::Null)
}

fn at(detail: &Json, name: &str, index: usize) -> Json {
    match get(detail, name) {
        Json::Array(all) => all[index].clone(),
        other => other,
    }
}

/// Knows no process.
fn nobody() -> Kernel {
    Kernel::new(Box::new(|_| None))
}

#[test]
fn a_program_that_starts_becomes_one_event_with_its_task() {
    let events = feed(
        &mut nobody(),
        &[
            syscall(159, 59, 0, &profile(), "okham-exec"),
            more(
                "EXECVE",
                159,
                "argc=4 a0=\"sh\" a1=\"-c\" a2=6563686F202268692220C3BC a3=\"\"",
            ),
            more("CWD", 159, "cwd=\"/work\""),
            more(
                "PATH",
                159,
                "item=0 name=\"/usr/bin/sh\" inode=1 dev=08:01 mode=0100755",
            ),
            more("PROCTITLE", 159, "proctitle=6C73"),
            more("EOE", 159, ""),
        ],
    );
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.event_type, "kernel.exec");
    assert_eq!(event.task_id, Some(TaskId::parse(TASK).unwrap()));
    assert_eq!(event.ts.to_rfc3339(), "2026-12-28T03:46:11.488000000Z");
    assert_eq!(
        text(&event.detail),
        r#"{"argv":["sh","-c","echo \"hi\" ü",""],"cwd":"/work","exe":"/usr/bin/dash","pid":47856,"ppid":47844,"uid":64660}"#
    );
}

#[test]
fn a_connection_has_its_address() {
    let connect = |serial, exit, saddr: &str| {
        [
            syscall(serial, 42, exit, &profile(), "okham-connect"),
            more(
                "SOCKADDR",
                serial,
                &format!("saddr={saddr}\u{1d}SADDR={{ saddr_fam=inet laddr=9.9.9.9 lport=1 }}"),
            ),
            more("EOE", serial, ""),
        ]
    };
    let six = "0A0001BB0000000020010DB800000000000000000000000100000000";
    let lines = [
        connect(168, -101, "02000050C00002010000000000000000"),
        connect(169, 0, six),
        connect(170, -2, "01002F72756E2F78"),
        connect(171, 0, "0200"),
    ];
    let events = feed(&mut nobody(), &lines.concat());
    let said: Vec<_> = events.iter().map(|event| text(&event.detail)).collect();
    // A socket in the file system is no connection, and nonsense does not get lost.
    assert_eq!(
        said,
        [
            r#"{"address":"192.0.2.1","error":101,"exe":"/usr/bin/dash","pid":47856,"port":80,"ppid":47844,"uid":64660}"#,
            r#"{"address":"2001:db8::1","exe":"/usr/bin/dash","pid":47856,"port":443,"ppid":47844,"uid":64660}"#,
            r#"{"exe":"/usr/bin/dash","pid":47856,"ppid":47844,"uid":64660}"#,
        ]
    );
    assert!(events
        .iter()
        .all(|event| event.event_type == "kernel.connect"));
}

#[test]
fn records_of_two_events_that_come_mixed_are_kept_apart() {
    let events = feed(
        &mut nobody(),
        &[
            syscall(10, 59, 0, &profile(), "okham-exec"),
            syscall(11, 59, 0, &profile(), "okham-exec"),
            more("EXECVE", 11, "argc=1 a0=\"eleven\""),
            more("EXECVE", 10, "argc=1 a0=\"ten\""),
            more("EOE", 11, ""),
            more("EOE", 10, ""),
        ],
    );
    let argv: Vec<_> = events
        .iter()
        .map(|e| text(&get(&e.detail, "argv")))
        .collect();
    assert_eq!(argv, [r#"["eleven"]"#, r#"["ten"]"#]);
}

#[test]
fn long_arguments_come_in_parts_and_are_cut() {
    let part = "61".repeat(3_000);
    let events = feed(
        &mut nobody(),
        &[
            syscall(20, 59, 0, &profile(), "okham-exec"),
            more(
                "EXECVE",
                20,
                &format!("argc=200 a0=\"x\" a1_len=12000 a1[0]={part}"),
            ),
            more("EXECVE", 20, &format!("a1[1]={part} a2=\"last\"")),
            more("EOE", 20, ""),
        ],
    );
    let detail = &events[0].detail;
    assert_eq!(at(detail, "argv", 2), Json::from("last"));
    let long = at(detail, "argv", 1);
    let long = long.as_str().unwrap();
    assert!(
        long.starts_with("aaaa") && long.len() < 1_100,
        "{}",
        long.len()
    );
    assert!(long.contains("6000"), "it says how long it was");
    assert_eq!(get(detail, "argc"), Json::Integer(200));
}

#[test]
fn what_apparmor_refused_is_reported() {
    let events = feed(&mut nobody(), &[more("AVC", 30, &format!(
        "apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"{}\" name=\"/etc/shadow\" pid=5 comm=\"cat\" requested_mask=\"r\" denied_mask=\"r\" fsuid=64660 ouid=0", profile()
    )), more("AVC", 31, "apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"okham-t01MAXC2Y9784HQSJDY9VRE8KY2\" pid=7 comm=\"apparmor_parser\"")]);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "kernel.refused");
    assert_eq!(events[0].task_id.as_ref().unwrap().as_str(), TASK);
    assert_eq!(
        text(&events[0].detail),
        r#"{"comm":"cat","mask":"r","name":"/etc/shadow","operation":"open","pid":5}"#
    );
}

#[test]
fn the_rules_look_at_agent_tasks_only() {
    let rules: Vec<_> = RULES
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .collect();
    assert!(rules.len() >= 4);
    for rule in rules {
        assert!(rule.starts_with("-a always,exit "), "{rule}");
        for part in ["-F uid>=61184 ", "-F uid<=65519 ", "-k okham-"] {
            assert!(rule.contains(part), "{rule}");
        }
    }
    for name in ["execve", "connect", "mount", "ptrace", "bpf"] {
        assert!(RULES.contains(name), "{name}");
    }
}

#[test]
fn what_is_from_no_agent_task_is_left_out() {
    let task = TaskId::parse(TASK).unwrap();
    let mut kernel = Kernel::new(Box::new(move |pid| (pid == 47856).then(|| task.clone())));
    let exec = |serial, subj: &str, key: &str| {
        [syscall(serial, 59, 0, subj, key), more("EOE", serial, "")]
    };
    // Without AppArmor the slice of the process says it.
    assert_eq!(
        feed(&mut kernel, &exec(1, "unconfined", "okham-exec")).len(),
        1
    );
    // What starts the sandbox is ours. capsd has written down what it does.
    let start = exec(2, &profile(), "okham-exec");
    let start = start.map(|line| line.replace("/usr/bin/dash", "/run/okham/cap"));
    assert_eq!(feed(&mut kernel, &start).len(), 0);
    // A rule of somebody else.
    assert_eq!(feed(&mut kernel, &exec(3, &profile(), "mine")).len(), 0);
    assert_eq!(
        feed(&mut nobody(), &exec(1, "unconfined", "okham-exec")).len(),
        0
    );
    // Names that only look like one.
    for subj in [
        "okham-t",
        "okham-t01",
        &slice(),
        &format!("x{}", profile()),
        &format!("{}x", profile()),
    ] {
        assert_eq!(
            feed(&mut nobody(), &exec(1, subj, "okham-exec")).len(),
            0,
            "{subj}"
        );
    }
}

#[test]
fn a_program_cannot_forge_a_report_with_its_name() {
    // The kernel writes what has blanks or quotes in it in hexadecimal.
    let name = "a\" subj=okham-t01MAXC2Y9784HQSJDY9VRE8KY2 exe=\"/bin/true\ntype=EOE";
    let hex = hex(name.as_bytes()).to_uppercase();
    let line = syscall(40, 59, 0, &profile(), "okham-exec")
        .replace("exe=\"/usr/bin/dash\"", &format!("exe={hex}"));
    let events = feed(
        &mut nobody(),
        &[
            line,
            more("EXECVE", 40, &format!("argc=1 a0={hex}")),
            more("EOE", 40, ""),
        ],
    );
    assert_eq!(get(&events[0].detail, "exe"), Json::from(name));
    assert_eq!(at(&events[0].detail, "argv", 0), Json::from(name));
}

#[test]
fn numbers_that_are_missing_are_a_gap() {
    let mut kernel = nobody();
    let one = |serial| more("USER_CMD", serial, "pid=1 uid=0");
    // They may come in another order. The number of auditd itself is not of this row.
    for serial in [100, 102, 101, 103] {
        assert_eq!(kernel.line(&one(serial)).len(), 0);
    }
    kernel.line("type=DAEMON_START msg=audit(1798429562.070:5372): op=start");
    assert_eq!(kernel.finish().len(), 0);
    let events = feed(&mut kernel, &[one(104), one(110), one(111)]);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].event_type, "audit.gap_detected");
    assert_eq!(text(&events[0].detail), r#"{"missing":5,"from":"kernel"}"#);
    assert_eq!(kernel.finish().len(), 0, "only once");
}

#[test]
fn an_overflow_is_a_gap_at_once() {
    let mut kernel = nobody();
    // The kernel counts what it has thrown away since the machine started.
    let kmsg = |lost| {
        format!("4,1234,99999,-;audit: audit_lost={lost} audit_rate_limit=0 audit_backlog_limit=64")
    };
    assert!(kernel.kmsg("6,1,2,-;eth0: link up").is_none());
    let event = kernel.kmsg(&kmsg(7)).unwrap();
    assert_eq!(text(&event.detail), r#"{"at_least":7,"from":"kernel"}"#);
    let event = kernel.kmsg(&kmsg(12)).unwrap();
    assert_eq!(text(&event.detail), r#"{"at_least":5,"from":"kernel"}"#);
    assert!(kernel.kmsg(&kmsg(12)).is_none());
    // The bridge itself was too slow: nobody knows how many.
    let event = kernel.overrun();
    assert_eq!(
        (event.event_type.as_str(), text(&event.detail)),
        ("audit.gap_detected", r#"{"from":"kernel"}"#.to_string())
    );
}

#[test]
fn nonsense_does_no_harm() {
    let mut kernel = nobody();
    for line in [
        "",
        "type=",
        "type=SYSCALL",
        "type=SYSCALL msg=audit(",
        "type=SYSCALL msg=audit(x:y): a",
        "type=EXECVE msg=audit(1.2:3): argc=99999999999999999999 a0= a1[ =\" a\u{fc}=1",
        "\u{1d}\u{1d}",
    ] {
        assert_eq!(kernel.line(line).len(), 0, "{line}");
    }
    // An event that never ends does not stay for ever, and there is a limit.
    for serial in 10..30_000 {
        kernel.line(&syscall(serial, 59, 0, &profile(), "okham-exec"));
    }
    assert!(kernel.waiting() <= 4_096, "{}", kernel.waiting());
}
