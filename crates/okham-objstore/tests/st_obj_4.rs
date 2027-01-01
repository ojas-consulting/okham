//! ST-OBJ.4 — `processes`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_objstore::table::Value;
use okham_objstore::tables::processes::Processes;
use std::process::Command;

#[test]
fn a_new_process_is_there_at_once_and_gone_when_it_ends() {
    let engine = engine(Processes::default());
    let mut child = Command::new("sleep")
        .arg("30")
        .current_dir("/usr")
        .spawn()
        .expect("sleep");
    // Until exec it still is a copy of this program.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let sql = format!("SELECT ppid, name, cmdline, cwd, state, rss_bytes > 0, age_s < 60 FROM processes WHERE pid = {}", child.id());
    let found = rows(&engine, &sql);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(
        found,
        [[
            std::process::id().into(),
            "sleep".into(),
            "sleep 30".into(),
            "/usr".into(),
            "S".into(),
            Value::Int(1),
            Value::Int(1),
        ]]
    );
    assert!(rows(&engine, &sql).is_empty());
}

const STAT: &str = "71 (odd) name) S 1 71 71 0 -1 4194560 1 0 0 0 250 50 0 0 20 0 5 0 1000 104857600 300 1844 1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";

#[test]
fn numbers_come_from_the_right_fields() {
    let proc = Dir::new("proc");
    proc.file("stat", "cpu 1 2\nbtime 1700000000\n");
    proc.file("71/stat", STAT);
    proc.file("71/cmdline", "nginx: worker\0-g\0daemon off;\0");
    proc.file("71/cgroup", "0::/system.slice/nginx.service\n");
    proc.file("72/stat", STAT);
    proc.file("72/cmdline", "");
    proc.file(
        "72/cgroup",
        "0::/okham.slice/okham-t01ARZ3NDEKTSV4RRFFQ69G5FAV.slice/step.scope\n",
    );
    // In the middle of ending: the directory is there, its files are not.
    std::fs::create_dir(proc.0.join("73")).unwrap();
    let engine = engine(Processes::with_proc(&proc.0));
    let (found, facts) = ask(&engine, "SELECT pid, name, cmdline, unit, cpu_ns, rss_bytes, start_ts, task_id FROM processes ORDER BY pid").unwrap();
    assert_eq!(facts.vanished, 1);
    assert_eq!(found.len(), 2);
    let ticks = 100; // On every Linux that Debian supports.
    assert_eq!(
        found[0][..6],
        [
            Value::Int(71),
            "odd) name".into(),
            "nginx: worker -g daemon off;".into(),
            "nginx.service".into(),
            Value::Int(300 * (1_000_000_000 / ticks)),
            Value::Int(300 * 4096),
        ]
    );
    assert_eq!(found[0][6], "2023-11-14T22:13:30Z".into());
    assert_eq!(found[0][7], Value::Null);
    assert_eq!(found[1][7], "t-01ARZ3NDEKTSV4RRFFQ69G5FAV".into());
}
