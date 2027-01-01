//! ST-OBJ.8 — `metrics`.
//!
//! Acceptance criteria (STORIES.md):
//! - Fixture parser tests validate CPU, memory, disk, and cgroup counter math.
//! - Values serialize as JSON numbers with explicit `unit` strings (`bytes`, `ns`, `pct`).
//! - Host without GPU returns host/cgroup metrics cleanly with zero errors.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::Json;
use okham_objstore::engine::Engine;
use okham_objstore::table::{ForTasks, Table, Value};
use okham_objstore::tables::metrics::{used_pct, Metrics};

const STAT: &str = "cpu  300 20 100 5000 40 3 7 10 50 0
cpu0 300 20 100 5000 40 3 7 10 50 0
intr 1 2 3
btime 1700000000
";
const MEMINFO: &str = "MemTotal:        4000 kB
MemFree:          500 kB
MemAvailable:    3000 kB
Buffers:          100 kB
Cached:          2000 kB
SwapCached:         9 kB
SwapTotal:       1000 kB
SwapFree:         900 kB
Dirty:              8 kB
HugePages_Total:    0
";
const DISKSTATS: &str = "   8       0 sda 100 7 2000 30 200 8 4000 60 0 90 90 1 0 8 1 2 1
   8       1 sda1 90 7 1900 30 200 8 4000 60 0 90 90 1 0 8 1 2 1
   7       0 loop0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
 252       0 dm-0 1 0 8 1 0 0 0 0 0 1 1
";

/// `/proc` and `/sys` of a machine with a service and an agent task.
struct Machine(Dir);

impl Machine {
    fn new(name: &str) -> Self {
        let dir = Dir::new(&format!("metrics-{name}"));
        dir.file("proc/stat", STAT);
        dir.file("proc/meminfo", MEMINFO);
        dir.file("proc/diskstats", DISKSTATS);
        for disk in ["sda", "loop0", "dm-0"] {
            dir.file(&format!("sys/block/{disk}/size"), "1");
        }
        dir.file("sys/fs/cgroup/cgroup.controllers", "cpu io memory pids\n");
        let service = "sys/fs/cgroup/system.slice/nginx.service";
        for (file, content) in [
            (
                "cpu.stat",
                "usage_usec 4000\nuser_usec 3000\nsystem_usec 1000\nnr_throttled 2\nthrottled_usec 50\n",
            ),
            ("memory.current", "8192\n"),
            ("memory.peak", "16384\n"),
            ("memory.max", "max\n"),
            ("memory.swap.current", "0\n"),
            ("memory.events", "low 0\nhigh 0\nmax 0\noom 1\noom_kill 3\n"),
            ("pids.current", "5\n"),
            (
                "io.stat",
                "8:0 rbytes=1024 wbytes=2048 rios=1 wios=2 dbytes=0 dios=0\n9:9 \n",
            ),
        ] {
            dir.file(&format!("{service}/{file}"), content);
        }
        Self(dir)
    }

    fn table(&self) -> Metrics {
        Metrics::with(&self.0 .0.join("proc"), &self.0 .0.join("sys"))
    }

    fn engine(&self) -> Engine {
        engine(self.table())
    }

    /// `name value unit` of every row.
    fn values(&self, rest: &str) -> Vec<String> {
        let sql = format!(
            "SELECT name || ' ' || value || ' ' || unit FROM metrics WHERE {rest} ORDER BY name"
        );
        column(&self.engine(), &sql)
    }
}

// 1. The numbers.

#[test]
fn processor_time_is_in_nanoseconds_and_counts_guests_once() {
    // A tick is 10 ms. `user` has the time of guests in it already.
    assert_eq!(
        Machine::new("cpu").values("scope = 'host' AND unit = 'ns' AND name LIKE 'cpu%'"),
        [
            "cpu_idle 50000000000 ns",
            "cpu_iowait 400000000 ns",
            "cpu_steal 100000000 ns",
            "cpu_system 1100000000 ns",
            "cpu_user 3200000000 ns",
        ]
    );
}

#[test]
fn the_share_of_processor_time_is_between_two_looks() {
    let after = "cpu  330 20 110 5050 50 3 7 20 50 0\n";
    // 30 user + 10 system + 10 steal of 110; idle and iowait are 60.
    assert_eq!(used_pct(STAT, after), Some(45.5));
    // No time has passed, or a counter went back.
    assert_eq!(used_pct(STAT, STAT), None);
    assert_eq!(used_pct(after, STAT), None);
    assert_eq!(used_pct("", "cpu x"), None);
}

#[test]
fn memory_is_in_bytes() {
    assert_eq!(
        Machine::new("memory").values("scope = 'host' AND name GLOB '[ms][ew]*'"),
        [
            "memory_available 3072000 bytes",
            "memory_buffers 102400 bytes",
            "memory_cached 2048000 bytes",
            "memory_dirty 8192 bytes",
            "memory_free 512000 bytes",
            "memory_total 4096000 bytes",
            "memory_used_pct 25.0 pct",
            "swap_free 921600 bytes",
            "swap_total 1024000 bytes",
        ]
    );
}

#[test]
fn a_disk_counts_once_and_not_again_for_its_partitions() {
    let machine = Machine::new("disk");
    assert_eq!(
        column(
            &machine.engine(),
            "SELECT json_extract(labels_json, '$.device') || ' ' || name || ' ' || value || ' ' \
             || unit FROM metrics WHERE name LIKE 'disk%' ORDER BY 1"
        ),
        [
            "dm-0 disk_busy 1000000 ns",
            "dm-0 disk_read 4096 bytes",
            "dm-0 disk_reads 1 count",
            "dm-0 disk_writes 0 count",
            "dm-0 disk_written 0 bytes",
            "sda disk_busy 90000000 ns",
            "sda disk_read 1024000 bytes",
            "sda disk_reads 100 count",
            "sda disk_writes 200 count",
            "sda disk_written 2048000 bytes",
        ]
    );
}

#[test]
fn a_service_has_its_own_numbers() {
    let machine = Machine::new("cgroup");
    let nginx = "json_extract(labels_json, '$.unit') = 'nginx.service'";
    assert_eq!(
        machine.values(&format!("scope = 'cgroup' AND {nginx}")),
        [
            "cpu_system 1000000 ns",
            "cpu_throttled 50000 ns",
            "cpu_used 4000000 ns",
            "cpu_user 3000000 ns",
            "io_read 1024 bytes",
            "io_written 2048 bytes",
            // No `memory_max`: there is no limit.
            "memory_current 8192 bytes",
            "memory_peak 16384 bytes",
            "oom_kills 3 count",
            "pids_current 5 count",
            "swap_current 0 bytes",
        ]
    );
    let labels = "SELECT labels_json FROM metrics WHERE name IN ('io_read', 'cpu_used')";
    let mut labels = column(&machine.engine(), labels);
    labels.sort();
    let nginx = r#"{"cgroup":"/system.slice/nginx.service","unit":"nginx.service""#;
    assert_eq!(
        labels,
        [
            format!("{nginx},\"device\":\"sda\"}}"),
            format!("{nginx}}}")
        ]
    );
}

// 2. As JSON.

#[test]
fn a_value_is_a_number_and_every_row_has_a_unit() {
    let machine = Machine::new("json");
    let found = rows(&machine.engine(), "SELECT value, unit, ts FROM metrics");
    assert!(found.len() > 30);
    for row in &found {
        let number = matches!(row[0].to_json(), Json::Integer(_) | Json::Number(_));
        assert!(number, "{row:?}");
        assert!(["bytes", "ns", "pct", "count"].contains(&row[1].as_str().unwrap()));
        assert_eq!(row[2], found[0][2], "one query is one moment");
    }
}

// 3. What is not there.

#[test]
fn a_machine_without_a_gpu_has_no_rows_for_one() {
    let machine = Machine::new("nogpu");
    // A virtual screen has a card too.
    machine
        .0
        .file("sys/class/drm/card0/device/vendor", "0x1234\n");
    let (found, facts) = ask(&machine.engine(), "SELECT DISTINCT scope FROM metrics").unwrap();
    assert_eq!(found, [["host".into()], ["cgroup".into()]]);
    assert_eq!(facts.vanished, 0);
}

#[test]
fn a_gpu_that_the_kernel_knows_has_rows() {
    let machine = Machine::new("gpu");
    let card = "sys/class/drm/card1/device";
    machine
        .0
        .file(&format!("{card}/mem_info_vram_total"), "8000\n");
    machine
        .0
        .file(&format!("{card}/mem_info_vram_used"), "2000\n");
    machine.0.file(&format!("{card}/gpu_busy_percent"), "37\n");
    // An output of the card, not a card.
    machine
        .0
        .file("sys/class/drm/card1-DP-1/device/gpu_busy_percent", "1\n");
    assert_eq!(
        machine.values("scope = 'gpu' AND labels_json = '{\"device\":\"card1\"}'"),
        [
            "gpu_memory_total 8000 bytes",
            "gpu_memory_used 2000 bytes",
            "gpu_used_pct 37 pct"
        ]
    );
    assert_eq!(machine.values("scope = 'gpu'").len(), 3);
}

#[test]
fn what_is_missing_or_broken_leaves_out_its_rows_only() {
    let dir = Dir::new("metrics-broken");
    dir.file("proc/stat", "cpu 1 2\n");
    dir.file("proc/meminfo", "MemTotal: lots\nMemFree: 1 kB\n\nx");
    dir.file("proc/diskstats", "8 0 sda one two\n");
    dir.file("sys/block/sda/size", "1");
    dir.file("sys/fs/cgroup/cgroup.controllers", "");
    dir.file("sys/fs/cgroup/a.service/memory.current", "-5\n");
    dir.file(
        "sys/fs/cgroup/a.service/pids.current",
        "99999999999999999999\n",
    );
    let table = Metrics::with(&dir.0.join("proc"), &dir.0.join("sys"));
    let found = column(&engine(table), "SELECT name || value FROM metrics");
    assert_eq!(found, ["memory_free1024"]);

    let nothing = Metrics::with("/nonexistent".as_ref(), "/nonexistent".as_ref());
    let error = ask(&engine(nothing), "SELECT * FROM metrics").unwrap_err();
    assert_eq!(error.code, "OBJ_BACKEND_UNAVAILABLE");
}

#[test]
fn an_older_layout_of_cgroups_gives_no_rows_and_no_error() {
    let machine = Machine::new("v1");
    std::fs::remove_file(machine.0 .0.join("sys/fs/cgroup/cgroup.controllers")).unwrap();
    assert_eq!(machine.values("scope = 'cgroup'"), [""; 0]);
    assert!(!machine.values("scope = 'host'").is_empty());
}

// On this machine.

#[test]
fn it_agrees_with_the_kernel() {
    let engine = engine(Metrics::default());
    let total = column(
        &engine,
        "SELECT value FROM metrics WHERE name = 'memory_total'",
    );
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
    let kb: u64 = meminfo.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert_eq!(total, [(kb * 1024).to_string()]);
    let used = rows(
        &engine,
        "SELECT value BETWEEN 0 AND 100, unit FROM metrics WHERE name = 'cpu_used_pct'",
    );
    assert_eq!(used, [[Value::Int(1), "pct".into()]]);
}

#[test]
fn a_question_about_something_else_does_not_wait_for_the_processor() {
    let engine = engine(Metrics::default());
    let start = std::time::Instant::now();
    for _ in 0..5 {
        rows(
            &engine,
            "SELECT value FROM metrics WHERE name = 'memory_free'",
        );
        rows(&engine, "SELECT value FROM metrics WHERE scope = 'gpu'");
    }
    assert!(start.elapsed().as_millis() < 200, "{:?}", start.elapsed());
}

// What a task may see.

#[test]
fn a_task_sees_no_other_task() {
    let machine = Machine::new("tasks");
    let (own, other) = ("01ARZ3NDEKTSV4RRFFQ69G5FAV", "01ARZ3NDEKTSV4RRFFQ69G5FAW");
    for id in [own, other] {
        let dir = format!("sys/fs/cgroup/okham.slice/okham-t{id}.slice");
        machine.0.file(&format!("{dir}/pids.current"), "1\n");
        machine
            .0
            .file(&format!("{dir}/step.scope/pids.current"), "1\n");
    }
    machine
        .0
        .file("sys/fs/cgroup/okham.slice/pids.current", "2\n");
    let table = machine.table();
    let ForTasks::Own { is_own, .. } = table.for_tasks() else {
        panic!("not decided");
    };
    let sql = "SELECT * FROM metrics WHERE name = 'pids_current'";
    let all = rows(&machine.engine(), sql);
    assert_eq!(all.len(), 6);
    let task = format!("t-{own}");
    let labels = all.iter().filter(|row| is_own(row, &task));
    let labels: Vec<_> = labels
        .map(|row| row[5].as_str().unwrap().to_string())
        .collect();
    assert_eq!(labels.len(), 3, "{labels:?}");
    assert!(labels
        .iter()
        .all(|label| label.contains(own) || label.contains("nginx")));
    let host = rows(
        &machine.engine(),
        "SELECT * FROM metrics WHERE name = 'memory_free'",
    );
    assert!(is_own(&host[0], &task));
}
