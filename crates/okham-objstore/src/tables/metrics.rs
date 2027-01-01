//! `metrics` (ST-OBJ.8): what the kernel counts.

use super::column;
use crate::access::text_in;
use crate::table::{Column, ForTasks, Op, Request, Rows, Scan, Table, Value};
use okham_core::auth::{OKHAM_SLICE, TASK_SLICE_PREFIX};
use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::schema::Timestamp;
use okham_databus::error::ErrorEnvelope;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

static COLUMNS: [Column; 6] = [
    column("ts", "TEXT", "When it was read, UTC. The same in every row"),
    column(
        "scope",
        "TEXT",
        "host, cgroup (a service, slice or task) or gpu",
    ),
    column(
        "name",
        "TEXT",
        "host: cpu_user, cpu_system, cpu_iowait, cpu_steal, cpu_idle, cpu_used_pct (right now), \
         memory_total, memory_available, memory_free, memory_buffers, memory_cached, \
         memory_dirty, memory_used_pct, swap_total, swap_free, disk_read, disk_written, \
         disk_reads, disk_writes, disk_busy. cgroup: cpu_used, cpu_user, cpu_system, \
         cpu_throttled, memory_current, memory_peak, memory_max, swap_current, oom_kills, \
         pids_current, io_read, io_written (only with IOAccounting=yes). gpu: gpu_memory_total, gpu_memory_used, \
         gpu_used_pct",
    ),
    column(
        "value",
        "REAL",
        "Counters such as cpu_user, disk_read and oom_kills go up since the start",
    ),
    column("unit", "TEXT", "bytes, ns, pct or count"),
    column(
        "labels_json",
        "TEXT",
        "Which one: {\"device\":\"sda\"} or {\"cgroup\":\"/system.slice/ssh.service\",\
         \"unit\":\"ssh.service\"}. Use json_extract(labels_json, '$.unit')",
    ),
];

/// The share of processor time is measured over this time.
const MOMENT: Duration = Duration::from_millis(200);
/// `/proc/diskstats` counts in these, whatever the disk has.
const SECTOR: u64 = 512;

/// The `metrics` table.
#[derive(Debug, Clone)]
pub struct Metrics {
    proc: PathBuf,
    sys: PathBuf,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::with("/proc".as_ref(), "/sys".as_ref())
    }
}

impl Metrics {
    /// Read other directories instead of `/proc` and `/sys`.
    pub fn with(proc: &Path, sys: &Path) -> Self {
        Self {
            proc: proc.to_path_buf(),
            sys: sys.to_path_buf(),
        }
    }
}

type Amount = (&'static str, u64, &'static str);

/// Collects the rows that are wanted.
struct Sheet {
    ts: Value,
    name: Option<String>,
    rows: Vec<Vec<Value>>,
}

impl Sheet {
    fn wants(&self, names: &[&str]) -> bool {
        let name = self.name.as_deref();
        name.map_or(true, |name| names.contains(&name))
    }

    fn add(&mut self, scope: &str, name: &str, value: Value, unit: &str, labels: &str) {
        if self.wants(&[name]) {
            let ts = self.ts.clone();
            let row = [scope.into(), name.into(), value, unit.into(), labels.into()];
            self.rows.push(std::iter::once(ts).chain(row).collect());
        }
    }

    fn add_all(&mut self, scope: &str, amounts: &[Amount], labels: &str) {
        for (name, value, unit) in amounts {
            self.add(scope, name, (*value).into(), unit, labels);
        }
    }
}

fn labels<const N: usize>(pairs: [(&str, &str); N]) -> String {
    to_json_string(&json_object(pairs.map(|(key, value)| (key, value.into()))))
}

fn text(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// A file with one number. `max` is none.
fn number(path: &Path) -> Option<u64> {
    text(path)?.trim().parse().ok()
}

/// The number behind `key` in lines of `key number`.
fn keyed(text: &str, key: &str) -> Option<u64> {
    let mut lines = text.lines().map(str::split_whitespace);
    lines.find_map(|mut words| (words.next() == Some(key)).then(|| words.next()?.parse().ok())?)
}

/// `user`, `system`, `iowait`, `steal` and `idle` of all processors, in ticks.
fn processor(stat: &str) -> Option<[u64; 5]> {
    let line = stat.lines().find_map(|line| line.strip_prefix("cpu "))?;
    let ticks: Result<Vec<u64>, _> = line.split_whitespace().map(str::parse).collect();
    // The time of guests follows, and is in `user` and `nice` already.
    let [user, nice, system, idle, iowait, irq, softirq, steal, ..] = ticks.ok()?[..] else {
        return None;
    };
    Some([user + nice, system + irq + softirq, iowait, steal, idle])
}

/// How busy the processors were between two readings of `/proc/stat`, in percent with one
/// decimal. `None` if no time has passed.
pub fn used_pct(before: &str, after: &str) -> Option<f64> {
    let (before, after) = (processor(before)?, processor(after)?);
    // `iowait` can go back a little, see proc(5).
    let passed = |index: usize| after[index].saturating_sub(before[index]);
    let used = passed(0) + passed(1) + passed(3);
    pct(used, used + passed(2) + passed(4))
}

fn pct(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then(|| (part as f64 * 1000.0 / whole as f64).round() / 10.0)
}

fn host(proc: &Path, sys: &Path, sheet: &mut Sheet) {
    let stat = || text(&proc.join("stat")).unwrap_or_default();
    let first = stat();
    if let Some(ticks) = processor(&first) {
        let ns = 1_000_000_000 / rustix::param::clock_ticks_per_second().max(1);
        let names = [
            "cpu_user",
            "cpu_system",
            "cpu_iowait",
            "cpu_steal",
            "cpu_idle",
        ];
        let amounts: Vec<_> = names.into_iter().zip(ticks).collect();
        let amounts: Vec<_> = amounts
            .iter()
            .map(|(name, t)| (*name, t * ns, "ns"))
            .collect();
        sheet.add_all("host", &amounts, "{}");
        if sheet.wants(&["cpu_used_pct"]) {
            std::thread::sleep(MOMENT);
            if let Some(used) = used_pct(&first, &stat()) {
                sheet.add("host", "cpu_used_pct", Value::Real(used), "pct", "{}");
            }
        }
    }
    let meminfo = text(&proc.join("meminfo")).unwrap_or_default();
    let bytes = |key: &str| Some(keyed(&meminfo, key)? * 1024);
    for (name, key) in [
        ("memory_total", "MemTotal:"),
        ("memory_available", "MemAvailable:"),
        ("memory_free", "MemFree:"),
        ("memory_buffers", "Buffers:"),
        ("memory_cached", "Cached:"),
        ("memory_dirty", "Dirty:"),
        ("swap_total", "SwapTotal:"),
        ("swap_free", "SwapFree:"),
    ] {
        if let Some(bytes) = bytes(key) {
            sheet.add("host", name, bytes.into(), "bytes", "{}");
        }
    }
    let used = bytes("MemTotal:").zip(bytes("MemAvailable:"));
    if let Some(used) = used.and_then(|(total, free)| pct(total.saturating_sub(free), total)) {
        sheet.add("host", "memory_used_pct", Value::Real(used), "pct", "{}");
    }
    for disk in disks(proc, sys) {
        sheet.add_all("host", &disk.amounts, &labels([("device", &disk.name)]));
    }
}

struct Disk {
    name: String,
    amounts: [Amount; 5],
}

/// Whole disks that have done something. A partition would count again what its disk has.
fn disks(proc: &Path, sys: &Path) -> Vec<Disk> {
    let stats = text(&proc.join("diskstats")).unwrap_or_default();
    let disk = |line: &str| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let name = *words.get(2)?;
        // `/` cannot be in a file name, so the kernel writes `!`.
        let is_whole = sys.join("block").join(name.replace('/', "!")).is_dir();
        let number = |index: usize| words.get(index)?.parse::<u64>().ok();
        let (reads, read) = (number(3)?, number(5)?);
        let (writes, written, busy) = (number(7)?, number(9)?, number(12)?);
        (is_whole && reads + writes > 0).then(|| Disk {
            name: name.to_string(),
            amounts: [
                ("disk_read", read * SECTOR, "bytes"),
                ("disk_written", written * SECTOR, "bytes"),
                ("disk_reads", reads, "count"),
                ("disk_writes", writes, "count"),
                ("disk_busy", busy * 1_000_000, "ns"),
            ],
        })
    };
    stats.lines().filter_map(disk).collect()
}

/// `8:0` as `sda`.
fn device_name(proc: &Path, number: &str) -> Option<String> {
    let stats = text(&proc.join("diskstats"))?;
    let mut lines = stats.lines().map(|line| line.split_whitespace());
    lines.find_map(|mut words| {
        let found = format!("{}:{}", words.next()?, words.next()?);
        (found == number).then(|| words.next().map(str::to_string))?
    })
}

/// The groups below `root`, each with its path from there. Only with cgroups v2: before,
/// every controller had a tree of its own.
pub(super) fn groups(root: &Path, scan: &Scan) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    if !root.join("cgroup.controllers").is_file() {
        return found;
    }
    let mut open = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, path)) = open.pop() {
        if scan.is_late() {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            Scan::count(&scan.vanished);
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                let name = entry.file_name().to_string_lossy().into_owned();
                open.push((entry.path(), format!("{path}/{name}")));
            }
        }
        if !path.is_empty() {
            found.push((dir, path));
        }
    }
    found.sort();
    found
}

fn group(dir: &Path, path: &str, proc: &Path, sheet: &mut Sheet) {
    let unit = path.rsplit('/').next().unwrap_or("");
    let of_group = [("cgroup", path), ("unit", unit)];
    let own = labels(of_group);
    if sheet.wants(&["cpu_used", "cpu_user", "cpu_system", "cpu_throttled"]) {
        let stat = text(&dir.join("cpu.stat")).unwrap_or_default();
        for (name, key) in [
            ("cpu_used", "usage_usec"),
            ("cpu_user", "user_usec"),
            ("cpu_system", "system_usec"),
            ("cpu_throttled", "throttled_usec"),
        ] {
            if let Some(usec) = keyed(&stat, key) {
                sheet.add("cgroup", name, (usec * 1000).into(), "ns", &own);
            }
        }
    }
    for (name, file, unit) in [
        ("memory_current", "memory.current", "bytes"),
        ("memory_peak", "memory.peak", "bytes"),
        ("memory_max", "memory.max", "bytes"),
        ("swap_current", "memory.swap.current", "bytes"),
        ("pids_current", "pids.current", "count"),
    ] {
        if sheet.wants(&[name]) {
            if let Some(value) = number(&dir.join(file)) {
                sheet.add("cgroup", name, value.into(), unit, &own);
            }
        }
    }
    if sheet.wants(&["oom_kills"]) {
        let events = text(&dir.join("memory.events"));
        if let Some(kills) = events.and_then(|events| keyed(&events, "oom_kill")) {
            sheet.add("cgroup", "oom_kills", kills.into(), "count", &own);
        }
    }
    if sheet.wants(&["io_read", "io_written"]) {
        for line in text(&dir.join("io.stat")).unwrap_or_default().lines() {
            let (number, counts) = line.split_once(' ').unwrap_or((line, ""));
            let count = |key: &str| {
                let mut counts = counts.split_whitespace();
                counts.find_map(|count| count.strip_prefix(key)?.parse::<u64>().ok())
            };
            let (Some(read), Some(written)) = (count("rbytes="), count("wbytes=")) else {
                continue;
            };
            let device = device_name(proc, number).unwrap_or_else(|| number.to_string());
            let [cgroup, unit] = of_group;
            let labels = labels([cgroup, unit, ("device", &device)]);
            let amounts = [("io_read", read, "bytes"), ("io_written", written, "bytes")];
            sheet.add_all("cgroup", &amounts, &labels);
        }
    }
}

/// Cards whose driver shows its counters in `/sys`, as `amdgpu` does.
fn gpus(sys: &Path, sheet: &mut Sheet) {
    let cards = std::fs::read_dir(sys.join("class/drm"))
        .into_iter()
        .flatten();
    let mut names: Vec<String> = cards
        .flatten()
        .filter_map(|card| card.file_name().into_string().ok())
        // `card1-DP-1` is an output of a card.
        .filter(|name| {
            let number = name.strip_prefix("card").unwrap_or("");
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
        .collect();
    names.sort();
    for name in names {
        let device = sys.join("class/drm").join(&name).join("device");
        for (metric, file, unit) in [
            ("gpu_memory_total", "mem_info_vram_total", "bytes"),
            ("gpu_memory_used", "mem_info_vram_used", "bytes"),
            ("gpu_used_pct", "gpu_busy_percent", "pct"),
        ] {
            if let Some(value) = number(&device.join(file)) {
                sheet.add(
                    "gpu",
                    metric,
                    value.into(),
                    unit,
                    &labels([("device", &name)]),
                );
            }
        }
    }
}

/// What is below `okham.slice` is about some task. Everything else is public in `/proc`
/// and `/sys`.
fn not_of_another_task(row: &[Value], task: &str) -> bool {
    let labels = text_in(row, &COLUMNS, "labels_json").and_then(|labels| parse_json(labels).ok());
    let group = labels.as_ref().and_then(|labels| labels.get("cgroup"));
    let Some(path) = group.and_then(Json::as_str) else {
        return true;
    };
    let mut parts = path.trim_start_matches('/').split('/');
    if parts.next() != Some(OKHAM_SLICE) {
        return true;
    }
    let id = task.strip_prefix("t-").unwrap_or(task);
    let slice = parts
        .next()
        .and_then(|slice| slice.strip_prefix(TASK_SLICE_PREFIX));
    let rest = slice.and_then(|slice| slice.strip_prefix(id));
    rest.is_some_and(|rest| rest.starts_with(['.', '-']))
}

impl Table for Metrics {
    fn name(&self) -> &'static str {
        "metrics"
    }

    fn about(&self) -> &'static str {
        "Processor, memory, disks and GPUs of the machine, and what each service uses."
    }

    fn columns(&self) -> &[Column] {
        &COLUMNS
    }

    fn narrows(&self, column: &str, op: Op) -> bool {
        ["scope", "name"].contains(&column) && op == Op::Eq
    }

    fn times(&self) -> &'static [&'static str] {
        &["ts"]
    }

    fn magnitude(&self) -> f64 {
        1_000.0
    }

    fn key(&self) -> &'static [&'static str] {
        &["scope", "name", "labels_json"]
    }

    fn for_tasks(&self) -> ForTasks {
        ForTasks::Own {
            is_own: not_of_another_task,
            needs: &["scope", "labels_json"],
            called: None,
        }
    }

    fn rows(&self, request: &Request, scan: &Arc<Scan>) -> Result<Rows, ErrorEnvelope> {
        // Without it nothing here means anything.
        std::fs::metadata(self.proc.join("stat")).map_err(|error| {
            crate::table::unavailable("/proc", &error.to_string(), "Is /proc mounted?")
        })?;
        let wanted = |column: &str| request.equal(column).map(|v| v.as_str().unwrap_or(""));
        let scope = wanted("scope");
        let asked = |name: &str| scope.map_or(true, |scope| scope == name);
        let ts = Timestamp::now().to_rfc3339();
        let mut sheet = Sheet {
            // Milliseconds are enough to divide a difference by.
            ts: format!("{}Z", &ts[..23]).into(),
            name: wanted("name").map(str::to_string),
            rows: Vec::new(),
        };
        if asked("host") {
            host(&self.proc, &self.sys, &mut sheet);
        }
        if asked("cgroup") {
            for (dir, path) in groups(&self.sys.join("fs/cgroup"), scan) {
                group(&dir, &path, &self.proc, &mut sheet);
            }
        }
        if asked("gpu") {
            gpus(&self.sys, &mut sheet);
        }
        Ok(Box::new(sheet.rows.into_iter()))
    }
}
