//! `objbench`: how long queries and stored results take (ST-OBJ.19, `NFR-PERF-001`).
//!
//! ```text
//! cargo run --release -p okham-objstore --example objbench -- --dir=/srv
//! ```
//!
//! Every query goes to a running `objstored`, with a new connection each time, as `obj` does
//! it. That is what an agent waits for, except for the start of `obj` itself. Two tables are
//! also measured without a daemon on 500 packages and 200 units, so that the numbers of two
//! machines can be compared.

use crate::engine::Engine;
use crate::handles::Store;
use crate::table::Value;
use crate::tables::packages::Packages;
use crate::tables::systemd_units::{Systemd, SystemdUnits};
use okham_core::ipc::{json_object, to_json_string, IpcClient, Json};
use okham_databus::cli::OBJSTORE_SOCKET;
use okham_databus::error::ErrorEnvelope;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PACKAGES: usize = 500;
const UNITS: usize = 200;
/// The files are spread over this many directories, and one of them is asked for.
const DIRS: usize = 10;
/// Runs that are not counted, to have everything in memory.
const WARM_UP: usize = 3;
const TIMEOUT: Duration = Duration::from_secs(10);

/// What to measure, and what is good enough.
#[derive(Debug, Clone)]
pub struct Options {
    /// Where `objstored` listens.
    pub socket: PathBuf,
    /// Make the files in a new directory in here. `objstored` has to be able to read it.
    pub dir: PathBuf,
    /// How many files.
    pub files: usize,
    /// How often to ask each question.
    pub samples: usize,
    /// How much to store, as text.
    pub spill_bytes: u64,
    /// The 95th percentile of every query may take this long.
    pub limit_ms: f64,
    /// Storing has to be at least this fast, in millions of bytes per second.
    pub least_mb_per_s: f64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            socket: OBJSTORE_SOCKET.into(),
            dir: ".".into(),
            files: 10_000,
            samples: 200,
            spill_bytes: 300_000_000,
            limit_ms: 100.0,
            least_mb_per_s: 100.0,
        }
    }
}

/// The smallest measured value that `percent` of all values do not exceed.
pub fn percentile(values: &[f64], percent: usize) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (sorted.len() * percent).div_ceil(100).max(1);
    sorted.get(rank - 1).copied().unwrap_or(f64::NAN)
}

/// A directory that is gone afterwards, also if this process is killed: a shell waits for
/// the end of its input, which comes when nobody holds the other end any more.
struct Place {
    dir: PathBuf,
    cleaner: Child,
}

impl Place {
    fn new(parent: &Path) -> std::io::Result<Self> {
        let parent = parent.canonicalize()?;
        let dir = parent.join(format!("objbench-{}", std::process::id()));
        // Before there is something to remove, because a kill can come at any time.
        let mut cleaner = Command::new("sh")
            .args(["-c", "cat; rm -rf -- \"$1\"", "objbench"])
            .arg(&dir)
            // Ctrl-C is for this process and not for the shell.
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        if let Err(error) = DirBuilder::new().mode(0o755).create(&dir) {
            // What is there belongs to somebody else.
            let _ = cleaner.kill();
            let _ = cleaner.wait();
            return Err(error);
        }
        Ok(Self { dir, cleaner })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.cleaner.stdin = None;
        let _ = self.cleaner.wait();
    }
}

/// Units as `systemctl list-units` prints them.
struct Units(String);

impl Systemd for Units {
    fn list(&self) -> Result<String, ErrorEnvelope> {
        Ok(self.0.clone())
    }

    fn show(&self, _: &[&str]) -> Result<String, ErrorEnvelope> {
        Ok(String::new())
    }
}

fn fixtures(dir: &Path) -> std::io::Result<Engine> {
    let package = |n| {
        format!(
            "Package: package-{n}\nStatus: install ok installed\nPriority: optional\n\
             Section: libs\nInstalled-Size: {n}\nArchitecture: amd64\nVersion: 1.{n}-1\n\
             Depends: libc6 (>= 2.36), package-{}\nDescription: Number {n}\n A longer text\n \
             about it.\n",
            n / 2
        )
    };
    let status: Vec<_> = (0..PACKAGES).map(package).collect();
    fs::create_dir(dir.join("info"))?;
    fs::write(dir.join("status"), status.join("\n"))?;
    let unit = |n| {
        json_object([
            ("unit", format!("unit-{n}.service").into()),
            ("load", "loaded".into()),
            ("active", "active".into()),
            ("sub", "running".into()),
            ("description", format!("Number {n}").into()),
        ])
    };
    let units = to_json_string(&Json::Array((0..UNITS).map(unit).collect()));
    Ok(Engine::new(vec![
        Arc::new(Packages::with_dpkg(dir)),
        Arc::new(SystemdUnits::with(Box::new(Units(units)))),
    ]))
}

/// The error of an answer, or the number in its first field: how many rows were read.
type Asked = Result<i64, ErrorEnvelope>;

struct Bench<'a> {
    options: &'a Options,
    out: &'a mut dyn Write,
    passed: bool,
}

impl Bench<'_> {
    fn print(&mut self, fields: Vec<(&str, Json)>, pass: bool) -> Result<(), String> {
        self.passed &= pass;
        let fields = fields.into_iter().chain([("pass", pass.into())]);
        let fields = fields.map(|(name, value)| (name.to_string(), value));
        let line = to_json_string(&Json::Object(fields.collect()));
        writeln!(self.out, "{line}").map_err(|error| error.to_string())
    }

    /// Ask again and again. Gives back how many rows were read.
    fn measure(
        &mut self,
        through: &str,
        table: &str,
        ask: &mut dyn FnMut() -> Result<Asked, String>,
    ) -> Result<Option<i64>, String> {
        let mut times = Vec::new();
        let mut rows = 0;
        for round in 0..WARM_UP + self.options.samples.max(1) {
            let start = Instant::now();
            match ask()? {
                Ok(count) => rows = count,
                Err(error) => {
                    let what = format!("{}: {}", error.code, error.message);
                    let fields = vec![
                        ("table", table.into()),
                        ("through", through.into()),
                        ("p95_ms", Json::Null),
                        ("error", what.into()),
                    ];
                    self.print(fields, false)?;
                    return Ok(None);
                }
            }
            if round >= WARM_UP {
                times.push(start.elapsed().as_secs_f64() * 1000.0);
            }
        }
        let [p50, p95, p99] = [50, 95, 99].map(|percent| percentile(&times, percent));
        let fields = vec![
            ("table", table.into()),
            ("through", through.into()),
            ("rows_read", rows.into()),
            ("samples", times.len().into()),
            ("p50_ms", rounded(p50)),
            ("p95_ms", rounded(p95)),
            ("p99_ms", rounded(p99)),
            ("limit_ms", rounded(self.options.limit_ms)),
        ];
        // What is printed and what is judged have to be the same number.
        self.print(fields, round(p95) <= self.options.limit_ms)?;
        Ok(Some(rows))
    }

    fn spill(&mut self, dir: &Path) -> Result<(), String> {
        let store = Store::open(dir, Duration::from_secs(3600), u64::MAX);
        let store = store.map_err(|error| format!("{}: {error}", dir.display()))?;
        let failed = |error: ErrorEnvelope| error.message;
        let start = Instant::now();
        let mut draft = store
            .create("uid:0", "objbench", "external")
            .map_err(failed)?;
        let (mut row, mut bytes) = (0u64, 0);
        while bytes < self.options.spill_bytes {
            // Like a listing of files.
            let json = json_object([
                ("path", format!("/srv/data/{}/file-{row}", row % 97).into()),
                ("size", (row * 7919 % 1_000_003).into()),
                ("mtime", "2026-12-26T10:11:12Z".into()),
                ("producer", Json::Null),
            ]);
            // With the end of the line.
            bytes += to_json_string(&json).len() as u64 + 1;
            draft.add(&json).map_err(failed)?;
            row += 1;
        }
        let meta = draft.commit().map_err(failed)?;
        let seconds = start.elapsed().as_secs_f64();
        #[allow(clippy::cast_precision_loss)] // Far below 2^52 bytes.
        let speed = round(meta.bytes as f64 / 1e6 / seconds);
        let fields = vec![
            ("spill", crate::handles::FORMAT.into()),
            ("rows", meta.rows.into()),
            ("bytes", meta.bytes.into()),
            ("bytes_stored", meta.bytes_stored.into()),
            ("mb_per_s", Json::Number(speed)),
            ("least_mb_per_s", rounded(self.options.least_mb_per_s)),
        ];
        self.print(fields, speed >= self.options.least_mb_per_s)
    }
}

/// To two digits.
fn round(number: f64) -> f64 {
    (number * 100.0).round() / 100.0
}

fn rounded(number: f64) -> Json {
    Json::Number(round(number))
}

/// Measure everything and print one JSON object per line. Gives back whether all of it was
/// good enough.
///
/// # Errors
///
/// Fails when there is no daemon, or when the files cannot be made or are not seen by it.
pub fn run(options: &Options, out: &mut dyn Write) -> Result<bool, String> {
    let io = |error: std::io::Error| format!("{}: {error}", options.dir.display());
    let place = Place::new(&options.dir).map_err(io)?;
    let files = place.dir.join("files");
    for dir in 0..DIRS {
        fs::create_dir_all(files.join(dir.to_string())).map_err(io)?;
    }
    for file in 0..options.files {
        let path = files.join(format!("{}/file-{file}", file % DIRS));
        fs::write(path, format!("This is file {file}.\n")).map_err(io)?;
    }
    let fixtures = fixtures(&place.dir).map_err(io)?;
    let mut bench = Bench {
        options,
        out,
        passed: true,
    };

    let packages = "SELECT count(*), sum(size_bytes), max(version) FROM packages";
    let units =
        "SELECT count(*), sum(active_state = 'failed'), max(description) FROM systemd_units";
    let scoped = files.join("0").to_string_lossy().replace('\'', "''");
    let scoped =
        format!("SELECT count(*), sum(size), max(mtime) FROM files WHERE dir = '{scoped}'");
    for (table, sql) in [
        ("packages", packages),
        (
            "processes",
            "SELECT count(*), sum(rss_bytes), max(name) FROM processes",
        ),
        ("systemd_units", units),
        ("files", &scoped),
    ] {
        let mut ask = || {
            let params = json_object([("sql", sql.into())]);
            let mut client = IpcClient::connect(&options.socket);
            let answer = client.as_mut().map(|c| c.call("query", Some(params)));
            let answer = match answer {
                Ok(Ok(answer)) => answer,
                Ok(Err(error)) => return Err(error.to_string()),
                Err(error) => return Err(format!("{}: {error}", options.socket.display())),
            };
            if let Some(error) = ErrorEnvelope::from_json(&answer) {
                return Ok(Err(error));
            }
            let first = |json: &Json| match json {
                Json::Array(items) => items.first().cloned(),
                _ => None,
            };
            let count = answer.get("rows").and_then(first).as_ref().and_then(first);
            let count = count.and_then(|count| count.as_i64());
            count.map(Ok).ok_or_else(|| "the answer has no rows".into())
        };
        let rows = bench.measure("daemon", table, &mut ask)?;
        let expected = i64::try_from(options.files.div_ceil(DIRS)).unwrap_or(i64::MAX);
        if table == "files" && rows != Some(expected) {
            return Err(format!(
                "objstored does not see the files in {}. Choose another place with --dir.",
                files.display()
            ));
        }
    }
    for (table, sql) in [("packages", packages), ("systemd_units", units)] {
        let mut ask = || {
            let mut count = 0;
            let answer = fixtures.query(sql, TIMEOUT, &mut |_, row| {
                if let Some(Value::Int(number)) = row.first() {
                    count = *number;
                }
                Ok(())
            });
            Ok(answer.map(|_| count))
        };
        bench.measure("fixture", table, &mut ask)?;
    }
    bench.spill(&place.dir.join("store"))?;
    let passed = bench.passed;
    bench.print(vec![("bench", "objbench".into())], passed)?;
    Ok(passed)
}
