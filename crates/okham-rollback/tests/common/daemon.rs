//! A `rollbackd` for a machine in a file, on btrfs and on ZFS (ST-RLB.17, ST-RLB.18).

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use crate::pools::{missing, run, Machine};
use okham_core::ids::{CloneId, SnapshotId};
use okham_core::ipc::{json_object, to_json_string, IpcClient, Json};
use okham_core::seams::{CloneBackend, CloneCommand, CloneRequest, Limits, NetMode};
use okham_databus::registry::Registry;
use okham_planbus::rollback::RollbackCloneBackend;
use std::fmt::Debug;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

#[allow(clippy::explicit_write)] // the harness catches eprintln!
/// The harness does not catch this, so the skip is seen although the test passes. The bridge
/// in `tests/stories/conftest.py` looks for it.
pub fn say(line: &str) {
    writeln!(std::io::stderr(), "{line}").unwrap();
}

/// Run a test on both, and compare what it saw.
pub fn both<T: PartialEq + Debug>(name: &str, size: u64, test: impl Fn(&Machine) -> T) {
    if let Some(why) = missing() {
        let must = std::env::var("OKHAM_SYSTEM_TESTS").is_ok_and(|must| must == "1");
        assert!(!must, "{why}");
        say(&format!("SKIPPED: btrfs and ZFS were not tested: {why}"));
        return;
    }
    let [btrfs, zfs] = [false, true].map(|zfs| {
        println!("{}", if zfs { "zfs" } else { "btrfs" });
        let machine = Machine::new(zfs, name, size);
        furnish(&machine);
        let saw = test(&machine);
        // systemd looks at every mount again and again, so with 500 of them everything is slow.
        let mounts = fs::read_to_string("/proc/self/mounts").unwrap();
        let left = mounts
            .lines()
            .filter(|line| line.contains(&machine.name) && line.contains("@snap-"));
        assert_eq!(left.collect::<Vec<_>>(), [""; 0], "still mounted");
        saw
    });
    assert_eq!(btrfs, zfs, "btrfs is on the left");
}

/// Enough of a system for commands to run in a copy of it.
pub fn furnish(machine: &Machine) {
    let line = r#"
        cd "$0"
        mkdir -p proc sys dev run tmp var/tmp home usr/bin usr/sbin usr/lib usr/lib64
        for dir in bin sbin lib lib64; do ln -s usr/$dir $dir; done
        for name in sh bash env cat cp grep mkdir rm sleep touch true; do
            file=$(readlink -f /usr/bin/$name)
            cp "$file" usr/bin/$name
            for lib in $(ldd "$file" | grep -o '/[^ )]*'); do
                mkdir -p ".$(dirname "$lib")"
                cp -L "$lib" ".$lib"
            done
        done
        mkdir -p var/lib/dpkg usr/share/many
        cp /var/lib/dpkg/status var/lib/dpkg/status
        seq 3000 | split -l 1 -a 3 - usr/share/many/file-
    "#;
    run("sh", &["-ec", line, machine.at("").to_str().unwrap()]);
}

/// The program can be somewhere else than where it was built.
pub fn program() -> PathBuf {
    let other = std::env::var_os("OKHAM_ROLLBACKD").map(PathBuf::from);
    other.unwrap_or_else(|| env!("CARGO_BIN_EXE_rollbackd").into())
}

/// A `rollbackd` for a machine.
pub struct Daemon {
    pub child: Child,
    pub socket: PathBuf,
}

impl Daemon {
    pub fn start(machine: &Machine) -> Self {
        let state = machine.dir.join("state");
        let socket = machine.dir.join("rollback.sock");
        let option = |name: &str, path: &Path| format!("--{name}={}", path.display());
        let mut child = Command::new(program())
            .arg(option("root", &machine.dir.join("root")))
            .arg(option("state-dir", &state))
            .arg(option("pool", &machine.pool()))
            .arg(option("socket", &socket))
            .arg(option("objstore", &machine.dir.join("no-objstore.sock")))
            .spawn()
            .unwrap();
        let since = Instant::now();
        while IpcClient::connect(&socket).is_err() {
            assert!(child.try_wait().unwrap().is_none(), "it ended");
            assert!(
                since.elapsed() < Duration::from_secs(20),
                "it does not answer"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Self { child, socket }
    }

    pub fn call(&self, method: &str, params: Json) -> Json {
        let mut client = IpcClient::connect(&self.socket).unwrap();
        client.call(method, Some(params)).unwrap()
    }

    /// An answer that is no failure.
    pub fn good(&self, method: &str, params: Json) -> Json {
        let answer = self.call(method, params);
        let text = to_json_string(&answer);
        assert_eq!(answer.get("ok"), Some(&true.into()), "{method}: {text}");
        answer
    }

    pub fn snapshot(&self) -> String {
        let kind = [("kind", "pre_step".into())];
        text(
            &self.good("snapshot.create", json_object(kind)),
            "snapshot_id",
        )
    }

    pub fn mark(&self, id: &str, outcome: &str) {
        let ids = Json::Array(vec![id.into()]);
        let mark = [("snapshot_ids", ids), ("check_outcome", outcome.into())];
        self.good("snapshot.mark", json_object(mark));
    }

    pub fn undo(&self, id: &str, after: Option<&str>) -> Json {
        let wanted = [("snapshot_id", id.into()), ("after_id", after.into())];
        let answer = self.good("snapshot.restore", json_object(wanted));
        let undo = answer.get("undo").unwrap().clone();
        valid("rollback.undo.v1", &undo);
        undo
    }

    pub fn free_pct(&self) -> f64 {
        let health = self.call("health", json_object([]));
        assert_eq!(health.get("degraded"), Some(&false.into()));
        let quotas = health.get("quotas").unwrap();
        to_json_string(quotas.get("pool_free_pct").unwrap())
            .parse()
            .unwrap()
    }

    pub fn clones(&self) -> RollbackCloneBackend {
        RollbackCloneBackend::new(&self.socket)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn valid(schema: &str, json: &Json) {
    let registry = Registry::load(None).unwrap();
    registry.get(schema).unwrap().check(json).unwrap();
}

pub fn text(json: &Json, key: &str) -> String {
    let text = json.get(key).and_then(Json::as_str);
    text.unwrap_or_else(|| panic!("no {key} in {}", to_json_string(json)))
        .to_string()
}

pub fn request(base: Option<&str>) -> CloneRequest {
    CloneRequest {
        base: base.map(|base| SnapshotId::parse(base).unwrap()),
        count: 1,
        net: NetMode::None,
        ttl: Duration::from_secs(600),
        task_id: okham_core::ids::TaskId::generate(),
    }
}

pub fn sh(line: &str) -> CloneCommand {
    CloneCommand {
        argv: ["sh", "-c", line].map(str::to_string).to_vec(),
        cwd: Some("/".into()),
        limits: Limits {
            time_s: Some(20),
            ..Limits::default()
        },
        ..CloneCommand::default()
    }
}

/// Run a line that has to work, and give back what it wrote.
pub fn does(clones: &dyn CloneBackend, clone: &CloneId, line: &str) -> String {
    let done = clones.exec(clone, &sh(line)).unwrap();
    assert_eq!(done.exit_code, 0, "{line}: {}", done.output);
    done.output
}

/// What there is of clones: in the pool, in the state directory, as mounts and as units.
pub fn traces(machine: &Machine) -> Vec<String> {
    let pool = machine.pool().display().to_string();
    let list = match machine.zfs {
        true => run(
            "zfs",
            &["list", "-H", "-r", "-t", "all", "-o", "name", &machine.name],
        ),
        false => run("btrfs", &["subvolume", "list", &pool]),
    };
    let home = machine.dir.join("state/clones");
    let homes = fs::read_dir(home).map_or(String::new(), |home| {
        let names = home.map(|entry| entry.unwrap().file_name());
        let names = names.map(|name| name.to_string_lossy().into_owned() + "\n");
        names.collect()
    });
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap();
    let mounts = mounts.lines().filter(|line| line.contains(&machine.name));
    let all = [
        list.lines().collect(),
        homes.lines().collect(),
        mounts.collect::<Vec<_>>(),
    ];
    let all = all.concat().into_iter();
    all.filter(|line| line.contains("clone-"))
        .map(str::to_string)
        .collect()
}
