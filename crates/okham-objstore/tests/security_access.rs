//! What an agent task may see through the daemon, which can read more than the task
//! itself (security review of 2026-12-24, finding 2).

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::{permits, Dir};
use okham_core::auth::{Caller, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, Json, Router};
use okham_databus::error::ErrorEnvelope;
use okham_objstore::engine::Engine;
use okham_objstore::handles::Store;
use okham_objstore::tables::processes::Processes;
use okham_objstore::tables::systemd_units::{Systemd, SystemdUnits};
use okham_objstore::worker::Workers;
use okham_objstore::{service::Service, tables};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const ONE: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const TWO: &str = "t-01BX5ZZKBKACTAV9WEVGEMMVRZ";
const PEER: PeerCredentials = PeerCredentials {
    pid: 1,
    uid: 1000,
    gid: 1000,
};

fn task(id: &str) -> Caller {
    Caller::Task {
        task_id: TaskId::parse_canonical(id).unwrap(),
        credentials: PEER,
    }
}

const HOST: Caller = Caller::Host { credentials: PEER };

fn service(dir: &Dir, engine: Engine) -> Service {
    let store = Store::open(&dir.0, Duration::from_secs(3600), 1 << 30).unwrap();
    Service::new(engine, store).with_permits(permits(&[]))
}

/// As the daemon does it.
fn with_workers(dir: &Dir) -> Service {
    let program = Path::new(env!("CARGO_BIN_EXE_objstored"));
    service(dir, tables::system()).with_workers(Workers::new(program))
}

fn call(router: &Router, caller: &Caller, method: &str, sql: &str) -> Json {
    let token = caller.task_id().map(ToString::to_string);
    let request = json_object([
        ("jsonrpc", "2.0".into()),
        ("id", 1.into()),
        ("method", method.into()),
        (
            "params",
            json_object([("sql", sql.into()), ("cap_token", token.into())]),
        ),
    ]);
    let answer = router.dispatch(caller, &to_json_string(&request)).unwrap();
    parse_json(&answer).unwrap().get("result").unwrap().clone()
}

fn query(router: &Router, caller: &Caller, sql: &str) -> Json {
    call(router, caller, "query", sql)
}

fn code(answer: &Json) -> &str {
    let error = answer.get("error").and_then(|error| error.get("code"));
    error.and_then(Json::as_str).unwrap_or("")
}

fn rows(answer: &Json) -> String {
    let rows = answer.get("rows");
    to_json_string(rows.unwrap_or_else(|| panic!("{}", to_json_string(answer))))
}

#[test]
fn a_task_cannot_read_private_tables_however_it_asks() {
    let dir = Dir::new("private");
    for router in [
        with_workers(&dir).router(),
        service(&dir, tables::system()).router(),
    ] {
        for sql in [
            "SELECT path, sha256 FROM files WHERE path = '/etc/passwd'",
            "SELECT count(*) FROM files WHERE path = '/etc/passwd'",
            "SELECT 1 FROM FILES AS packages WHERE path = '/etc/passwd'",
            "SELECT (SELECT max(path) FROM dirs WHERE path = '/etc')",
            "WITH packages AS (SELECT path FROM main.files WHERE path = '/etc') SELECT * FROM packages",
            "SELECT message FROM logs LIMIT 1",
        ] {
            let answer = query(&router, &task(ONE), sql);
            let wanted = if sql.contains("logs") {
                "OBJ_TABLE_NOT_ALLOWED"
            } else {
                "CAP_PERMISSION_DENIED"
            };
            assert_eq!(code(&answer), wanted, "{sql}");
        }
    }
}

#[test]
fn a_person_and_other_daemons_still_can() {
    let dir = Dir::new("host");
    let router = with_workers(&dir).router();
    let sql = "SELECT path FROM files WHERE path = '/etc/passwd'";
    assert_eq!(rows(&query(&router, &HOST, sql)), r#"[["/etc/passwd"]]"#);
    let sql = "SELECT count(*) > 0 FROM processes WHERE pid = 1";
    assert_eq!(rows(&query(&router, &HOST, sql)), "[[1]]");
}

#[test]
fn a_task_does_not_see_processes_that_are_not_its_own() {
    let dir = Dir::new("foreign");
    let router = with_workers(&dir).router();
    // This process is in no task.
    let own = format!(
        "SELECT cmdline FROM processes WHERE pid = {}",
        std::process::id()
    );
    for sql in ["SELECT cmdline FROM processes", &own] {
        assert_eq!(rows(&query(&router, &task(ONE), sql)), "[]", "{sql}");
    }
}

/// A `/proc` with one process for each of these cgroups, from pid 11.
fn proc(dir: &Dir, cgroups: &[&str]) -> Engine {
    std::fs::write(dir.0.join("stat"), "btime 1700000000\n").unwrap();
    for (pid, cgroup) in (11..).zip(cgroups) {
        let process = dir.0.join(pid.to_string());
        std::fs::create_dir(&process).unwrap();
        let stat = format!("{pid} (x) S 1 {}", "0 ".repeat(48));
        std::fs::write(process.join("stat"), stat).unwrap();
        std::fs::write(process.join("cmdline"), format!("run\0{pid}\0")).unwrap();
        std::fs::write(process.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
    }
    Engine::new(vec![Arc::new(Processes::with_proc(&dir.0))])
}

#[test]
fn a_task_sees_its_own_processes() {
    let (dir, fake) = (Dir::new("own"), Dir::new("own-proc"));
    let slice = |id: &str| format!("/okham.slice/okham-t{}.slice", &id[2..]);
    let engine = proc(
        &fake,
        &[
            &slice(ONE),
            &format!("{}/run.scope", slice(ONE)),
            &slice(TWO),
            "/system.slice/ssh.service",
            // Anybody can make a slice of this name below their own service.
            &format!("/user.slice/user-1000.slice{}", slice(ONE)),
        ],
    );
    let router = service(&dir, engine).router();
    let sql = "SELECT pid, cmdline FROM processes ORDER BY pid";
    let seen = rows(&query(&router, &task(ONE), sql));
    assert_eq!(seen, r#"[[11,"run 11"],[12,"run 12"]]"#);
    let seen = rows(&query(&router, &task(TWO), sql));
    assert_eq!(seen, r#"[[13,"run 13"]]"#);
    // Hidden and missing ones look the same.
    let ask = |pid: u32| {
        let sql = format!("SELECT pid FROM processes WHERE pid = {pid}");
        let answer = query(&router, &task(ONE), &sql);
        let meta = answer.get("meta").unwrap();
        (rows(&answer), meta.get("vanished").cloned())
    };
    assert_eq!(ask(14), ask(99));
}

struct Shown(String);

impl Systemd for Shown {
    fn list(&self) -> Result<String, ErrorEnvelope> {
        let names = self.0.lines().filter_map(|line| line.strip_prefix("Id="));
        let unit = |name: &str| {
            format!(
                r#"{{"unit":"{name}","load":"loaded","active":"active","sub":"running","description":"run --token=s3cr3t"}}"#
            )
        };
        Ok(format!(
            "[{}]",
            names.map(unit).collect::<Vec<_>>().join(",")
        ))
    }

    fn show(&self, _: &[&str]) -> Result<String, ErrorEnvelope> {
        Ok(self.0.clone())
    }
}

#[test]
fn a_task_does_not_see_the_units_of_other_tasks() {
    let dir = Dir::new("units");
    // The description of a unit that systemd-run made is its command line.
    let unit = |id: &str, slice: &str| {
        format!("Id={id}\nSlice={slice}\nDescription=run --token=s3cr3t\n\n")
    };
    let slice = |id: &str| format!("okham-t{}.slice", &id[2..]);
    let deeper = format!("okham-t{}-build.slice", &TWO[2..]);
    let shown = [
        unit("ssh.service", "system.slice"),
        unit("one.scope", &slice(ONE)),
        unit("two.scope", &slice(TWO)),
        unit("three.scope", &deeper),
        unit(&slice(ONE), "okham.slice"),
        unit(&slice(TWO), "okham.slice"),
    ];
    let units = SystemdUnits::with(Box::new(Shown(shown.concat())));
    let router = service(&dir, Engine::new(vec![Arc::new(units)])).router();
    let sql = "SELECT unit FROM systemd_units ORDER BY unit";
    let seen = rows(&query(&router, &task(ONE), sql));
    let own = slice(ONE);
    assert_eq!(
        seen,
        format!(r#"[["{own}"],["one.scope"],["ssh.service"]]"#)
    );
    let seen = rows(&query(&router, &HOST, sql));
    assert!(seen.contains("two.scope"), "{seen}");
}

#[test]
fn a_task_still_sees_packages_and_units_and_plans() {
    let dir = Dir::new("public");
    let router = with_workers(&dir).router();
    let one = task(ONE);
    let answer = query(&router, &one, "SELECT count(*) > 0 FROM packages");
    assert_eq!(rows(&answer), "[[1]]");
    // Without systemd it fails, but not for lack of permission.
    let answer = query(&router, &one, "SELECT unit FROM systemd_units LIMIT 1");
    assert_ne!(code(&answer), "OBJ_TABLE_NOT_ALLOWED");
    let answer = call(
        &router,
        &one,
        "explain",
        "SELECT path FROM files WHERE path = '/etc'",
    );
    assert_eq!(answer.get("ok"), Some(&true.into()));
}

#[test]
fn the_administrator_can_allow_a_table() {
    let dir = Dir::new("allowed");
    let allowed = |names: &str| {
        let service = with_workers(&dir).allow_tasks(names).unwrap();
        service.router()
    };
    let files = "SELECT path FROM files WHERE path = '/etc/passwd'";
    let first = "SELECT count(*) FROM processes WHERE pid = 1";
    let router = allowed("files,processes");
    let one = task(ONE);
    assert_eq!(rows(&query(&router, &one, files)), r#"[["/etc/passwd"]]"#);
    assert_eq!(rows(&query(&router, &one, first)), "[[1]]");
    let logs = query(&router, &one, "SELECT message FROM logs LIMIT 1");
    assert_eq!(code(&logs), "OBJ_TABLE_NOT_ALLOWED");
    let router = allowed("");
    assert_eq!(code(&query(&router, &one, files)), "CAP_PERMISSION_DENIED");
    // A wrong name must not go unnoticed.
    assert!(with_workers(&dir).allow_tasks("file").is_err());
}

#[test]
fn the_daemon_takes_the_setting_and_refuses_a_wrong_one() {
    let dir = Dir::new("setting");
    let start = |tables: &str| {
        Command::new(env!("CARGO_BIN_EXE_objstored"))
            .arg(format!("--socket={}", dir.0.join("s").display()))
            .arg(format!("--state-dir={}", dir.0.join("state").display()))
            .arg(format!("--task-tables={tables}"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let output = start("files,nonsense").wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nonsense"), "{stderr}");
    let mut child = start("files,logs");
    std::thread::sleep(Duration::from_millis(300));
    let running = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    assert!(running);
}
