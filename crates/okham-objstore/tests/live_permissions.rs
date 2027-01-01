//! Real tasks in the real sandbox ask a real `objstored`, which asks a real `capsd`. This
//! needs root, systemd and no other `objstored`, so it is not part of the normal run:
//!
//! ```text
//! cargo build && cargo test -p okham-objstore --test live_permissions -- --ignored
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::TaskId;
use okham_core::ipc::{parse_json, to_json_string, Json};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The only directory that the sandbox shows to a task.
const RUN: &str = "/run/okham/objstore";
const OBJSTORED: &str = env!("CARGO_BIN_EXE_objstored");

/// A daemon, and the directory for its files.
struct Daemon(Child);

impl Daemon {
    fn start(program: &Path, args: &[String], socket: &Path) -> Self {
        assert!(UnixStream::connect(socket).is_err(), "stop objstored first");
        let daemon = Self(Command::new(program).args(args).spawn().unwrap());
        let start = Instant::now();
        while UnixStream::connect(socket).is_err() {
            assert!(start.elapsed() < Duration::from_secs(15), "{program:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Place(PathBuf);

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `cap` and `capsd` are next to `objstored`.
fn program(name: &str) -> PathBuf {
    let program = Path::new(OBJSTORED).with_file_name(name);
    assert!(program.exists(), "run cargo build first: {program:?}");
    program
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
#[ignore = "needs root and systemd"]
fn a_task_gets_what_its_manifest_names_and_no_more() {
    let place = Place(format!("/srv/obj-{}", TaskId::generate().body()).into());
    let dir = place.0.display().to_string();
    for name in ["bin", "one", "two"] {
        std::fs::create_dir_all(place.0.join(name)).unwrap();
        std::fs::write(place.0.join(name).join(format!("of-{name}")), "x").unwrap();
    }
    for name in ["obj", "databus"] {
        std::fs::copy(program(name), place.0.join("bin").join(name)).unwrap();
    }
    std::fs::create_dir_all(RUN).unwrap();
    let caps = place.0.join("caps.sock");
    let _capsd = Daemon::start(
        &program("capsd"),
        &[
            format!("--socket={}", caps.display()),
            format!("--audit-log={dir}/caps-audit"),
        ],
        &caps,
    );
    let socket = format!("{RUN}/objstore.sock");
    let _objstored = Daemon::start(
        Path::new(OBJSTORED),
        &[
            format!("--socket={socket}"),
            format!("--state-dir={dir}/state"),
            format!("--audit-log={dir}/audit"),
            format!("--caps-socket={}", caps.display()),
        ],
        Path::new(&socket),
    );

    // One line of output for each command.
    let run = |name: &str, scopes: &str, script: &str| -> Vec<Json> {
        let manifest = place.0.join(format!("{name}.json"));
        let text = format!(
            r#"{{"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z",
                "capabilities": {{"ipc_scopes": [{scopes}], "fs": [
                    {{"path": "{dir}/bin", "mode": "ro"}}, {{"path": "{dir}/{name}", "mode": "ro"}}]}}}}"#
        );
        std::fs::write(&manifest, text).unwrap();
        let mut cap = Command::new(program("cap"));
        cap.args(["task", "run"]);
        cap.arg(format!("--manifest={}", manifest.display()));
        if !okham_caps::apparmor::available() {
            cap.arg("--without-apparmor");
        }
        let script = format!("PATH=$PATH:{dir}/bin; {script}");
        let output = cap
            .args(["--", "bash", "-c", &script])
            .env("OKHAM_CAPS_SOCKET", &caps)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        let out = String::from_utf8(output.stdout).unwrap();
        assert!(!out.is_empty(), "{errors}");
        let line = |line: &str| parse_json(line).unwrap_or_else(|_| panic!("{line}: {errors}"));
        out.lines().map(line).collect()
    };
    let scope = r#""objstore:ro""#;
    let answers = run(
        "one",
        scope,
        &format!(
            r#"obj "SELECT name FROM files WHERE path LIKE '{dir}/%' AND name LIKE 'of-%' ORDER BY 1"
            obj "SELECT sha256 IS NOT NULL FROM files WHERE path = '{dir}/one/of-one'"
            obj "SELECT name FROM files WHERE path = '{dir}/two/of-two'"
            obj "SELECT count(*) > 0 FROM processes"
            obj --max-inline-rows=1 "SELECT name FROM packages"
            env -u OKHAM_CAP_TOKEN obj "SELECT count(*) FROM packages"
            databus wrap -- find /usr/share
            true"#
        ),
    );
    assert_eq!(rows(&answers[0]), r#"[["of-bin"],["of-one"]]"#);
    assert_eq!(rows(&answers[1]), "[[1]]");
    assert_eq!(code(&answers[2]), "CAP_PERMISSION_DENIED");
    assert_eq!(rows(&answers[3]), "[[1]]");
    let handle = answers[4].get("handle").and_then(Json::as_str).unwrap();
    assert_eq!(code(&answers[5]), "CAP_TOKEN_MISSING");
    let last = to_json_string(answers.last().unwrap());
    assert!(last.contains("objstore://q/"), "{last}");

    let answers = run(
        "two",
        scope,
        &format!(
            r#"obj handle read {handle}
            obj "SELECT name FROM files WHERE path LIKE '{dir}/%' AND name LIKE 'of-%' ORDER BY 1""#
        ),
    );
    assert_eq!(code(&answers[0]), "CAP_PERMISSION_DENIED");
    assert_eq!(rows(&answers[1]), r#"[["of-bin"],["of-two"]]"#);

    // A secret sticks to the task, whatever it asks or stores after that.
    let mut tag = Command::new(program("cap"));
    tag.args([
        "taint",
        "tag",
        "--source=vault",
        "--taint=restricted_secret",
    ]);
    let tagged = tag.arg(place.0.join("one/of-one")).output().unwrap();
    assert!(tagged.status.success(), "{tagged:?}");
    let answers = run(
        "one",
        scope,
        &format!(
            r#"databus wrap -- find /usr/share | tail -n 1
            obj "SELECT size, taint_level, taint_origin FROM files WHERE path = '{dir}/one/of-one'"
            databus wrap -- find /usr/share | tail -n 1
            obj "SELECT count(*) FROM files WHERE path = '/etc/passwd'""#
        ),
    );
    assert_eq!(
        rows(&answers[1]),
        r#"[[1,"restricted_secret","vault"]]"#,
        "{}",
        to_json_string(&answers[1])
    );
    let levels: Vec<_> = [0, 2]
        .into_iter()
        .map(|index| {
            let text = to_json_string(&answers[index]);
            let (_, handle) = text.split_once("objstore://q/").unwrap();
            let id = handle.split('"').next().unwrap();
            let kept = place.0.join("state/handles");
            let kept = std::fs::read_dir(kept).unwrap().flatten();
            let mut kept = kept.map(|entry| entry.path());
            let meta = kept.find(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with(id) && name.ends_with(".json")
            });
            let meta = std::fs::read_to_string(meta.unwrap()).unwrap();
            let meta = parse_json(&meta).unwrap();
            meta.get("taint").unwrap().as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(levels, ["external", "restricted_secret"]);
    let hint = to_json_string(&answers[3]);
    assert!(hint.contains(r#"\"path\":\"/etc/passwd\""#), "{hint}");
    // Neither the token nor a part of it is kept.
    for log in ["audit", "caps-audit"] {
        let log = std::fs::read_to_string(place.0.join(log)).unwrap();
        assert!(log.contains("query.refused") || log.contains("token.issued"));
        assert!(!log.contains("v1.7b"), "{log}");
    }
}
