//! ST-DAT.9 — output that is too long becomes a handle.
//!
//! Needs `objstored`, which is another package. `cargo test --all` and
//! `cargo build` make it; alone, this test says that it is missing.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_core::ipc::{json_object, IpcClient, Json};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Objstored {
    child: Child,
    dir: PathBuf,
}

impl Objstored {
    fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("databus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Built here if needed: a test may only rely on the programs of its own package.
        let cargo = std::env::var("CARGO").unwrap_or("cargo".to_string());
        let built = Command::new(cargo)
            .args(["build", "-q", "-p", "okham-objstore"])
            .status();
        assert!(built.unwrap().success(), "building objstored");
        let program = Path::new(env!("CARGO_BIN_EXE_databus")).with_file_name("objstored");
        let child = Command::new(program)
            .arg(format!("--socket={}", dir.join("o.sock").display()))
            .arg(format!("--state-dir={}", dir.join("state").display()))
            .spawn()
            .expect("start objstored");
        let daemon = Self { child, dir };
        let start = Instant::now();
        while std::os::unix::net::UnixStream::connect(daemon.dir.join("o.sock")).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "objstored did not start"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        daemon
    }

    fn option(&self) -> String {
        format!("--objstore={}", self.dir.join("o.sock").display())
    }

    fn call(&self, method: &str, params: Json) -> Json {
        IpcClient::connect(&self.dir.join("o.sock"))
            .unwrap()
            .call(method, Some(params))
            .unwrap()
    }
}

impl Drop for Objstored {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn five_megabytes_become_a_handle_with_every_byte() {
    let daemon = Objstored::start("dat9-large");
    let script = "i=0; while [ $i -lt 40000 ]; do i=$((i+1)); echo \"$i 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456\"; done";
    let expected = Command::new("sh")
        .args(["-c", script])
        .output()
        .unwrap()
        .stdout;
    assert!(expected.len() > 5_000_000);

    let run = wrap(&[&daemon.option(), "--", "sh", "-c", script], &[]);
    assert_eq!(run.code, 0);
    assert!(run.text.len() <= 16 * 1024, "{}", run.text.len());
    let summary = run.last();
    assert_eq!(summary.get("records_spilled"), Some(&40_000.into()));
    let handle = summary.get("handle").unwrap().as_str().unwrap().to_string();
    let raw = run.raw("stdout");
    assert!(raw[0].starts_with("1 0") && raw.last().unwrap().starts_with("40000 0"));

    let mut text = String::new();
    let mut offset = 0;
    loop {
        let page = daemon.call(
            "handle.read",
            json_object([
                ("handle", handle.as_str().into()),
                ("offset", offset.into()),
                ("limit", 5000.into()),
                ("max_inline_bytes", 200_000.into()),
            ]),
        );
        let Some(Json::Array(rows)) = page.get("rows") else {
            panic!("{page:?}")
        };
        for row in rows {
            let Json::Array(cells) = row else {
                panic!("row")
            };
            text.push_str(cells[2].as_str().unwrap());
            text.push('\n');
        }
        match page.get("next_offset").and_then(Json::as_i64) {
            Some(next) => offset = next,
            None => break,
        }
    }
    assert_eq!(text.as_bytes(), expected);

    let sql = "SELECT n, line FROM _handle WHERE line LIKE '777 %'";
    let found = daemon.call(
        "handle.query",
        json_object([("handle", handle.into()), ("sql", sql.into())]),
    );
    assert_eq!(found.get("count"), Some(&1.into()), "{found:?}");
}

#[test]
fn records_of_an_adapter_are_stored_as_records() {
    let daemon = Objstored::start("dat9-records");
    let fakes = Fakes::new("dat9");
    fakes.add("ip", "printf '['; i=0; while [ $i -lt 3000 ]; do i=$((i+1)); printf '{\"ifname\":\"eth%s\",\"mtu\":1500},' $i; done; printf '{\"ifname\":\"last\"}]'");
    let run = wrap(
        &[&daemon.option(), "--", "ip", "link"],
        &[("PATH", &fakes.path())],
    );
    let summary = run.last();
    assert_eq!(
        summary.get("records_spilled"),
        Some(&3001.into()),
        "{}",
        run.text
    );
    let sql = "SELECT ifname FROM _handle WHERE mtu IS NULL";
    let handle = summary.get("handle").unwrap().clone();
    let found = daemon.call(
        "handle.query",
        json_object([("handle", handle), ("sql", sql.into())]),
    );
    assert_eq!(
        found.get("rows"),
        Some(&Json::Array(vec![Json::Array(vec!["last".into()])]))
    );
}

#[test]
fn a_failed_command_keeps_its_output_too() {
    let daemon = Objstored::start("dat9-failed");
    let run = wrap(
        &[
            &daemon.option(),
            "--",
            "sh",
            "-c",
            "seq 1 50000; echo broken >&2; exit 4",
        ],
        &[],
    );
    assert_eq!(run.code, 4);
    assert!(run
        .error("raw_handle")
        .as_str()
        .unwrap()
        .starts_with("objstore://q/"));
    assert_eq!(
        run.raw("stderr"),
        ["broken"],
        "the reason is shown, wherever it came"
    );
}
