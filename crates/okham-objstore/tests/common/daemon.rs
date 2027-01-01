//! A real `objstored` and the real `obj`.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use super::Dir;
use okham_core::ipc::{parse_json, Json};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub struct Daemon {
    child: Child,
    pub dir: Dir,
    pub socket: PathBuf,
}

impl Daemon {
    pub fn start(name: &str) -> Self {
        Self::start_with(name, &[])
    }

    pub fn start_with(name: &str, args: &[&str]) -> Self {
        let dir = Dir::new(name);
        let socket = dir.0.join("objstore.sock");
        let child = Command::new(env!("CARGO_BIN_EXE_objstored"))
            .arg(format!("--socket={}", socket.display()))
            .arg(format!("--state-dir={}", dir.0.join("state").display()))
            .arg(format!("--audit-log={}", dir.0.join("audit").display()))
            .args(args)
            .spawn()
            .expect("start objstored");
        let start = Instant::now();
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "objstored did not start"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Self { child, dir, socket }
    }

    /// Exit code and the parsed output of `obj`.
    pub fn obj(&self, args: &[&str]) -> (i32, Json) {
        let (code, text) = self.obj_text(args);
        let json = parse_json(text.trim()).unwrap_or_else(|_| panic!("not JSON: {text}"));
        (code, json)
    }

    /// In the full form, unless `args` say something else.
    pub fn obj_text(&self, args: &[&str]) -> (i32, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_obj"))
            .args(args)
            .env("OKHAM_OBJSTORE_SOCKET", &self.socket)
            .env("OKHAM_OUTPUT", "full")
            .output()
            .expect("run obj");
        let text = String::from_utf8(output.stdout).expect("utf-8");
        (output.status.code().expect("code"), text)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn list(json: &Json, key: &str) -> Vec<Json> {
    match json.get(key) {
        Some(Json::Array(items)) => items.clone(),
        other => panic!("{key} is {other:?}"),
    }
}

pub fn text(json: &Json, key: &str) -> String {
    json.get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("no {key}"))
        .to_string()
}
