//! Run the real `databus` program and read what it prints.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use okham_core::ipc::{parse_json, Json};
use okham_databus::registry::Registry;
use std::path::PathBuf;
use std::process::Command;

pub struct Run {
    pub code: i32,
    pub text: String,
    pub lines: Vec<Json>,
}

impl Run {
    /// The payload items of every record with this schema, tables taken apart.
    pub fn items(&self, schema: &str) -> Vec<Json> {
        let records = self
            .lines
            .iter()
            .filter(|line| line.get("payload_schema").and_then(Json::as_str) == Some(schema));
        let mut items = Vec::new();
        for data in records.filter_map(|record| record.get("data")) {
            let (Some(Json::Array(columns)), Some(Json::Array(rows))) =
                (data.get("columns"), data.get("rows"))
            else {
                items.push(data.clone());
                continue;
            };
            for row in rows {
                let Json::Array(cells) = row else {
                    panic!("row")
                };
                let pairs = columns.iter().zip(cells);
                let object =
                    pairs.map(|(key, cell)| (key.as_str().unwrap().to_string(), cell.clone()));
                items.push(Json::Object(object.collect()));
            }
        }
        items
    }

    /// Lines of raw output from one stream, in order.
    pub fn raw(&self, stream: &str) -> Vec<String> {
        let items = self.items("raw.lines.v1");
        let mine = items
            .iter()
            .filter(|item| item.get("stream") == Some(&stream.into()));
        mine.flat_map(|item| match item.get("lines") {
            Some(Json::Array(lines)) => lines
                .iter()
                .map(|l| l.as_str().unwrap().to_string())
                .collect(),
            _ => Vec::new(),
        })
        .collect()
    }

    pub fn last(&self) -> &Json {
        self.lines.last().expect("a last line")
    }

    pub fn error(&self, key: &str) -> Json {
        let error = self.lines.iter().rev().find_map(|line| line.get("error"));
        error
            .expect("an error")
            .get(key)
            .cloned()
            .unwrap_or(Json::Null)
    }
}

/// In the full form, unless `env` says something else.
pub fn databus(args: &[&str], env: &[(&str, &str)]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_databus"))
        .args(args)
        .env_remove("OKHAM_MODE")
        .env("OKHAM_OUTPUT", "full")
        .envs(env.iter().copied())
        .output()
        .expect("run databus");
    let text = String::from_utf8(output.stdout).expect("utf-8");
    let lines: Vec<_> = text
        .lines()
        .filter_map(|line| parse_json(line).ok())
        .collect();
    Run {
        code: output.status.code().expect("exit code"),
        text,
        lines,
    }
}

/// `databus wrap -- sh -c <script>`; everything it prints has to be valid.
pub fn wrap_sh(script: &str) -> Run {
    wrap(&["--", "sh", "-c", script], &[])
}

pub fn wrap(args: &[&str], env: &[(&str, &str)]) -> Run {
    let run = databus(&[&["wrap"], args].concat(), env);
    let registry = Registry::load(None).expect("registry");
    assert_eq!(
        run.lines.len(),
        run.text.lines().count(),
        "only JSON: {}",
        run.text
    );
    for line in &run.lines {
        let schema = line.get("schema").and_then(Json::as_str).expect("schema");
        let mut text = okham_core::ipc::to_json_string(line);
        text.push('\n');
        if let Err(error) = registry.validate(schema, &mut text.as_bytes()) {
            panic!("{}\n{text}", error.message);
        }
    }
    let positions: Vec<_> = run
        .lines
        .iter()
        .filter_map(|l| l.get("seq")?.as_i64())
        .collect();
    assert_eq!(
        positions,
        (0..positions.len() as i64).collect::<Vec<_>>(),
        "seq"
    );
    run
}

/// A directory with stand-ins for real programs, to put in front of PATH.
pub struct Fakes(pub PathBuf);

impl Fakes {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("databus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }

    pub fn add(&self, program: &str, script: &str) -> &Self {
        use std::os::unix::fs::PermissionsExt;
        let path = self.0.join(program);
        // Another process writes it. A test that starts a program at this moment would
        // inherit a file that is open here, and one that is open for writing cannot run.
        let write = Command::new("sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$2\"",
                "sh",
                script,
            ])
            .arg(&path)
            .status();
        assert!(write.expect("sh").success());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        self
    }

    pub fn path(&self) -> String {
        format!("{}:{}", self.0.display(), std::env::var("PATH").unwrap())
    }
}

impl Drop for Fakes {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
