//! Tasks that `capsd` starts for somebody who does not stay, and takes away (ST-CAP.13).
//!
//! `capsd` has no right to build a sandbox. systemd starts `cap task run` for it, which has
//! all that is needed and clears up when the task ends (`DESIGN.md` ADR-83).

use crate::client::SOCKET_VARIABLE;
use crate::init_failed;
use okham_core::auth::task_slice;
use okham_core::ids::TaskId;
use okham_core::ipc::parse_json;
use okham_databus::error::ErrorEnvelope;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Has `cap` do something as root, outside of `capsd`.
pub trait Starter: Send + Sync {
    /// Start a task and do not wait for it.
    ///
    /// # Errors
    ///
    /// Fails when nothing was started.
    fn start(&self, task: &TaskId, manifest: &str, command: &[String])
        -> Result<(), ErrorEnvelope>;

    /// The task has its token, so its `cap` has read the manifest.
    fn started(&self, task: &TaskId);

    /// Why a task that was started is not there any more, if that is so.
    fn failure(&self, task: &TaskId) -> Option<ErrorEnvelope>;

    /// Take away what a task has left whose `cap` was killed.
    fn clear(&self, task: &TaskId);
}

/// With systemd.
#[derive(Debug)]
pub struct Systemd {
    /// The program `cap`.
    pub cap: PathBuf,
    /// Where the manifests are until `cap` has read them. Only root may enter it.
    pub manifests: PathBuf,
    /// Where `cap` finds this `capsd`.
    pub socket: PathBuf,
}

/// The unit of the `cap` of a task. It is not in the slice of the task, which has only what
/// the task itself runs.
pub fn unit(task: &TaskId) -> String {
    task_slice(task)
        .replace("okham-", "okhamrun-")
        .replace(".slice", ".service")
}

impl Systemd {
    fn manifest(&self, task: &TaskId) -> PathBuf {
        self.manifests.join(format!("{task}.json"))
    }

    /// The output of a program that only looks at something.
    fn says(program: &str, args: &[&str]) -> String {
        let output = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output();
        let output = output.map(|output| output.stdout).unwrap_or_default();
        String::from_utf8_lossy(&output).trim().to_string()
    }
}

impl Starter for Systemd {
    fn start(
        &self,
        task: &TaskId,
        manifest: &str,
        command: &[String],
    ) -> Result<(), ErrorEnvelope> {
        let failed = |error: std::io::Error| init_failed(&format!("No task: {error}."));
        match std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&self.manifests)
        {
            Err(error) if error.kind() != ErrorKind::AlreadyExists => return Err(failed(error)),
            _ => {}
        }
        let file = self.manifest(task);
        let mut options = OpenOptions::new();
        let to = options
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&file);
        to.and_then(|mut to| to.write_all(manifest.as_bytes()))
            .map_err(failed)?;
        let output = Command::new("systemd-run")
            .args(["--quiet", "--collect", "--service-type=exec"])
            .arg(format!("--unit={}", unit(task)))
            // Otherwise it is the command line, which anyone can read.
            .arg("--description=okham task")
            .arg(format!(
                "--setenv={SOCKET_VARIABLE}={}",
                self.socket.display()
            ))
            .arg("--")
            .arg(&self.cap)
            .args(["task", "run"])
            .arg(format!("--manifest={}", file.display()))
            .arg("--")
            .args(command)
            .stdin(Stdio::null())
            .output()
            .map_err(failed)?;
        if output.status.success() {
            return Ok(());
        }
        let _ = std::fs::remove_file(file);
        let why = String::from_utf8_lossy(&output.stderr);
        Err(init_failed(&format!("systemd-run failed: {}", why.trim())))
    }

    fn started(&self, task: &TaskId) {
        let _ = std::fs::remove_file(self.manifest(task));
    }

    fn failure(&self, task: &TaskId) -> Option<ErrorEnvelope> {
        let unit = unit(task);
        if !matches!(
            &*Self::says("systemctl", &["is-active", &unit]),
            "inactive" | "failed"
        ) {
            return None;
        }
        self.started(task);
        let log = [
            "--quiet",
            "--no-pager",
            "--output=cat",
            "--lines=20",
            "--unit",
            &unit,
        ];
        let log = Self::says("journalctl", &log);
        let own = |line: &str| ErrorEnvelope::from_json(&parse_json(line).ok()?);
        let error = log.lines().rev().find_map(own);
        Some(error.unwrap_or_else(|| {
            init_failed(&format!(
                "The task ended at once. `journalctl -u {unit}` can say more."
            ))
        }))
    }

    fn clear(&self, task: &TaskId) {
        Self::says(
            "systemd-run",
            &[
                "--quiet",
                "--collect",
                "--wait",
                "--description=okham clears up",
                "--",
                &self.cap.to_string_lossy(),
                "--clear",
                task.as_str(),
            ],
        );
    }
}
