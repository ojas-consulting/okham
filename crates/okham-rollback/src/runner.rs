//! What the drivers and the undo ask this machine for (ST-RLB.3). A test can put something
//! else in its place.

use crate::settings;
use rustix::fs::{renameat_with, syncfs, RenameFlags};
use rustix::time::{clock_gettime, ClockId};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::process::{Command, Stdio};

/// What came out of a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Whether it ended with 0.
    pub ok: bool,
    /// Its output.
    pub out: Vec<u8>,
    /// Its messages.
    pub err: String,
}

/// A name in a directory that is open.
pub type Name<'a> = (BorrowedFd<'a>, &'a OsStr);

/// Runs programs, and knows the machine that they run on.
pub trait Runner: Send + Sync {
    /// Run a program and wait for it. It gets the arguments as they are.
    ///
    /// # Errors
    ///
    /// Fails when it cannot be started.
    fn run(&self, program: &str, args: &[OsString]) -> io::Result<Output>;

    /// Every boot has another one.
    ///
    /// # Errors
    ///
    /// Fails when the kernel does not say.
    fn boot(&self) -> io::Result<String> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        Ok(boot.trim().to_string())
    }

    /// Microseconds since the boot, as systemd counts them.
    fn uptime_us(&self) -> u64 {
        let time = clock_gettime(ClockId::Monotonic);
        u64::try_from(time.tv_sec * 1_000_000 + time.tv_nsec / 1000).unwrap_or(0)
    }

    /// Which start of a unit this is. systemd keeps that for others to read. To ask for it
    /// takes 15 times as long.
    fn invocation(&self, unit: &str) -> Option<String> {
        let link = Path::new("/run/systemd/units").join(format!("invocation:{unit}"));
        Some(std::fs::read_link(link).ok()?.display().to_string())
    }

    /// What somebody can change and no file has, see [`crate::settings`].
    fn settings(&self) -> BTreeMap<String, String> {
        settings::all(self)
    }

    /// Everything in the file system of a directory is on the disk when this returns.
    ///
    /// # Errors
    ///
    /// Fails when it cannot be written.
    fn sync(&self, dir: BorrowedFd<'_>) -> io::Result<()> {
        Ok(syncfs(dir)?)
    }

    /// Give a file another name.
    ///
    /// # Errors
    ///
    /// Fails when the kernel does not do it.
    fn rename(&self, from: Name<'_>, to: Name<'_>, how: RenameFlags) -> io::Result<()> {
        Ok(renameat_with(from.0, from.1, to.0, to.1, how)?)
    }
}

/// This machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Runner for System {
    fn run(&self, program: &str, args: &[OsString]) -> io::Result<Output> {
        let output = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()?;
        Ok(Output {
            ok: output.status.success(),
            out: output.stdout,
            err: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }
}
