//! An AppArmor profile for every task (ST-CAP.4).
//!
//! The root directory of the task already lacks what the manifest does not name. The
//! profile is a second lock from another part of the kernel: it holds for the case that
//! something gets into the sandbox which should not be there. It also makes the list of
//! programs exact, because it covers those among the libraries, too.
//!
//! The paths are those that the task sees.

use crate::init_failed;
use crate::manifest::Manifest;
use crate::sandbox::{CONTROL, CTXMGR, ENDED, LAUNCHER, OBJSTORE, WORK};
use okham_core::auth::task_slice;
use okham_core::ids::TaskId;
use okham_databus::error::ErrorEnvelope;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// `okham-t<ULID>`, which is also what `aa-status` shows.
pub fn name(task: &TaskId) -> String {
    task_slice(task).replace(".slice", "")
}

/// Whether the kernel has AppArmor.
pub fn available() -> bool {
    std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
        .is_ok_and(|text| text.trim() == "Y")
}

/// The text of the profile. Everything that is not in it is denied. `dir` is the directory
/// of the task on the host.
pub fn profile(manifest: &Manifest, dir: &Path) -> String {
    let name = name(&manifest.task_id);
    let mut rules = String::new();
    let mut rule = |text: &str| {
        let _ = writeln!(rules, "  {text},");
    };

    // Sockets and messages. There is only `lo`, and no one else to send a signal to.
    rule("network unix");
    rule("network inet");
    rule("network inet6");
    rule("unix");
    rule(&format!("signal peer={name}"));
    rule("signal receive peer=unconfined");
    rule(&format!("ptrace (read, readby) peer={name}"));

    // Files that are always there.
    rule("/ r");
    rule("/{etc,run,var}/{,**} r");
    rule("/{tmp,var/tmp}/ r");
    rule("/usr/{,**} mr");
    rule("/dev/{,**/} r");
    rule("/dev/{null,zero,full,random,urandom,tty} rw");
    rule("/dev/shm/{,**} rwkl");
    rule("/{proc,sys}/{,**} r");
    rule("/proc/*/{,task/*/}{comm,oom_score_adj} rw");
    rule(&format!("{WORK}/{{,**}} rwkl"));
    // The kernel knows a socket by the path that it was made with, which is on the host.
    for (inside, outside) in [(CONTROL, "control"), (ENDED, "ended")] {
        rule(&format!("{inside} rw"));
        rule(&format!("\"{}\" rw", dir.join(outside).display()));
    }
    rule(&format!("{LAUNCHER} mrix"));
    if manifest.objstore {
        rule(&format!("{OBJSTORE}/objstore.sock rw"));
    }
    if manifest.ctxmgr {
        rule(&format!("{CTXMGR}/ctxmgr.sock rw"));
    }

    // Files of the manifest, and what may be started.
    let any = manifest.programs.is_none();
    for mount in &manifest.mounts {
        // The names above it. In the sandbox there is nothing else in these directories.
        for above in Path::new(&mount.path).ancestors().skip(1) {
            if above != Path::new("/") {
                rule(&format!("\"{}/\" r", above.display()));
            }
        }
        let write = if mount.writable { "wkl" } else { "" };
        let start = if any { "mix" } else { "" };
        rule(&format!("\"{}{{,/,/**}}\" r{write}{start}", mount.path));
    }
    match &manifest.programs {
        None => {
            rule("/usr/** ix");
            rule(&format!("{WORK}/** mix"));
            rule("/dev/shm/** mix");
        }
        Some(programs) => {
            for program in programs {
                rule(&format!("\"{program}\" ix"));
            }
        }
    }
    // Output goes to files of the host that have no path in here.
    format!("profile {name} flags=(attach_disconnected) {{\n{rules}}}\n")
}

/// A profile in the kernel. Dropping it takes it out.
#[derive(Debug)]
pub(crate) struct Loaded {
    file: PathBuf,
}

impl Loaded {
    /// Give the profile to the kernel. `dir` is the directory of the task on the host.
    pub fn new(dir: &Path, manifest: &Manifest) -> Result<Self, ErrorEnvelope> {
        let file = dir.join("apparmor");
        std::fs::write(&file, profile(manifest, dir))
            .map_err(|error| init_failed(&format!("No AppArmor profile: {error}.")))?;
        let loaded = Self { file };
        // `--replace` also works for a new one.
        loaded.parser("--replace")?;
        Ok(loaded)
    }

    /// The profile that a killed `cap` left in the kernel, if it came that far.
    pub fn left_in(dir: &Path) -> Option<Self> {
        let file = dir.join("apparmor");
        file.exists().then_some(Self { file })
    }

    fn parser(&self, action: &str) -> Result<(), ErrorEnvelope> {
        let output = Command::new("apparmor_parser")
            .args([action, "--skip-cache"])
            .arg(&self.file)
            .stdin(Stdio::null())
            .output();
        let problem = match output {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => String::from_utf8_lossy(&output.stderr).trim().to_string(),
            Err(error) => format!("{error}. Is the package `apparmor` installed?"),
        };
        Err(init_failed(&format!("apparmor_parser failed: {problem}")))
    }
}

impl Drop for Loaded {
    fn drop(&mut self) {
        let _ = self.parser("--remove");
    }
}
