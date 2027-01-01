//! The sandbox as properties of a systemd service (ST-CAP.2, ST-CAP.3).
//!
//! The task gets a root directory of its own with nothing in it but `/usr`, a few files
//! of `/etc`, and what the manifest names. So whatever else the host has stays out
//! without a rule against it. (`TemporaryFileSystem=/` looks like a shorter way to the
//! same, but systemd 255 ignores it silently.)

use crate::init_failed;
use crate::manifest::{Budgets, Manifest};
use okham_core::auth::{task_slice, OKHAM_SLICE};
use okham_core::ids::TaskId;
use okham_databus::error::{Category, ErrorEnvelope};
use rustix::fs::{flock, FlockOperation};
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Where the control socket and the program that checks the sandbox are, inside.
pub(crate) const CONTROL: &str = "/run/okham/control";
/// Where the sandbox says how the task ended.
pub(crate) const ENDED: &str = "/run/okham/ended";
pub(crate) const LAUNCHER: &str = "/run/okham/cap";

/// The home, working and temporary directory of the task.
pub(crate) const WORK: &str = "/work";

/// The directory with the socket of `objstored`, if the task may ask it.
pub(crate) const OBJSTORE: &str = "/run/okham/objstore";

/// The directory with the socket of `ctxmgrd`, if the task may keep notes.
pub(crate) const CTXMGR: &str = "/run/okham/ctxmgr";

/// Where the sockets of the journal would be.
pub(crate) const JOURNAL: &str = "/run/systemd/journal";

/// What programs need from `/etc` to start at all. No secrets, nothing about users.
const ETC: [&str; 9] = [
    "/etc/alternatives",
    "/etc/ca-certificates",
    "/etc/debian_version",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/os-release",
    "/etc/ssl/certs",
    "/etc/ssl/openssl.cnf",
];

/// `okham-t<ULID>.service`, the only unit in the slice of the task.
pub fn unit(task: &TaskId) -> String {
    task_slice(task).replace(".slice", ".service")
}

/// Where the task is in the control groups.
pub fn control_group(task: &TaskId) -> String {
    format!("/{OKHAM_SLICE}/{}/{}", task_slice(task), unit(task))
}

/// The slice of a task, with the control groups in `cgroups`.
pub(crate) fn slice_dir(cgroups: &Path, task: &TaskId) -> PathBuf {
    cgroups.join(OKHAM_SLICE).join(task_slice(task))
}

/// Stop everything in the slice of a task at once.
pub(crate) fn kill(cgroups: &Path, task: &TaskId) -> Result<(), ErrorEnvelope> {
    let file = slice_dir(cgroups, task).join("cgroup.kill");
    let mut options = std::fs::OpenOptions::new();
    let killed = options.write(true).open(file);
    let killed = killed.and_then(|mut file| file.write_all(b"1"));
    killed.map_err(|error| {
        let (code, category) = match error.kind() {
            io::ErrorKind::NotFound => ("CAP_TASK_NOT_FOUND", Category::NotFound),
            _ => ("CAP_TASK_NOT_STOPPED", Category::Io),
        };
        let message = format!("The task {task} cannot be stopped: {error}.");
        let hint = "Is it running, and is this root?";
        ErrorEnvelope::new(code, category, &message, hint).exit(1)
    })
}

/// How long to go on until a task that was stopped is gone.
const ENDS: Duration = Duration::from_secs(10);

/// Go on with stopping a task until its `cap` has cleared up. Once is not enough: a `cap` that
/// was about to start its command does so after that. Gives back whether all is gone. If not,
/// its `cap` was killed, or hangs.
pub(crate) fn see_it_end(cgroups: &Path, tasks: &Path, task: &TaskId) -> bool {
    let place = tasks.join(task.as_str());
    let end = Instant::now() + ENDS;
    while place.exists() {
        // An error means that the control group has gone meanwhile.
        let _ = kill(cgroups, task);
        if left_of(tasks, task).is_some() || Instant::now() >= end {
            return !place.exists();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

fn percent(budgets: &Budgets) -> String {
    let hundredths = (budgets.cpu_s.saturating_mul(10_000) / budgets.wall_time_s).max(10);
    format!("{}.{:02}%", hundredths / 100, hundredths % 100)
}

/// Every property of the service, for `systemd-run -p`.
///
/// `dir` is the directory of the task on the host and `launcher` this program.
/// `apparmor` says whether there is a profile for it.
pub fn properties(
    manifest: &Manifest,
    dir: &Path,
    launcher: &Path,
    apparmor: bool,
) -> Vec<(String, String)> {
    let mut all: Vec<(String, String)> = Vec::new();
    let mut set = |key: &str, value: &str| all.push((key.to_string(), value.to_string()));

    // Who it is: a user of its own that owns nothing, with no way to become another.
    set("DynamicUser", "yes");
    set("NoNewPrivileges", "yes");
    set("CapabilityBoundingSet", "");
    set("AmbientCapabilities", "");
    set("RestrictSUIDSGID", "yes");
    set("UMask", "0077");

    // What it sees.
    let root = dir.join("root");
    set("RootDirectory", &root.to_string_lossy());
    set("MountAPIVFS", "yes");
    set("ProtectSystem", "strict");
    set("PrivateDevices", "yes");
    set("ProtectProc", "invisible");
    set("ProcSubset", "pid");
    set("ProtectControlGroups", "yes");
    set("ProtectKernelTunables", "yes");
    set("ProtectKernelModules", "yes");
    set("ProtectKernelLogs", "yes");
    set("ProtectClock", "yes");
    set("ProtectHostname", "yes");
    set("WorkingDirectory", WORK);
    // In memory, so that they count for the task.
    let size = (manifest.budgets.mem_mb / 2).max(1);
    let noexec = if manifest.programs.is_some() {
        ",noexec"
    } else {
        ""
    };
    for place in [WORK, "/dev/shm"] {
        let place = format!("{place}:mode=1777,nosuid,nodev,size={size}M{noexec}");
        set("TemporaryFileSystem", &place);
    }
    // `DynamicUser` puts these two on the disk of the host, where nothing limits them.
    // Only a bind mount wins against that. `TMPDIR` says where to go instead.
    let empty = dir.join("empty");
    for place in ["/tmp", "/var/tmp"] {
        set("BindReadOnlyPaths", &format!("{}:{place}", empty.display()));
    }
    match &manifest.programs {
        None => set("BindReadOnlyPaths", "/usr"),
        // Without libraries nothing runs. There are some programs among them, too.
        Some(programs) => {
            for part in ["lib", "lib32", "lib64", "share"] {
                set("BindReadOnlyPaths", &format!("-/usr/{part}"));
            }
            for program in programs {
                set("BindReadOnlyPaths", program);
            }
        }
    }
    for file in ETC {
        set("BindReadOnlyPaths", &format!("-{file}"));
    }
    set(
        "BindReadOnlyPaths",
        &format!("{}:{CONTROL}", dir.join("control").display()),
    );
    set(
        "BindReadOnlyPaths",
        &format!("{}:{ENDED}", dir.join("ended").display()),
    );
    set(
        "BindReadOnlyPaths",
        &format!("{}:{LAUNCHER}", launcher.display()),
    );
    // Only systemd knows why a task ended. It tells the commands of `ExecStopPost`.
    set("ExecStopPost", &format!("{LAUNCHER} --ended"));
    if apparmor {
        set("AppArmorProfile", &crate::apparmor::name(&manifest.task_id));
    }
    if manifest.objstore {
        set("BindReadOnlyPaths", OBJSTORE);
    }
    if manifest.ctxmgr {
        // Without notes the work can still be done.
        set("BindReadOnlyPaths", &format!("-{CTXMGR}"));
    }
    for mount in &manifest.mounts {
        let how = if mount.writable {
            "BindPaths"
        } else {
            "BindReadOnlyPaths"
        };
        set(how, &mount.path);
    }
    if manifest.programs.is_some() {
        // It must not bring programs of its own. "+" means the root directory of the
        // task. Without it these are paths of the host, and nothing would happen.
        for place in manifest.mounts.iter().map(|mount| mount.path.as_str()) {
            set("NoExecPaths", &format!("+{place}"));
        }
        set("NoExecPaths", "+/run");
    }

    // Since version 257 systemd puts the sockets of the journal into every root directory.
    // A task must not write to the log of the system. Earlier versions have nothing there.
    set("InaccessiblePaths", &format!("-+{JOURNAL}"));

    // Whom it can talk to: nobody. The way out goes through the control socket.
    set("PrivateNetwork", "yes");
    set("PrivateIPC", "yes");
    set("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6");

    // What it can ask of the kernel: `okham-default-v1`.
    set("SystemCallArchitectures", "native");
    set("SystemCallErrorNumber", "EPERM");
    set("SystemCallFilter", "@system-service");
    set(
        "SystemCallFilter",
        "~@clock @cpu-emulation @debug @keyring @module @mount @obsolete @privileged @raw-io \
         @reboot @swap bpf io_uring_enter io_uring_register io_uring_setup perf_event_open \
         userfaultfd",
    );
    set("RestrictNamespaces", "yes");
    set("RestrictRealtime", "yes");
    set("LockPersonality", "yes");
    set("KeyringMode", "private");

    // How much it gets.
    let budgets = &manifest.budgets;
    set("MemoryMax", &format!("{}M", budgets.mem_mb));
    set("MemorySwapMax", "0");
    set("TasksMax", &budgets.pids.to_string());
    set("CPUQuota", &percent(budgets));
    set("RuntimeMaxSec", &format!("{}s", budgets.wall_time_s));
    set("LimitCORE", "0");
    set("OOMPolicy", "kill");
    // When the command ends or is stopped, so does all that it started.
    set("KillMode", "control-group");
    set("KillSignal", "SIGKILL");
    all
}

/// The directory of a running task on the host. Only root can enter it.
///
/// It is locked for as long as its `cap` lives. The kernel lets go of the lock when the
/// process ends, whatever ended it, so a directory without a lock belongs to a dead one.
#[derive(Debug)]
pub(crate) struct Place {
    dir: PathBuf,
    _lock: File,
}

/// Lock a directory until the file is closed. Programs that are started do not inherit it.
fn lock(dir: &Path, how: FlockOperation) -> io::Result<File> {
    let file = File::open(dir)?;
    flock(&file, how)?;
    Ok(file)
}

/// The directory of a task whose `cap` was killed. `None` if it lives, or if there is none.
pub(crate) fn left_of(tasks: &Path, task: &TaskId) -> Option<(PathBuf, File)> {
    let dir = tasks.join(task.as_str());
    let lock = lock(&dir, FlockOperation::NonBlockingLockExclusive).ok()?;
    Some((dir, lock))
}

/// The tasks whose `cap` was killed before it could clear up.
fn dead(tasks: &Path) -> io::Result<Vec<(TaskId, PathBuf)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(tasks)? {
        let entry = entry?;
        let name = entry.file_name();
        let task = name.to_str().map(TaskId::parse_canonical);
        let Some(Ok(task)) = task else { continue };
        // An error means that it is running, or that it has just cleared up itself.
        if task.is_ulid() && lock(&entry.path(), FlockOperation::NonBlockingLockExclusive).is_ok() {
            found.push((task, entry.path()));
        }
    }
    Ok(found)
}

impl Place {
    /// Make the directory with the task's own root in it. Before that, `clear` gets every
    /// dead task with its directory, to take away what is left of it.
    pub fn create(
        tasks: &Path,
        manifest: &Manifest,
        clear: impl Fn(&TaskId, &Path),
    ) -> Result<Self, ErrorEnvelope> {
        for mount in &manifest.mounts {
            check(&mount.path)?;
        }
        let failed = |error: io::Error| init_failed(&format!("No place for the task: {error}."));
        std::fs::create_dir_all(tasks).map_err(failed)?;
        // One at a time, or another `cap` could take a directory that is not locked yet for
        // that of a dead task.
        let _alone = lock(tasks, FlockOperation::LockExclusive).map_err(failed)?;
        for (task, dir) in dead(tasks).map_err(failed)? {
            clear(&task, &dir);
        }
        let dir = tasks.join(manifest.task_id.as_str());
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(running(&manifest.task_id));
            }
            made => made.map_err(failed)?,
        }
        let _lock = lock(&dir, FlockOperation::NonBlockingLockExclusive).map_err(failed)?;
        let place = Self { dir, _lock };
        place.fill().map_err(failed)?;
        Ok(place)
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    fn fill(&self) -> io::Result<()> {
        let root = self.dir.join("root");
        std::fs::create_dir(self.dir.join("empty"))?;
        for dir in [
            "", "usr", "etc", "var", "var/tmp", "tmp", "run", "work", "proc", "sys", "dev",
        ] {
            let dir = root.join(dir);
            std::fs::create_dir_all(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
        }
        for link in ["bin", "sbin", "lib", "lib32", "lib64", "libx32"] {
            if Path::new("/usr").join(link).is_dir() {
                std::os::unix::fs::symlink(format!("usr/{link}"), root.join(link))?;
            }
        }
        let files = [
            ("hosts", "127.0.0.1 localhost\n::1 localhost\n"),
            (
                "passwd",
                "root:x:0:0::/:/usr/sbin/nologin\nnobody:x:65534:65534::/:/usr/sbin/nologin\n",
            ),
            ("group", "root:x:0:\nnogroup:x:65534:\n"),
        ];
        for (name, content) in files {
            let file = root.join("etc").join(name);
            std::fs::write(&file, content)?;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A link could lead to a place that the manifest may not name.
fn check(path: &str) -> Result<(), ErrorEnvelope> {
    let real = std::fs::canonicalize(path)
        .map_err(|error| init_failed(&format!("{path} is not there: {error}.")))?;
    if real == Path::new(path) {
        Ok(())
    } else {
        let real = real.display();
        Err(init_failed(&format!(
            "{path} is a link. Its real path is {real}."
        )))
    }
}

pub(crate) fn running(task: &TaskId) -> ErrorEnvelope {
    ErrorEnvelope::new(
        "CAP_TASK_EXISTS",
        Category::Conflict,
        &format!("The task {task} is running already."),
        "Leave \"task_id\" out of the manifest to get a new one.",
    )
    .exit(1)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn manifest() -> Manifest {
        let id = TaskId::generate();
        let text = format!(
            r#"{{"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z",
                "task_id": "{id}"}}"#
        );
        Manifest::parse(&text, 0).unwrap()
    }

    #[test]
    fn only_dead_tasks_are_cleared() {
        let tasks = std::env::temp_dir().join(format!("cap-dead-{}", std::process::id()));
        let (running, dead, new) = (manifest(), manifest(), manifest());
        let nothing = |task: &TaskId, _: &Path| panic!("{task} is not dead");
        let place = Place::create(&tasks, &running, nothing).unwrap();
        std::fs::create_dir(tasks.join(dead.task_id.as_str())).unwrap();
        std::fs::create_dir(tasks.join("not-a-task")).unwrap();

        let cleared = RefCell::new(Vec::new());
        let other = Place::create(&tasks, &new, |task, dir| {
            cleared.borrow_mut().push(task.as_str().to_string());
            std::fs::remove_dir_all(dir).unwrap();
        });
        assert_eq!(cleared.into_inner(), [dead.task_id.as_str()]);
        assert!(place.path().join("root").exists());

        let again = Place::create(&tasks, &running, nothing).unwrap_err();
        assert_eq!(again.code.as_str(), "CAP_TASK_EXISTS");
        drop((place, other));
        assert!(!tasks.join(running.task_id.as_str()).exists());
        std::fs::remove_dir_all(&tasks).unwrap();
    }
}
