//! Runs the units of clones without root and systemd. The tests of `okham-rollback` use it
//! too.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use okham_core::ids::Ulid;
use okham_planbus::runner::{capture, slice, End, Job, Outcome, Runner};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// A directory that is gone after the test.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("planbus-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs jobs without systemd: as the user of the test, and with a time limit only.
#[derive(Clone)]
pub struct Plain {
    dir: PathBuf,
    /// Every job that ran.
    pub jobs: Arc<Mutex<Vec<Job>>>,
    /// Slices that something has run in since they were removed.
    pub slices: Arc<Mutex<BTreeSet<String>>>,
}

impl Plain {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            jobs: Arc::default(),
            slices: Arc::default(),
        }
    }

    pub fn units(&self) -> Vec<String> {
        self.jobs
            .lock()
            .unwrap()
            .iter()
            .map(|job| job.unit.clone())
            .collect()
    }
}

impl Runner for Plain {
    fn run(&self, job: &Job) -> Outcome {
        self.jobs.lock().unwrap().push(job.clone());
        self.slices.lock().unwrap().insert(job.slice.clone());
        // Its process group is that of the first `bash`, because `capture` starts a session.
        let start = "echo $$ >\"$1\"; cd \"$2\" || exit 200; shift 2; exec \"$@\"";
        let pid = self.dir.join(&job.unit);
        let limit = job.limits.time_s.expect("every job has a time limit");
        let mut argv: Vec<String> = ["bash", "-c", start, "-"].map(str::to_string).to_vec();
        argv.push(pid.display().to_string());
        argv.push(job.cwd.display().to_string());
        argv.extend(["timeout", "--signal=KILL"].map(str::to_string));
        argv.push(limit.to_string());
        argv.push("env".to_string());
        argv.extend(job.env.iter().map(|(key, value)| format!("{key}={value}")));
        argv.extend_from_slice(&job.argv);
        let (end, output, ms) = capture(&argv, job.keep, None).expect("bash runs");
        let end = match end.exit_code() {
            137 if ms >= limit * 1000 => End::OutOfTime,
            200 => End::NotStarted("no such directory".to_string()),
            code => End::Exited(code),
        };
        Outcome { end, output, ms }
    }

    fn stop(&self, unit: &str) {
        let Ok(pid) = std::fs::read_to_string(self.dir.join(unit)) else {
            return;
        };
        let group = format!("-{}", pid.trim());
        let _ = std::process::Command::new("kill")
            .args(["-9", "--", &group])
            .output();
    }

    fn forget(&self, run: &Ulid) {
        self.slices.lock().unwrap().remove(&slice(run));
    }
}

/// Root in namespaces of its own, as the unit of a clone is.
pub struct Namespaces(pub Plain, pub PathBuf);

/// A small system from parts of this one. In a user namespace the kernel refuses a copy of
/// the whole one, because that would show what lies under its mounts. `$1` is the directory
/// of the test and `$2` that of the program.
const SYSTEM: &str = r#"
set -e
mkdir -p "$1/system"
mount -t tmpfs -o mode=755 system "$1/system"
cd "$1/system"
mkdir old proc sys dev run usr etc
for link in bin sbin lib lib64; do ln -s usr/$link $link; done
for part in /usr /etc "$1" "$2"; do
    mkdir -p ".$part"
    mount --bind "$part" ".$part"
done
mount --rbind /proc proc
mount --rbind /dev dev
mount --rbind /sys sys
/usr/sbin/pivot_root . old
umount -l /old
rmdir /old
cd /
shift 2
exec "$@"
"#;

impl Runner for Namespaces {
    fn run(&self, job: &Job) -> Outcome {
        self.0.jobs.lock().unwrap().push(job.clone());
        self.0.slices.lock().unwrap().insert(job.slice.clone());
        let limit = job.limits.time_s.expect("a time limit");
        // As in `Plain`, for `stop`.
        let pid = self.0.dir.join(&job.unit).display().to_string();
        let start = "echo $$ >\"$1\"; shift; exec \"$@\"";
        let limit_s = limit.to_string();
        let first = [
            "bash",
            "-c",
            start,
            "-",
            &pid,
            "timeout",
            "--signal=KILL",
            &limit_s,
        ];
        let mut argv: Vec<String> = first.map(str::to_string).to_vec();
        argv.push("unshare".to_string());
        let own = "--user --map-root-user --mount --pid --fork --kill-child --mount-proc --net \
                   --ipc --uts sh -c";
        argv.extend(own.split_whitespace().map(str::to_string));
        let program = Path::new(&job.argv[0]).parent().unwrap();
        for word in [
            SYSTEM,
            "sh",
            self.1.to_str().unwrap(),
            program.to_str().unwrap(),
        ] {
            argv.push(word.to_string());
        }
        argv.extend_from_slice(&job.argv);
        let (end, output, ms) = capture(&argv, job.keep, None).expect("unshare runs");
        let end = match end.exit_code() {
            137 if ms >= limit * 1000 => End::OutOfTime,
            code => End::Exited(code),
        };
        Outcome { end, output, ms }
    }

    fn stop(&self, unit: &str) {
        self.0.stop(unit);
    }

    fn forget(&self, run: &Ulid) {
        self.0.forget(run);
    }
}
