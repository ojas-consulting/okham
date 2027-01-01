//! Steps that change packages wait for each other (ST-PLN.8).
//!
//! `apt-get` gives up at once when another one is running, and the plan would fail. So such
//! steps have a queue, over all plans. Who has its turn also waits for programs that are not
//! from a plan, such as Debian's own updates: `dpkg` and `apt` lock files, and
//! [`Packages::enter`] looks at these.

use crate::plan::{Impact, Run, Step};
use rustix::process::{fcntl_getlk, Flock, FlockOffsetType, FlockType};
use std::collections::VecDeque;
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// What `dpkg`, `apt-get install` and `apt-get update` lock.
pub const LOCKS: [&str; 3] = [
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
];

/// How long a step waits, if nobody says anything else.
pub const PATIENCE: Duration = Duration::from_secs(300);

/// How often to look for a lock or a cancelled plan while waiting.
const AGAIN: Duration = Duration::from_millis(100);

/// Commands of `apt` and `apt-get` that change nothing which is locked.
const LOOKS: [&str; 10] = [
    "list",
    "show",
    "search",
    "policy",
    "depends",
    "rdepends",
    "changelog",
    "download",
    "indextargets",
    "help",
];
/// Options with which they change nothing.
const SIMULATES: [&str; 9] = [
    "-s",
    "--simulate",
    "--just-print",
    "--dry-run",
    "--recon",
    "--no-act",
    "--print-uris",
    "--version",
    "--help",
];
/// What `dpkg` does with a lock.
const CHANGES: [&str; 14] = [
    "-i",
    "--install",
    "--unpack",
    "--configure",
    "--triggers-only",
    "-r",
    "--remove",
    "-P",
    "--purge",
    "--set-selections",
    "--clear-selections",
    "--merge-avail",
    "--add-architecture",
    "--remove-architecture",
];

/// Whether a step changes packages, as far as the plan shows it. What a script does cannot be
/// seen here, so a plan can say `"impact_class": "system_package"`.
pub fn changes_packages(step: &Step) -> bool {
    if step.impact_class == Some(Impact::SystemPackage) {
        return true;
    }
    commands(&step.run)
        .iter()
        .any(|words| command_changes(words))
}

/// The words of every command in a step, as far as that can be told without a shell.
pub(crate) fn commands(run: &Run) -> Vec<Vec<&str>> {
    match run {
        Run::Argv(argv) => vec![argv.iter().map(String::as_str).collect()],
        Run::Shell(line) => {
            let ends = [';', '&', '|', '(', ')', '\n', '`'];
            let words = |one| {
                let words = str::split(one, |c: char| c.is_whitespace() || c == '\'' || c == '"');
                words.filter(|word| !word.is_empty()).collect()
            };
            line.split(ends).map(words).collect()
        }
    }
}

/// The name of a program without its directory.
pub(crate) fn program(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or("")
}

fn command_changes(words: &[&str]) -> bool {
    words.iter().enumerate().any(|(at, word)| {
        let rest = &words[at + 1..];
        match program(word) {
            "apt" | "apt-get" | "aptitude" => {
                let known = |list: &[&str]| rest.iter().any(|word| list.contains(word));
                // `ls /etc/apt` has no more words.
                !rest.is_empty() && !known(&SIMULATES) && !known(&LOOKS)
            }
            "dpkg" => rest.iter().any(|word| CHANGES.contains(word)),
            "dpkg-reconfigure" => true,
            _ => false,
        }
    })
}

/// Nobody was ready in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Busy {
    /// Who was in the way: a plan or a process.
    pub who: String,
    /// How long that was.
    pub waited: Duration,
}

#[derive(Debug, Default)]
struct Queue {
    next: u64,
    /// The first one has its turn.
    waiting: VecDeque<(u64, String)>,
}

/// The queue.
#[derive(Debug)]
pub struct Packages {
    queue: Mutex<Queue>,
    moved: Condvar,
    locks: Vec<PathBuf>,
    patience: Duration,
}

impl Default for Packages {
    fn default() -> Self {
        Self::new(Vec::new(), PATIENCE)
    }
}

/// While this exists nobody else has a turn.
#[derive(Debug)]
pub struct Turn<'a> {
    packages: &'a Packages,
    ticket: u64,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut queue = self.packages.queue();
        queue.waiting.retain(|(ticket, _)| *ticket != self.ticket);
        self.packages.moved.notify_all();
    }
}

impl Packages {
    /// Wait no longer than `patience`, also for programs that hold one of these `locks`.
    pub fn new(locks: Vec<PathBuf>, patience: Duration) -> Self {
        Self {
            queue: Mutex::default(),
            moved: Condvar::new(),
            locks,
            patience,
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many have a turn or wait for one.
    pub fn waiting(&self) -> usize {
        self.queue().waiting.len()
    }

    /// Wait for a turn. `who` is the name for the others. It is given at once when the plan
    /// is `cancelled`: then nothing will run.
    ///
    /// # Errors
    ///
    /// Says who was in the way for too long.
    pub fn enter(&self, who: &str, cancelled: &dyn Fn() -> bool) -> Result<Turn<'_>, Busy> {
        let start = Instant::now();
        let mut queue = self.queue();
        let ticket = queue.next;
        queue.next += 1;
        queue.waiting.push_back((ticket, who.to_string()));
        // Gives the place in the queue back, however this ends.
        let turn = Turn {
            packages: self,
            ticket,
        };
        loop {
            let first = queue.waiting.front().filter(|(first, _)| *first != ticket);
            let in_the_way = match first {
                Some((_, plan)) => Some(plan.clone()),
                None => self.holder(),
            };
            let Some(in_the_way) = in_the_way.filter(|_| !cancelled()) else {
                drop(queue);
                return Ok(turn);
            };
            let waited = start.elapsed();
            if waited >= self.patience {
                // `turn` needs the queue when it goes.
                drop(queue);
                return Err(Busy {
                    who: in_the_way,
                    waited,
                });
            }
            let left = AGAIN.min(self.patience - waited);
            let woken = self.moved.wait_timeout(queue, left);
            queue = woken.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// The process that has one of the locks. A file that is not there is not locked.
    fn holder(&self) -> Option<String> {
        let wanted = Flock {
            start: 0,
            length: 0,
            pid: None,
            typ: FlockType::WriteLock,
            offset_type: FlockOffsetType::Set,
        };
        let pid = self.locks.iter().find_map(|path| {
            let file = File::open(path).ok()?;
            fcntl_getlk(&file, &wanted).ok().flatten()
        })?;
        let pid = pid.pid.map_or(0, |pid| pid.as_raw_nonzero().get());
        let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        Some(match name.trim() {
            "" => format!("process {pid}"),
            name => format!("process {pid} ({name})"),
        })
    }
}
