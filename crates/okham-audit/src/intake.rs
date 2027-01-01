//! Events on their way to the disk (ST-AUD.5).
//!
//! Who changes something waits until it is on the disk, and is refused if it cannot be
//! written: then the change must not happen. Who only reads never waits. If there is no room
//! for such an event it is counted, and as soon as there is room again the log says how many
//! are missing and from whom.
//!
//! All that arrives during one write goes to the disk with the next one, so many callers
//! together wait for one `fsync` and not for one each.

use crate::event::Event;
use crate::humanize::draft;
use crate::record::Draft;
use crate::redact::{Redacted, Redactor};
use crate::segments::{FULL, SELF};
use okham_core::ipc::{json_object, Json};
use okham_databus::error::{Category, ErrorEnvelope};
use std::collections::{BTreeMap, VecDeque};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Writes drafts to the disk, in this order.
pub type Write = dyn FnMut(Vec<Draft>) -> Result<(), String> + Send;

/// Whether the disk has room for what is only nice to have.
pub type Room = dyn Fn() -> bool + Send + Sync;

/// What only was read. Everything else, also what nobody knows, counts as a change.
const TELEMETRY: [&str; 5] = [
    "query.asked",
    "egress.allowed",
    "kernel.exec",
    "kernel.connect",
    "kernel.refused",
];

/// Whether an event may be left out if there is no room.
pub fn is_telemetry(event_type: &str) -> bool {
    TELEMETRY.contains(&event_type)
}

/// How much may wait, and for how long.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// So many events may wait. The last tenth is only for changes.
    pub queue: usize,
    /// So many are written at once.
    pub batch: usize,
    /// So long a change waits for the disk.
    pub wait: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            queue: 4_096,
            batch: 256,
            wait: Duration::from_secs(5),
        }
    }
}

/// How it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// Waiting for the disk.
    pub queued: usize,
    /// Written since the start.
    pub written: u64,
    /// Changes that were refused since the start.
    pub failed: u64,
    /// Left out, and not yet named in the log.
    pub missing: u64,
}

struct Waiting {
    draft: Draft,
    /// Who waits for it, if it is a change.
    done: Option<SyncSender<Result<(), String>>>,
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Waiting>,
    /// How many events of whom were left out.
    missing: BTreeMap<String, u64>,
    busy: bool,
    stop: bool,
    written: u64,
    failed: u64,
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
    limits: Limits,
    room: Box<Room>,
}

/// Takes events, and has a thread that writes them.
pub struct Intake {
    shared: Arc<Shared>,
    redactor: Redactor,
    writer: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Intake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Intake")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for a change, but not after `end`. False if it is over.
    fn wait<'a>(
        &self,
        queue: MutexGuard<'a, Queue>,
        end: Instant,
    ) -> (MutexGuard<'a, Queue>, bool) {
        let left = end.saturating_duration_since(Instant::now());
        let waited = self.changed.wait_timeout(queue, left);
        let (queue, _) = waited.unwrap_or_else(PoisonError::into_inner);
        (queue, !left.is_zero())
    }
}

impl Intake {
    /// Start to write with `write`.
    pub fn start(redactor: Redactor, limits: Limits, write: Box<Write>, room: Box<Room>) -> Self {
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            changed: Condvar::new(),
            limits,
            room,
        });
        let writing = Arc::clone(&shared);
        Self {
            shared,
            redactor,
            writer: Some(std::thread::spawn(move || run(&writing, write))),
        }
    }

    /// Take an event that `source` reported. When this returns, a change is on the disk.
    ///
    /// # Errors
    ///
    /// Fails for a change that could not be written in time. It must not happen then.
    pub fn append(&self, event: Event, source: &str) -> Result<(), ErrorEnvelope> {
        // Nothing of the event gets any further with its secrets in it.
        let draft = draft(self.redactor.event(event), source);
        let limits = self.shared.limits;
        if is_telemetry(&draft.event_type) {
            let room = (self.shared.room)();
            let mut queue = self.shared.lock();
            if room && queue.waiting.len() < limits.queue * 9 / 10 {
                queue.waiting.push_back(Waiting { draft, done: None });
                self.shared.changed.notify_all();
            } else {
                *queue.missing.entry(draft.source).or_default() += 1;
            }
            return Ok(());
        }
        let end = Instant::now() + limits.wait;
        let (done, wait) = sync_channel(1);
        let mut queue = self.shared.lock();
        while queue.waiting.len() >= limits.queue {
            let (again, in_time) = self.shared.wait(queue, end);
            queue = again;
            if !in_time {
                queue.failed += 1;
                return Err(unavailable("too many events wait for the disk"));
            }
        }
        queue.waiting.push_back(Waiting {
            draft,
            done: Some(done),
        });
        drop(queue);
        self.shared.changed.notify_all();
        let left = end.saturating_duration_since(Instant::now());
        match wait.recv_timeout(left) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(why)) => Err(unavailable(&why)),
            Err(_) => {
                self.shared.lock().failed += 1;
                Err(unavailable("the disk did not answer in time"))
            }
        }
    }

    /// How it goes.
    pub fn state(&self) -> State {
        let queue = self.shared.lock();
        State {
            queued: queue.waiting.len(),
            written: queue.written,
            failed: queue.failed,
            missing: queue.missing.values().sum(),
        }
    }

    /// Wait until nothing waits any more.
    pub fn settle(&self) {
        let mut queue = self.shared.lock();
        while queue.busy || !queue.waiting.is_empty() {
            queue = self
                .shared
                .wait(queue, Instant::now() + Duration::from_secs(1))
                .0;
        }
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        self.shared.lock().stop = true;
        self.shared.changed.notify_all();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

/// Write what waits, until there is nothing left and `stop` is set.
fn run(shared: &Shared, mut write: Box<Write>) {
    let mut said = None;
    loop {
        let mut queue = shared.lock();
        while queue.waiting.is_empty() && !queue.stop {
            queue = shared
                .wait(queue, Instant::now() + Duration::from_secs(1))
                .0;
            if !queue.missing.is_empty() {
                break;
            }
        }
        if queue.stop && queue.waiting.is_empty() {
            return;
        }
        // What is missing is named before what came after it.
        let missing = match (shared.room)() {
            true => std::mem::take(&mut queue.missing),
            false => BTreeMap::new(),
        };
        let count = queue.waiting.len().min(shared.limits.batch);
        let batch: Vec<_> = queue.waiting.drain(..count).collect();
        if missing.is_empty() && batch.is_empty() {
            continue;
        }
        queue.busy = true;
        drop(queue);
        shared.changed.notify_all();

        let mut drafts: Vec<_> = missing
            .iter()
            .map(|(source, count)| gap(source, *count))
            .collect();
        drafts.extend(batch.iter().map(|waiting| waiting.draft.clone()));
        let count = drafts.len() as u64;
        let written = write(drafts);
        // Once, and not for every event: the journal is often on the same disk.
        if said != written.clone().err() {
            said = written.clone().err();
            match &said {
                Some(why) => eprintln!("audit-ingestd: cannot write the audit log: {why}"),
                None => eprintln!("audit-ingestd: the audit log is written again"),
            }
        }

        let mut queue = shared.lock();
        queue.busy = false;
        match &written {
            Ok(()) => queue.written += count,
            Err(_) => {
                for (source, count) in missing {
                    *queue.missing.entry(source).or_default() += count;
                }
                for waiting in &batch {
                    match waiting.done {
                        Some(_) => queue.failed += 1,
                        None => {
                            let source = waiting.draft.source.clone();
                            *queue.missing.entry(source).or_default() += 1;
                        }
                    }
                }
            }
        }
        drop(queue);
        for waiting in batch {
            if let Some(done) = waiting.done {
                // Who does not wait any more has been told that it failed.
                let _ = done.send(written.clone());
            }
        }
        shared.changed.notify_all();
    }
}

fn gap(source: &str, missing: u64) -> Draft {
    let detail = json_object([
        ("from", source.into()),
        ("missing", Json::Integer(missing.into())),
    ]);
    draft(Redacted::own("audit.gap_detected", detail), SELF)
}

/// What every refusal begins with.
pub(crate) const CANNOT: &str = "This cannot be written into the audit log: ";

fn unavailable(why: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        "AUDIT_UNAVAILABLE",
        Category::Backend,
        &format!("{CANNOT}{why}."),
        match why.contains(FULL) {
            true => "Nothing is changed that is not written down. A person has to make room now, as root, until `df -h /var/log` shows some under Avail: `apt-get clean`, `journalctl --vacuum-size=100M`, or `du -xh / | sort -h | tail` to see what is large.",
            false => "Nothing is changed that is not written down. `systemctl status audit-ingestd` says more.",
        },
    )
    .retryable()
}
