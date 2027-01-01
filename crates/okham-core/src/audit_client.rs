//! How a daemon writes to the audit log: through `audit-ingestd` if it is installed, and to a
//! file of its own if not (ST-AUD.8).
//!
//! If `audit-ingestd` is installed and does not answer, nothing goes to the file instead: then
//! whoever stops it could do things that are not in the log. The event fails, and with it the
//! change that it is about.

use crate::audit_sink::LocalJsonlAuditSink;
use crate::ids::Ulid;
use crate::ipc::{
    json_object, parse_json, IpcClient, Json, TransportError, RPC_BUSY, RPC_INVALID_PARAMS,
};
use crate::seams::{AuditEvent, AuditSink, SeamError};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Where `audit-ingestd` listens.
pub const SOCKET: &str = "/run/okham/audit-ingest/audit-ingest.sock";
/// It is installed if this is there.
pub const PROGRAM: &str = "/usr/libexec/okham/audit-ingestd";
/// The largest event. A command can have 1 MiB, and is longer as JSON.
pub const MAX_EVENT: usize = 4 << 20;

/// How long to wait for a daemon that is restarted, as an upgrade does.
const PATIENCE: Duration = Duration::from_secs(3);
/// How long it may take. It gives up a little earlier itself, and says why.
const ANSWER: Duration = Duration::from_secs(8);

/// Sends events to `audit-ingestd`. An event is on the disk when it has answered.
#[derive(Debug)]
pub struct AuditdSink {
    socket: PathBuf,
    patience: Duration,
    /// Names the row of events that comes from here.
    run: Ulid,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The number of the last event, also if it did not get there.
    number: u64,
    /// The number of the last one that did.
    arrived: u64,
    /// It did not answer the last time, so nobody waits for it again.
    is_down: bool,
}

impl AuditdSink {
    /// Send to the daemon that listens at `socket`.
    pub fn new(socket: &Path) -> Self {
        Self {
            socket: socket.to_path_buf(),
            patience: PATIENCE,
            run: Ulid::generate(),
            state: Mutex::default(),
        }
    }

    /// Wait at most so long for a daemon that is not there.
    pub fn with_patience(mut self, patience: Duration) -> Self {
        self.patience = patience;
        self
    }

    fn send(&self, event: Json) -> Result<(), TransportError> {
        // One after the other, so that the numbers arrive in order.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.number += 1;
        let number = |number: u64| Json::Integer(number.into());
        let params = json_object([
            ("event", event),
            ("run", self.run.to_string().into()),
            ("number", number(state.number)),
            ("after", number(state.arrived)),
        ]);
        let started = Instant::now();
        let error = loop {
            // A new connection each time: a daemon that was started again is no special case,
            // and nobody holds one that others need.
            let sent = IpcClient::with_limit(&self.socket, MAX_EVENT).and_then(|client| {
                let mut client = client.with_timeout(ANSWER)?;
                client.call("audit.append", Some(params.clone()))
            });
            let error = match sent {
                Ok(_) => {
                    state.arrived = state.number;
                    state.is_down = false;
                    return Ok(());
                }
                Err(error) => error,
            };
            // It can have written the event and gone away before it said so. Then the log has
            // it twice, with the same `event_id`, which is better than not at all.
            let again = match &error {
                TransportError::Remote { code, .. } => *code == RPC_BUSY,
                TransportError::Io { .. } => true,
                TransportError::Eof | TransportError::IncompleteFrame => true,
                _ => false,
            };
            if !again || state.is_down || started.elapsed() >= self.patience {
                break error;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        state.is_down = !matches!(error, TransportError::Remote { .. });
        if !state.is_down {
            // It knows the number.
            state.arrived = state.number;
        }
        Err(error)
    }
}

fn failed(error: TransportError) -> SeamError {
    SeamError::Unavailable(match error {
        // It gets into a sentence.
        TransportError::Remote { message, .. } => message.trim_end_matches('.').to_string(),
        error => format!(
            "audit-ingestd does not answer ({error}), `systemctl status audit-ingestd` says why"
        ),
    })
}

impl AuditSink for AuditdSink {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.send(event.to_json()).map_err(failed)
    }
}

/// Open the audit log of a daemon. Without `audit-ingestd` it is the file `own`, and a new one
/// begins before that gets larger than `max_bytes`.
///
/// # Errors
///
/// Fails when that file is needed and cannot be opened.
pub fn open(own: &Path, max_bytes: u64) -> std::io::Result<Box<dyn AuditSink>> {
    Installed::at(own).open(own, max_bytes)
}

/// Like [`open`], for what runs before `audit-ingestd` can. It writes to a file, which gets into
/// the audit log with the next event of the daemon with the same `own`.
///
/// # Errors
///
/// Fails when the file cannot be opened.
pub fn open_early(own: &Path) -> std::io::Result<Box<dyn AuditSink>> {
    Installed::at(own).open_early(own)
}

/// Where `audit-ingestd` is, if it is there.
#[derive(Debug, Clone)]
pub struct Installed {
    /// See [`PROGRAM`].
    pub program: PathBuf,
    /// See [`SOCKET`].
    pub socket: PathBuf,
}

impl Installed {
    /// Only for the logs of this system. Who asks for a file elsewhere, as tests do, gets it.
    fn at(own: &Path) -> Self {
        let program = match own.starts_with("/var/log/okham") {
            true => PathBuf::from(PROGRAM),
            false => PathBuf::new(),
        };
        Self {
            program,
            socket: PathBuf::from(SOCKET),
        }
    }

    fn is_there(&self) -> bool {
        self.program.exists()
    }

    /// See [`open`].
    ///
    /// # Errors
    ///
    /// Fails like it.
    pub fn open(&self, own: &Path, max_bytes: u64) -> std::io::Result<Box<dyn AuditSink>> {
        let file = match self.is_there() {
            true => None,
            false => Some(LocalJsonlAuditSink::open(own, max_bytes)?),
        };
        Ok(Box::new(Chosen {
            daemon: AuditdSink::new(&self.socket),
            installed: self.clone(),
            own: own.to_path_buf(),
            max_bytes,
            file: Mutex::new(file),
        }))
    }

    /// See [`open_early`].
    ///
    /// # Errors
    ///
    /// Fails like it.
    pub fn open_early(&self, own: &Path) -> std::io::Result<Box<dyn AuditSink>> {
        let own = match self.is_there() {
            true => early(own),
            false => own.to_path_buf(),
        };
        Ok(Box::new(LocalJsonlAuditSink::open(&own, u64::MAX)?))
    }
}

fn early(own: &Path) -> PathBuf {
    own.with_file_name("early.jsonl")
}

/// Looks for each event whether `audit-ingestd` is installed. Its package can come and go while
/// a daemon runs.
struct Chosen {
    daemon: AuditdSink,
    installed: Installed,
    own: PathBuf,
    max_bytes: u64,
    file: Mutex<Option<LocalJsonlAuditSink>>,
}

impl Chosen {
    /// Send what was written before the daemon could run.
    fn hand_over(&self) -> Result<(), SeamError> {
        let path = early(&self.own);
        let wrong = |error| SeamError::Unavailable(format!("{}: {error}", path.display()));
        let about = match std::fs::symlink_metadata(&path) {
            Err(_) => return Ok(()),
            Ok(about) => about,
        };
        if !about.is_file() {
            return Err(wrong(std::io::Error::other("is no regular file")));
        }
        let text = std::fs::read_to_string(&path).map_err(wrong)?;
        // A line that a crash has cut off is no event.
        for event in text.lines().filter_map(|line| parse_json(line).ok()) {
            match self.daemon.send(event) {
                Err(TransportError::Remote { code, message }) if code == RPC_INVALID_PARAMS => {
                    eprintln!("{}: a line is no event: {message}", path.display());
                }
                sent => sent.map_err(failed)?,
            }
        }
        std::fs::remove_file(&path).map_err(wrong)
    }
}

impl AuditSink for Chosen {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if self.installed.is_there() {
            *file = None;
            self.hand_over()?;
            return self.daemon.append(event);
        }
        if file.is_none() {
            let opened = LocalJsonlAuditSink::open(&self.own, self.max_bytes);
            let opened = opened.map_err(|error| {
                SeamError::Unavailable(format!("{}: {error}", self.own.display()))
            })?;
            *file = Some(opened);
        }
        file.as_ref().map_or(Ok(()), |file| file.append(event))
    }
}
