//! `audit-ingestd`: the only program that writes the audit log (ST-AUD.8). systemd starts it,
//! see `systemd/audit-ingestd.service`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match daemon::run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("audit-ingestd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("audit-ingestd: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod daemon {
    use okham_audit::ingest::{Ingest, Own};
    use okham_audit::intake::{Intake, Limits};
    use okham_audit::keys::secret;
    use okham_audit::policy::{self, Policy};
    use okham_audit::redact::Redactor;
    use okham_audit::segments::{free, open_rotated, Segments};
    use okham_core::audit_client::{MAX_EVENT, SOCKET};
    use okham_core::audit_trail::AuditTrail;
    use okham_core::auth::{user_id, AccessPolicy, PeerAuthenticator};
    use okham_core::health::{watchdog_interval, Notifier};
    use okham_core::ipc::{to_json_string, IpcServer};
    use std::error::Error;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    const USAGE: &str = "usage: audit-ingestd [--socket=PATH] [--log=DIR] [--policy=FILE] \
                         [--anchor-file=FILE] [--allow-user=NAME]...";

    /// With less than this free, what only was read is counted and not written.
    const FOR_READS: u64 = 64 << 20;
    /// How often to look for files that are old enough to go.
    const LOOK: Duration = Duration::from_secs(60 * 60);

    /// Says from time to time what the end of the log is, where root of this machine cannot take
    /// it back. That is the journal if it goes to another machine, or a file on one.
    struct Anchors {
        log: Arc<Mutex<Segments>>,
        interval: Duration,
        file: Option<PathBuf>,
        /// When, and the hash of the last record then.
        last: Option<(Instant, String)>,
    }

    impl Anchors {
        fn new(log: &Arc<Mutex<Segments>>, seconds: u64, file: Option<PathBuf>) -> Self {
            Self {
                log: Arc::clone(log),
                interval: Duration::from_secs(seconds),
                file,
                last: None,
            }
        }

        fn tick(&mut self) {
            let last = self.last.as_ref();
            if last.is_some_and(|(when, _)| when.elapsed() < self.interval) {
                return;
            }
            let log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
            let anchor = log.anchor();
            drop(log);
            let result = anchor.and_then(|anchor| {
                let hash = anchor.record_hash.clone();
                // Nothing has happened since.
                if last.is_some_and(|(_, last)| *last == hash) {
                    return Ok(hash);
                }
                let line = to_json_string(&anchor.to_json());
                eprintln!("audit-ingestd: the log ends here: {line}");
                if let Some(path) = &self.file {
                    let file = OpenOptions::new().append(true).create(true).open(path);
                    let written = file.and_then(|mut file| {
                        file.write_all((line + "\n").as_bytes())?;
                        file.sync_data()
                    });
                    written.map_err(|error| format!("{}: {error}", path.display()))?;
                }
                Ok(hash)
            });
            let hash = result.unwrap_or_else(|error| {
                eprintln!("audit-ingestd: no anchor: {error}");
                String::new()
            });
            self.last = Some((Instant::now(), hash));
        }
    }

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let mut socket = PathBuf::from(SOCKET);
        let mut dir = PathBuf::from("/var/log/okham/audit");
        let mut file = PathBuf::from(policy::FILE);
        let mut anchor_file = None;
        // Root and the user it runs as. No task gets in, whatever its user is.
        let mut access = AccessPolicy {
            tasks: false,
            ..AccessPolicy::same_user()
        };
        for arg in args {
            let (name, value) = arg.split_once('=').ok_or(USAGE)?;
            match name {
                "--socket" => socket = value.into(),
                "--log" => dir = value.into(),
                "--policy" => file = value.into(),
                "--anchor-file" => anchor_file = Some(PathBuf::from(value)),
                "--allow-user" => {
                    let uid = user_id(value)?.ok_or(format!("there is no user {value:?}"))?;
                    access.host_uids.insert(uid);
                }
                _ => return Err(USAGE.into()),
            }
        }
        let policy = Policy::load(&file)?;
        let keys = dir.join("keys");
        std::fs::create_dir_all(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        let log = open_rotated(&dir, &keys)?;
        let redactor = Redactor::new(&policy, &secret(&keys.join("salt"))?)?;
        let log = log.with_max_bytes(policy.segment_max_mb << 20);
        let log = Arc::new(Mutex::new(log));
        let mut anchors = Anchors::new(&log, policy.anchor_interval_s, anchor_file);

        let age = Duration::from_secs(policy.human_log_ttl_d.saturating_mul(24 * 60 * 60));
        let mut looked: Option<Instant> = None;
        let writing = Arc::clone(&log);
        let write = move |drafts| {
            let mut log = writing.lock().unwrap_or_else(PoisonError::into_inner);
            log.append(drafts)?;
            if looked.map_or(true, |looked| looked.elapsed() >= LOOK) {
                looked = Some(Instant::now());
                // The events are on the disk. This is about others.
                match log.expire(age) {
                    Ok(0) => {}
                    Ok(files) => eprintln!("audit-ingestd: deleted {files} old files"),
                    Err(error) => eprintln!("audit-ingestd: old files are still there: {error}"),
                }
            }
            for note in log.notes() {
                eprintln!("audit-ingestd: {note}");
            }
            Ok(())
        };
        let room = move || free(&dir) >= FOR_READS;
        let intake = Intake::start(redactor, Limits::default(), Box::new(write), Box::new(room));
        let ingest = Arc::new(Ingest::new(intake));

        let door = PeerAuthenticator::new(access);
        let router = Arc::new(ingest.router());
        let refusals = AuditTrail::new(Box::new(Own(Arc::clone(&ingest))));
        let server =
            IpcServer::with_limit(&socket, router, door, MAX_EVENT)?.with_audit(Arc::new(refusals));

        let notifier = Notifier::from_env()?;
        notifier.ready()?;
        let variable = |name| std::env::var(name).ok();
        let (usec, pid) = (variable("WATCHDOG_USEC"), variable("WATCHDOG_PID"));
        let interval = watchdog_interval(usec.as_deref(), pid.as_deref(), std::process::id());
        std::thread::spawn(move || {
            let mut told = Instant::now();
            loop {
                std::thread::sleep(Duration::from_secs(1));
                ingest.tick();
                anchors.tick();
                if interval.is_some_and(|interval| told.elapsed() >= interval) {
                    told = Instant::now();
                    let _ = notifier.watchdog();
                }
            }
        });
        server.serve()?;
        Ok(())
    }
}
