//! `audit-queryd`: the program that reads the audit log for people (ST-AUD.10). systemd starts
//! it, see `systemd/audit-queryd.service`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match daemon::run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("audit-queryd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("audit-queryd: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod daemon {
    use okham_audit::query::{Reader, MAX_FRAME, SOCKET};
    use okham_core::audit_trail::AuditTrail;
    use okham_core::auth::{user_id, AccessPolicy, PeerAuthenticator};
    use okham_core::health::{watchdog_interval, Notifier};
    use okham_core::ipc::{to_json_string, IpcServer};
    use okham_core::seams::{AuditEvent, AuditSink, SeamError};
    use std::error::Error;
    use std::path::PathBuf;
    use std::sync::Arc;

    const USAGE: &str = "usage: audit-queryd [--socket=PATH] [--log=DIR] [--allow-user=NAME]...";

    /// Who reads the log can write nothing into it, so who was refused is in the journal.
    struct Journal;

    impl AuditSink for Journal {
        fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
            let detail = to_json_string(&event.detail);
            eprintln!("audit-queryd: {} {detail}", event.event_type);
            Ok(())
        }
    }

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let mut socket = PathBuf::from(SOCKET);
        let mut dir = PathBuf::from("/var/log/okham/audit");
        // Root and the user it runs as. The log says what everybody did, so no task reads it.
        let mut access = AccessPolicy {
            tasks: false,
            ..AccessPolicy::same_user()
        };
        for arg in args {
            let (name, value) = arg.split_once('=').ok_or(USAGE)?;
            match name {
                "--socket" => socket = value.into(),
                "--log" => dir = value.into(),
                "--allow-user" => {
                    let uid = user_id(value)?.ok_or(format!("there is no user {value:?}"))?;
                    access.host_uids.insert(uid);
                }
                _ => return Err(USAGE.into()),
            }
        }
        let router = Arc::new(Reader::new(&dir).router());
        let door = PeerAuthenticator::new(access);
        let refusals = Arc::new(AuditTrail::new(Box::new(Journal)));
        let server = IpcServer::with_limit(&socket, router, door, MAX_FRAME)?.with_audit(refusals);

        let notifier = Notifier::from_env()?;
        notifier.ready()?;
        let variable = |name| std::env::var(name).ok();
        let (usec, pid) = (variable("WATCHDOG_USEC"), variable("WATCHDOG_PID"));
        let interval = watchdog_interval(usec.as_deref(), pid.as_deref(), std::process::id());
        if let Some(interval) = interval {
            std::thread::spawn(move || loop {
                let _ = notifier.watchdog();
                std::thread::sleep(interval);
            });
        }
        server.serve()?;
        Ok(())
    }
}
