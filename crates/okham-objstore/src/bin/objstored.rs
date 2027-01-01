//! `objstored`: the daemon behind `obj`. systemd starts it, see
//! `systemd/objstored.service`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--worker") {
        return match okham_objstore::worker::main() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    match daemon::run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("objstored: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("objstored: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod daemon {
    use okham_caps::client;
    use okham_core::audit_client;
    use okham_core::audit_trail::AuditTrail;
    use okham_core::auth::{user_id, AccessPolicy, PeerAuthenticator};
    use okham_core::health::{watchdog_interval, Notifier};
    use okham_core::ipc::IpcServer;
    use okham_objstore::handles::{default_quota, Store};
    use okham_objstore::service::Service;
    use okham_objstore::tables;
    use okham_objstore::worker::Workers;
    use std::error::Error;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    const USAGE: &str = "usage: objstored [--socket=PATH] [--state-dir=DIR] [--allow-uid=UID]... \
                         [--handle-ttl=SECONDS] [--handle-quota=BYTES] \
                         [--handle-free=PERCENT] \
                         [--task-tables=TABLE,...] [--audit-log=FILE] [--caps-socket=PATH] \
                         [--plane-user=NAME]...";

    /// Then a new file is started.
    const AUDIT_FILE: u64 = 64 << 20;

    /// Look for expired handles at least this often.
    const CLEAN_EVERY: Duration = Duration::from_secs(600);

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let mut socket = PathBuf::from("/run/okham/objstore/objstore.sock");
        let mut state_dir = PathBuf::from("/var/lib/okham/objstore");
        let mut ttl = Duration::from_secs(6 * 3600);
        let mut quota = None;
        let mut keep_free = 10;
        let mut task_tables = String::new();
        let mut audit = None;
        let mut planes = Vec::new();
        let mut caps = PathBuf::from(client::SOCKET);
        // Tasks, root and the user it runs as.
        let mut policy = AccessPolicy::same_user();
        for arg in args {
            let wrong = |error: &dyn std::fmt::Display| format!("{arg}: {error}");
            let number = |value: &str| value.parse::<u64>().map_err(|error| wrong(&error));
            let (name, value) = arg.split_once('=').ok_or_else(|| wrong(&USAGE))?;
            match name {
                "--socket" => socket = value.into(),
                "--state-dir" => state_dir = value.into(),
                "--allow-uid" => {
                    let uid = value.parse().map_err(|error| wrong(&error))?;
                    policy.host_uids.insert(uid);
                }
                // A package can name a user that another package makes.
                "--plane-user" => {
                    if let Some(uid) = user_id(value)? {
                        policy.host_uids.insert(uid);
                        planes.push(uid);
                    }
                }
                "--handle-ttl" => ttl = Duration::from_secs(number(value)?),
                "--handle-quota" => quota = Some(number(value)?),
                "--handle-free" => {
                    keep_free = number(value)?;
                    if keep_free >= 100 {
                        return Err(wrong(&"this is in percent, below 100").into());
                    }
                }
                "--audit-log" => audit = Some(PathBuf::from(value)),
                "--caps-socket" => caps = value.into(),
                "--task-tables" => task_tables = value.to_string(),
                _ => return Err(wrong(&USAGE).into()),
            }
        }
        let open = || {
            std::fs::create_dir_all(&state_dir)?;
            let quota = quota.map_or_else(|| default_quota(&state_dir), Ok)?;
            Store::open(&state_dir, ttl, quota)
        };
        let store = open().map_err(|error| format!("{}: {error}", state_dir.display()))?;
        let store = store.keep_free(keep_free);
        let cleaner = store.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(ttl.clamp(Duration::from_secs(1), CLEAN_EVERY));
            cleaner.clean();
        });
        // This link names the running program even after an upgrade replaced the file.
        let workers = Workers::new(Path::new("/proc/self/exe"));
        let told = caps.clone();
        let service = Service::new(tables::system(), store)
            .with_workers(workers)
            .with_planes(planes)
            .with_permits(move |pid, token| client::validate(&caps, pid, token))
            .with_observer(move |task, level| client::observe(&told, task, level))
            .allow_tasks(&task_tables)
            .map_err(|error| format!("--task-tables={task_tables}: {error}"))?;
        let audit = match audit {
            None => None,
            Some(file) => {
                let sink = audit_client::open(&file, AUDIT_FILE)
                    .map_err(|error| format!("{}: {error}", file.display()))?;
                Some(Arc::new(AuditTrail::new(sink)))
            }
        };
        let service = match &audit {
            Some(audit) => service.with_audit(Arc::clone(audit)),
            None => service,
        };
        let router = service.router();
        let mut server =
            IpcServer::bind(&socket, Arc::new(router), PeerAuthenticator::new(policy))?;
        if let Some(audit) = audit {
            server = server.with_audit(audit);
        }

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
