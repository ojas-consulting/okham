//! `ctxmgrd`: the daemon behind `ctx`. systemd starts it, see `systemd/ctxmgrd.service`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args = std::env::args_os().skip(1);
    match daemon::run(args.map(|arg| arg.to_string_lossy().into_owned())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ctxmgrd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("ctxmgrd: this needs Linux");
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
    use okham_ctxmgr::archive::default_quota;
    use okham_ctxmgr::engine::NoEngine;
    use okham_ctxmgr::engines::{Server, Settings};
    use okham_ctxmgr::kv::Pool;
    use okham_ctxmgr::service::Service;
    use okham_ctxmgr::shelf::Objstore;
    use okham_ctxmgr::store::Store;
    use okham_ctxmgr::tokens::Program;
    use std::error::Error;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const USAGE: &str = "usage: ctxmgrd [--socket=PATH] [--state-dir=DIR] [--allow-user=NAME]... \
                         [--audit-log=FILE] [--objstore=SOCKET] [--caps-socket=PATH] \
                         [--quota=BYTES] [--tokenizer=PROGRAM] [--engine=FILE] \
                         [--every=SECONDS]";

    /// Then a new file is started.
    const AUDIT_FILE: u64 = 64 << 20;
    /// Look after the archives this often.
    const TIDY_EVERY: Duration = Duration::from_secs(600);

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let mut socket = PathBuf::from("/run/okham/ctxmgr/ctxmgr.sock");
        let mut state_dir = PathBuf::from("/var/lib/okham/ctxmgr");
        let mut objstore = PathBuf::from(okham_databus::cli::OBJSTORE_SOCKET);
        let mut caps = PathBuf::from(client::SOCKET);
        let (mut audit, mut quota, mut tokenizer, mut engine) = (None, None, None, None);
        let mut every = Duration::from_secs(10);
        // Tasks, root and the user it runs as.
        let mut policy = AccessPolicy::same_user();
        for arg in args {
            let wrong = |error: &dyn std::fmt::Display| format!("{arg}: {error}");
            let number = |value: &str| value.parse::<u64>().map_err(|error| wrong(&error));
            let (name, value) = arg.split_once('=').ok_or_else(|| wrong(&USAGE))?;
            match name {
                "--socket" => socket = value.into(),
                "--state-dir" => state_dir = value.into(),
                "--objstore" => objstore = value.into(),
                "--caps-socket" => caps = value.into(),
                "--allow-user" => {
                    policy.host_uids.insert(uid(value)?);
                }
                "--audit-log" => audit = Some(PathBuf::from(value)),
                "--quota" => quota = Some(number(value)?),
                "--tokenizer" => tokenizer = Some(value.to_string()),
                "--engine" => engine = Some(Settings::open(&PathBuf::from(value))?),
                "--every" => every = Duration::from_secs(number(value)?.max(1)),
                _ => return Err(wrong(&USAGE).into()),
            }
        }
        let quota = quota.map_or_else(|| default_quota(&state_dir), Ok);
        let quota = quota.map_err(|error| format!("{}: {error}", state_dir.display()))?;
        let mut store = Store::open_alone(&state_dir).map_err(|error| error.message)?;
        if let Some(why) = store.rebuilt() {
            eprintln!("ctxmgrd: the index was made again: {why}");
        }
        store.use_shelf(Box::new(Objstore::new(&objstore)), quota);
        store.follow(Box::new(Objstore::new(&objstore)), "/var/lib/dpkg".as_ref());
        if let Some(program) = tokenizer {
            store.use_counter(Box::new(Program::new(vec![program])));
        }
        let audit = match audit {
            None => None,
            Some(file) => {
                let sink = audit_client::open(&file, AUDIT_FILE)
                    .map_err(|error| format!("{}: {error}", file.display()))?;
                Some(Arc::new(AuditTrail::new(sink)))
            }
        };
        let has_engine = engine.is_some();
        let mut pool = match engine {
            None => Pool::new(Arc::new(NoEngine)),
            Some(settings) => {
                let limits = settings.limits;
                Pool::new(Arc::new(Server::new(settings))).with_limits(limits)
            }
        };
        if let Some(audit) = &audit {
            pool = pool.with_audit(Arc::clone(audit));
        }
        let told = caps.clone();
        let service = Service::new(store, pool)
            .with_permits(move |pid, token| client::validate(&caps, pid, token))
            .with_observer(move |task, level| client::observe(&told, task, level));
        let mut server = IpcServer::bind(
            &socket,
            Arc::new(service.router()),
            PeerAuthenticator::new(policy),
        )?;
        if let Some(audit) = audit {
            server = server.with_audit(audit);
        }

        let notifier = Notifier::from_env()?;
        let variable = |name| std::env::var(name).ok();
        let (usec, pid) = (variable("WATCHDOG_USEC"), variable("WATCHDOG_PID"));
        let watchdog = watchdog_interval(usec.as_deref(), pid.as_deref(), std::process::id());
        service.tick();
        notifier.ready()?;
        if has_engine {
            // Not in the loop below: an engine that hangs is no reason to start ctxmgrd again.
            let service = service.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                service.relieve();
            });
        }
        // One loop for all of it: if it hangs, systemd hears nothing and starts it again.
        std::thread::spawn(move || {
            let mut tidied = Instant::now();
            loop {
                std::thread::sleep(watchdog.map_or(every, |most| every.min(most)));
                service.tick();
                if tidied.elapsed() >= TIDY_EVERY {
                    service.tidy();
                    tidied = Instant::now();
                }
                let _ = notifier.watchdog();
            }
        });
        // SIGTERM ends it at any time: what somebody was told is kept is on the disk.
        server.serve()?;
        Ok(())
    }

    /// The number of a user of this system.
    fn uid(name: &str) -> Result<u32, Box<dyn Error>> {
        Ok(user_id(name)?.ok_or(format!("there is no user {name:?}"))?)
    }
}
