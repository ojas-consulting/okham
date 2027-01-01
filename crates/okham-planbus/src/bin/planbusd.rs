//! `planbusd`: the daemon behind `plan`. systemd starts it, see
//! `systemd/planbusd.service`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    // In the unit of an `http` check, as the user of the plan.
    if let [option, url] = &args[..] {
        if option == okham_planbus::check::HTTP_STATUS {
            return match okham_planbus::check::http_status(url) {
                Ok(status) => {
                    println!("{status}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::FAILURE
                }
            };
        }
    }
    // In the unit of a clone, as root.
    if let Some(code) = okham_planbus::clone::serve_unit(&args) {
        std::process::exit(code);
    }
    match daemon::run(args.into_iter()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("planbusd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("planbusd: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod daemon {
    use okham_core::audit_client;
    use okham_core::audit_trail::AuditTrail;
    use okham_core::auth::{user_id, AccessPolicy, PeerAuthenticator};
    use okham_core::health::{watchdog_interval, Notifier};
    use okham_core::ipc::IpcServer;
    use okham_core::seams::CloneBackend;
    use okham_planbus::clone::OverlayClones;
    use okham_planbus::engine::Engine;
    use okham_planbus::grant::Capsd;
    use okham_planbus::lineage::Objstored;
    use okham_planbus::packages::{self, Packages};
    use okham_planbus::rollback::RollbackCloneBackend;
    use okham_planbus::runner::SystemdRunner;
    use okham_planbus::service;
    use okham_planbus::store::Store;
    use std::error::Error;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    const USAGE: &str = "usage: planbusd [--socket=PATH] [--state-dir=DIR] [--allow-user=NAME]... \
                         [--audit-log=FILE] [--objstore=SOCKET] [--strict-checks=yes|no] \
                         [--package-wait=SECONDS] [--confirm=yes|no] [--rollback=SOCKET] \
                         [--caps=SOCKET]";

    /// Then a new file is started.
    const AUDIT_FILE: u64 = 64 << 20;

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let mut socket = PathBuf::from(okham_planbus::SOCKET);
        let mut state_dir = PathBuf::from("/var/lib/okham/planbus");
        let mut objstore = PathBuf::from(okham_databus::cli::OBJSTORE_SOCKET);
        let (mut audit, mut strict) = (None, false);
        let mut patience = packages::PATIENCE;
        let mut confirm = false;
        let mut rollback: Option<PathBuf> = None;
        let mut caps: Option<PathBuf> = None;
        // Root and the user it runs as. Tasks can connect, to be told why not.
        let mut policy = AccessPolicy::same_user();
        for arg in args {
            let wrong = || format!("{arg} is not an option. {USAGE}");
            let (name, value) = arg.split_once('=').ok_or_else(wrong)?;
            match (name, value) {
                ("--socket", _) => socket = value.into(),
                ("--state-dir", _) => state_dir = value.into(),
                ("--objstore", _) => objstore = value.into(),
                ("--allow-user", _) => {
                    policy.host_uids.insert(uid(value)?);
                }
                ("--audit-log", _) => audit = Some(PathBuf::from(value)),
                ("--package-wait", _) => {
                    let seconds = value
                        .parse()
                        .map_err(|_| format!("{name} needs a number of seconds, not {value}"))?;
                    patience = Duration::from_secs(seconds);
                }
                ("--rollback", _) => rollback = Some(value.into()),
                ("--caps", _) => caps = Some(value.into()),
                ("--confirm", "yes") => confirm = true,
                ("--confirm", "no") => confirm = false,
                ("--strict-checks", "yes") => strict = true,
                ("--strict-checks", "no") => strict = false,
                _ => return Err(wrong().into()),
            }
        }
        // Its package need not be there, and on ext4 it does not run.
        if let Some(gone) = rollback.as_ref().filter(|socket| !socket.exists()) {
            let gone = gone.display();
            eprintln!("planbusd: there is no {gone}, so there is no undo.");
            rollback = None;
        }
        let named = |file: &Path, error: &dyn Error| format!("{}: {error}", file.display());
        let database = state_dir.join("state.db");
        let store = Store::open_alone(&database).map_err(|error| named(&database, &error))?;
        let runner = SystemdRunner {
            objstore: Some(objstore.clone()),
        };
        let program = std::env::current_exe()?;
        let locks = packages::LOCKS.map(PathBuf::from).to_vec();
        let home = state_dir.join("clones");
        let clones = match &rollback {
            Some(socket) => {
                Ok(Arc::new(RollbackCloneBackend::new(socket)) as Arc<dyn CloneBackend>)
            }
            None => OverlayClones::open(&home, Arc::new(runner.clone()), &program)
                .map(|clones| Arc::new(clones) as Arc<dyn CloneBackend>),
        };
        let mut engine = Engine::new(store, Box::new(runner), program)
            .strict(strict)
            .confirm(confirm)
            .with_packages(Packages::new(locks, patience))
            // `restart-planbusd` looks for it.
            .with_busy(socket.with_file_name("busy"));
        engine = engine.with_lineage(Arc::new(Objstored::start(objstore)?));
        let apt = PathBuf::from("/usr/share/okham/planbus/apt.conf");
        if apt.exists() {
            engine = engine.with_apt(apt);
        }
        match clones {
            Ok(clones) => engine = engine.with_clones(clones),
            // Everything else works without them, and a dry run says that there are none.
            Err(error) => eprintln!("planbusd: no dry runs: {error}"),
        }
        if let Some(socket) = &rollback {
            engine = engine.with_undo(Arc::new(RollbackCloneBackend::new(socket)));
        }
        if let Some(socket) = caps {
            engine = engine.with_gate(Arc::new(Capsd::at(socket)));
        }
        let mut refusals = None;
        if let Some(file) = audit {
            // Only one sink may have a file open, so those who were refused get another.
            let open = |file: &Path| {
                let sink = audit_client::open(file, AUDIT_FILE);
                sink.map(AuditTrail::new)
                    .map_err(|error| named(file, &error))
            };
            engine = engine.with_audit(open(&file)?);
            refusals = Some(Arc::new(open(&file.with_file_name("refused.jsonl"))?));
        }
        let engine = Arc::new(engine);
        let left = engine.reconcile()?;
        if left > 0 {
            eprintln!("planbusd: {left} plans were running when it was stopped.");
        }
        let router = service::router(&engine);
        let mut server =
            IpcServer::bind(&socket, Arc::new(router), PeerAuthenticator::new(policy))?;
        if let Some(refusals) = refusals {
            server = server.with_audit(refusals);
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

    /// The number of a user of this system.
    fn uid(name: &str) -> Result<u32, Box<dyn Error>> {
        Ok(user_id(name)?.ok_or(format!("there is no user {name:?}"))?)
    }
}
