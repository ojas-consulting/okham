//! `rollbackd`: the daemon that keeps older states of the system and goes back to them.
//! systemd starts it, see `systemd/rollbackd.service`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    // In the unit of a clone.
    if let Some(code) = okham_planbus::clone::serve_unit(&args) {
        std::process::exit(code);
    }
    if args.iter().any(|arg| arg == "--check") {
        return match daemon::check(args.into_iter()) {
            Ok(None) => ExitCode::SUCCESS,
            Ok(Some(why)) => {
                eprintln!("rollbackd: {why}");
                ExitCode::FAILURE
            }
            // For systemd only this is a failure, see `ExecCondition=`.
            Err(error) => {
                eprintln!("rollbackd: {error}");
                ExitCode::from(255)
            }
        };
    }
    match daemon::run(args.into_iter()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rollbackd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("rollbackd: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod daemon {
    use okham_core::audit_client;
    use okham_core::audit_trail::AuditTrail;
    use okham_core::auth::{AccessPolicy, PeerAuthenticator};
    use okham_core::health::{watchdog_interval, Notifier};
    use okham_core::ipc::IpcServer;
    use okham_databus::spill;
    use okham_planbus::runner::SystemdRunner;
    use okham_rollback::btrfs::Btrfs;
    use okham_rollback::clones::{Clones, Shelf};
    use okham_rollback::driver::{Backend, StorageDriver};
    use okham_rollback::gc;
    use okham_rollback::herald::{self, Herald};
    use okham_rollback::overlay::Overlay;
    use okham_rollback::runner::System;
    use okham_rollback::scope::Scopes;
    use okham_rollback::service::Service;
    use okham_rollback::store::Store;
    use okham_rollback::undo::Keeper;
    use okham_rollback::zfs::Zfs;
    use std::error::Error;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    const USAGE: &str = "usage: rollbackd [--socket=PATH] [--state-dir=DIR] [--pool=DIR] \
                         [--root=DIR] [--backend=auto|btrfs|zfs|overlayfs] [--objstore=SOCKET] \
                         [--ctxmgr=SOCKET] [--audit-log=FILE] [--recover | --check]";

    /// Makes the volumes that undo needs.
    const SETUP: &str = "/usr/share/okham/rollback/setup-volumes";
    /// Then a new file is started.
    const AUDIT_FILE: u64 = 64 << 20;
    /// How often it looks for clones whose time is over, and how full the disk is.
    const TEND: Duration = Duration::from_secs(20);
    /// What `statfs` says.
    const BTRFS: i64 = 0x9123_683E;
    const ZFS: i64 = 0x2FC1_2FC1;

    struct Options {
        socket: PathBuf,
        state: PathBuf,
        pool: PathBuf,
        root: PathBuf,
        backend: Option<Backend>,
        objstore: PathBuf,
        ctxmgr: PathBuf,
        audit: Option<PathBuf>,
        recover: bool,
    }

    fn options(args: impl Iterator<Item = String>) -> Result<Options, String> {
        let mut options = Options {
            socket: okham_planbus::rollback::SOCKET.into(),
            state: "/var/lib/okham/rollback".into(),
            // Not in the runtime directory of the service, which systemd empties.
            pool: "/run/okham/pool".into(),
            root: "/".into(),
            backend: None,
            objstore: okham_databus::cli::OBJSTORE_SOCKET.into(),
            ctxmgr: "/run/okham/ctxmgr.sock".into(),
            audit: None,
            recover: false,
        };
        for arg in args {
            let wrong = || format!("{arg} is not an option. {USAGE}");
            if arg == "--check" {
                continue;
            }
            if arg == "--recover" {
                options.recover = true;
                continue;
            }
            let (name, value) = arg.split_once('=').ok_or_else(wrong)?;
            match name {
                "--socket" => options.socket = value.into(),
                "--state-dir" => options.state = value.into(),
                "--pool" => options.pool = value.into(),
                "--root" => options.root = value.into(),
                "--objstore" => options.objstore = value.into(),
                "--ctxmgr" => options.ctxmgr = value.into(),
                "--audit-log" => options.audit = Some(value.into()),
                "--backend" if value == "auto" => options.backend = None,
                "--backend" => {
                    let backend = Backend::from_name(value).ok_or_else(wrong)?;
                    options.backend = Some(backend);
                }
                _ => return Err(wrong()),
            }
        }
        Ok(options)
    }

    /// The one that fits to the root directory. Without undo nothing starts by itself, because
    /// somebody could rely on it.
    fn backend(options: &Options) -> Result<Backend, String> {
        if let Some(backend) = options.backend {
            return Ok(backend);
        }
        let root = options.root.display();
        let kind = rustix::fs::statfs(&options.root).map_err(|error| format!("{root}: {error}"))?;
        #[allow(clippy::useless_conversion, clippy::unnecessary_fallible_conversions)]
        // it is not i64 on every architecture
        match i64::try_from(kind.f_type).unwrap_or(0) {
            BTRFS => Ok(Backend::Btrfs),
            ZFS => Ok(Backend::Zfs),
            _ => Err(format!(
                "{root} is neither btrfs nor ZFS, so there is no undo. With \
                 --backend=overlayfs there are only clones to try something in"
            )),
        }
    }

    fn named(file: &Path, error: &dyn Error) -> String {
        format!("{}: {error}", file.display())
    }

    /// The list of snapshots, after everything that a crash interrupted is finished. Gives back
    /// how much of that did not work.
    fn keeper(
        driver: &Arc<dyn StorageDriver>,
        options: &Options,
        audit: Option<&AuditTrail>,
    ) -> Result<(Keeper, usize), Box<dyn Error>> {
        if gc::release(&**driver)? {
            eprintln!("rollbackd: the disk is nearly full.");
        }
        std::fs::create_dir_all(&options.state).map_err(|error| named(&options.state, &error))?;
        let database = options.state.join("meta.db");
        let store = Store::open_alone(&database).map_err(|error| named(&database, &error))?;
        let runner = Arc::new(System);
        let mut keeper = Keeper::new(Arc::clone(driver), runner, Scopes::default(), store);
        keeper.watch_clones(&options.state.join("clones"));
        let mut wrong = 0;
        let herald = Herald::new(&options.state, &options.ctxmgr);
        for done in keeper.recover()? {
            Service::recovered(audit, &done);
            match done {
                Ok(undone) => {
                    let id = undone.snapshot_id.as_ref();
                    if let Some(about) = id.and_then(|id| herald::about(keeper.store(), id)) {
                        herald.undone(&undone, &about);
                    }
                    let id = undone.snapshot_id.as_ref().map_or("", |id| id.as_str());
                    eprintln!("rollbackd: finished going back to {id}.");
                    for left in &undone.left {
                        eprintln!("rollbackd: not as it was: {left}");
                    }
                    if let Some(error) = &undone.error {
                        eprintln!("rollbackd: ROLLBACK_ERROR: {error}");
                        wrong += 1;
                    }
                }
                Err(error) => {
                    eprintln!("rollbackd: ROLLBACK_ERROR: {error}");
                    wrong += 1;
                }
            }
        }
        Ok((keeper, wrong))
    }

    /// Whether an undo would never take back the audit log or its own list of states.
    fn ready(options: &Options, backend: Backend) -> Result<(), String> {
        let ready = Scopes::default().ready(&options.root, backend);
        ready.map_err(|why| format!("{why}. {SETUP} makes them"))
    }

    /// Look whether this can work here, and say why not. Nothing is changed.
    pub fn check(args: impl Iterator<Item = String>) -> Result<Option<String>, String> {
        let options = options(args)?;
        let ready = backend(&options).and_then(|backend| ready(&options, backend));
        Ok(ready.err())
    }

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let options = options(args)?;
        let backend = backend(&options)?;
        // Early in the boot there is nothing to do if it was never used.
        let is_new = !options.state.join("meta.db").exists();
        if options.recover && (is_new || backend == Backend::Overlayfs) {
            return Ok(());
        }
        // What was interrupted is finished in any case.
        if !options.recover {
            ready(&options, backend)?;
        }
        let (root, pool, scopes) = (&options.root, &options.pool, Scopes::default());
        let driver: Option<Arc<dyn StorageDriver>> = match backend {
            Backend::Btrfs => Some(Arc::new(Btrfs::open(
                Arc::new(System),
                root,
                pool,
                scopes.clone(),
            )?)),
            Backend::Zfs => Some(Arc::new(Zfs::open(
                Arc::new(System),
                root,
                pool,
                scopes.clone(),
            )?)),
            Backend::Overlayfs => None,
        };
        let audit = match &options.audit {
            None => None,
            Some(file) => {
                // With --recover it runs before all other daemons.
                let sink = match options.recover {
                    true => audit_client::open_early(file),
                    false => audit_client::open(file, AUDIT_FILE),
                };
                let sink = sink.map_err(|error| named(file, &error))?;
                Some(Arc::new(AuditTrail::new(sink)))
            }
        };
        // Before the clones: one that became the system only in part is still needed for that.
        let keeper = match &driver {
            Some(driver) => Some(keeper(driver, &options, audit.as_deref())?),
            None => None,
        };
        if options.recover {
            return match keeper {
                Some((_, wrong)) if wrong > 0 => Err("not everything could be finished".into()),
                _ => Ok(()),
            };
        }
        let keeper = keeper.map(|(keeper, _)| keeper);
        let objstore = options.objstore.clone();
        let shelf: Shelf = Arc::new(move |source: &str| spill::open(&objstore, source));
        let runner = SystemdRunner {
            objstore: Some(options.objstore.clone()),
        };
        let home = options.state.join("clones");
        let copies = driver.clone().map(|driver| (driver, scopes));
        let program = std::env::current_exe()?;
        let clones = Clones::open(
            &home,
            Arc::new(runner),
            &program,
            copies,
            Arc::clone(&shelf),
        );
        let clones = Arc::new(clones.map_err(|error| named(&home, &error))?);
        let driver = driver.unwrap_or_else(|| {
            eprintln!("rollbackd: there is no undo here, only clones to try something in.");
            Arc::new(Overlay::new(Arc::clone(&clones) as _, &home))
        });
        let mut service = Service::new(driver, keeper, clones, shelf, &options.state)?;
        if let Some(audit) = &audit {
            service = service.with_audit(Arc::clone(audit));
        }
        let herald = Herald::new(&options.state, &options.ctxmgr);
        let service = Arc::new(service.with_herald(herald));

        // Whoever can go back to an older state can change every file. So no task may call.
        let mut policy = AccessPolicy::same_user();
        policy.tasks = false;
        let router = Arc::new(service.router());
        let peers = PeerAuthenticator::new(policy);
        let mut server = IpcServer::bind(&options.socket, router, peers)?;
        if let Some(audit) = audit {
            server = server.with_audit(audit);
        }
        std::thread::spawn(move || loop {
            service.tend();
            service.rest(TEND);
        });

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
