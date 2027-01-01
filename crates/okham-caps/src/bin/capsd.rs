//! `capsd`: gives tasks their tokens and checks them. systemd starts it, see
//! `systemd/capsd.service`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match daemon::run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("capsd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("capsd: this needs Linux");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
mod daemon {
    use okham_caps::broker::{Broker, Routers, CGROUPS};
    use okham_caps::cli::TASKS;
    use okham_caps::client::SOCKET;
    use okham_caps::human::PUBLIC_KEY as HUMAN_KEY;
    use okham_caps::start::Systemd;
    use okham_caps::token::Key;
    use okham_core::audit_client;
    use okham_core::audit_trail::AuditTrail;
    use okham_core::auth::{user_id, AccessPolicy, PeerAuthenticator};
    use okham_core::health::{watchdog_interval, Notifier};
    use okham_core::ipc::IpcServer;
    use rustix::process::geteuid;
    use std::error::Error;
    use std::fs::{DirBuilder, Permissions};
    use std::io::ErrorKind;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    const USAGE: &str =
        "usage: capsd [--socket=PATH] [--key=FILE] [--human-key=FILE] [--cap=FILE] \
                         [--allow-user=NAME]... [--audit-log=FILE]";

    pub fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
        let mut socket = PathBuf::from(SOCKET);
        let mut key = None;
        let mut audit = None;
        let mut cap = PathBuf::from("/usr/local/bin/cap");
        let mut human_key = PathBuf::from(HUMAN_KEY);
        // Root and the user it runs as.
        let same_user = AccessPolicy::same_user();
        let mut daemons = same_user.host_uids.clone();
        for arg in args {
            let (name, value) = arg.split_once('=').ok_or(USAGE)?;
            match name {
                "--socket" => socket = value.into(),
                "--cap" => cap = value.into(),
                "--human-key" => human_key = value.into(),
                "--key" => key = Some(PathBuf::from(value)),
                "--allow-user" => {
                    daemons.insert(uid(value)?);
                }
                "--audit-log" => audit = Some(PathBuf::from(value)),
                _ => return Err(USAGE.into()),
            }
        }
        let key = key.unwrap_or_else(|| socket.with_file_name("token.key"));
        let named = |file: &Path, error| format!("{}: {error}", file.display());
        let signer = Key::open(&key).map_err(|error| named(&key, error))?;
        let starter = Systemd {
            cap,
            manifests: socket.with_file_name("manifests"),
            socket: socket.clone(),
        };
        let mut broker = Broker::new(signer, Path::new(CGROUPS))
            .with_daemons(daemons)
            .with_human_key(human_key)
            .with_starter(Box::new(starter), Path::new(TASKS));
        let mut refusals = None;
        if let Some(file) = audit {
            // `cap` writes to the same file, so nobody may start a new one.
            let open = || audit_client::open(&file, u64::MAX);
            let open = || open().map_err(|error| named(&file, error));
            broker = broker.with_audit(AuditTrail::new(open()?));
            refusals = Some(Arc::new(AuditTrail::new(open()?)));
        }
        let Routers { agents, human } = broker.routers();
        // Everybody may ask a person. For all else the methods look at who it is.
        let everybody = AccessPolicy {
            others: true,
            ..AccessPolicy::default()
        };
        let person = AccessPolicy {
            tasks: false,
            ..same_user
        };
        let door = human_socket(&socket)?;
        let bind = |socket: &Path, router, policy| {
            let door = PeerAuthenticator::new(policy);
            let server = IpcServer::bind(socket, Arc::new(router), door)?;
            Ok::<_, Box<dyn Error>>(match &refusals {
                Some(audit) => server.with_audit(Arc::clone(audit)),
                None => server,
            })
        };
        let server = bind(&socket, agents, everybody)?;
        let human = bind(&door, human, person)?;
        std::thread::spawn(move || {
            let error = human.serve().err();
            eprintln!("capsd: {}: {error:?}", door.display());
            // systemd starts it again. Half of it would look as if it worked.
            std::process::exit(1);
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

    /// The socket for people, in a directory that only this user can enter.
    fn human_socket(socket: &Path) -> Result<PathBuf, Box<dyn Error>> {
        let dir = socket.with_file_name("human");
        let named = |error: std::io::Error| format!("{}: {error}", dir.display());
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(error) if error.kind() != ErrorKind::AlreadyExists => Err(named(error))?,
            _ => {}
        }
        let about = std::fs::symlink_metadata(&dir).map_err(named)?;
        if !about.is_dir() || about.uid() != geteuid().as_raw() {
            return Err(format!("{}: it belongs to somebody else", dir.display()).into());
        }
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).map_err(named)?;
        Ok(dir.join("human.sock"))
    }

    /// The number of a user of this system.
    fn uid(name: &str) -> Result<u32, Box<dyn Error>> {
        Ok(user_id(name)?.ok_or(format!("there is no user {name:?}"))?)
    }
}
