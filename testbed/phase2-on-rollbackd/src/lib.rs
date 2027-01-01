//! `okham-planbus`, but its clones are those of `rollbackd`, behind a real socket (ST-RLB.15).
//! With this the tests of Phase 2 that make clones run as they are. The others would only do the
//! same twice.
//!
//! With `OKHAM_ROLLBACKD=SOCKET` the clones are those of `rollbackd.service`, which listens there
//! and is started anew for every test. That is for a machine with btrfs or ZFS at `/`.

#![cfg(target_os = "linux")]

pub use real::*;

/// See [`real::clone`].
pub mod clone {
    pub use real::clone::*;

    use okham_core::auth::{AccessPolicy, PeerAuthenticator};
    use okham_core::ids::{CloneId, SnapshotId, Ulid};
    use okham_core::ipc::IpcServer;
    use okham_core::seams::{
        CloneBackend, CloneCommand, CloneDiff, CloneInfo, CloneRequest, ExecOutcome, SeamError,
    };
    use okham_databus::wrap::Spill;
    use okham_rollback::clones::Clones;
    use okham_rollback::overlay::Overlay;
    use okham_rollback::service::Service;
    use real::rollback::RollbackCloneBackend;
    use real::runner::{Job, Outcome, Runner};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    type Result<T> = std::result::Result<T, SeamError>;

    /// Looks like the clones of `planbusd`.
    pub struct OverlayClones {
        /// Until the first call.
        waiting: Mutex<Option<Clones>>,
        running: OnceLock<Running>,
        fell: Arc<AtomicBool>,
        home: PathBuf,
    }

    /// Some tests let the machine stop inside a unit. Then `planbusd` is gone, too, although the
    /// unit is one of `rollbackd` here.
    struct Falls(Arc<dyn Runner>, Arc<AtomicBool>);

    struct Fall<'a>(&'a AtomicBool);

    impl Drop for Fall<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.store(true, Ordering::SeqCst);
            }
        }
    }

    impl Runner for Falls {
        fn run(&self, job: &Job) -> Outcome {
            let _fall = Fall(&self.1);
            self.0.run(job)
        }
        fn stop(&self, unit: &str) {
            self.0.stop(unit);
        }
        fn forget(&self, run: &Ulid) {
            self.0.forget(run);
        }
    }

    struct Running {
        /// There are none if the daemon is another process.
        clones: Option<Arc<Clones>>,
        /// The directory with the socket.
        dir: Option<PathBuf>,
        client: RollbackCloneBackend,
    }

    fn unavailable(error: impl std::fmt::Display) -> SeamError {
        SeamError::Unavailable(error.to_string())
    }

    /// Whoever runs only these tests has no `planbusd` yet, or an old one.
    fn build() -> Result<()> {
        static BUILT: OnceLock<bool> = OnceLock::new();
        let build = || {
            let Some(cargo) = std::env::var_os("CARGO") else {
                // A finished test on another machine.
                return true;
            };
            let words = ["build", "-q", "-p", "okham-planbus", "--bins"];
            let done = Command::new(cargo).args(words).status();
            done.is_ok_and(|status| status.success())
        };
        match BUILT.get_or_init(build) {
            true => Ok(()),
            false => Err(unavailable("planbusd cannot be built")),
        }
    }

    /// Another daemon in the place of the one that runs. systemd allows only a few in a row.
    fn restart() -> Result<()> {
        let line = "systemctl reset-failed rollbackd; systemctl restart rollbackd";
        let done = Command::new("sh").args(["-c", line]).status();
        match done.is_ok_and(|status| status.success()) {
            true => Ok(()),
            false => Err(unavailable("rollbackd does not start")),
        }
    }

    impl Running {
        fn start(clones: Clones, home: &Path) -> Result<Self> {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let clones = Arc::new(clones);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("rollbackd-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).map_err(unavailable)?;
            let driver = Overlay::new(Arc::clone(&clones) as _, home);
            let shelf = Arc::new(shelf);
            let service = Service::new(Arc::new(driver), None, Arc::clone(&clones), shelf, &dir);
            let service = Arc::new(service.map_err(unavailable)?);
            let socket = dir.join("rollback.sock");
            let peers = PeerAuthenticator::new(AccessPolicy::same_user());
            let server = IpcServer::bind(&socket, Arc::new(service.router()), peers);
            let server = server.map_err(unavailable)?;
            std::thread::spawn(move || server.serve());
            Ok(Self {
                clones: Some(clones),
                client: RollbackCloneBackend::new(&socket),
                dir: Some(dir),
            })
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            if let Some(dir) = &self.dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    fn shelf(_: &str) -> std::result::Result<Box<dyn Spill>, String> {
        Err("no place".to_string())
    }

    impl OverlayClones {
        /// See [`real::clone::OverlayClones::open`].
        ///
        /// # Errors
        ///
        /// The same.
        pub fn open(home: &Path, runner: Arc<dyn Runner>, program: &Path) -> Result<Self> {
            let running = OnceLock::new();
            let mut waiting = None;
            let fell = Arc::<AtomicBool>::default();
            if let Some(socket) = std::env::var_os("OKHAM_ROLLBACKD") {
                // Whoever opens the clones again is another `planbusd` after the end of the first.
                restart()?;
                std::fs::create_dir_all(home).map_err(unavailable)?;
                let client = RollbackCloneBackend::new(Path::new(&socket));
                let _ = running.set(Running {
                    clones: None,
                    dir: None,
                    client,
                });
            } else {
                build()?;
                let runner = Arc::new(Falls(runner, Arc::clone(&fell)));
                let clones = Clones::open(home, runner, program, None, Arc::new(shelf))?;
                waiting = Some(clones);
            }
            Ok(Self {
                waiting: Mutex::new(waiting),
                running,
                fell,
                home: home.to_path_buf(),
            })
        }

        fn running(&self) -> &Running {
            self.running.get_or_init(|| {
                let waiting = self.waiting.lock().ok();
                let clones = waiting.and_then(|mut waiting| waiting.take());
                let started = clones.map(|clones| Running::start(clones, &self.home));
                match started {
                    Some(Ok(running)) => running,
                    // Nobody listens there, so every call says that.
                    failed => Running {
                        clones: None,
                        dir: None,
                        client: RollbackCloneBackend::new(Path::new(&format!(
                            "/nonexistent/{:?}",
                            failed.and_then(Result::err)
                        ))),
                    },
                }
            })
        }

        /// Ask the daemon.
        #[allow(clippy::panic)] // that is how these tests stop a machine
        fn ask<T>(&self, call: impl FnOnce(&RollbackCloneBackend) -> T) -> T {
            let answer = call(&self.running().client);
            if self.fell.swap(false, Ordering::SeqCst) {
                panic!("the machine has stopped");
            }
            answer
        }

        /// See [`real::clone::OverlayClones::ignoring`].
        pub fn ignoring(self, paths: Vec<PathBuf>) -> Self {
            if let Ok(mut waiting) = self.waiting.lock() {
                *waiting = waiting.take().map(|clones| clones.ignoring(paths));
            }
            self
        }

        /// See [`real::clone::OverlayClones::reap`].
        pub fn reap(&self) -> usize {
            let clones = &self.running().clones;
            clones.as_ref().map_or(0, |clones| clones.reap())
        }
    }

    impl std::fmt::Debug for OverlayClones {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("OverlayClones")
                .field("home", &self.home)
                .finish_non_exhaustive()
        }
    }

    impl CloneBackend for OverlayClones {
        fn create(&self, request: &CloneRequest) -> Result<Vec<CloneInfo>> {
            self.ask(|client| client.create(request))
        }
        fn exec(&self, clone: &CloneId, command: &CloneCommand) -> Result<ExecOutcome> {
            self.ask(|client| client.exec(clone, command))
        }
        fn diff(&self, clone: &CloneId) -> Result<CloneDiff> {
            self.ask(|client| client.diff(clone))
        }
        fn promote(&self, clone: &CloneId, scope: &Path) -> Result<Option<SnapshotId>> {
            self.ask(|client| client.promote(clone, scope))
        }
        fn promotable(&self, clone: &CloneId) -> Result<()> {
            self.ask(|client| client.promotable(clone))
        }
        fn promoted(&self, clone: &CloneId) -> Result<bool> {
            self.ask(|client| client.promoted(clone))
        }
        fn destroy(&self, clone: &CloneId) -> Result<u64> {
            self.ask(|client| client.destroy(clone))
        }
    }
}
