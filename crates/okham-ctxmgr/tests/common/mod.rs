//! What the tests of the memory have in common.

#![allow(dead_code)] // no test uses all of it

use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::MemoryId;
use okham_core::ipc::{IpcClient, IpcServer, Json};
use okham_core::taint::{Taint, TaintLevel};
use okham_ctxmgr::item::Kind;
use okham_ctxmgr::store::NewNote;
use okham_objstore::changes::Feed;
use okham_objstore::{handles, service::Service, tables};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// An empty directory that is gone after the test.
pub struct Dir {
    pub path: PathBuf,
}

impl Dir {
    pub fn new(name: &str) -> Self {
        let name = format!("{name}-{}", MemoryId::generate());
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A note as an agent writes most of them.
pub fn fact(text: &str) -> NewNote {
    NewNote {
        kind: Kind::Fact,
        text: text.to_string(),
        summary: None,
        task_id: None,
        source_refs: Vec::new(),
        snapshot_epoch: None,
        ttl_s: None,
        taint: Taint::from_level(TaintLevel::AgentInternal),
        supersedes: None,
    }
}

/// A real `objstored` in this process. Gives back its socket.
pub fn objstored(state_dir: &Path) -> PathBuf {
    objstored_with(state_dir, Path::new("/var/lib/dpkg"))
}

/// The same with the packages of this directory.
pub fn objstored_with(state_dir: &Path, dpkg: &Path) -> PathBuf {
    let socket = state_dir.join("s");
    let store = handles::Store::open(state_dir, Duration::from_secs(60), 1 << 30).unwrap();
    // This process is `ctxmgrd` here.
    let me = rustix::process::geteuid().as_raw();
    let router = Service::new(tables::system(), store)
        .with_feed(Feed::new(dpkg))
        .with_planes(vec![me])
        .router();
    let peers = PeerAuthenticator::new(AccessPolicy::same_user());
    let server = IpcServer::bind(&socket, Arc::new(router), peers).unwrap();
    std::thread::spawn(move || server.serve());
    socket
}

/// `ctxmgrd` as a program.
pub struct Daemon {
    pub child: Child,
    pub socket: PathBuf,
}

impl Daemon {
    pub fn start(dir: &Path, objstore: &Path, every: u32) -> Self {
        Self::start_with(dir, objstore, every, &[])
    }

    pub fn start_with(dir: &Path, objstore: &Path, every: u32, more: &[&str]) -> Self {
        let socket = dir.join("ctx.sock");
        let _ = std::fs::remove_file(&socket);
        let option = |name: &str, path: &Path| format!("--{name}={}", path.display());
        let child = Command::new(env!("CARGO_BIN_EXE_ctxmgrd"))
            .args([
                option("socket", &socket),
                option("state-dir", dir),
                option("objstore", objstore),
                format!("--every={every}"),
            ])
            .args(more)
            .spawn()
            .unwrap();
        let start = Instant::now();
        while IpcClient::connect(&socket).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "it does not start"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Self { child, socket }
    }

    pub fn call(&self, method: &str, params: Json) -> Json {
        let mut client = IpcClient::connect(&self.socket).unwrap();
        client.call(method, Some(params)).unwrap()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
