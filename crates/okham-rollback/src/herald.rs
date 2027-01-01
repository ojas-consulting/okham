//! Tells `ctxmgrd` what was undone (for ST-CTX.7).
//!
//! What an agent noted about a state that is gone is wrong. `ctxmgrd` has no rights and may ask
//! nothing here, so it is told. That is not worth an undo: if nobody listens, the news waits in
//! a file and goes out later. It can come twice, but it does not get lost.

use crate::driver::Change;
use crate::undo::Undone;
use okham_core::ids::{PlanId, SnapshotId, TaskId};
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcClient, Json};
use okham_core::schema::Timestamp;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::Duration;

/// In the state directory.
const FILE: &str = "untold.jsonl";
/// So many names are in one message. With more it is only said that there were more.
const NAMES: usize = 2000;
/// So many undos wait at most, before they become one.
const WAITING: usize = 100;
/// An undo waits so long for `ctxmgrd`. The rest happens later.
const PATIENCE: Duration = Duration::from_secs(2);

/// Whose snapshot it was, and when.
#[derive(Debug, Clone)]
pub struct About {
    /// RFC 3339 UTC.
    pub created_at: String,
    /// The task.
    pub task_id: Option<TaskId>,
    /// The plan.
    pub plan_id: Option<PlanId>,
}

/// Has the news, and brings it.
#[derive(Debug, Clone)]
pub struct Herald(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    file: PathBuf,
    socket: PathBuf,
    writing: Mutex<()>,
    telling: Mutex<()>,
}

/// The message, as `okham_ctxmgr::outdated::Undone` reads it.
fn message(undone: &Undone, about: &About) -> Option<Json> {
    let id = undone.snapshot_id.as_ref()?;
    let back = &undone.took_back;
    let files: Vec<String> = back
        .files
        .iter()
        .map(|change| match change {
            Change::Added(path) | Change::Modified(path) | Change::Deleted(path) => path,
        })
        .map(|path| path.display().to_string())
        .collect();
    let packages: Vec<String> = back.packages.iter().map(|one| one.name.clone()).collect();
    let units: Vec<String> = back.units.iter().map(|one| one.name.clone()).collect();
    let more = files.len() + packages.len() + units.len() > NAMES || undone.error.is_some();
    let list = |names: Vec<String>| {
        let names = names.into_iter().filter(|_| !more);
        Json::Array(names.map(Json::from).collect())
    };
    Some(json_object([
        ("snapshot_id", id.as_str().into()),
        ("since", about.created_at.as_str().into()),
        ("at", Timestamp::now().to_rfc3339().into()),
        ("task_id", about.task_id.as_ref().map(TaskId::as_str).into()),
        ("plan_id", about.plan_id.as_ref().map(PlanId::as_str).into()),
        ("files", list(files)),
        ("packages", list(packages)),
        ("units", list(units)),
        ("more", more.into()),
    ]))
}

/// One message that says at least as much as all of these.
fn together(all: &[Json]) -> Option<Json> {
    let texts = |name: &'static str| {
        let all = all.iter().filter_map(move |one| one.get(name));
        all.filter_map(Json::as_str)
    };
    let none = || Json::Array(Vec::new());
    Some(json_object([
        ("snapshot_id", texts("snapshot_id").min()?.into()),
        ("since", texts("since").min()?.into()),
        ("at", texts("at").max()?.into()),
        ("task_id", Json::Null),
        ("plan_id", Json::Null),
        ("files", none()),
        ("packages", none()),
        ("units", none()),
        ("more", true.into()),
    ]))
}

impl Herald {
    /// News wait in the directory `state`. `socket` is that of `ctxmgrd`.
    pub fn new(state: &Path, socket: &Path) -> Self {
        Self(Arc::new(Inner {
            file: state.join(FILE),
            socket: socket.to_path_buf(),
            writing: Mutex::new(()),
            telling: Mutex::new(()),
        }))
    }

    /// Something was undone. Nothing that goes wrong here may stop it.
    pub fn undone(&self, undone: &Undone, about: &About) {
        // After the next start it is told that it has happened.
        if undone.reboot_required {
            return;
        }
        let Some(message) = message(undone, about) else {
            return;
        };
        if let Err(error) = self.0.keep(message) {
            eprintln!("rollbackd: ctxmgrd will not hear of an undo: {error}");
        }
    }

    /// Bring what waits. Gives up after two seconds, and somebody else goes on with it.
    pub fn tell(&self) {
        if !self.0.file.exists() || !self.0.socket.exists() {
            return;
        }
        let (done, wait) = channel();
        let inner = Arc::clone(&self.0);
        std::thread::spawn(move || {
            inner.tell();
            let _ = done.send(());
        });
        let _ = wait.recv_timeout(PATIENCE);
    }
}

impl Inner {
    fn waiting(&self) -> io::Result<Vec<Json>> {
        match fs::read_to_string(&self.file) {
            // The end of a line can be missing after a crash.
            Ok(text) => Ok(text
                .lines()
                .filter_map(|line| parse_json(line).ok())
                .collect()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    fn write(&self, all: &[Json]) -> io::Result<()> {
        if all.is_empty() {
            return fs::remove_file(&self.file);
        }
        let new = self.file.with_extension("new");
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options.open(&new)?;
        for one in all {
            writeln!(file, "{}", to_json_string(one))?;
        }
        file.sync_all()?;
        fs::rename(&new, &self.file)
    }

    fn keep(&self, message: Json) -> io::Result<()> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut all = self.waiting()?;
        all.push(message);
        if all.len() > WAITING {
            all = together(&all).into_iter().collect();
        }
        self.write(&all)
    }

    fn tell(&self) {
        let _telling = match self.telling.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(guard)) => guard.into_inner(),
            // Somebody is there already.
            Err(TryLockError::WouldBlock) => return,
        };
        while let Some(first) = self.waiting().ok().and_then(|all| all.into_iter().next()) {
            let params = json_object([("undone", first.clone())]);
            let answer = IpcClient::connect(&self.socket)
                .and_then(|mut client| client.call("ctx.invalidate_events", Some(params)));
            if !matches!(&answer, Ok(answer) if answer.get("ok") == Some(&true.into())) {
                return;
            }
            let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            let Ok(mut all) = self.waiting() else { return };
            // Meanwhile more can have come, and all have become one.
            if all.first() == Some(&first) {
                all.remove(0);
                if self.write(&all).is_err() {
                    return;
                }
            }
        }
    }
}

/// What the record of a snapshot says.
pub fn about(store: &crate::store::Store, id: &SnapshotId) -> Option<About> {
    let snapshot = store.get(id).ok()?;
    Some(About {
        created_at: snapshot.created_at,
        task_id: snapshot.task_id,
        plan_id: snapshot.plan_id,
    })
}
