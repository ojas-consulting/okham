//! ST-CORE.6 — `SO_PEERCRED` and pidfd/cgroup peer authenticator.
//!
//! Acceptance criteria (STORIES.md):
//! - Synthetic `/proc/<pid>/cgroup` paths under
//!   `okham.slice/okham-t<ULID>.slice/` parse accurately.
//! - Over a real UDS connection, a caller-supplied `task_id` that does not
//!   match the cgroup-derived one is rejected.
//! - Failure to resolve the cgroup or open the pidfd fails closed.
//!
//! Most tests put this process "into" a task with a fake cgroup file.
//! `a_process_in_a_real_task_slice_is_recognised` uses a real cgroup and needs
//! root; without it, the test says so and passes.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::auth::*;
use okham_core::ids::TaskId;
use okham_core::ipc::*;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

const TASK: &str = "t-01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER_TASK: &str = "t-01BX5ZZKBKACTAV9WEVGEMMVRZ";

fn task(id: &str) -> TaskId {
    TaskId::parse_canonical(id).expect("canonical task id")
}

fn cgroup_of(id: &str) -> String {
    format!("0::/okham.slice/{}/step.scope\n", task_slice(&task(id)))
}

const ROOT: PeerCredentials = PeerCredentials {
    pid: 4242,
    uid: 0,
    gid: 0,
};
const USER: PeerCredentials = PeerCredentials {
    pid: 4242,
    uid: 1000,
    gid: 1000,
};

// ---------------------------------------------------------------------------
// Reading the cgroup path
// ---------------------------------------------------------------------------

#[test]
fn a_process_in_a_task_slice_is_that_task() {
    let file = format!("12:pids:/legacy\n{}", cgroup_of(TASK));
    for credentials in [USER, ROOT] {
        let caller = identify(&credentials, &file).expect("identified");
        assert_eq!(caller.task_id(), Some(&task(TASK)));
        assert_eq!(caller.credentials(), &credentials);
    }
}

#[test]
fn the_slice_name_puts_a_task_directly_inside_okham_slice() {
    let name = task_slice(&task(TASK));
    assert_eq!(name, "okham-t01ARZ3NDEKTSV4RRFFQ69G5FAV.slice");
    // systemd.slice(5): the name is the path. Cutting it at the last dash gives the
    // parent. `Slice=` has no say in it.
    let (parent, _) = name.rsplit_once('-').expect("a parent");
    assert_eq!(format!("{parent}.slice"), OKHAM_SLICE);

    // Ask systemd as well, if it is here: `--test` loads units and starts nothing.
    let dir = temp_dir("slice");
    let units = dir.join("systemd/user");
    std::fs::create_dir_all(&units).expect("mkdir");
    let unit = format!("[Service]\nExecStart=/bin/true\nSlice={name}\n");
    std::fs::write(units.join("probe.service"), unit).expect("write");
    let output = Command::new("/usr/lib/systemd/systemd")
        .args(["--user", "--test", "--unit=probe.service", "--no-pager"])
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_RUNTIME_DIR", &dir)
        .output();
    let dump = output.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).into_owned()
    });
    let Some((_, about)) = dump.split_once(&format!("-> Unit {name}:")) else {
        eprintln!("systemd did not run here: only the rule was checked");
        return;
    };
    let placed = about
        .lines()
        .find_map(|line| line.trim().strip_prefix("Slice: "));
    assert_eq!(placed, Some(OKHAM_SLICE));
}

#[test]
fn a_user_session_cannot_pose_as_a_task() {
    // `systemctl --user` lets any local user create slices of any name below
    // user@<uid>.service. Only the slice at the root of the tree is ours.
    let slice = task_slice(&task(TASK));
    for prefix in [
        "/user.slice/user-1000.slice/user@1000.service",
        "/system.slice/evil.service",
    ] {
        for path in [
            format!("0::{prefix}/okham.slice/{slice}/x.scope\n"),
            format!("0::{prefix}/{slice}/x.scope\n"),
        ] {
            let caller = identify(&USER, &path).expect("some host process");
            assert_eq!(caller.task_id(), None, "{path}");
            assert!(AccessPolicy::default().admit(&caller).is_err(), "{path}");
        }
    }
}

#[test]
fn inside_okham_slice_only_a_proper_task_slice_will_do() {
    // Not even for root: whatever is in there is an agent's process, and one we
    // cannot name must not pass for a trusted process of the host.
    let ulid = TASK.trim_start_matches("t-");
    for path in [
        "/okham.slice".to_string(),
        "/okham.slice/".to_string(),
        "/okham.slice/x.scope".to_string(),
        "/okham.slice/okham.slice".to_string(),
        format!("/okham.slice/other.slice/okham-t{ulid}.slice"),
        format!("/okham.slice/task-{TASK}.slice"),
        format!("/okham.slice/okham-t{ulid}.slice (deleted)"),
        format!("/okham.slice/okham-t{ulid}"),
        "/okham.slice/okham-t.slice".to_string(),
        "/okham.slice/okham-tabc.slice".to_string(),
        format!("/okham.slice/okham-t{ulid}X.slice"),
        format!("/okham.slice/okham-p{ulid}.slice"),
        // Another spelling of a real id would make two cgroups one task.
        format!("/okham.slice/okham-t{}.slice", ulid.to_lowercase()),
    ] {
        let result = identify(&ROOT, &format!("0::{path}\n"));
        assert!(result.is_err(), "{path} gave {result:?}");
    }
}

#[test]
fn unusable_cgroup_files_fail_closed() {
    for file in [
        "",
        "\n\n",
        "garbage",
        "1:cpu:/okham.slice\n",
        "0::\n",
        "0::relative/path\n",
        // Outside the cgroup namespace of the daemon, so it could be anywhere.
        "0::/../okham.slice/x\n",
        "0::/..\n",
    ] {
        assert!(identify(&ROOT, file).is_err(), "{file:?}");
    }
}

// ---------------------------------------------------------------------------
// Reading the kernel
// ---------------------------------------------------------------------------

#[test]
fn peer_credentials_are_those_of_the_connecting_process() {
    let (server_end, _client_end) = UnixStream::pair().expect("socket pair");
    let credentials = peer_credentials(&server_end).expect("SO_PEERCRED");
    assert_eq!(credentials.pid, std::process::id());
    let owner = std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata("/proc/self").expect("own /proc entry"),
    );
    assert_eq!(credentials.uid, owner);
}

#[test]
fn a_pin_notices_when_the_process_ends() {
    let mut child = Command::new("cat")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("child");
    let pin = pin_process(child.id()).expect("pidfd");
    assert_eq!(pin.pid(), child.id());
    assert!(pin.is_alive());
    drop(child.stdin.take());
    child.wait().expect("child ends");
    assert!(!pin.is_alive());
    assert!(pin_process(child.id()).is_err(), "nothing left to pin");
}

#[test]
fn pids_that_cannot_exist_are_refused() {
    for pid in [0, i32::MAX as u32, u32::MAX] {
        assert!(pin_process(pid).is_err(), "{pid}");
    }
}

// ---------------------------------------------------------------------------
// Over a real socket
// ---------------------------------------------------------------------------

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("okham-st-core-6-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Reports the same cgroup file for every process.
struct Fake(Result<String, AuthError>);

impl CgroupReader for Fake {
    fn read(&self, _pid: u32) -> Result<String, AuthError> {
        self.0.clone()
    }
}

fn in_task(id: &str) -> Fake {
    Fake(Ok(cgroup_of(id)))
}

fn on_host() -> Fake {
    Fake(Ok("0::/system.slice/some.service\n".to_string()))
}

/// Accepts no one but tasks.
fn tasks_only() -> AccessPolicy {
    AccessPolicy {
        tasks: true,
        host_uids: [].into(),
        others: false,
    }
}

struct TestServer {
    path: PathBuf,
    /// How often the `whoami` handler ran.
    calls: Arc<AtomicU32>,
}

impl TestServer {
    fn start(tag: &str, authenticator: PeerAuthenticator) -> Self {
        let path = temp_dir(tag).join("core.sock");
        let calls = Arc::new(AtomicU32::new(0));
        let mut router = Router::new();
        let counter = Arc::clone(&calls);
        router.register("whoami", move |caller, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(match caller.task_id() {
                Some(id) => Json::String(id.to_string()),
                None => Json::Integer(caller.credentials().uid.into()),
            })
        });
        let server = IpcServer::bind(&path, Arc::new(router), authenticator).expect("bind");
        std::thread::spawn(move || {
            let _ = server.serve();
        });
        Self { path, calls }
    }

    fn with(tag: &str, policy: AccessPolicy, cgroups: Fake) -> Self {
        let authenticator = PeerAuthenticator::with_cgroup_reader(policy, Box::new(cgroups));
        Self::start(tag, authenticator)
    }

    fn client(&self) -> IpcClient {
        IpcClient::connect(&self.path).expect("connect")
    }

    fn whoami(&self, params: Option<Json>) -> Result<Json, TransportError> {
        self.client().call("whoami", params)
    }

    fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

fn claim(task_id: Json) -> Option<Json> {
    Some(Json::Object(vec![("task_id".to_string(), task_id)]))
}

fn text(value: &str) -> Json {
    Json::String(value.to_string())
}

fn assert_denied(result: Result<Json, TransportError>) -> String {
    match result {
        Err(TransportError::Remote {
            code: RPC_UNAUTHORIZED,
            message,
        }) => message,
        other => panic!("expected a denial, got {other:?}"),
    }
}

#[test]
fn handlers_learn_the_task_from_the_kernel() {
    let server = TestServer::with("task", tasks_only(), in_task(TASK));
    assert_eq!(server.whoami(None), Ok(text(TASK)));
    assert_eq!(server.whoami(claim(text(TASK))), Ok(text(TASK)));
}

#[test]
fn a_mismatched_task_id_over_uds_is_rejected() {
    let server = TestServer::with("spoof", tasks_only(), in_task(TASK));
    for spoofed in [
        text(OTHER_TASK),
        text(""),
        text(&TASK.to_lowercase()),
        Json::Null,
        Json::Integer(1),
        Json::Array(vec![text(TASK)]),
    ] {
        assert_denied(server.whoami(claim(spoofed)));
    }
    // JSON readers disagree on which of two equal keys counts. Ours must not
    // check one and leave the other for the handler to find.
    let twice = Json::Object(vec![
        ("task_id".to_string(), text(TASK)),
        ("task_id".to_string(), text(OTHER_TASK)),
    ]);
    assert_denied(server.whoami(Some(twice)));
    // A notification gets no answer, so look at whether the handler ran.
    let mut client = server.client();
    client
        .notify("whoami", claim(text(OTHER_TASK)))
        .expect("sent");
    assert_eq!(client.call("whoami", None), Ok(text(TASK)));
    assert_eq!(server.calls(), 1, "only the last, honest call ran");
}

#[test]
fn host_processes_need_an_allowed_uid() {
    let refused = TestServer::with("host-no", tasks_only(), on_host());
    // More than once: turning somebody away must not end the server.
    for _ in 0..3 {
        assert_denied(refused.whoami(None));
    }
    assert_eq!(refused.calls(), 0);

    let allowed = TestServer::with("host-yes", AccessPolicy::same_user(), on_host());
    assert!(matches!(allowed.whoami(None), Ok(Json::Integer(_))));
    // planbusd acts for a task when it asks rollbackd for a snapshot. It is not
    // that task, so there is nothing of its own to compare the id with.
    assert!(allowed.whoami(claim(text(TASK))).is_ok());
}

#[test]
fn a_socket_can_be_closed_to_tasks() {
    // audit-ingest.sock is for the planes only.
    let policy = AccessPolicy {
        tasks: false,
        ..AccessPolicy::same_user()
    };
    let server = TestServer::with("planes-only", policy, in_task(TASK));
    assert_denied(server.whoami(None));
    assert_eq!(server.calls(), 0);
}

#[test]
fn no_identity_means_no_access() {
    let unreadable = Fake(Err(AuthError::CgroupUnreadable));
    let nameless = Fake(Ok("0::/okham.slice/x.scope\n".to_string()));
    for (tag, cgroups) in [("unreadable", unreadable), ("nameless", nameless)] {
        // The uid would be allowed; the cgroup alone must be enough to refuse.
        let server = TestServer::with(tag, AccessPolicy::same_user(), cgroups);
        assert_denied(server.whoami(None));
        assert_eq!(server.calls(), 0);
    }
}

#[test]
fn a_connection_dies_with_the_process_that_opened_it() {
    // The one that connected can hand the socket on and exit. Its pid may then
    // belong to somebody else, and whoever holds the socket now was never checked.
    let server = TestServer::with("handover", tasks_only(), in_task(TASK));
    let script = r#"
import os, socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
f = s.makefile("rw", newline="\n")
def ask():
    try:
        f.write('{"jsonrpc":"2.0","id":1,"method":"whoami"}\n'); f.flush()
        return f.readline().strip()
    except OSError as e:
        return "closed: %s" % e
print("first", ask(), flush=True)
parent = os.getpid()
if os.fork():
    os._exit(0)
while os.getppid() == parent:
    time.sleep(0.01)
print("second", ask(), flush=True)
"#;
    let Ok(output) = Command::new("python3")
        .args(["-c", script])
        .arg(&server.path)
        .output()
    else {
        eprintln!("python3 is not installed: handover not checked");
        return;
    };
    let output = String::from_utf8_lossy(&output.stdout);
    let (first, second) = output.trim().split_once('\n').expect("two lines");
    assert!(first.contains(TASK), "{output}");
    assert!(!second.contains(TASK), "{output}");
    assert_eq!(server.calls(), 1, "{output}");
}

// ---------------------------------------------------------------------------
// With a real cgroup
// ---------------------------------------------------------------------------

/// Where the unified hierarchy is mounted, if there is one.
fn cgroup2_mount() -> Option<PathBuf> {
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    let mut fields = mounts.lines().map(|line| line.split(' '));
    fields.find_map(|mut line| {
        let (_, path, kind) = (line.next(), line.next()?, line.next()?);
        (kind == "cgroup2").then(|| PathBuf::from(path))
    })
}

/// Removes the directories it made, innermost first.
struct Cgroup(Vec<PathBuf>);

impl Cgroup {
    fn create(root: &Path, slice: &str) -> std::io::Result<(Self, PathBuf)> {
        let mut made = Self(Vec::new());
        let okham = root.join("okham.slice");
        let slice = okham.join(slice);
        for dir in [&okham, &slice] {
            if !dir.is_dir() {
                std::fs::create_dir(dir)?;
                made.0.push(dir.clone());
            }
        }
        Ok((made, slice))
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        while let Some(dir) = self.0.pop() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

#[test]
fn a_process_in_a_real_task_slice_is_recognised() {
    let id = TaskId::generate();
    let made = cgroup2_mount().map(|root| Cgroup::create(&root, &task_slice(&id)));
    let Some(Ok((_cleanup, slice))) = made else {
        eprintln!("cannot create cgroups (needs root and cgroup v2): not checked for real");
        return;
    };
    // The real thing from end to end: nothing is faked here.
    let server = TestServer::start("real", PeerAuthenticator::new(tasks_only()));
    let ask = |join: &str, params: &str| {
        let script = r#"
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(('{"jsonrpc":"2.0","id":1,"method":"whoami","params":%s}\n' % sys.argv[2]).encode())
print(s.makefile().readline())
"#;
        let output = Command::new("sh")
            .args([
                "-c",
                &format!("{join} exec python3 -c \"$0\" \"$1\" \"$2\""),
            ])
            .arg(script)
            .arg(&server.path)
            .arg(params)
            .output()
            .expect("sh");
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let join = format!("echo $$ > {}/cgroup.procs &&", slice.display());

    let inside = ask(&join, "{}");
    assert!(inside.contains(&format!("\"result\":\"{id}\"")), "{inside}");
    let spoofed = ask(&join, &format!("{{\"task_id\":\"{TASK}\"}}"));
    assert!(spoofed.contains("\"code\":-32001"), "{spoofed}");
    let outside = ask("", "{}");
    assert!(outside.contains("\"code\":-32001"), "{outside}");
    assert_eq!(server.calls(), 1);
}
