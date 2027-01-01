//! What the tests of this crate share.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

mod namespaces;

pub use namespaces::{Dir, Namespaces, Plain};

use okham_core::auth::{AccessPolicy, Caller, PeerAuthenticator, PeerCredentials};
use okham_core::ids::Ulid;
use okham_core::ipc::{
    json_object, parse_json, to_json_string, IpcClient, IpcServer, Json, Router,
};
use okham_planbus::clone::OverlayClones;
use okham_planbus::engine::Engine;
use okham_planbus::lineage::Lineage;
use okham_planbus::plan::Plan;
use okham_planbus::runner::{End, Job, Outcome, Output, Runner};
use okham_planbus::service;
use okham_planbus::store::Store;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// `planbusd` is gone as soon as it runs a job that has `what` in its unit or arguments, or
/// right after that. The thread of the plan ends there and writes nothing more.
pub struct Crash {
    pub inner: Box<dyn Runner>,
    pub what: &'static str,
    pub after: bool,
    pub over: Arc<AtomicBool>,
}

impl Runner for Crash {
    fn run(&self, job: &Job) -> Outcome {
        let found = job.unit.contains(self.what) || job.argv.iter().any(|arg| arg == self.what);
        if !found || self.over.load(Ordering::SeqCst) {
            return self.inner.run(job);
        }
        if self.after {
            self.inner.run(job);
        }
        self.over.store(true, Ordering::SeqCst);
        panic!("this is where planbusd was killed");
    }

    fn stop(&self, unit: &str) {
        self.inner.stop(unit);
    }

    fn forget(&self, run: &Ulid) {
        self.inner.forget(run);
    }
}

pub fn until(what: impl Fn() -> bool) {
    for _ in 0..1000 {
        if what() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("that never happened");
}

/// Answers every job with the same outcome.
pub struct Always(pub Outcome);

impl Runner for Always {
    fn run(&self, _: &Job) -> Outcome {
        self.0.clone()
    }

    fn stop(&self, _: &str) {}
}

pub fn outcome(end: End, stdout: &str) -> Outcome {
    let output = Output {
        text: stdout.to_string(),
        stdout: stdout.to_string(),
        ..Output::default()
    };
    Outcome { end, output, ms: 1 }
}

pub fn engine_with(dir: &Dir, runner: Box<dyn Runner>) -> Engine {
    let store = Store::open(&dir.0.join("state.db")).expect("a store");
    let program = PathBuf::from(env!("CARGO_BIN_EXE_planbusd"));
    Engine::new(store, runner, program)
}

/// Copies of a small system, for root in namespaces of its own.
pub fn clones(dir: &Dir) -> OverlayClones {
    let home = dir.0.canonicalize().unwrap();
    std::fs::create_dir_all(home.join("pids")).unwrap();
    let runner = Namespaces(Plain::new(&home.join("pids")), home.clone());
    let program = PathBuf::from(env!("CARGO_BIN_EXE_planbusd"));
    OverlayClones::open(&home.join("clones"), Arc::new(runner), &program).unwrap()
}

/// Keeps what it hears.
#[derive(Default)]
pub struct Heard(pub Mutex<Vec<Json>>);

impl Lineage for Heard {
    fn record(&self, edges: Vec<Json>) {
        self.0.lock().unwrap().extend(edges);
    }
}

/// `planbusd` without its socket.
pub struct Daemon {
    pub engine: Arc<Engine>,
    pub plain: Plain,
    pub dir: Dir,
    router: Router,
    uid: u32,
}

pub fn host(uid: u32) -> Caller {
    Caller::Host {
        credentials: PeerCredentials {
            pid: 1,
            uid,
            gid: uid,
        },
    }
}

impl Daemon {
    pub fn new(name: &str) -> Self {
        let dir = Dir::new(name);
        let plain = Plain::new(&dir.0);
        Self::with(dir, plain.clone(), Box::new(plain))
    }

    pub fn with(dir: Dir, plain: Plain, runner: Box<dyn Runner>) -> Self {
        let engine = engine_with(&dir, runner);
        Self::of(dir, plain, engine)
    }

    pub fn of(dir: Dir, plain: Plain, engine: Engine) -> Self {
        let engine = Arc::new(engine);
        let router = service::router(&engine);
        Self {
            engine,
            plain,
            dir,
            router,
            uid: 1000,
        }
    }

    /// Everything comes from root now.
    pub fn of_root(self) -> Self {
        Self { uid: 0, ..self }
    }

    pub fn call_as(&self, caller: &Caller, method: &str, params: Json) -> Json {
        let request = json_object([
            ("jsonrpc", "2.0".into()),
            ("id", 1.into()),
            ("method", method.into()),
            ("params", params),
        ]);
        let answer = self
            .router
            .dispatch(caller, &to_json_string(&request))
            .expect("an answer");
        let answer = parse_json(&answer).expect("JSON");
        answer
            .get("result")
            .unwrap_or_else(|| panic!("no result: {answer:?}"))
            .clone()
    }

    pub fn call(&self, method: &str, params: Json) -> Json {
        self.call_as(&host(self.uid), method, params)
    }

    /// Submit a plan and wait for its end.
    pub fn submit(&self, plan: &str) -> Json {
        self.call(
            "plan.submit",
            json_object([("plan", json(plan)), ("wait_s", 60.into())]),
        )
    }
}

pub fn json(text: &str) -> Json {
    parse_json(text).unwrap_or_else(|error| panic!("{error}: {text}"))
}

pub fn plan(text: &str) -> Plan {
    Plan::read(&json(text)).unwrap_or_else(|error| panic!("{}", error.message))
}

pub fn text<'a>(json: &'a Json, key: &str) -> &'a str {
    let text = json.get(key).and_then(Json::as_str);
    text.unwrap_or_else(|| panic!("no {key} in {}", to_json_string(json)))
}

pub fn list<'a>(json: &'a Json, key: &str) -> &'a [Json] {
    match json.get(key) {
        Some(Json::Array(items)) => items,
        _ => panic!("no list {key} in {}", to_json_string(json)),
    }
}

pub fn error_code(json: &Json) -> &str {
    text(
        json.get("error")
            .unwrap_or_else(|| panic!("no error in {}", to_json_string(json))),
        "code",
    )
}

/// `planbusd` on a socket.
pub struct Served {
    pub dir: Dir,
    pub engine: Arc<Engine>,
    pub socket: PathBuf,
}

impl Served {
    pub fn new(name: &str) -> Self {
        let dir = Dir::new(name);
        let store = Store::open(&dir.0.join("state.db")).unwrap();
        Self::with(dir, store)
    }

    pub fn with(dir: Dir, store: Store) -> Self {
        let program = PathBuf::from(env!("CARGO_BIN_EXE_planbusd"));
        let engine = Engine::new(store, Box::new(Plain::new(&dir.0)), program);
        Self::of(dir, engine)
    }

    pub fn of(dir: Dir, engine: Engine) -> Self {
        Self::shared(dir, Arc::new(engine))
    }

    /// The same daemon with a socket.
    pub fn over(daemon: Daemon) -> Self {
        Self::shared(daemon.dir, daemon.engine)
    }

    fn shared(dir: Dir, engine: Arc<Engine>) -> Self {
        let socket = dir.0.join("planbus.sock");
        let me = PeerAuthenticator::new(AccessPolicy::same_user());
        let router = Arc::new(service::router(&engine));
        let server = IpcServer::bind(&socket, router, me).unwrap();
        std::thread::spawn(move || server.serve());
        Self {
            dir,
            engine,
            socket,
        }
    }

    pub fn call(&self, method: &str, params: Json) -> Json {
        let mut client = IpcClient::connect(&self.socket).unwrap();
        client.call(method, Some(params)).unwrap()
    }

    pub fn submit(&self, plan: &str) -> Json {
        let params = json_object([("plan", json(plan)), ("wait_s", 60.into())]);
        self.call("plan.submit", params)
    }

    /// Everything until the stream ends, and the answer after it.
    pub fn events(&self, params: &str) -> (Vec<Json>, Json) {
        let mut events = Vec::new();
        let mut client = IpcClient::connect(&self.socket).unwrap();
        let answer = client.stream("plan.events.subscribe", Some(json(params)), &mut |event| {
            events.push(event);
            true
        });
        (events, answer.unwrap().expect("an answer"))
    }

    pub fn plan(&self, args: &[&str]) -> (Vec<Json>, i32) {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_plan"))
            .args(args)
            .env("OKHAM_PLANBUS_SOCKET", &self.socket)
            .output()
            .unwrap();
        let lines = String::from_utf8(out.stdout).unwrap();
        (
            lines.lines().map(json).collect(),
            out.status.code().unwrap(),
        )
    }
}

pub fn types(events: &[Json]) -> Vec<&str> {
    events.iter().map(|event| text(event, "type")).collect()
}
