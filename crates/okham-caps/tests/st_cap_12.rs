//! ST-CAP.12 — `cap-human`: a person reads what an agent wants to do, and answers.
//!
//! Acceptance criteria (STORIES.md):
//! - `approve` signs the question, the owner, the action and the time, and prints a line of
//!   JSON with `audit_id`.
//! - A private key that others can read is refused.
//! - `deny` records the reason and cancels the step that waits (`capsd.rs` of okham-planbus
//!   has the plan).
//!
//! A person sits at a terminal, so the program runs in one here: `script` makes it.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::broker::{Broker, Routers};
use okham_caps::human::HumanKey;
use okham_caps::token::Key;
use okham_core::audit_trail::AuditTrail;
use okham_core::auth::{AccessPolicy, Caller, PeerAuthenticator, PeerCredentials};
use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcServer, Json, Router};
use okham_core::seams::mock::InMemoryAuditSink;
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// A key that only its owner can change, whatever the umask is.
fn for_its_owner(path: &std::path::Path, key: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, key).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

const WEB: &str = r#"[{"schema":"caps.taint.v1","source":"web","url":"https://example.invalid/","taint":"external","level":3,"levels":["external"],"labels":[]}]"#;
const PASSPHRASE: &str = "correct horse battery";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Sink(Arc<InMemoryAuditSink>);

impl AuditSink for Sink {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        self.0.append(event)
    }
}

/// What `cap-human` did: its exit code, what the terminal showed, and what it wrote.
struct Ran {
    code: i32,
    screen: String,
    out: String,
    error: String,
}

impl Ran {
    fn code(&self) -> String {
        let error = parse_json(self.error.trim());
        let error = error.unwrap_or_else(|_| panic!("{} {}", self.error, self.screen));
        text(error.get("error").unwrap(), "code").to_string()
    }
}

struct Capsd {
    dir: Dir,
    log: Arc<InMemoryAuditSink>,
    agents: Router,
}

fn text<'a>(answer: &'a Json, key: &str) -> &'a str {
    answer.get(key).and_then(Json::as_str).unwrap_or_default()
}

impl Capsd {
    fn new(with_key: bool) -> Self {
        let name = format!("st-cap-12-{}", TaskId::generate().body());
        let dir = Dir(std::env::temp_dir().join(name));
        std::fs::create_dir(&dir.0).unwrap();
        let log = Arc::new(InMemoryAuditSink::default());
        let broker = Broker::new(Key::generate().unwrap(), &dir.0);
        let Routers { agents, human } = broker
            .with_audit(AuditTrail::new(Box::new(Sink(Arc::clone(&log)))))
            .with_human_key(dir.0.join("human.pub"))
            .routers();
        let door = PeerAuthenticator::new(AccessPolicy::same_user());
        let server = IpcServer::bind(&dir.0.join("human.sock"), Arc::new(human), door).unwrap();
        std::thread::spawn(move || server.serve());
        let capsd = Self { dir, log, agents };
        if with_key {
            let file = HumanKey::new_file(1).unwrap();
            let key = HumanKey::unlock(&file, PASSPHRASE).unwrap();
            std::fs::write(capsd.path("human.key"), file).unwrap();
            capsd.mode("human.key", 0o600);
            for_its_owner(&capsd.path("human.pub"), &key.public());
        }
        capsd
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    fn mode(&self, name: &str, mode: u32) {
        std::fs::set_permissions(self.path(name), PermissionsExt::from_mode(mode)).unwrap();
    }

    /// Ask as root, for a user. Gives back the name of the question.
    fn ask(&self, cmd: &str, reason: &str) -> String {
        let cwd = self.dir.0.to_str().unwrap();
        let params = json_object([
            ("sink", "planbus.step.cmd".into()),
            ("owner", "uid:0".into()),
            (
                "action",
                json_object([("cmd", cmd.into()), ("cwd", cwd.into())]),
            ),
            ("inputs", parse_json(WEB).unwrap()),
            ("reason", reason.into()),
        ]);
        text(&self.agent("taint.escalate.request", params), "grant_id").to_string()
    }

    fn agent(&self, method: &str, params: Json) -> Json {
        let line = json_object([
            ("jsonrpc", "2.0".into()),
            ("id", 1.into()),
            ("method", method.into()),
            ("params", params),
        ]);
        let credentials = PeerCredentials {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let caller = Caller::Host { credentials };
        let answer = self
            .agents
            .dispatch(&caller, &to_json_string(&line))
            .unwrap();
        parse_json(&answer).unwrap().get("result").unwrap().clone()
    }

    fn state(&self, id: &str) -> String {
        let answer = self.agent("grant.get", json_object([("grant_id", id.into())]));
        text(&answer, "state").to_string()
    }

    fn command(&self, args: &str) -> String {
        format!(
            "'{}' {args} --dir='{dir}' --socket='{dir}/human.sock' >'{dir}/out' 2>'{dir}/error'",
            env!("CARGO_BIN_EXE_cap-human"),
            dir = self.dir.0.display()
        )
    }

    fn ran(&self, code: Option<i32>, screen: String) -> Ran {
        let read = |name| std::fs::read_to_string(self.path(name)).unwrap();
        Ran {
            code: code.unwrap(),
            screen,
            out: read("out"),
            error: read("error"),
        }
    }

    /// Run it in a terminal, and type an answer whenever it asks for a passphrase.
    fn human(&self, args: &str, answers: &[&str]) -> Ran {
        let go = self.path("go");
        let wait = format!("until [ -e '{}' ]; do sleep 0.01; done", go.display());
        let mut script = Command::new("script")
            .args([
                "-qefc",
                &format!("{wait}; {}", self.command(args)),
                "/dev/null",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut keys = script.stdin.take().unwrap();
        let mut from = script.stdout.take().unwrap();
        // Typed before it asked. It must not count. The terminal shows it when it is there, and
        // only then the program starts.
        keys.write_all(b"typed ahead\n").unwrap();
        let (mut screen, mut buffer, mut asked) = (Vec::new(), [0; 4096], 0);
        loop {
            if String::from_utf8_lossy(&screen).contains("typed ahead") && asked == 0 {
                std::fs::write(&go, "").unwrap();
            }
            match from.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(length) => screen.extend_from_slice(&buffer[..length]),
            }
            let shown = String::from_utf8_lossy(&screen)
                .matches("Passphrase")
                .count();
            while asked < shown {
                let answer = answers.get(asked).copied().unwrap_or_default();
                keys.write_all(format!("{answer}\n").as_bytes()).unwrap();
                asked += 1;
            }
        }
        assert_eq!(asked, answers.len(), "{}", String::from_utf8_lossy(&screen));
        let code = script.wait().unwrap().code();
        std::fs::remove_file(go).unwrap();
        self.ran(code, String::from_utf8(screen).unwrap())
    }

    /// Run it as a program does that has no terminal.
    fn program(&self, args: &str) -> Ran {
        let mut shell = Command::new("setsid")
            .args(["-w", "sh", "-c", &self.command(args)])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = writeln!(shell.stdin.take().unwrap(), "{PASSPHRASE}");
        let code = shell.wait().unwrap().code();
        self.ran(code, String::new())
    }
}

#[test]
fn a_person_reads_it_and_allows_it() {
    let capsd = Capsd::new(true);
    std::fs::write(capsd.path("run.sh"), "echo from the script\n").unwrap();
    let id = capsd.ask("sh run.sh\nsecond line", "the page says so");
    let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[PASSPHRASE]);
    assert_eq!(ran.code, 0, "{} {}", ran.screen, ran.error);
    for part in [
        "sh run.sh",
        "second line",
        "run.sh",
        "echo from the script",
        "the page says so",
        "uid:0 (root)",
        "external, https://example.invalid/",
        "60 s",
    ] {
        assert!(ran.screen.contains(part), "{part}: {}", ran.screen);
    }
    assert!(!ran.screen.contains("horse"), "{}", ran.screen);
    assert_eq!(ran.out.lines().count(), 1);
    let answer = parse_json(ran.out.trim()).unwrap();
    assert_eq!(answer.get("ok"), Some(&true.into()));
    assert_eq!(text(&answer, "decision"), "approved");
    let events = capsd.log.events();
    let written = events
        .iter()
        .find(|event| event.event_type == "grant.approved");
    assert_eq!(
        text(&answer, "audit_id"),
        written.unwrap().event_id.as_str()
    );
    assert_eq!(capsd.state(&id), "approved");
}

#[test]
fn a_key_that_others_can_read_is_refused() {
    let capsd = Capsd::new(true);
    let id = capsd.ask("make install", "");
    for mode in [0o640, 0o604, 0o660] {
        capsd.mode("human.key", mode);
        // Before anybody types a passphrase.
        let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[]);
        assert_ne!(ran.code, 0);
        assert_eq!(ran.code(), "CAP_HUMAN_KEY_INSECURE", "{mode:o}");
    }
    std::fs::remove_file(capsd.path("human.key")).unwrap();
    let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[]);
    assert_eq!(ran.code(), "CAP_HUMAN_KEY_MISSING");
    assert_eq!(capsd.state(&id), "pending_human");
}

#[test]
fn without_the_passphrase_nothing_is_allowed() {
    let capsd = Capsd::new(true);
    let id = capsd.ask("make install", "");
    let approve = format!("grant approve {id} --ttl=60");
    for (answer, code) in [
        ("correct horse", "CAP_HUMAN_PASSPHRASE"),
        ("", "CAP_HUMAN_CANCELLED"),
        // As a person who presses Ctrl-C.
        ("corr\u{3}", "CAP_HUMAN_CANCELLED"),
    ] {
        let ran = capsd.human(&approve, &[answer]);
        assert_eq!(ran.code(), code, "{answer:?}");
        assert!(ran.out.is_empty(), "{answer:?}");
    }
    // A program that got root has no terminal, and what it pipes in is not looked at.
    assert_eq!(capsd.program(&approve).code(), "CAP_HUMAN_NO_TERMINAL");
    assert_eq!(capsd.state(&id), "pending_human");
}

#[test]
fn no_needs_only_a_reason() {
    let capsd = Capsd::new(true);
    let id = capsd.ask("make install", "");
    assert_eq!(
        capsd.program(&format!("grant deny {id}")).code(),
        "CAP_USAGE"
    );
    let ran = capsd.program(&format!("grant deny {id} --reason='not on Friday'"));
    assert_eq!(ran.code, 0, "{}", ran.error);
    let answer = parse_json(ran.out.trim()).unwrap();
    assert_eq!(text(&answer, "decision"), "denied");
    assert!(text(&answer, "audit_id").starts_with("ev-"));
    let get = capsd.agent("grant.get", json_object([("grant_id", id.as_str().into())]));
    assert_eq!(text(&get, "why"), "not on Friday");
}

#[test]
fn what_an_agent_writes_cannot_change_the_screen() {
    let capsd = Capsd::new(true);
    let hidden = format!(
        "echo ok\u{1b}[2K\u{1b}[1A{}; rm -rf /srv # \u{202e}txt.exe а\u{7}\rls",
        " ".repeat(3000)
    );
    let id = capsd.ask(&hidden, "\u{1b}]0;fine\u{7}\nPassed: yes");
    let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[""]);
    for part in [
        "\\u{1b}",
        "[3000 spaces]",
        "rm -rf /srv",
        "\\u{202e}",
        // A letter that only looks like an a.
        "\\u{430}",
        "\\r",
        "| Passed: yes",
    ] {
        assert!(ran.screen.contains(part), "{part}: {:?}", ran.screen);
    }
    for part in ["\u{1b}[2K", "\u{1b}[1A", "\u{1b}]0", "\u{202e}", "\u{7}"] {
        assert!(!ran.screen.contains(part), "{part:?}: {:?}", ran.screen);
    }
    // The other commands print JSON, which has no such characters either.
    for command in ["grant list".to_string(), format!("grant show {id}")] {
        let ran = capsd.program(&command);
        assert!(ran.out.contains(&id), "{command}: {}", ran.error);
        assert!(
            !ran.out.contains('\u{1b}') && !ran.out.contains('\u{202e}'),
            "{command}"
        );
        assert_eq!(ran.out.lines().count(), 1);
    }
}

#[test]
fn a_file_that_has_changed_since_is_not_shown_as_if_it_had_not() {
    let capsd = Capsd::new(true);
    std::fs::write(capsd.path("run.sh"), "echo good\n").unwrap();
    let id = capsd.ask("sh run.sh", "");
    std::fs::write(capsd.path("run.sh"), "echo evil\n").unwrap();
    let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[]);
    assert_eq!(ran.code(), "CAP_GRANT_FILE_CHANGED");
    // One that is too long for the screen is named with its length.
    std::fs::write(capsd.path("long.sh"), "echo good\n".repeat(5000)).unwrap();
    let id = capsd.ask("sh long.sh", "");
    let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[""]);
    assert!(
        ran.screen.contains("50000 bytes, not shown"),
        "{}",
        ran.screen
    );
}

#[test]
fn only_a_question_that_waits_can_be_allowed() {
    let capsd = Capsd::new(true);
    let id = capsd.ask("make install", "");
    for (args, code) in [
        (format!("grant approve {id}"), "CAP_USAGE"),
        (format!("grant approve {id} --ttl=0"), "CAP_USAGE"),
        (format!("grant approve {id} --ttl=3601"), "CAP_USAGE"),
        ("grant approve gr-1 --ttl=60".to_string(), "CAP_USAGE"),
        (
            "grant approve gr-01ARZ3NDEKTSV4RRFFQ69G5FAV --ttl=60".to_string(),
            "CAP_GRANT_NOT_FOUND",
        ),
        ("grant".to_string(), "CAP_USAGE"),
    ] {
        assert_eq!(capsd.human(&args, &[]).code(), code, "{args}");
    }
    capsd.program(&format!("grant deny {id} --reason=no"));
    let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[]);
    assert_eq!(ran.code(), "CAP_GRANT_REFUSED");
}

#[test]
fn a_user_is_told_to_use_sudo() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let ran = Command::new(env!("CARGO_BIN_EXE_cap-human"))
        .args(["grant", "list"])
        .output();
    let error = String::from_utf8(ran.unwrap().stderr).unwrap();
    assert!(error.contains("CAP_PERMISSION_DENIED"), "{error}");
}

#[test]
fn a_key_is_made_once() {
    let capsd = Capsd::new(false);
    let ran = capsd.human("key new", &["short"]);
    assert_eq!(ran.code(), "CAP_HUMAN_PASSPHRASE");
    let ran = capsd.human("key new", &[PASSPHRASE, "correct house battery"]);
    assert_eq!(ran.code(), "CAP_HUMAN_PASSPHRASE");
    assert!(!capsd.path("human.key").exists());
    let ran = capsd.human("key new", &[PASSPHRASE, PASSPHRASE]);
    assert_eq!(ran.code, 0, "{}", ran.error);
    let mode = |name| capsd.path(name).metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("human.key"), mode("human.pub")), (0o600, 0o644));
    let file = std::fs::read_to_string(capsd.path("human.key")).unwrap();
    // Every guess at the passphrase has to take a while.
    assert_eq!(file.split(' ').nth(1), Some("210000"));
    let ran = capsd.human("key new", &[]);
    assert_eq!(ran.code(), "CAP_HUMAN_KEY_EXISTS");
    std::fs::remove_file(capsd.path("human.key")).unwrap();
    let ran = capsd.human("key new", &[]);
    assert_eq!(ran.code(), "CAP_HUMAN_KEY_EXISTS");
}

#[test]
fn a_new_key_is_good_at_once() {
    let capsd = Capsd::new(false);
    assert_eq!(capsd.human("key new", &[PASSPHRASE, PASSPHRASE]).code, 0);
    let id = capsd.ask("make install", "");
    let ran = capsd.human(&format!("grant approve {id} --ttl=60"), &[PASSPHRASE]);
    assert_eq!(ran.code, 0, "{}", ran.error);
    assert_eq!(capsd.state(&id), "approved");
}
