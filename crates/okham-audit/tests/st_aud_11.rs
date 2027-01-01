//! ST-AUD.11 — `audit` for who reads the log, `audit-admin` for who looks after it.
//!
//! - Every subcommand matches `DESIGN.md` §3.8.2 and passes `databus validate` in JSON mode.
//! - `audit tail --prose` displays crisp human-readable summaries with evidence links.
//! - `audit-admin rotate-key` starts new `key_id` cleanly while `audit verify` still validates
//!   older segments.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{lines, numbered, record, Dir};
use okham_audit::humanize::draft;
use okham_audit::keys::{FileKey, Signer};
use okham_audit::policy::Policy;
use okham_audit::query::{Reader, MAX_FRAME};
use okham_audit::redact::Redactor;
use okham_audit::segments::{open_rotated, Segments};
use okham_audit::verify::{verify, Options};
use okham_core::auth::{AccessPolicy, PeerAuthenticator};
use okham_core::ids::{PlanId, StepId};
use okham_core::ipc::{json_object, parse_json, to_json_string, IpcServer, Json};
use okham_core::seams::AuditEvent;
use okham_databus::registry::Registry;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

struct Bench {
    dir: Dir,
    socket: PathBuf,
    log: Segments,
    plan: PlanId,
}

struct Said {
    out: String,
    err: String,
    code: i32,
}

impl Said {
    /// Every line as `databus validate` sees it.
    fn valid(&self) -> Vec<Json> {
        assert_eq!(self.code, 0, "{}{}", self.out, self.err);
        let schemas = Registry::load(None).unwrap();
        let lines = self.out.lines().map(|line| {
            let json = parse_json(line).unwrap_or_else(|error| panic!("{error}: {line}"));
            let name = json.get("schema").and_then(Json::as_str).unwrap();
            let schema = schemas.get(name).unwrap();
            assert_eq!(schema.check(&json), Ok(()), "{line}");
            json
        });
        lines.collect()
    }
}

fn step(kind: &str, plan: &PlanId, command: &str) -> okham_audit::record::Draft {
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let detail = json_object([
        ("command", command.into()),
        ("cwd", "/srv".into()),
        ("owner", "uid:1000".into()),
    ]);
    let mut event = AuditEvent::on_host(kind, detail);
    event.plan_id = Some(plan.clone());
    event.step_id = StepId::parse_canonical("s-01").ok();
    let event = okham_audit::event::Event::from_json(&event.to_json()).unwrap();
    draft(redactor.event(event), "planbusd")
}

impl Bench {
    fn new(name: &str) -> Self {
        let dir = Dir::new(name);
        let mut log = open_rotated(&dir.0, &dir.0.join("keys")).unwrap();
        let plan = PlanId::generate();
        let mut first = step("step.started", &plan, "apt-get update\n#9 \u{1b}[2Jforged");
        first.links.diff_handle = Some("objstore://q/8b29".to_string());
        log.append(vec![first, step("step.succeeded", &plan, "x")])
            .unwrap();
        for number in 0..60 {
            log.append(vec![numbered(number)]).unwrap();
        }
        let socket = dir.0.join("s");
        let door = PeerAuthenticator::new(AccessPolicy::same_user());
        let router = Arc::new(Reader::new(&dir.0).router());
        let server = IpcServer::with_limit(&socket, router, door, MAX_FRAME).unwrap();
        std::thread::spawn(move || server.serve());
        Self {
            dir,
            socket,
            log,
            plan,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_audit"));
        command.env("OKHAM_AUDIT_SOCKET", &self.socket);
        command
    }

    fn audit(&self, args: &[&str]) -> Said {
        said(self.command().args(args), "")
    }
}

fn said(command: &mut Command, input: &str) -> Said {
    let piped = command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = piped.stderr(Stdio::piped()).spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let output = child.wait_with_output().unwrap();
    Said {
        out: String::from_utf8(output.stdout).unwrap(),
        err: String::from_utf8(output.stderr).unwrap(),
        code: output.status.code().unwrap(),
    }
}

#[test]
fn every_command_of_the_design_answers_in_a_known_form() {
    let bench = Bench::new("aud11-forms");
    let plan = format!("--plan={}", bench.plan);
    assert_eq!(bench.audit(&["tail"]).valid().len(), 20);
    assert_eq!(bench.audit(&["tail", "--limit=3"]).valid().len(), 3);
    assert_eq!(bench.audit(&["tail", "--json", &plan]).valid().len(), 2);
    let found = bench.audit(&[
        "search",
        "--since=2026-01-01T00:00:00Z",
        "--event-type=step.*",
    ]);
    let found = found.valid();
    assert_eq!(found.len(), 2);
    let id = found[0].get("audit_id").and_then(Json::as_str).unwrap();
    let shown = bench.audit(&["show", id]).valid();
    assert_eq!(shown, found[..1]);
    // The number is shorter, and is what the other commands show.
    assert_eq!(bench.audit(&["show", "2"]).valid(), found[..1]);
    let linked = bench.audit(&["show", id, "--include-links"]).valid();
    let text = to_json_string(&linked[0]);
    assert!(text.contains("obj handle read objstore://q/8b29"), "{text}");

    let report = bench.audit(&["verify"]).valid();
    assert_eq!(report[0].get("ok"), Some(&true.into()));
    assert_eq!(bench.audit(&["verify", "--from-seq=5"]).valid().len(), 1);
    let anchors = bench.dir.0.join("anchors");
    let anchor = to_json_string(&bench.log.anchor().unwrap().to_json());
    std::fs::write(&anchors, format!("x: {anchor}\n")).unwrap();
    let with = format!("--anchor={}", anchors.display());
    let report = bench.audit(&["verify", &with]).valid();
    assert_eq!(report[0].get("anchors").and_then(Json::as_i64), Some(1));

    for format in ["markdown", "jsonl"] {
        let file = bench.dir.0.join(format);
        let out = format!("--out={}", file.display());
        let format = format!("--format={format}");
        bench.audit(&["export", &plan, &format, &out]).valid();
        assert!(std::fs::read_to_string(&file).unwrap().len() > 100);
        let proof = std::fs::read_to_string(file.with_extension("proof.json")).unwrap();
        assert!(proof.contains("content_sha256"), "{proof}");
        // What is there is not overwritten.
        let again = bench.audit(&["export", &plan, &format, &out]);
        assert_eq!(again.code, 1, "{}", again.err);
    }
}

#[test]
fn a_rule_can_be_tried_before_it_is_used() {
    let bench = Bench::new("aud11-redaction");
    let policy = bench.dir.0.join("policy.json");
    std::fs::write(&policy, to_json_string(&Policy::default().to_json())).unwrap();
    let option = format!("--policy={}", policy.display());
    let sample = r#"{"command":"deploy AKIAIOSFODNN7EXAMPLE","db":{"password":"tomato"}}"#;
    let mut command = bench.command();
    let tried = said(command.args(["redaction", "test", &option]), sample);
    tried.valid();
    assert!(!tried.out.contains("AKIA"), "{}", tried.out);
    assert!(!tried.out.contains("tomato"), "{}", tried.out);
    assert!(tried.out.contains("cloud_key"), "{}", tried.out);
    // The hash of a short secret, without a salt, would be as good as the secret.
    assert!(!tried.out.contains("commitment"), "{}", tried.out);
    let mut command = bench.command();
    let bad = said(command.args(["redaction", "test", &option]), "{");
    assert_eq!(bad.code, 2, "{}", bad.err);
}

#[test]
fn people_get_a_line_for_each_thing_that_happened() {
    let bench = Bench::new("aud11-prose");
    let plan = format!("--plan={}", bench.plan);
    let said = bench.audit(&["tail", "--prose", &plan]);
    assert_eq!(said.code, 0);
    assert_eq!(said.out.lines().count(), 2, "{}", said.out);
    let first = said.out.lines().next().unwrap();
    assert!(first.starts_with("#2 20"), "{first}");
    assert!(first.contains("planbusd: User 1000 started"), "{first}");
    assert!(first.ends_with("[changes objstore://q/8b29]"), "{first}");
    assert!(!said.out.contains('\u{1b}'));
    let report = bench.audit(&["verify", "--prose"]);
    assert!(
        report.out.starts_with("VERIFIED: 63 records"),
        "{}",
        report.out
    );
    // Somebody who sees only a part is told so, not in the answer itself.
    let part = bench.audit(&["search", "--limit=5"]);
    assert_eq!(part.valid().len(), 5);
    assert!(part.err.contains("--before="), "{}", part.err);
    assert!(bench.audit(&["search", &plan]).err.is_empty());
}

#[test]
fn who_follows_sees_what_happens_next() {
    let mut bench = Bench::new("aud11-follow");
    struct Killed(std::process::Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
        }
    }
    let mut command = bench.command();
    command.args(["tail", "--follow", "--prose", "--limit=1"]);
    let mut child = Killed(command.stdout(Stdio::piped()).spawn().unwrap());
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    assert!(lines.next().unwrap().unwrap().starts_with("#63 "));
    let plan = bench.plan.clone();
    for text in ["one", "two"] {
        bench
            .log
            .append(vec![step("step.started", &plan, text)])
            .unwrap();
        let line = lines.next().unwrap().unwrap();
        assert!(line.contains(&format!("\"{text}\"")), "{line}");
    }
    // `audit tail --follow | head` ends, too.
    drop(lines);
    bench
        .log
        .append(vec![step("step.started", &plan, "three")])
        .unwrap();
    let status = child.0.wait().unwrap();
    assert_eq!(status.code(), Some(0));
}

#[test]
fn what_is_wrong_is_said() {
    let bench = Bench::new("aud11-wrong");
    for args in [
        &["delete", "2"][..],
        &["tail", "--tsk=x"],
        &["tail", "--limit=0"],
        &["tail", "--prose", "--json"],
        &["search", "--since=yesterday"],
        &["show"],
        &["show", "../x"],
        &["export", "--format=pdf", "--out=x"],
        &["export", "--format=markdown"],
        &["verify", "--from-seq=x"],
    ] {
        let said = bench.audit(args);
        assert_eq!(said.code, 2, "{args:?}: {}{}", said.out, said.err);
        assert!(said.out.is_empty(), "{args:?}: {}", said.out);
        let error = parse_json(said.err.trim()).unwrap();
        assert!(error.get("error").is_some(), "{}", said.err);
    }
    let gone = bench.audit(&["show", "999"]);
    assert_eq!(gone.code, 1);
    // A changed log is an answer, and a failure.
    let path = bench.dir.0.join("audit.seg.1.jsonl");
    let changed = lines(&bench.dir.0, 1)
        .join("\n")
        .replace("test.happened", "test.happenes");
    let new = bench.dir.0.join("new");
    std::fs::write(&new, changed + "\n").unwrap();
    let _ = Command::new("chattr").arg("-a").arg(&path).output();
    std::fs::rename(&new, &path).unwrap();
    let said = bench.audit(&["verify"]);
    assert_eq!(said.code, 1);
    assert!(said.out.contains("\"FAILED\""), "{}", said.out);
    let mut command = bench.command();
    command.env("OKHAM_AUDIT_SOCKET", bench.dir.0.join("nobody"));
    let nobody = self::said(command.arg("tail"), "");
    assert_eq!(nobody.code, 1);
    assert!(nobody.err.contains("audit-queryd"), "{}", nobody.err);
}

fn private_keys(dir: &Path) -> Vec<String> {
    let names = std::fs::read_dir(dir.join("keys")).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut keys: Vec<_> = names
        .filter_map(|name| name.strip_suffix(".key").map(str::to_string))
        .collect();
    keys.sort();
    keys
}

#[test]
fn a_new_key_is_named_by_the_old_one_which_is_gone_then() {
    let dir = Dir::new("aud11-rotate");
    let keys = dir.0.join("keys");
    let mut log = open_rotated(&dir.0, &keys).unwrap();
    log.append(vec![numbered(1)]).unwrap();
    let anchor = log.anchor().unwrap();
    let old = private_keys(&dir.0);
    drop(log);
    let new = FileKey::create(&keys).unwrap();
    assert_eq!(private_keys(&dir.0).len(), 2);

    let mut log = open_rotated(&dir.0, &keys).unwrap();
    log.append(vec![numbered(2)]).unwrap();
    assert_eq!(private_keys(&dir.0), [new.key_id()]);
    let first = lines(&dir.0, 1);
    let last = record(first.last().unwrap());
    assert_eq!(last.draft.event_type, "audit.key_rotated");
    assert_eq!(last.key_id, old[0]);
    assert!(last.draft.summary_prose.contains(new.key_id()));
    for line in lines(&dir.0, 2) {
        let record = record(&line);
        assert_eq!(record.key_id, new.key_id());
        assert!(!record.draft.summary_prose.contains("lost"));
    }
    let options = Options {
        anchors: vec![anchor],
        ..Options::default()
    };
    let report = verify(&dir.0, &options).unwrap();
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert_eq!(report.warnings, Vec::<String>::new());
    assert_eq!((report.keys.len(), report.anchors), (2, 1));
    // Without a new key, opening it again changes nothing.
    drop(log);
    drop(open_rotated(&dir.0, &keys).unwrap());
    assert!(!dir.0.join("audit.seg.3.jsonl").exists());
}

#[test]
fn a_rotation_that_was_cut_off_is_finished() {
    let dir = Dir::new("aud11-crash");
    let keys = dir.0.join("keys");
    drop(open_rotated(&dir.0, &keys).unwrap());
    let old = private_keys(&dir.0).remove(0);
    let copy = std::fs::read(keys.join(format!("{old}.key"))).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let new = FileKey::create(&keys).unwrap();
    drop(open_rotated(&dir.0, &keys).unwrap());
    // As if it had stopped right before the old key was deleted.
    std::fs::write(keys.join("x"), copy).unwrap();
    let time = std::fs::File::options()
        .write(true)
        .open(keys.join("x"))
        .unwrap();
    time.set_modified(std::time::UNIX_EPOCH).unwrap();
    let _ = Command::new("chmod")
        .arg("400")
        .arg(keys.join("x"))
        .status();
    std::fs::rename(keys.join("x"), keys.join(format!("{old}.key"))).unwrap();
    drop(open_rotated(&dir.0, &keys).unwrap());
    assert_eq!(private_keys(&dir.0), [new.key_id()]);
    let report = verify(&dir.0, &Options::default()).unwrap();
    assert!(report.problem.is_none(), "{:?}", report.problem);
    assert_eq!(report.warnings, Vec::<String>::new());
    assert!(!dir.0.join("audit.seg.3.jsonl").exists());
}
