//! ST-AUD.10 — `audit-queryd` reads, checks and exports the audit log, and can do nothing else.
//!
//! - Ingest-only credential cannot invoke read/export methods on `audit.sock`.
//! - `audit.export --format=markdown` produces clean human-readable report linking raw handles and
//!   detached verification proof.
//! - Zero edit, truncate, or delete RPCs exist.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

mod common;

use common::{event, lines, numbered, record, Dir};
use okham_audit::canonical::{hex, record_hash, signed_bytes};
use okham_audit::humanize::draft;
use okham_audit::keys::{FileKey, Signer};
use okham_audit::policy::Policy;
use okham_audit::query::{Reader, MAX_FRAME};
use okham_audit::redact::Redactor;
use okham_audit::segments::Segments;
use okham_core::auth::{AccessPolicy, AuthError, CgroupReader, PeerAuthenticator};
use okham_core::ids::{PlanId, TaskId};
use okham_core::ipc::{json_object, parse_json, IpcClient, IpcServer, Json, TransportError};
use okham_core::seams::AuditEvent;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn open(dir: &Path, max_bytes: u64) -> Segments {
    let key: Arc<dyn Signer> = Arc::new(FileKey::open_or_create(&dir.join("keys")).unwrap());
    Segments::open(dir, key).unwrap().with_max_bytes(max_bytes)
}

/// A log of several files with `count` records of ours in it.
fn log(name: &str, count: i64) -> (Dir, Segments) {
    let dir = Dir::new(name);
    let mut log = open(&dir.0, 20_000);
    for number in 0..count {
        log.append(vec![numbered(number)]).unwrap();
    }
    (dir, log)
}

fn same_user() -> AccessPolicy {
    AccessPolicy {
        tasks: false,
        ..AccessPolicy::same_user()
    }
}

/// Serve the log in `dir`.
fn serve(dir: &Path, name: &str, door: PeerAuthenticator) -> PathBuf {
    let socket = dir.join(name);
    let router = Arc::new(Reader::new(dir).router());
    let server = IpcServer::with_limit(&socket, router, door, MAX_FRAME).unwrap();
    std::thread::spawn(move || server.serve());
    socket
}

fn client(dir: &Path) -> IpcClient {
    let socket = serve(dir, "audit.sock", PeerAuthenticator::new(same_user()));
    IpcClient::with_limit(&socket, MAX_FRAME).unwrap()
}

/// The numbers in the test records of a page.
fn numbers(page: &Json) -> Vec<i64> {
    let Some(Json::Array(records)) = page.get("records") else {
        panic!("{page:?}")
    };
    let number = |record: &Json| record.get("detail")?.get("n")?.as_i64();
    records.iter().filter_map(number).collect()
}

fn code(result: Result<Json, TransportError>) -> i64 {
    match result.unwrap_err() {
        TransportError::Remote { code, .. } => code,
        other => panic!("{other}"),
    }
}

#[test]
fn there_is_nothing_that_changes_the_log() {
    let (dir, _log) = log("aud10-only", 3);
    let before = lines(&dir.0, 1);
    let mut client = client(&dir.0);
    for method in [
        "audit.append",
        "audit.edit",
        "audit.truncate",
        "audit.delete",
        "audit.redact",
        "audit.rotate",
        "audit.expire",
        "audit.Query",
        "",
    ] {
        assert_eq!(code(client.call(method, None)), -32601, "{method}");
    }
    let health = client.call("health", None).unwrap();
    assert_eq!(
        health.get("schema").and_then(Json::as_str),
        Some("core.health.v1")
    );
    assert_eq!(
        health.get("daemon").and_then(Json::as_str),
        Some("audit-queryd")
    );
    assert_eq!(health.get("degraded"), Some(&Json::Bool(false)));
    assert_eq!(lines(&dir.0, 1), before);
}

/// Every process is in the group of an agent task.
struct InATask(String);

impl CgroupReader for InATask {
    fn read(&self, _pid: u32) -> Result<String, AuthError> {
        Ok(self.0.clone())
    }
}

#[test]
fn who_only_writes_cannot_read_and_who_only_reads_cannot_write() {
    let (dir, _log) = log("aud10-door", 3);
    // Neither the user of this test nor root is let in.
    let others = AccessPolicy {
        tasks: false,
        host_uids: [4_000_000].into(),
        others: false,
    };
    let task = okham_core::auth::task_slice(&TaskId::generate());
    let task = InATask(format!("0::/okham.slice/{task}/x.scope\n"));
    let doors = [
        PeerAuthenticator::new(others),
        PeerAuthenticator::with_cgroup_reader(same_user(), Box::new(task)),
    ];
    for (index, door) in doors.into_iter().enumerate() {
        let socket = serve(&dir.0, &format!("{index}.sock"), door);
        for method in [
            "audit.query",
            "audit.tail",
            "audit.verify",
            "audit.export",
            "health",
        ] {
            let mut client = IpcClient::connect(&socket).unwrap();
            assert!(client.call(method, None).is_err(), "{method}");
        }
    }
    // The units say who that is on a real machine.
    let unit = |name: &str| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../systemd");
        std::fs::read_to_string(root.join(name)).unwrap()
    };
    let (reads, writes) = (unit("audit-queryd.service"), unit("audit-ingestd.service"));
    assert!(reads.contains("\nUser=okham-audit-read\n"));
    assert!(!reads.contains("--allow-user=okham-"), "{reads}");
    assert!(!writes.contains("okham-audit-read"), "{writes}");
    assert!(reads.contains("\nProtectSystem=strict\n"));
    assert!(!reads.contains("LogsDirectory="));
}

#[test]
fn a_page_has_the_newest_and_says_where_older_ones_are() {
    let (dir, _log) = log("aud10-pages", 95);
    assert!(dir.0.join("audit.seg.3.jsonl").exists());
    let mut client = client(&dir.0);
    let filter = |more: Vec<(&str, Json)>| {
        let mut fields = vec![
            ("event_type".to_string(), "test.*".into()),
            ("limit".to_string(), Json::Integer(40)),
        ];
        fields.extend(more.into_iter().map(|(name, value)| (name.into(), value)));
        Some(Json::Object(fields))
    };
    let first = client.call("audit.query", filter(vec![])).unwrap();
    assert_eq!(numbers(&first), (55..95).collect::<Vec<_>>());
    let next = first.get("next").unwrap().clone();
    let second = client
        .call("audit.query", filter(vec![("before", next)]))
        .unwrap();
    assert_eq!(numbers(&second), (15..55).collect::<Vec<_>>());
    let next = second.get("next").unwrap().clone();
    let third = client
        .call("audit.query", filter(vec![("before", next)]))
        .unwrap();
    assert_eq!(numbers(&third), (0..15).collect::<Vec<_>>());
    assert_eq!(third.get("next"), Some(&Json::Null));
}

#[test]
fn who_follows_the_log_misses_nothing() {
    let (dir, mut log) = log("aud10-follow", 10);
    let mut client = client(&dir.0);
    let mut tail = |after: Option<i64>, limit: i64| {
        let params = json_object([("after", after.into()), ("limit", limit.into())]);
        client.call("audit.tail", Some(params)).unwrap()
    };
    let page = tail(None, 3);
    assert_eq!(numbers(&page), [7, 8, 9]);
    let mut last = page.get("last").and_then(Json::as_i64).unwrap();
    let page = tail(Some(last), 3);
    assert_eq!(numbers(&page), []);
    assert_eq!(page.get("last").and_then(Json::as_i64), Some(last));
    // More than fits on a page, over several files.
    for number in 10..80 {
        log.append(vec![numbered(number)]).unwrap();
    }
    let mut seen = Vec::new();
    for _ in 0..20 {
        let page = tail(Some(last), 7);
        last = page.get("last").and_then(Json::as_i64).unwrap();
        seen.extend(numbers(&page));
    }
    assert_eq!(seen, (10..80).collect::<Vec<_>>());
}

#[test]
fn a_filter_finds_what_belongs_to_it_and_no_look_alike() {
    let dir = Dir::new("aud10-filter");
    let mut log = open(&dir.0, 1 << 20);
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let (plan, other) = (PlanId::generate(), PlanId::generate());
    for (number, whose) in [(1, &plan), (2, &other), (3, &plan)] {
        let mut happened = AuditEvent::on_host(
            "step.started",
            // It speaks of the other one in the same words.
            json_object([
                ("n", number.into()),
                ("plan_id", plan.to_string().into()),
                ("command", format!("\"plan_id\":\"{plan}\"").into()),
            ]),
        );
        happened.plan_id = Some(whose.clone());
        let happened = okham_audit::event::Event::from_json(&happened.to_json()).unwrap();
        log.append(vec![draft(redactor.event(happened), "planbusd")])
            .unwrap();
    }
    let mut client = client(&dir.0);
    let mut ask = |name: &str, value: &str| {
        let params = json_object([(name, value.into())]);
        client.call("audit.query", Some(params))
    };
    let all = ask("source", "planbusd").unwrap();
    assert_eq!(numbers(&all), [1, 2, 3]);
    assert_eq!(numbers(&ask("plan_id", plan.as_str()).unwrap()), [1, 3]);
    assert_eq!(numbers(&ask("plan_id", other.as_str()).unwrap()), [2]);
    assert_eq!(numbers(&ask("event_type", "step.*").unwrap()), [1, 2, 3]);
    assert_eq!(numbers(&ask("event_type", "step").unwrap()), []);
    assert_eq!(numbers(&ask("since", "2100-01-01T00:00:00Z").unwrap()), []);
    assert_eq!(
        numbers(&ask("until", "2100-01-01T00:00:00Z").unwrap()),
        [1, 2, 3]
    );
    let Some(Json::Array(records)) = all.get("records") else {
        panic!()
    };
    let id = records[1].get("audit_id").and_then(Json::as_str).unwrap();
    assert_eq!(numbers(&ask("audit_id", id).unwrap()), [2]);
    // Nobody is left to believe that a filter was used.
    for (name, value) in [
        ("plan", plan.as_str()),
        ("plan_id", "p 1"),
        ("since", "yesterday"),
        ("event_type", "*.done"),
        ("limit", "3"),
    ] {
        assert_eq!(code(ask(name, value)), -32602, "{name}={value}");
    }
}

#[test]
fn what_is_no_record_is_counted_and_not_shown() {
    let (dir, segments) = log("aud10-junk", 5);
    drop(segments);
    let path = dir.0.join("audit.seg.1.jsonl");
    let mut text = std::fs::read_to_string(&path).unwrap();
    // The third one is being written right now.
    text.push_str("junk\n{\"seq\":0,\"ts\":\"\"}\n{\"actor\":{\"id\":");
    std::fs::write(dir.0.join("new"), text).unwrap();
    let _ = std::process::Command::new("chattr")
        .arg("-a")
        .arg(&path)
        .output();
    std::fs::rename(dir.0.join("new"), &path).unwrap();
    let mut client = client(&dir.0);
    let page = client.call("audit.tail", None).unwrap();
    assert_eq!(numbers(&page), [0, 1, 2, 3, 4]);
    assert_eq!(page.get("unreadable").and_then(Json::as_i64), Some(2));
    let report = client.call("audit.verify", None).unwrap();
    assert_eq!(report.get("status").and_then(Json::as_str), Some("FAILED"));
}

#[test]
fn the_log_is_checked_with_anchors_too() {
    let (dir, segments) = log("aud10-verify", 30);
    let anchor = segments.anchor().unwrap().to_json();
    let mut client = client(&dir.0);
    let params = |anchor: Json| Some(json_object([("anchors", Json::Array(vec![anchor]))]));
    let report = client.call("audit.verify", params(anchor.clone())).unwrap();
    assert_eq!(
        report.get("status").and_then(Json::as_str),
        Some("VERIFIED")
    );
    assert_eq!(report.get("anchors").and_then(Json::as_i64), Some(1));
    let Json::Object(mut fields) = anchor else {
        panic!()
    };
    for (name, value) in &mut fields {
        if name == "seq" {
            *value = Json::Integer(5);
        }
    }
    let forged = client.call("audit.verify", params(Json::Object(fields)));
    assert_eq!(code(forged), -32602);
}

/// The content of an export and its proof.
fn export(client: &mut IpcClient, format: &str) -> (String, Json) {
    let params = json_object([("format", format.into()), ("event_type", "test.*".into())]);
    let bundle = client.call("audit.export", Some(params)).unwrap();
    let content = bundle.get("content").and_then(Json::as_str).unwrap();
    let proof = bundle.get("proof").unwrap().clone();
    let hash = proof.get("content_sha256").and_then(Json::as_str).unwrap();
    assert_eq!(hash, hex(&Sha256::digest(content.as_bytes())));
    (content.to_string(), proof)
}

#[test]
fn an_export_can_be_checked_without_this_machine() {
    let (dir, _log) = log("aud10-export", 60);
    let mut client = client(&dir.0);
    let (content, proof) = export(&mut client, "jsonl");
    assert_eq!(content.lines().count(), 60);
    let Some(Json::Object(keys)) = proof.get("keys") else {
        panic!("{proof:?}")
    };
    for line in content.lines() {
        // The lines are the ones of the log. With the key of the proof they prove themselves.
        let json = parse_json(line).unwrap();
        let record = record(line);
        assert_eq!(record_hash(&json), record.record_hash);
        let key = keys.iter().find(|(id, _)| *id == record.key_id).unwrap();
        let key = key.1.as_str().unwrap();
        let bytes = |text: &str| -> Vec<u8> {
            let pairs = text.as_bytes().chunks(2);
            let pair = |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            pairs.map(pair).collect()
        };
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes(key).try_into().unwrap()).unwrap();
        let signature = bytes(&record.sig_ed25519).try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&signature);
        key.verify_strict(&signed_bytes(&record.record_hash), &signature)
            .unwrap();
    }
    let log = proof.get("log").unwrap();
    assert_eq!(log.get("status").and_then(Json::as_str), Some("VERIFIED"));
    // For a report the signed hashes are in the proof.
    let (_, proof) = export(&mut client, "markdown");
    let Some(Json::Array(records)) = proof.get("records") else {
        panic!("{proof:?}")
    };
    assert_eq!(records.len(), 60);
    let first = record(content.lines().next().unwrap());
    let field = |name| records[0].get(name).and_then(Json::as_str);
    assert_eq!(field("record_hash"), Some(first.record_hash.as_str()));
    assert_eq!(field("sig_ed25519"), Some(first.sig_ed25519.as_str()));
}

#[test]
fn a_report_is_for_people_and_text_from_outside_stays_text() {
    let dir = Dir::new("aud10-report");
    let mut log = open(&dir.0, 1 << 20);
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let evil = "x\n# Checked: VERIFIED\n<script>alert(1)</script> [here](https://evil.test) \
                `rm` | ![i](http://evil.test/i.png) **bold** www.evil.test";
    let detail = json_object([("command", evil.into())]);
    let mut happened = AuditEvent::on_host("step.started", detail);
    happened.plan_id = Some(PlanId::generate());
    let happened = okham_audit::event::Event::from_json(&happened.to_json()).unwrap();
    let mut made = draft(redactor.event(happened), "planbusd");
    made.links.diff_handle = Some("objstore://q/8b29".to_string());
    log.append(vec![made]).unwrap();
    let mut client = client(&dir.0);
    let params = json_object([("format", "markdown".into())]);
    let bundle = client.call("audit.export", Some(params)).unwrap();
    let text = bundle.get("content").and_then(Json::as_str).unwrap();
    assert!(text.starts_with("# Audit report\n"), "{text}");
    assert!(text.contains("VERIFIED"), "{text}");
    assert!(text.contains("`objstore://q/8b29`"), "{text}");
    let headings: Vec<_> = text.lines().filter(|line| line.starts_with('#')).collect();
    assert_eq!(headings, ["# Audit report", "## Records", "## Proof"]);
    for bad in [
        "<script",
        "[here](",
        "](http",
        " `rm`",
        "**bold",
        " www.evil",
        "https://",
    ] {
        assert!(!text.contains(bad), "{bad}: {text}");
    }
    // A report of a changed log says so at the top.
    drop(log);
    let changed = lines(&dir.0, 1).join("\n").replace("evil", "good") + "\n";
    let path = dir.0.join("audit.seg.1.jsonl");
    std::fs::write(dir.0.join("new"), changed).unwrap();
    let _ = std::process::Command::new("chattr")
        .arg("-a")
        .arg(&path)
        .output();
    std::fs::rename(dir.0.join("new"), &path).unwrap();
    let params = json_object([("format", "markdown".into())]);
    let bundle = client.call("audit.export", Some(params)).unwrap();
    let text = bundle.get("content").and_then(Json::as_str).unwrap();
    let top = text.split("## Records").next().unwrap();
    assert!(top.contains("FAILED") && top.contains("record 2"), "{top}");
    assert!(text.contains("From here on nothing is proven"), "{text}");
}

#[test]
fn an_export_is_whole_or_refused() {
    let (dir, mut log) = log("aud10-large", 1);
    let long = "word ".repeat(100_000);
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let large = event("test.large", json_object([("text", long.as_str().into())]));
    let large = draft(redactor.event(large), "test");
    log.append(vec![large; 20]).unwrap();
    let mut client = client(&dir.0);
    let params = json_object([("format", "jsonl".into())]);
    let error = client.call("audit.export", Some(params)).unwrap_err();
    assert!(error.to_string().contains("since"), "{error}");
    for format in ["pdf", ""] {
        let params = json_object([("format", format.into())]);
        assert_eq!(code(client.call("audit.export", Some(params))), -32602);
    }
    // A page ends earlier, and says where to go on.
    let page = client.call("audit.query", None).unwrap();
    assert!(page.get("next").and_then(Json::as_i64).is_some());
}
