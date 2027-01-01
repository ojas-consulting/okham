//! ST-AUD.1 on a real machine: records of what its daemons really wrote, to be checked by
//! other programs (`python3`, `sha256sum`, `openssl`).
//!
//! `AUD_IN` has logs of the daemons (`audit.event.v1`), `AUD_OUT` is a new directory.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use ed25519_dalek::{Signer, SigningKey};
use okham_audit::canonical::canonical;
use okham_audit::record::{Actor, Draft, Links, Record};
use okham_core::ids::{AuditRecordId, PlanId, StepId, TaskId};
use okham_core::ipc::{parse_json, Json};
use std::io::Write;

#[test]
#[ignore = "needs the logs of a machine"]
fn records_of_real_events() {
    let out = std::path::PathBuf::from(std::env::var("AUD_OUT").unwrap());
    let key = SigningKey::from_bytes(&[7; 32]);
    let public = key.verifying_key();
    std::fs::write(out.join("key.raw"), public.as_bytes()).unwrap();
    let mut log = std::fs::File::create(out.join("log.jsonl")).unwrap();
    let mut prev = "0".repeat(64);
    let started = std::time::Instant::now();
    let mut seq = 0;
    for path in std::env::var("AUD_IN").unwrap().split(':') {
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let event = parse_json(line).unwrap();
            let text = |key: &str| event.get(key).and_then(Json::as_str);
            let id = text("event_id").unwrap().strip_prefix("ev-").unwrap();
            let draft = Draft {
                audit_id: AuditRecordId::parse(&format!("au-{id}")).unwrap(),
                ts: text("ts").unwrap().to_string(),
                task_id: text("task_id").map(|id| TaskId::parse(id).unwrap()),
                plan_id: text("plan_id").map(|id| PlanId::parse(id).unwrap()),
                step_id: text("step_id").map(|id| StepId::parse(id).unwrap()),
                trace_id: None,
                actor: Actor {
                    kind: "system".to_string(),
                    id: "test".to_string(),
                    taint_max: None,
                },
                event_type: text("event_type").unwrap().to_string(),
                source: "test".to_string(),
                summary_prose: "Something happened.".to_string(),
                links: Links::default(),
                detail: event.get("detail").unwrap().clone(),
                redactions_applied: Vec::new(),
            };
            let sign = |bytes: &[u8]| Ok(key.sign(bytes).to_bytes());
            seq += 1;
            let record = Record::sealed(draft, seq, 1, &prev, "test", &sign).unwrap();
            prev = record.record_hash.clone();
            let line = canonical(&record.to_json());
            let read = Record::from_json(&parse_json(&line).unwrap()).unwrap();
            assert_eq!(canonical(&read.to_json()), line);
            assert!(read.is_signed_by(&public), "{line}");
            writeln!(log, "{line}").unwrap();
        }
    }
    let each = started.elapsed().as_micros() / u128::from(seq.max(1));
    println!("{seq} records, {each} µs each, to make, write, read and check them");
}
