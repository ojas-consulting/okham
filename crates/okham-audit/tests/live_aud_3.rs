//! ST-AUD.3 on a real machine: a sentence for each event that its daemons really wrote.
//!
//! `AUD_IN` has logs of the daemons (`audit.event.v1`). The sentences go to `AUD_OUT`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_audit::event::Event;
use okham_audit::humanize::draft;
use okham_audit::policy::Policy;
use okham_audit::record::Record;
use okham_audit::redact::Redactor;
use okham_core::ipc::parse_json;
use std::collections::BTreeMap;
use std::io::Write;

#[test]
#[ignore = "needs the logs of a machine"]
fn sentences_of_real_events() {
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let mut out = std::fs::File::create(std::env::var("AUD_OUT").unwrap()).unwrap();
    let mut kinds: BTreeMap<String, (u32, u32, String)> = BTreeMap::new();
    let (mut count, mut took) = (0_u32, std::time::Duration::ZERO);
    for path in std::env::var("AUD_IN").unwrap().split(':') {
        let source = path.rsplit('/').nth(1).unwrap();
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let event = Event::from_json(&parse_json(line).unwrap()).unwrap();
            let started = std::time::Instant::now();
            let made = draft(redactor.event(event), source);
            (count, took) = (count + 1, took + started.elapsed());
            assert_eq!(made.summary_prose.lines().count(), 1);
            let kind = kinds.entry(made.event_type.clone()).or_default();
            let plain = made
                .summary_prose
                .contains("The details are in the record.");
            *kind = (
                kind.0 + 1,
                kind.1 + u32::from(plain),
                made.summary_prose.clone(),
            );
            writeln!(out, "{}", made.summary_prose).unwrap();
            let record =
                Record::sealed(made, 1, 1, &"0".repeat(64), "k", &|_| Ok([0; 64])).unwrap();
            Record::from_json(&record.to_json()).unwrap();
        }
    }
    println!(
        "{count} sentences, {} µs each",
        took.as_micros() / u128::from(count.max(1))
    );
    for (kind, (all, plain, last)) in kinds {
        println!("{kind}: {all}, {plain} without a template. {last}");
    }
}
