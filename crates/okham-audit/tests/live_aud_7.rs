//! ST-AUD.7 on a real machine: the logs of all daemons in `AUD_IN`, separated by `:`, together
//! in the order of their times. `AUD_SINCE` is the first time that counts.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_audit::correlate::Correlator;
use okham_audit::event::Event;
use okham_core::ipc::parse_json;
use std::collections::BTreeMap;
use std::time::Instant;

#[test]
#[ignore = "needs the logs of real daemons"]
fn events_of_all_daemons() {
    let since = std::env::var("AUD_SINCE").unwrap_or_default();
    let mut all = Vec::new();
    for file in std::env::var("AUD_IN").unwrap().split(':') {
        let source = file.rsplit('/').nth(1).unwrap().to_string();
        for line in std::fs::read_to_string(file).unwrap().lines() {
            let event = Event::from_json(&parse_json(line).unwrap()).unwrap();
            if event.ts >= since {
                all.push((source.clone(), event));
            }
        }
    }
    all.sort_by(|a, b| a.1.ts.cmp(&b.1.ts));
    let (count, start) = (all.len(), Instant::now());
    let mut correlator = Correlator::new();
    let mut out = Vec::new();
    for (source, event) in all {
        out.extend(correlator.take(&source, None, event, Instant::now()));
    }
    let held = correlator.held();
    out.extend(correlator.expire(Instant::now() + 2 * okham_audit::correlate::WINDOW));
    let micros = start.elapsed().as_micros();
    println!(
        "{count} events, {held} waited to the end, {} µs for all",
        micros
    );
    assert_eq!(out.len(), count);
    let mut traces: BTreeMap<_, Vec<String>> = BTreeMap::new();
    for (source, event) in out {
        let step = event
            .step_id
            .map_or(String::new(), |step| format!("/{step}"));
        let plan = event.plan_id.map_or(String::new(), |plan| plan.to_string());
        let said = format!("{source}:{}[{plan}{step}]", event.event_type);
        traces.entry(event.trace_id).or_default().push(said);
    }
    for (trace, events) in traces {
        println!(
            "{}: {}",
            trace.unwrap_or("no trace".into()),
            events.join(" ")
        );
    }
}
