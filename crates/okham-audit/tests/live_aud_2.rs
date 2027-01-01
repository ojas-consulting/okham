//! ST-AUD.2 on a real machine: what goes out of the logs of its daemons, and how long it takes.
//!
//! `AUD_IN` has logs of the daemons (`audit.event.v1`). `AUD_SECRETS` has one secret per line,
//! which must not be left anywhere. What is left goes to `AUD_OUT`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_audit::canonical::canonical;
use okham_audit::policy::Policy;
use okham_audit::redact::Redactor;
use okham_core::ipc::{json_object, parse_json};
use std::collections::BTreeMap;
use std::io::Write;

#[test]
#[ignore = "needs the logs of a machine"]
fn secrets_go_out_of_real_events() {
    let read = |name: &str| std::fs::read_to_string(std::env::var(name).unwrap()).unwrap();
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    let mut out = std::fs::File::create(std::env::var("AUD_OUT").unwrap()).unwrap();
    let mut rules: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let (mut events, mut longest, mut all) = (0_u32, 0, 0);
    for path in std::env::var("AUD_IN").unwrap().split(':') {
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let event = parse_json(line).unwrap();
            let started = std::time::Instant::now();
            let (left, found) = redactor.redact("detail", event.get("detail").unwrap());
            let took = started.elapsed().as_micros();
            (events, all, longest) = (events + 1, all + took, longest.max(took));
            for one in &found {
                let rule = rules.entry(one.rule_id.clone()).or_default();
                *rule = (rule.0 + 1, canonical(&left).chars().take(200).collect());
            }
            let found = found.iter().map(|one| one.path.as_str().into()).collect();
            let line = json_object([
                ("left", left),
                ("found", okham_core::ipc::Json::Array(found)),
            ]);
            writeln!(out, "{}", canonical(&line)).unwrap();
        }
    }
    println!(
        "{events} events, {} µs each, at most {longest} µs",
        all / u128::from(events.max(1))
    );
    for (rule, (count, one)) in rules {
        println!("{rule}: {count}, such as {one}");
    }
    let left = read("AUD_OUT");
    let secrets = read("AUD_SECRETS");
    let missed: Vec<_> = secrets
        .lines()
        .filter(|secret| left.contains(secret))
        .collect();
    println!(
        "{} secrets, still there: {missed:?}",
        secrets.lines().count()
    );
    assert_eq!(missed, Vec::<&str>::new());
}
