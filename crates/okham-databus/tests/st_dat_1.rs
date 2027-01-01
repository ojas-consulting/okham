//! ST-DAT.1 — `databus.record.v1` and `databus.summary.v1` envelopes.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_core::ipc::{json_object, parse_json, to_json_string, Json};
use okham_core::taint::{Taint, TaintLevel};
use okham_databus::record::*;

fn record(kind: Kind) -> Record {
    Record {
        seq: 4,
        ts: "2026-12-19T06:15:12.044000000Z".to_string(),
        ids: Ids {
            task_id: Some("t-01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string()),
            plan_id: Some("p-123".to_string()),
            step_id: Some("s-01".to_string()),
        },
        kind,
        payload_schema: "apt.package_action.v1".to_string(),
        taint: Taint::from_level(TaintLevel::TrustedSystem),
        data: json_object([("action", "install".into()), ("package", "nginx".into())]),
    }
}

#[test]
fn a_record_has_the_fields_of_the_design_in_order() {
    let text = to_json_string(&record(Kind::Record).to_json());
    assert_eq!(
        text,
        concat!(
            r#"{"ok":true,"schema":"databus.record.v1","payload_schema":"apt.package_action.v1","#,
            r#""seq":4,"ts":"2026-12-19T06:15:12.044000000Z","#,
            r#""task_id":"t-01ARZ3NDEKTSV4RRFFQ69G5FAV","plan_id":"p-123","step_id":"s-01","#,
            r#""kind":"record","taint":{"level":"trusted_system"},"#,
            r#""data":{"action":"install","package":"nginx"}}"#
        )
    );
}

#[test]
fn unknown_ids_are_left_out_rather_than_null() {
    let mut record = record(Kind::Record);
    record.ids = Ids::default();
    assert!(!to_json_string(&record.to_json()).contains("_id"));
}

#[test]
fn every_kind_survives_a_round_trip() {
    for kind in Kind::ALL {
        let record = record(kind);
        let text = to_json_string(&record.to_json());
        let back = Record::from_json(&parse_json(&text).expect("json")).expect("record");
        assert_eq!(back, record, "{}", kind.name());
    }
    assert_eq!(Kind::ALL.len(), 6);
}

#[test]
fn what_is_not_a_record_is_refused() {
    let good = record(Kind::Record).to_json();
    let Json::Object(fields) = good else {
        panic!("object")
    };
    for missing in [
        "schema",
        "payload_schema",
        "seq",
        "ts",
        "kind",
        "taint",
        "data",
    ] {
        let without = fields.iter().filter(|(key, _)| key != missing).cloned();
        assert!(
            Record::from_json(&Json::Object(without.collect())).is_err(),
            "{missing}"
        );
    }
}

#[test]
fn a_summary_has_the_fields_of_the_design_in_order() {
    let summary = Summary {
        exit_code: 0,
        records_emitted: 12,
        records_spilled: 0,
        handle: None,
        duration_ms: 4812,
        stderr_bytes: 0,
        taint_max: TaintLevel::TrustedSystem,
    };
    assert_eq!(
        to_json_string(&summary.to_json()),
        concat!(
            r#"{"ok":true,"schema":"databus.summary.v1","kind":"summary","exit_code":0,"#,
            r#""records_emitted":12,"records_spilled":0,"handle":null,"duration_ms":4812,"#,
            r#""stderr_bytes":0,"taint_max":"trusted_system"}"#
        )
    );
}

#[test]
fn jsonl_is_the_default_and_text_needs_asking_for() {
    assert_eq!(OutputMode::choose(None, None), Ok(OutputMode::Jsonl));
    assert_eq!(OutputMode::choose(None, Some("text")), Ok(OutputMode::Text));
    assert_eq!(OutputMode::choose(None, Some("json")), Ok(OutputMode::Json));
    assert_eq!(
        OutputMode::choose(Some("jsonl"), Some("text")),
        Ok(OutputMode::Jsonl),
        "the flag wins over OKHAM_OUTPUT"
    );
    assert_eq!(OutputMode::choose(Some("full"), None), Ok(OutputMode::Full));
    assert!(OutputMode::choose(Some("yaml"), None).is_err());
}

#[test]
fn the_writer_makes_lines_an_array_or_text() {
    let a = json_object([("data", json_object([("line", "one".into())]))]);
    let b = json_object([("data", json_object([("line", "two".into())]))]);
    let write = |mode| {
        let mut out = Vec::new();
        let mut writer = Writer::new(&mut out, mode);
        writer.emit(&a).expect("emit");
        writer.emit(&b).expect("emit");
        writer.finish().expect("finish");
        String::from_utf8(out).expect("utf8")
    };
    let jsonl = write(OutputMode::Jsonl);
    assert_eq!(jsonl.lines().count(), 2);
    assert!(jsonl.lines().all(|line| parse_json(line).is_ok()));
    assert_eq!(
        parse_json(&write(OutputMode::Json)),
        Ok(Json::Array(vec![a.clone(), b.clone()]))
    );
}

#[test]
fn rows_with_the_same_keys_become_a_table_without_losing_anything() {
    let row = |pid: i32, name: &str| json_object([("pid", pid.into()), ("name", name.into())]);
    let extra = json_object([("pid", 3.into()), ("tty", "pts/0".into())]);
    let rows = vec![row(1, "init"), row(2, "kthreadd"), extra.clone()];
    let table = to_table(&rows).expect("a table");
    assert_eq!(
        to_json_string(&table),
        r#"{"columns":["pid","name","tty"],"rows":[[1,"init",null],[2,"kthreadd",null],[3,null,"pts/0"]]}"#
    );
    assert!(to_table(&rows[..1]).is_none(), "one row stays an object");
    assert!(to_table(&[row(1, "x"), "text".into()]).is_none());
}
