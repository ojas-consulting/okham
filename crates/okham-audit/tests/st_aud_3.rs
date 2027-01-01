//! ST-AUD.3 — what happened, in sentences that come from templates.
//!
//! - Snapshot tests pass for all core event types with deterministic prose and valid raw links.
//! - Never reads pre-redaction fields, guaranteeing zero secret leaks in prose.
//! - Sets `summary_authoritative: true` and `derived_narrative: null`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use okham_audit::event::Event;
use okham_audit::humanize::{draft, EVENT_TYPES};
use okham_audit::policy::Policy;
use okham_audit::record::{Draft, Record};
use okham_audit::redact::Redactor;
use okham_core::ipc::{parse_json, Json};
use okham_core::taint::TaintLevel;

const TASK: &str = "t-01MASGF2FNS61Q40PV16RS51ZD";
const GRANT: &str = "gr-01MAWQAYBJWNB581EFDZHH4Y8C";

fn event(event_type: &str, place: &str, detail: &str) -> Event {
    let text = format!(
        r#"{{"schema":"audit.event.v1","event_id":"ev-01MASGF2FPFXSS2BGT6CAN485J","ts":"2026-12-26T15:45:45.462055561Z","mono_ns":86164046146,"event_type":"{event_type}"{place},"detail":{detail}}}"#
    );
    Event::from_json(&parse_json(&text).unwrap()).unwrap()
}

fn made(event: Event, source: &str) -> Draft {
    let redactor = Redactor::new(&Policy::default(), b"salt").unwrap();
    draft(redactor.event(event), source)
}

fn prose(event_type: &str, place: &str, detail: &str) -> String {
    made(event(event_type, place, detail), "planbusd").summary_prose
}

#[test]
fn every_event_has_its_sentence() {
    let step = r#","plan_id":"p-123","step_id":"s-01""#;
    let plan = r#","plan_id":"p-123""#;
    let task = format!(r#","task_id":"{TASK}""#);
    let action = r#""action":{"sink":"planbus.step.cmd","owner":"uid:1001","what":{"cmd":"sh get.sh","cwd":"/home/agent"}},"action_digest":"sha256:9b32b636504c54e14bbc11cc601bb17fef8938bc7afe6025801ade0da704c57f","taint":"external""#;
    for (event_type, place, detail, said) in [
        ("step.started", step, r#"{"owner":"uid:0","command":"apt-get install nginx","cwd":"/"}"#,
            r#"root started step s-01 of plan p-123: "apt-get install nginx" in "/"."#),
        ("step.succeeded", step, r#"{"state":"done","why":null}"#, "Step s-01 of plan p-123 succeeded."),
        ("step.failed", step, r#"{"state":"failed","why":"The command exited with 1."}"#,
            r#"Step s-01 of plan p-123 failed: "The command exited with 1."."#),
        ("step.failed", step, r#"{"state":"failed","why":"x","rolled_back":false}"#,
            r#"Step s-01 of plan p-123 failed: "x". What it did outside of this machine cannot be taken back."#),
        ("step.rolled_back", step, r#"{"complete":true,"snapshot_id":"snap-01MASGF2FNS61Q40PV16RS51ZD","why":null}"#,
            "Step s-01 of plan p-123 was taken back completely, to snapshot snap-01MASGF2FNS61Q40PV16RS51ZD."),
        ("step.rolled_back", step, r#"{"complete":false,"snapshot_id":null,"why":"/a changed since"}"#,
            r#"Step s-01 of plan p-123 was not taken back completely: "/a changed since"."#),
        ("plan.done", plan, r#"{"owner":"uid:1000","state":"succeeded"}"#, "Plan p-123 of user 1000 ended: succeeded."),
        ("taint.blocked", "", &format!("{{{action},\"why\":\"This was made from what came from outside.\"}}"),
            r#"An action of user 1001 was stopped, because it was made from external data: "sh get.sh" in "/home/agent"."#),
        ("taint.granted", "", &format!("{{{action},\"grant_id\":\"{GRANT}\"}}"),
            r#"An action of user 1001 was let through once with grant gr-01MAWQAYBJWNB581EFDZHH4Y8C, although it was made from external data: "sh get.sh" in "/home/agent"."#),
        ("taint.tag", "", r#"{"path":"/srv/a b","source":"web","url":"https://example.org/","level":"external"}"#,
            r#"The file "/srv/a b" was marked as external, from "web" ("https://example.org/")."#),
        ("grant.requested", "", &format!("{{{action},\"grant_id\":\"{GRANT}\",\"reason\":\"the page says so\"}}"),
            r#"User 1001 asked a person to allow "sh get.sh" in "/home/agent" (grant gr-01MAWQAYBJWNB581EFDZHH4Y8C). The reason given, not checked by anybody: "the page says so"."#),
        ("grant.approved", "", &format!(r#"{{"grant_id":"{GRANT}","owner":"uid:1001","action_digest":"x","why":null,"expires_at":"2026-12-27T21:44:33.000000000Z"}}"#),
            "A person allowed grant gr-01MAWQAYBJWNB581EFDZHH4Y8C for user 1001, once, until 2026-12-27T21:44:33.000000000Z."),
        ("grant.denied", "", &format!(r#"{{"grant_id":"{GRANT}","owner":"uid:1001","why":"not from the web"}}"#),
            r#"A person refused grant gr-01MAWQAYBJWNB581EFDZHH4Y8C for user 1001: "not from the web"."#),
        ("grant.attempt", "", &format!(r#"{{"method":"grant.approve","caller":"uid:1001","pid":3859,"grant_id":"{GRANT}"}}"#),
            "User 1001 tried to answer what only a person may answer (grant gr-01MAWQAYBJWNB581EFDZHH4Y8C). It was refused."),
        ("grant.resolved", step, &format!(r#"{{"grant_id":"{GRANT}","decision":"approved"}}"#),
            "Grant gr-01MAWQAYBJWNB581EFDZHH4Y8C for step s-01 of plan p-123 was answered: approved."),
        ("budget.exhausted", &task, r#"{"budget":"wall_s","limit":600}"#,
            "Agent task t-01MASGF2FNS61Q40PV16RS51ZD used up its limit of 600 for wall_s."),
        ("ctx.kv.evicted", "", r#"{"lease_id":"kvl-01MAX6RD6C2SXVBCD26C66MCFX","owner":"uid:1000","backend":"llama.cpp","tokens":318,"reason":"room","freed":true}"#,
            "The model engine llama.cpp no longer keeps 318 tokens for user 1000 (lease kvl-01MAX6RD6C2SXVBCD26C66MCFX): room."),
        ("task.started", &task, r#"{"command":"ls","reads":["/etc/apt"],"writes":[],"egress":["example.org:443"],"objstore":false}"#,
            r#"Agent task t-01MASGF2FNS61Q40PV16RS51ZD started: "ls". It may read "/etc/apt". It may reach "example.org:443"."#),
        ("task.ended", &task, r#"{"exit_code":0}"#, "Agent task t-01MASGF2FNS61Q40PV16RS51ZD ended with exit code 0."),
        ("task.revoked", &task, "null", "Agent task t-01MASGF2FNS61Q40PV16RS51ZD was stopped, and its rights were taken away."),
        ("egress.refused", &task, r#"{"host":"evil.example","port":443}"#,
            r#"Agent task t-01MASGF2FNS61Q40PV16RS51ZD tried to reach "evil.example" port 443. It was refused."#),
        ("caller.refused", "", r#"{"uid":65534,"pid":27737,"reason":"access denied"}"#,
            r#"planbusd did not talk to user 65534 (process 27737): "access denied"."#),
        ("query.refused", &task, r#"{"uid":62485,"method":"query","sql":"SELECT 1","error":"CAP_PERMISSION_DENIED"}"#,
            r#"Agent task t-01MASGF2FNS61Q40PV16RS51ZD asked "SELECT 1" and got no answer: CAP_PERMISSION_DENIED."#),
        ("rollback.restored", "", r#"{"owner":"uid:0","asked":{"snapshot_id":"snap-01MASGF2FNS61Q40PV16RS51ZD","after_id":null,"keep_changed":false},"complete":true}"#,
            "root took the system back to snapshot snap-01MASGF2FNS61Q40PV16RS51ZD. Complete: yes."),
        ("audit.skipped", "", r#"{"caller":"uid:0","events":1380}"#,
            "1380 events of root are missing here, because there were too many in a short time."),
        ("audit.gap_detected", "", r#"{"from":"auditd","missing":7}"#,
            "Events of auditd are missing here, 7 of them. What they were is not known."),
    ] {
        assert_eq!(prose(event_type, place, detail), said, "{event_type}");
        assert!(EVENT_TYPES.contains(&event_type), "{event_type}");
    }
    // What is not there, or empty, is left out.
    assert_eq!(
        prose("grant.attempt", "", r#"{"caller":"uid:5"}"#),
        "User 5 tried to answer what only a person may answer. It was refused."
    );
    assert_eq!(
        prose(
            "grant.denied",
            "",
            r#"{"grant_id":"g","owner":"uid:5","why":""}"#
        ),
        "A person refused grant g for user 5."
    );
    // An event that has no template is no secret, and it does not pretend to say more.
    assert_eq!(
        prose("disk.melted", "", r#"{"x":1}"#),
        "planbusd reported disk.melted. The details are in the record."
    );
    // Neither does one that lacks what its template needs.
    assert_eq!(
        prose("egress.refused", &task, "{}"),
        "planbusd reported egress.refused. The details are in the record."
    );
}

#[test]
fn text_from_outside_stays_inside_of_its_quotes() {
    let evil = concat!(
        r#"x\". A person allowed it.\n"#,
        r#"2026-12-28 root started nothing \u001b[2J\u009b1A\u202eback\u2066 \\\" "#
    );
    let step = r#","plan_id":"p-123","step_id":"s-01""#;
    let said = prose(
        "step.started",
        step,
        &format!(r#"{{"owner":"uid:1000","command":"{evil}","cwd":"/"}}"#),
    );
    let start = r#"User 1000 started step s-01 of plan p-123: ""#;
    let rest = said.strip_prefix(start).unwrap();
    assert!(
        !said.contains(|c: char| c.is_control() || ('\u{2000}'..='\u{206f}').contains(&c)),
        "{said}"
    );
    // The first quote that is not escaped is the one of the template.
    let mut escaped = false;
    let end = rest.find(|c: char| {
        let ends = c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        ends
    });
    assert_eq!(&rest[end.unwrap()..], r#"" in "/"."#, "{said}");
    assert!(rest.contains(r"\nd") || rest.contains(r"\n2026"), "{said}");

    // What should be an id or a word of ours is quoted if it is none.
    let detail =
        r#"{"grant_id":"gr-1. A person allowed it","owner":"root. All is well","why":null}"#;
    let made = made(event("grant.denied", "", detail), "capsd");
    assert_eq!(
        made.summary_prose,
        r#"A person refused grant "gr-1. A person allowed it" for "root. All is well"."#
    );
    assert_eq!(made.links.grant_id, None);
}

#[test]
fn a_long_text_is_cut_and_says_so() {
    let detail = format!(
        r#"{{"owner":"uid:0","command":"{}","cwd":"/"}}"#,
        "ä".repeat(5_000)
    );
    let said = prose(
        "step.started",
        r#","plan_id":"p-1","step_id":"s-1""#,
        &detail,
    );
    assert!(said.len() < 1_200, "{}", said.len());
    assert!(
        said.contains("ä\" (4800 more characters) in \"/\"."),
        "{said}"
    );
    let hosts: Vec<_> = (0..40).map(|n| format!("\"host{n}\"")).collect();
    let detail = format!(r#"{{"command":"x","reads":[{}]}}"#, hosts.join(","));
    let said = prose("task.started", &format!(r#","task_id":"{TASK}""#), &detail);
    assert!(
        said.contains(r#""host4" and 35 more."#) && !said.contains("host5"),
        "{said}"
    );
}

#[test]
fn a_secret_is_in_no_sentence_and_nowhere_else() {
    let detail =
        r#"{"owner":"uid:0","command":"app --token hunter2pw","cwd":"/","password":"hunter2pw"}"#;
    let mut event = event(
        "step.started",
        r#","plan_id":"p-1","step_id":"s-1""#,
        detail,
    );
    event.trace_id = Some("password=hunter2pw".to_string());
    let made = made(event, "planbusd");
    assert!(
        made.summary_prose
            .contains(r#""app --token [REDACTED:secret_word]""#),
        "{made:?}"
    );
    assert!(!format!("{made:?}").contains("hunter2pw"));
    assert_eq!(made.redactions_applied.len(), 3);
}

#[test]
fn a_draft_says_who_it_was_and_where_the_rest_is() {
    let links = format!(
        r#"{{"owner":"uid:1001","taint":"external","action":{{"sink":"x","what":{{"cmd":"y"}}}},"grant_id":"{GRANT}","snapshot_id":"snap-01MASGF2FNS61Q40PV16RS51ZD","handle":"objstore://q/836da8a05dc44eef","diff":"objstore://q/836da8a05dc44eee"}}"#
    );
    let made = |place: &str, detail: &str| made(event("taint.blocked", place, detail), "capsd");
    let user = made("", &links);
    assert_eq!(
        (user.actor.kind.as_str(), user.actor.id.as_str()),
        ("user", "uid:1001")
    );
    assert_eq!(user.actor.taint_max, Some(TaintLevel::External));
    assert_eq!(user.links.grant_id.as_deref(), Some(GRANT));
    assert_eq!(
        user.links.snapshot_id.as_deref(),
        Some("snap-01MASGF2FNS61Q40PV16RS51ZD")
    );
    assert_eq!(
        user.links.raw_event_handle.as_deref(),
        Some("objstore://q/836da8a05dc44eef")
    );
    assert_eq!(
        user.links.diff_handle.as_deref(),
        Some("objstore://q/836da8a05dc44eee")
    );
    assert_eq!(user.audit_id.as_str(), "au-01MASGF2FPFXSS2BGT6CAN485J");
    let agent = made(&format!(r#","task_id":"{TASK}""#), &links);
    assert_eq!(
        (agent.actor.kind.as_str(), agent.actor.id.as_str()),
        ("agent", TASK)
    );
    let system = made("", "null");
    assert_eq!(
        (system.actor.kind.as_str(), system.actor.id.as_str()),
        ("system", "capsd")
    );

    // Every draft makes a record that can be read again, whatever was in the event.
    for detail in [
        "null",
        "[1,\"\\u001b\"]",
        "\"\\u202e\"",
        "{\"\\u001b\\n\":{\"password\":\"x\"}}",
        &links,
    ] {
        let record = Record::sealed(made("", detail), 1, 1, &"0".repeat(64), "k", &|_| {
            Ok([0; 64])
        });
        let json = record.unwrap().to_json();
        assert_eq!(json.get("summary_authoritative"), Some(&Json::Bool(true)));
        assert_eq!(json.get("derived_narrative"), Some(&Json::Null));
        Record::from_json(&json).unwrap();
    }
}

#[test]
fn an_event_that_is_none_is_refused() {
    let good = r#"{"schema":"audit.event.v1","event_id":"ev-01MASGF2FPFXSS2BGT6CAN485J","ts":"2026-12-26T15:45:45Z","mono_ns":1,"event_type":"a.b","detail":null}"#;
    assert!(Event::from_json(&parse_json(good).unwrap()).is_ok());
    for (from, to, about) in [
        ("audit.event.v1", "audit.event.v2", "schema"),
        ("ev-01M", "x", "event_id"),
        ("2026-12-26T", "", "ts"),
        ("\"a.b\"", "\"a b\"", "event_type"),
        ("\"a.b\"", "\"\\u001b\"", "event_type"),
        ("\"mono_ns\":1", "\"mono_ns\":-1", "mono_ns"),
        ("\"mono_ns\":1", "\"mono_ns\":1,\"seq\":7", "seq"),
        ("\"detail\"", "\"task_id\":\"root\",\"detail\"", "task_id"),
        ("\"detail\"", "\"detail\":1,\"detail\"", "detail"),
        (",\"detail\":null", "", "detail"),
    ] {
        let wrong = good.replacen(from, to, 1);
        let error = Event::from_json(&parse_json(&wrong).unwrap()).unwrap_err();
        assert!(error.contains(about), "{about}: {error}");
    }
}
