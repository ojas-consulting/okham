//! What happened, in a sentence for people (ST-AUD.3).
//!
//! The sentences come from the templates below and from no model, so the same event always
//! gives the same sentence. Text from outside stands in quotes. What could end the quotes,
//! start a new line or control a terminal is escaped in there.
//!
//! In a template, `{name}` is a field of the details, `{"name"}` the same in quotes, and
//! `[…]` is left out if something in it is missing. `{?name}` and `{!name}` print nothing and
//! need the field to be true or false. If something else is missing, the sentence only says
//! what kind of event it was.

use crate::canonical::is_unsafe;
use crate::event::Event;
use crate::record::{Actor, Draft, Links};
use crate::redact::Redacted;
use okham_core::ids::{AuditRecordId, GrantId, ObjectHandleId, SnapshotId};
use okham_core::ipc::Json;
use okham_core::taint::TaintLevel;

/// So many characters of a text are shown.
const MAX_TEXT: usize = 200;

/// So many items of a list are shown.
const MAX_ITEMS: usize = 5;

const ACTION: &str = r#"{"action.what.cmd"}[ in {"action.what.cwd"}]"#;

/// `ACTION` in a template stands for the command and its directory.
const TEMPLATES: &[(&str, &str)] = &[
    ("audit.gap_detected", "Events of {from} are missing here[, {missing} of them][, at least {at_least} of them]. What they were is not known."),
    ("audit.expired", "Files {first_epoch} to {last_epoch} of the audit log were deleted, because the policy keeps them no longer."),
    ("audit.sealed", "This file of the audit log is full and closed after {records} records."),
    ("audit.opened", "A new file of the audit log begins, signed with {key_id}.[ The file before it ends with {cut_off.bytes} bytes that are no record, because writing was cut off.][ Before it, {damaged.bytes} bytes were found that are no record. Nothing of the audit log leaves such a thing.][ {missing_records} records before it are missing.][ The key before it, {key_before}, has named this one.][ The key {key_lost} is lost, so it cannot vouch for this one.]"),
    ("audit.key_rotated", "From here on the audit log is signed with a new key, {next_key_id}. The old one is deleted."),
    ("audit.skipped", "{events} events of {who} are missing here, because there were too many in a short time."),
    ("budget.exhausted", "{Who} used up its limit of {limit} for {budget}."),
    ("caller.refused", r#"{source} did not talk to {who} (process {pid}): {"reason"}."#),
    ("ctx.kv.evicted", "The model engine {backend} no longer keeps {tokens} tokens for {who} (lease {lease_id}): {reason}."),
    ("egress.allowed", r#"{Who} reached {"host"} port {port}, as it may."#),
    ("egress.refused", r#"{Who} tried to reach {"host"} port {port}. It was refused."#),
    ("grant.approved", "A person allowed grant {grant_id} for {who}, once[, until {expires_at}]."),
    ("grant.attempt", "{Who} tried to answer what only a person may answer[ (grant {grant_id})]. It was refused."),
    ("grant.denied", r#"A person refused grant {grant_id} for {who}[: {"why"}]."#),
    ("grant.mismatch", "Grant {grant_id} was given for step {step} of plan {plan}, which does not wait for it. It was refused."),
    ("grant.refused", r#"An answer to grant {grant_id} did not count[: {"why"}]."#),
    ("grant.requested", r#"{Who} asked a person to allow ACTION (grant {grant_id}).[ The reason given, not checked by anybody: {"reason"}.]"#),
    ("grant.resolved", "Grant {grant_id} for step {step} of plan {plan} was answered: {decision}."),
    ("kernel.connect", r#"{Who} connected to {"address"} port {port} with {"exe"} (process {pid}).[ It did not work, error {error}.]"#),
    ("kernel.exec", r#"{Who} ran {"argv"}, which is {"exe"} (process {pid})."#),
    ("kernel.privileged", r#"{Who} used the system call {syscall} with {"exe"} (process {pid}), which the sandbox should have refused.[ It did not work, error {error}.]"#),
    ("kernel.refused", r#"AppArmor refused {operation}[ of {"name"}] to {who} (process {pid}, {"comm"})."#),
    ("kernel.watching", "From now on the kernel reports what agent tasks do. What they did before is not known from it."),
    ("plan.done", "Plan {plan}[ of {who}] ended: {state}."),
    ("query.asked", r#"{Who} asked {"sql"}[ and got an error: {error}]."#),
    ("query.refused", r#"{Who}[ asked {"sql"} and] got no answer: {error}."#),
    ("rollback.policy", "{Who} changed how long snapshots are kept. Complete: {complete}."),
    ("rollback.promoted", "{Who} took over the changes of clone {asked.clone_id}. Complete: {complete}."),
    ("rollback.recovered", r#"An undo that was interrupted was looked at again[ and went back to snapshot {snapshot_id}. Complete: {complete}][ and failed: {"error"}]."#),
    ("rollback.restored", "{Who} took the system back to snapshot {asked.snapshot_id}. Complete: {complete}."),
    ("step.failed", r#"Step {step} of plan {plan} failed[: {"why"}].[{!rolled_back} What it did outside of this machine cannot be taken back.]"#),
    ("step.rolled_back", r#"Step {step} of plan {plan} was [{!complete}not ]taken back completely[, to snapshot {snapshot_id}][: {"why"}]."#),
    ("step.started", r#"{Who} started step {step} of plan {plan}: {"command"}[ in {"cwd"}]."#),
    ("step.succeeded", "Step {step} of plan {plan} succeeded."),
    ("taint.blocked", "An action of {who} was stopped, because it was made from {taint} data: ACTION."),
    ("taint.granted", "An action of {who} was let through once with grant {grant_id}, although it was made from {taint} data: ACTION."),
    ("taint.tag", r#"The file {"path"} was marked as {level}[, from {"source"}][ ({"url"})]."#),
    ("task.ended", r#"{Who} ended[ with exit code {exit_code}][: {"message"}]."#),
    ("task.revoked", "{Who} was stopped, and its rights were taken away."),
    ("task.started", r#"{Who} started: {"command"}.[ It may read {"reads"}.][ It may write {"writes"}.][ It may reach {"egress"}.]"#),
    ("token.issued", "{Who} got its rights[, until {expires_at}]."),
    ("token.refused", "The token of process {pid}[ in {who}] was refused: {error}."),
    ("token.revoked", "The rights of {who} were taken away."),
];

/// The event types that have a template.
pub const EVENT_TYPES: [&str; TEMPLATES.len()] = {
    let mut names = [""; TEMPLATES.len()];
    let mut index = 0;
    while index < names.len() {
        names[index] = TEMPLATES[index].0;
        index += 1;
    }
    names
};

/// Make a record of an event that `source` reported. It has no place in the log yet.
pub fn draft(redacted: Redacted, source: &str) -> Draft {
    let Redacted { event, found } = redacted;
    let source = word(source);
    let detail = &event.detail;
    let first = |names: &[&str], good: fn(&str) -> bool| {
        let texts = names.iter().filter_map(|name| at(detail, name)?.as_str());
        let mut texts = texts.filter(|text| good(text));
        texts.next().map(str::to_string)
    };
    let is_handle = |text: &str| ObjectHandleId::parse(text).is_ok();
    let links = Links {
        raw_event_handle: first(&["handle", "raw_handle"], is_handle),
        snapshot_id: first(&["snapshot_id", "asked.snapshot_id"], |text| {
            SnapshotId::parse(text).is_ok()
        }),
        diff_handle: first(&["diff_handle", "diff"], is_handle),
        grant_id: first(&["grant_id"], |text| GrantId::parse(text).is_ok()),
    };
    let actor = actor(&event, &source);
    let summary_prose = sentence(&event, &source);
    Draft {
        audit_id: audit_id(&event),
        ts: event.ts,
        task_id: event.task_id,
        plan_id: event.plan_id,
        step_id: event.step_id,
        trace_id: event.trace_id.filter(|trace| !trace.is_empty()),
        actor,
        event_type: event.event_type,
        source,
        summary_prose,
        links,
        detail: event.detail,
        redactions_applied: found,
    }
}

/// The number of the event, so that both can be found with either.
fn audit_id(event: &Event) -> AuditRecordId {
    let id = AuditRecordId::from_body(event.event_id.body());
    // Both kinds have the same body.
    id.unwrap_or_else(|_| AuditRecordId::generate())
}

fn sentence(event: &Event, source: &str) -> String {
    let template = TEMPLATES.iter().find(|(name, _)| *name == event.event_type);
    let said =
        template.and_then(|(_, template)| fill(&template.replace("ACTION", ACTION), event, source));
    let kind = &event.event_type;
    said.unwrap_or_else(|| format!("{source} reported {kind}. The details are in the record."))
}

/// `None` if something is missing that is not in `[…]`.
fn fill(template: &str, event: &Event, source: &str) -> Option<String> {
    let mut said = String::new();
    let mut rest = template;
    while let Some(start) = rest.find(['[', '{']) {
        said.push_str(&rest[..start]);
        let part = &rest[start..];
        let is_optional = part.starts_with('[');
        let end = part.find(if is_optional { ']' } else { '}' })?;
        let inside = &part[1..end];
        if is_optional {
            said.push_str(&fill(inside, event, source).unwrap_or_default());
        } else {
            said.push_str(&field(inside, event, source)?);
        }
        rest = &part[end + 1..];
    }
    Some(said + rest)
}

fn field(name: &str, event: &Event, source: &str) -> Option<String> {
    let detail = |name| at(&event.detail, name).filter(|value| !value.is_null());
    if let Some(name) = name.strip_prefix('"') {
        return in_quotes(detail(name.strip_suffix('"')?)?);
    }
    for (sign, wanted) in [('?', true), ('!', false)] {
        if let Some(name) = name.strip_prefix(sign) {
            return (detail(name)? == &Json::Bool(wanted)).then(String::new);
        }
    }
    match name {
        "source" => Some(source.to_string()),
        "plan" => event.plan_id.as_ref().map(ToString::to_string),
        "step" => event.step_id.as_ref().map(ToString::to_string),
        "who" => who(event),
        "Who" => who(event).map(|who| match who.as_bytes() {
            [b'a', b'g', ..] => who.replacen('a', "A", 1),
            [b'u', b's', ..] => who.replacen('u', "U", 1),
            _ => who,
        }),
        name => match detail(name)? {
            Json::Bool(true) => Some("yes".to_string()),
            Json::Bool(false) => Some("no".to_string()),
            Json::String(text) => Some(word(text)),
            Json::Integer(number) => Some(number.to_string()),
            _ => None,
        },
    }
}

/// The name of who asked for it, as a daemon wrote it: `uid:1000` or `task:t-…`.
fn owner(event: &Event) -> Option<String> {
    if let Some(task) = &event.task_id {
        return Some(format!("task:{task}"));
    }
    let names = ["owner", "action.owner", "caller"];
    let named = names
        .iter()
        .find_map(|name| at(&event.detail, name)?.as_str());
    let uid = || match event.detail.get("uid")? {
        Json::Integer(uid) => Some(format!("uid:{uid}")),
        _ => None,
    };
    named.map(str::to_string).or_else(uid)
}

fn who(event: &Event) -> Option<String> {
    let owner = owner(event)?;
    Some(match owner.split_once(':') {
        Some(("uid", "0")) => "root".to_string(),
        Some(("uid", uid)) => format!("user {}", word(uid)),
        Some(("task", task)) => format!("agent task {}", word(task)),
        _ => word(&owner),
    })
}

fn actor(event: &Event, source: &str) -> Actor {
    let taint = event.detail.get("taint").and_then(Json::as_str);
    let taint_max = taint.and_then(TaintLevel::from_name);
    let answered = ["grant.approved", "grant.denied"].contains(&event.event_type.as_str());
    let (kind, id) = match owner(event) {
        // The owner is who asked. Who answered had the passphrase, more is not known.
        _ if answered => ("user", "person".to_string()),
        Some(owner) => match owner.strip_prefix("task:") {
            Some(task) => ("agent", word(task)),
            None => ("user", word(&owner)),
        },
        None => ("system", source.to_string()),
    };
    Actor {
        kind: kind.to_string(),
        id,
        taint_max,
    }
}

/// The field at `a.b.c`.
pub(crate) fn at<'a>(json: &'a Json, path: &str) -> Option<&'a Json> {
    path.split('.').try_fold(json, |json, name| json.get(name))
}

/// A name or a number of ours as it is, and everything else in quotes.
fn word(text: &str) -> String {
    let sign = |b: u8| b.is_ascii_alphanumeric() || b"._:/+-".contains(&b);
    if (1..=80).contains(&text.len()) && text.bytes().all(sign) {
        text.to_string()
    } else {
        quoted(text)
    }
}

/// A text or a list of them. What is empty has nothing to say.
fn in_quotes(json: &Json) -> Option<String> {
    match json {
        Json::String(text) if !text.is_empty() => Some(quoted(text)),
        Json::Array(items) if !items.is_empty() => {
            let texts = items.iter().take(MAX_ITEMS);
            let texts = texts.map(|item| item.as_str().map(quoted));
            let texts: Vec<_> = texts.collect::<Option<_>>()?;
            let more = items.len() - texts.len();
            Some(match more {
                0 => texts.join(", "),
                more => format!("{} and {more} more", texts.join(", ")),
            })
        }
        _ => None,
    }
}

fn quoted(text: &str) -> String {
    let shown: String = text.chars().take(MAX_TEXT).collect();
    let shown = escape(&shown.replace('\\', r"\\").replace('"', "\\\""));
    match text.chars().count().saturating_sub(MAX_TEXT) {
        0 => format!("\"{shown}\""),
        more => format!("\"{shown}\" ({more} more characters)"),
    }
}

/// `text` on one line, with nothing in it that controls a terminal or hides something.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            character if is_unsafe(character) => out.extend(character.escape_unicode()),
            character => out.push(character),
        }
    }
    out
}
