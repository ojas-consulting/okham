//! The one answer to a plan (`planbus.report.v1`).
//!
//! The agent reads this instead of asking again, and every byte of it is resent with
//! each of its later steps. So it says what happened, what did not, and what to do next.
//! Whatever is left out is counted, and the report names the command that shows it.

use crate::hide;
use crate::lint;
use crate::outside;
use crate::plan::Plan;
use crate::store::{PlanRow, PlanState, StepRow, StepState};
use okham_core::ids::StepId;
use okham_core::ipc::{json_object, Json};

/// The schema tag of a report.
pub const REPORT_SCHEMA: &str = "planbus.report.v1";

/// The schema tag of everything about one step.
pub const STEP_SCHEMA: &str = "planbus.step.v1";

/// Bytes of output that a report shows, over all steps.
const OUTPUT: usize = 10 * 1024;
/// Bytes that are always shown of the step that failed.
const OUTPUT_FAILED: usize = 4 * 1024;

/// Entries of one list in a trial that are shown.
const PATHS: usize = 20;

/// Cut `text` in the middle, at line ends if there are any, so that about `most` bytes are
/// left. Also gives back how many lines are missing.
pub fn shorten(text: &str, most: usize) -> (String, u64) {
    if text.len() <= most {
        return (text.to_string(), 0);
    }
    let whole = |mut at: usize| {
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        at
    };
    // More of the end: that is where results and errors are.
    let mut head = whole(most / 3);
    let mut tail = whole(text.len() - (most - most / 3));
    if let Some(end) = text[..head].rfind('\n') {
        head = end + 1;
    }
    if let Some(start) = text[tail..]
        .find('\n')
        .filter(|at| tail + at + 1 < text.len())
    {
        tail += start + 1;
    }
    let lines = text[head..tail].lines().count() as u64;
    let gap = if text[..head].is_empty() || text[..head].ends_with('\n') {
        ""
    } else {
        "\n"
    };
    (
        format!(
            "{}{gap}[... {lines} lines left out ...]\n{}",
            &text[..head],
            &text[tail..]
        ),
        lines,
    )
}

fn text<'a>(json: &'a Json, key: &str) -> &'a str {
    json.get(key).and_then(Json::as_str).unwrap_or("")
}

fn ids<'a>(steps: impl Iterator<Item = &'a StepRow>) -> String {
    steps
        .map(|step| step.step_id.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn checks(step: &StepRow) -> &[Json] {
    match step.result.get("checks") {
        Some(Json::Array(checks)) => checks,
        _ => &[],
    }
}

/// How many bytes of its output each step can show. Short ones leave room for long ones.
fn shares(steps: &[StepRow]) -> Vec<usize> {
    let sizes: Vec<_> = steps
        .iter()
        .map(|step| text(&step.result, "output").len())
        .collect();
    let mut shares = vec![0; steps.len()];
    let mut left = OUTPUT;
    for (n, step) in steps.iter().enumerate() {
        if step.state == StepState::Failed {
            shares[n] = sizes[n].min(OUTPUT_FAILED);
            left -= shares[n].min(left);
        }
    }
    let mut rest: Vec<usize> = (0..steps.len()).filter(|n| shares[*n] == 0).collect();
    rest.sort_by_key(|n| sizes[*n]);
    let mut waiting = rest.len();
    for n in rest {
        shares[n] = sizes[n].min(left / waiting);
        left -= shares[n];
        waiting -= 1;
    }
    shares
}

fn step(row: &PlanRow, step: &StepRow, share: usize) -> Json {
    let mut fields: Vec<(String, Json)> = Vec::new();
    let mut add = |key: &str, value: Json| fields.push((key.to_string(), value));
    let result = &step.result;
    let done = step.state == StepState::Done;
    add("step_id", step.step_id.as_str().into());
    add("state", step.state.name().into());
    for key in ["code", "why", "hint", "rolled_back", "warning", "exit_code"] {
        // "done" says already that it was 0.
        if let Some(value) = result.get(key).filter(|_| !(done && key == "exit_code")) {
            add(key, value.clone());
        }
    }
    let (output, cut) = shorten(text(result, "output"), share);
    if !output.is_empty() {
        add("output", output.into());
    }
    let lost = result
        .get("omitted_lines")
        .and_then(Json::as_i64)
        .unwrap_or(0);
    if cut > 0 {
        let more = format!("plan show {} {}", row.key.plan_id, step.step_id);
        add("more_output", more.into());
    } else if lost > 0 {
        add("omitted_lines", lost.into());
        add("more_output", all_of_it(result).into());
    }
    let failed: Vec<Json> = checks(step)
        .iter()
        .filter(|check| check.get("why").is_some())
        .cloned()
        .collect();
    let passed = checks(step).len() - failed.len();
    if passed > 0 && !done {
        add("checks_passed", passed.into());
    }
    if !failed.is_empty() {
        add("checks_failed", Json::Array(failed));
    }
    Json::Object(fields)
}

/// How to get at output that `planbusd` did not keep.
fn all_of_it(result: &Json) -> String {
    match result.get("handle").and_then(Json::as_str) {
        Some(handle) => format!("obj handle read {handle}"),
        None => "It was not kept. Have the step write to a file (> FILE) or filter it.".to_string(),
    }
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// The steps that were taken back.
fn undone(row: &PlanRow) -> String {
    let of = |wanted: fn(&&StepRow) -> bool, word: &str| {
        let ids = ids(row.steps.iter().filter(wanted));
        match ids.is_empty() {
            true => ids,
            false => format!(" {word}: {ids}."),
        }
    };
    let all = of(|step| step.is_undone(), "Undone");
    all + &of(|step| step.is_undone_in_part(), "Undone in part")
}

fn summary(row: &PlanRow) -> String {
    let of = |state: StepState| row.steps.iter().filter(move |step| step.state == state);
    let done = of(StepState::Done).count();
    match row.state {
        PlanState::Succeeded => {
            let checks: usize = row.steps.iter().map(|step| checks(step).len()).sum();
            let checks = match checks {
                0 => String::new(),
                n => format!(" and {} passed", count(n, "check")),
            };
            let ahead = row
                .steps
                .iter()
                .filter(|step| step.result.get("ran_ahead").is_some());
            let ahead = match ids(ahead) {
                ahead if ahead.is_empty() => ahead,
                ahead => format!(" {ahead} was run ahead."),
            };
            let again = row
                .steps
                .iter()
                .filter(|step| step.result.get("checked_again").is_some());
            let again = match ids(again) {
                again if again.is_empty() => again,
                again => format!(" {again} was checked again after a restart of planbusd."),
            };
            let undone = undone(row);
            format!(
                "{} succeeded{checks}.{ahead}{again}{undone}",
                count(done, "step")
            )
        }
        state if state.is_final() => {
            let bad =
                |step: &&StepRow| matches!(step.state, StepState::Failed | StepState::Cancelled);
            let mut parts: Vec<String> = row
                .steps
                .iter()
                .filter(bad)
                .map(|step| {
                    format!(
                        "{} {}: {}",
                        step.step_id,
                        step.state,
                        text(&step.result, "why")
                    )
                })
                .collect();
            if parts.is_empty() {
                parts.push(format!("The plan is {state}."));
            }
            let stays = ids(of(StepState::Done).filter(|step| step.result.get("undo").is_none()));
            if !stays.is_empty() {
                parts.push(format!("Done and not undone: {stays}."));
            }
            match undone(row) {
                undone if undone.is_empty() => {}
                undone => parts.push(undone.trim_start().to_string()),
            }
            // The others that ran have a warning of their own.
            if let Ok(plan) = Plan::read(&row.plan) {
                let is_done = |id: &StepId| of(StepState::Done).any(|step| step.step_id == *id);
                let mut outside = outside::steps(&plan.steps);
                outside.retain(|(id, _)| is_done(id));
                if !outside.is_empty() {
                    parts.push(outside::sentence(&outside));
                }
            }
            if of(StepState::Skipped).next().is_some() {
                parts.push(format!("Not run: {}.", ids(of(StepState::Skipped))));
            }
            parts.join(" ")
        }
        PlanState::WaitingGrant => {
            let step = of(StepState::WaitingGrant).next();
            let (id, result) = step.map_or(("", &Json::Null), |step| {
                (step.step_id.as_str(), &step.result)
            });
            format!(
                "{id} waits until a person allows it, with `sudo cap-human grant approve {} \
                 --ttl=300`. {}.",
                text(result, "grant_id"),
                text(result, "why")
            )
        }
        _ => format!(
            "Still running: {done} of {} done.",
            count(row.steps.len(), "step")
        ),
    }
}

/// What to do now, if there is something.
fn next(row: &PlanRow) -> Option<String> {
    if !row.state.is_final() {
        let waits = |step: &&StepRow| step.state == StepState::WaitingGrant;
        if let Some(step) = row.steps.iter().find(waits) {
            return Some(format!(
                "plan resume {} {} {} --wait=100",
                row.key.plan_id,
                step.step_id,
                text(&step.result, "grant_id")
            ));
        }
        return Some(format!("plan status {} --wait=100", row.key.plan_id));
    }
    // Only if that would do something.
    let known = |step: &&StepRow| step.after.is_some() && step.result.get("undo").is_none();
    let last = row.steps.iter().filter(known).last();
    let can_undo = last.is_some_and(|step| step.no_undo.is_none());
    let undo = format!("plan cancel {} --rollback", row.key.plan_id);
    match row.state {
        PlanState::RollbackError if can_undo => {
            return Some(format!("To try the undo again: {undo}"));
        }
        PlanState::Failed => {}
        _ => return None,
    }
    let left = row
        .steps
        .iter()
        .filter(|step| step.state != StepState::Done || step.is_undone());
    let left = ids(left);
    let plan = format!("submit a new plan with only these steps: {left}");
    // It failed here. What it sent may have arrived all the same.
    let sent = |step: &&StepRow| {
        step.state == StepState::Failed && step.result.get("rolled_back") == Some(&false.into())
    };
    let next = match ids(row.steps.iter().filter(sent)) {
        sent if sent.is_empty() => format!("Correct the cause, then {plan}"),
        sent => format!("{sent} may have done it already, so look first. If not, {plan}"),
    };
    Some(match can_undo {
        true => format!("{next}. To undo all of this one: {undo}"),
        false => next,
    })
}

/// What a trial said about its steps, as long as that is all there is.
fn tried(row: &PlanRow) -> Option<&[Json]> {
    let started = |step: &StepRow| !matches!(step.state, StepState::Pending | StepState::Skipped);
    let waits = matches!(row.state, PlanState::AwaitingConfirm | PlanState::Failed);
    if !waits || row.trial.is_null() || row.steps.iter().any(started) {
        return None;
    }
    match row.trial.get("steps") {
        Some(Json::Array(steps)) => Some(steps),
        _ => Some(&[]),
    }
}

/// One step of a trial, short.
fn step_diff(row: &PlanRow, step: &Json) -> Json {
    let Json::Object(fields) = step else {
        return Json::Null;
    };
    let mut cut = false;
    let failed = step.get("why").is_some();
    let mut short = Vec::new();
    for (key, value) in fields {
        let value = match (key.as_str(), value) {
            ("output" | "downloads", _) if !failed => continue,
            ("output" | "downloads", value) => {
                let (text, lines) = shorten(value.as_str().unwrap_or(""), OUTPUT_FAILED / 2);
                cut |= lines > 0;
                text.into()
            }
            (_, Json::Array(items)) if items.len() > PATHS => {
                cut = true;
                let total = items.len();
                let mut items = items[..PATHS - 1].to_vec();
                items.push(format!("... and {} more", total - items.len()).into());
                Json::Array(items)
            }
            (_, value) => value.clone(),
        };
        short.push((key.clone(), value));
    }
    if cut {
        let more = format!("plan show {} {}", row.key.plan_id, text(step, "step_id"));
        short.push(("more_output".to_string(), more.into()));
    }
    Json::Object(short)
}

fn failed(steps: &[Json]) -> Option<&Json> {
    steps.iter().find(|step| step.get("why").is_some())
}

/// Whether a plan that should run waits, because it has a step that nothing can undo.
fn is_held(row: &PlanRow) -> bool {
    row.state == PlanState::AwaitingConfirm && row.trial.get("held").is_some()
}

/// What came out of a trial.
fn trial_summary(row: &PlanRow, steps: &[Json]) -> String {
    let named = Plan::read(&row.plan).ok();
    let named = named.as_ref().map(|plan| outside::steps(&plan.steps));
    let named = named.unwrap_or_default();
    if steps.is_empty() && is_held(row) {
        return format!("Nothing was run yet. {}", outside::sentence(&named));
    }
    let (left, steps): (Vec<_>, Vec<_>) =
        steps.iter().partition(|step| step.get("warning").is_some());
    let left: Vec<_> = left.iter().map(|step| text(step, "step_id")).collect();
    let left = match left.len() {
        0 => String::new(),
        1 => format!(" {} was not tried, because it cannot be undone.", left[0]),
        _ => format!(
            " {} were not tried, because they cannot be undone.",
            left.join(", ")
        ),
    };
    let failed = steps.iter().find(|step| step.get("why").is_some());
    let what = match (failed, row.trial.get("why").and_then(Json::as_str)) {
        (Some(step), _) => format!(
            "In a copy of the system {} failed: {}",
            text(step, "step_id"),
            text(step, "why")
        ),
        (None, Some(why)) => why.to_string(),
        (None, None) => format!(
            "In a copy of the system {} went well.",
            count(steps.len(), "step")
        ),
    };
    format!("Nothing was changed. {what}{left}")
}

/// How a plan is, in a sentence or two.
pub fn headline(row: &PlanRow) -> String {
    match tried(row) {
        Some(steps) => trial_summary(row, steps),
        None => summary(row),
    }
}

/// The report about a plan that was only tried.
fn trial(row: &PlanRow, steps: &[Json]) -> Json {
    let failed = failed(steps);
    let lint = Plan::read(&row.plan).and_then(|plan| lint::plan(&plan, false));
    let lint = lint.unwrap_or_default();
    let mut warnings = row.warnings.clone();
    warnings.retain(|warning| !lint.contains(warning));
    // The name of a step, and nothing to say about it.
    let (quiet, loud): (Vec<_>, Vec<_>) = steps.iter().partition(|step| match step {
        Json::Object(fields) => fields
            .iter()
            .all(|(key, _)| ["step_id", "output"].contains(&key.as_str())),
        _ => true,
    });
    let quiet: Vec<_> = quiet.iter().map(|step| text(step, "step_id")).collect();
    let time = row.trial.get("time_ms").cloned().unwrap_or(0.into());
    let waits = row.state == PlanState::AwaitingConfirm;
    let next = match (waits, failed) {
        (true, _) => format!("plan confirm {}", row.key.plan_id),
        (false, None) if row.trial.get("needs_permission").is_some() => {
            "Submit it without a dry run. Then a person is asked.".to_string()
        }
        (false, None) => "Submit it again.".to_string(),
        (false, Some(_)) => "Correct the plan, then submit it again.".to_string(),
    };
    let mut fields: Vec<(&str, Json)> = vec![
        ("ok", (waits && !is_held(row)).into()),
        ("schema", REPORT_SCHEMA.into()),
        ("plan_id", row.key.plan_id.as_str().into()),
        ("state", row.state.name().into()),
        ("summary", trial_summary(row, steps).into()),
    ];
    if !warnings.is_empty() {
        fields.push(("warnings", warnings.into()));
    }
    if steps.is_empty() && is_held(row) {
        // There was no trial. What `check_lint` says is in the report after the run.
        fields.push(("next", next.into()));
        return object(fields);
    }
    fields.push(("check_lint", lint.into()));
    let diffs = loud.into_iter().map(|step| step_diff(row, step));
    fields.push(("step_diffs", Json::Array(diffs.collect())));
    if !quiet.is_empty() {
        fields.push(("no_change", quiet.join(", ").into()));
    }
    fields.push(("est_cost", json_object([("time_ms", time)])));
    fields.push(("next", next.into()));
    object(fields)
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let fields = fields.into_iter();
    Json::Object(
        fields
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

/// Everything that a trial said about one step.
pub fn tried_step(row: &PlanRow, index: usize) -> Option<Json> {
    let row = &hide::row(row);
    let id = row.steps[index].step_id.as_str();
    let step = tried(row)?
        .iter()
        .find(|step| text(step, "step_id") == id)?;
    let Json::Object(fields) = step else {
        return None;
    };
    let Json::Object(mut all) = json_object([
        ("ok", step.get("why").is_none().into()),
        ("schema", STEP_SCHEMA.into()),
        ("plan_id", row.key.plan_id.as_str().into()),
        ("state", "tried".into()),
    ]) else {
        return None;
    };
    all.extend(fields.iter().cloned());
    Some(Json::Object(all))
}

/// The report about a plan.
pub fn plan(row: &PlanRow) -> Json {
    let row = &hide::row(row);
    if let Some(steps) = tried(row) {
        return trial(row, steps);
    }
    let ok = row.state == PlanState::Succeeded || !row.state.is_final();
    let mut fields = vec![
        ("ok".to_string(), ok.into()),
        ("schema".to_string(), REPORT_SCHEMA.into()),
        ("plan_id".to_string(), row.key.plan_id.as_str().into()),
        ("state".to_string(), row.state.name().into()),
        ("summary".to_string(), summary(row).into()),
    ];
    if !row.warnings.is_empty() {
        fields.push(("warnings".to_string(), row.warnings.clone().into()));
    }
    let shares = shares(&row.steps).into_iter();
    // The summary names those that have not run. There is nothing else to say about them.
    let ran = row.steps.iter().zip(shares);
    let ran =
        ran.filter(|(step, _)| !matches!(step.state, StepState::Skipped | StepState::Pending));
    // An answer costs tokens, so steps that went well and printed nothing are only named.
    let (quiet, ran): (Vec<_>, Vec<_>) = ran.partition(|(step, _)| {
        step.state == StepState::Done && text(&step.result, "output").is_empty()
    });
    let steps = ran.into_iter().map(|(one, share)| step(row, one, share));
    fields.push(("steps".to_string(), Json::Array(steps.collect())));
    if !quiet.is_empty() {
        let quiet = ids(quiet.into_iter().map(|(step, _)| step));
        fields.push(("done_without_output".to_string(), quiet.into()));
    }
    if let Some(next) = next(row) {
        fields.push(("next".to_string(), next.into()));
    }
    Json::Object(fields)
}

/// Everything about one step.
pub fn one_step(row: &PlanRow, index: usize) -> Json {
    let row = &hide::row(row);
    let step = &row.steps[index];
    let submitted = row.plan.get("steps").and_then(|steps| match steps {
        Json::Array(steps) => steps.get(index),
        _ => None,
    });
    let command = submitted.and_then(|step| {
        let argv = step.get("argv").filter(|argv| !argv.is_null());
        argv.or_else(|| step.get("cmd")).cloned()
    });
    let Json::Object(mut fields) = json_object([
        ("ok", (step.state != StepState::Failed).into()),
        ("schema", STEP_SCHEMA.into()),
        ("plan_id", row.key.plan_id.as_str().into()),
        ("step_id", step.step_id.as_str().into()),
        ("state", step.state.name().into()),
        ("command", command.unwrap_or(Json::Null)),
    ]) else {
        return Json::Null;
    };
    if let Json::Object(result) = &step.result {
        if let Some(before) = &step.snapshot {
            fields.push(("snapshot_id".to_string(), before.as_str().into()));
        }
        fields.extend(result.iter().filter(|(key, _)| key != "handle").cloned());
        if step.result.get("omitted_lines").is_some() {
            fields.push(("more_output".to_string(), all_of_it(&step.result).into()));
        }
    }
    Json::Object(fields)
}
