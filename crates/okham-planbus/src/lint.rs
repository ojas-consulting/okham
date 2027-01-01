//! Checks that pass whatever the step did (ST-PLN.3).
//!
//! This finds the usual ones. A check can be useless in ways that nothing here sees.

use crate::plan::{Check, Impact, Plan, Step};
use okham_databus::error::{Category, ErrorEnvelope};

/// Whether a shell command always exits with 0 and says nothing about the system.
fn always_passes(line: &str) -> bool {
    let line = line.split(" #").next().unwrap_or("").trim();
    if line.is_empty() || line.starts_with('#') {
        return true;
    }
    // What comes after `|| true` does not matter: this never fails.
    let ending = line.rsplit("||").next().unwrap_or("").trim();
    if ending != line && always_passes(ending) {
        return true;
    }
    // Anything that runs another command could fail.
    if line.contains(['`', '|', '&', '<', '>', '\n']) || line.contains("$(") {
        return false;
    }
    line.split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .all(|part| {
            let mut words = part.split_whitespace();
            match words.next().unwrap_or("") {
                "true" | ":" | "/bin/true" | "/usr/bin/true" => true,
                "echo" | "printf" | "/bin/echo" | "/usr/bin/echo" => true,
                "exit" => matches!(words.next(), None | Some("0")),
                _ => false,
            }
        })
}

fn is_vacuous(check: &Check) -> bool {
    matches!(check, Check::Shell(line) if always_passes(line))
}

/// What is wrong with the checks of one step. Nothing for a step that changes nothing.
pub fn step(step: &Step) -> Vec<String> {
    let id = &step.step_id;
    if step.checks.is_empty() {
        if step.impact_class == Some(Impact::ReadOnly) {
            return Vec::new();
        }
        return vec![format!("{id} has no checks, so only its exit code counts.")];
    }
    let useless = step.checks.iter().filter(|check| is_vacuous(check));
    useless
        .map(|check| format!("The check {:?} of {id} always passes.", check.text()))
        .collect()
}

/// Look at all steps. The result are the warnings.
///
/// # Errors
///
/// With `strict`, a step that changes the system needs a check that can fail.
pub fn plan(plan: &Plan, strict: bool) -> Result<Vec<String>, ErrorEnvelope> {
    let unchecked = |s: &&Step| {
        s.impact_class.is_some_and(Impact::is_system) && s.checks.iter().all(is_vacuous)
    };
    let unchecked: Vec<_> = plan.steps.iter().filter(unchecked).collect();
    if strict && !unchecked.is_empty() {
        let ids: Vec<_> = unchecked.iter().map(|step| step.step_id.as_str()).collect();
        let message = format!(
            "The plan was not run. These steps change the system and have no check that can \
             fail: {}.",
            ids.join(", ")
        );
        let hint = "Add one that shows the result, such as \"systemctl is-active nginx\".";
        let error = ErrorEnvelope::new("PLAN_CHECK_VACUOUS", Category::Validation, &message, hint);
        return Err(error.exit(2));
    }
    // One line for all steps without checks. A line for each would be the longest part
    // of the answer to a plan that only reads.
    let mut warnings = Vec::new();
    let bare: Vec<_> = plan
        .steps
        .iter()
        .filter(|s| s.checks.is_empty() && !step(s).is_empty())
        .collect();
    if bare.len() > 1 {
        let ids: Vec<_> = bare.iter().map(|step| step.step_id.as_str()).collect();
        warnings.push(format!(
            "No checks, so only the exit code counts: {}.",
            ids.join(", ")
        ));
    }
    for one in &plan.steps {
        if !one.checks.is_empty() || bare.len() == 1 {
            warnings.extend(step(one));
        }
    }
    Ok(warnings)
}
