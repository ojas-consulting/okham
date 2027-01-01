//! In which order the steps of a plan run (ST-PLN.2).

use crate::plan::Step;
use okham_databus::error::{Category, ErrorEnvelope};
use std::collections::HashMap;

fn invalid(message: &str) -> ErrorEnvelope {
    let hint = "Leave \"depends_on\" out of all steps to run them in the order of the list.";
    ErrorEnvelope::new("PLAN_INVALID_DAG", Category::Validation, message, hint).exit(2)
}

/// Layers of indexes into `steps`. The steps of one layer do not need each other.
///
/// If no step says what it depends on, they run one after the other as listed.
///
/// # Errors
///
/// `PLAN_INVALID_DAG` if a step needs itself, directly or not, or one that is not there.
pub fn layers(steps: &[Step]) -> Result<Vec<Vec<usize>>, ErrorEnvelope> {
    if steps.iter().all(|step| step.depends_on.is_empty()) {
        return Ok((0..steps.len()).map(|index| vec![index]).collect());
    }
    let index_of: HashMap<_, _> = steps
        .iter()
        .enumerate()
        .map(|(n, s)| (&s.step_id, n))
        .collect();
    let mut needs: Vec<Vec<usize>> = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let mut mine = Vec::new();
        for id in &step.depends_on {
            match index_of.get(id) {
                Some(needed) if *needed == index => {
                    return Err(invalid(&format!("Step {id} depends on itself.")));
                }
                Some(needed) => mine.push(*needed),
                None => {
                    let message =
                        format!("Step {} depends on {id}, which is not there.", step.step_id);
                    return Err(invalid(&message));
                }
            }
        }
        needs.push(mine);
    }
    let mut layers: Vec<Vec<usize>> = Vec::new();
    let mut placed = vec![false; steps.len()];
    while placed.contains(&false) {
        let ready = |index: &usize| !placed[*index] && needs[*index].iter().all(|n| placed[*n]);
        let layer: Vec<usize> = (0..steps.len()).filter(ready).collect();
        if layer.is_empty() {
            let left = (0..steps.len()).filter(|index| !placed[*index]);
            let left: Vec<_> = left.map(|index| steps[index].step_id.as_str()).collect();
            let message = format!("These steps wait for each other: {}.", left.join(", "));
            return Err(invalid(&message));
        }
        for index in &layer {
            placed[*index] = true;
        }
        layers.push(layer);
    }
    Ok(layers)
}
