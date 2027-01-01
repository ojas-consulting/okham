//! The methods of `planbusd`.
//!
//! | Method | Parameters | Answer |
//! |---|---|---|
//! | `plan.submit` | `plan`, `wait_s` | starts a plan and reports when it has ended, or after `wait_s` |
//! | `plan.dry_run` | `plan`, `wait_s` | the same as `"mode": "dry_run"`: tries it in a copy of the system |
//! | `plan.confirm` | `plan_id`, `wait_s` | runs a plan that was tried and waits |
//! | `plan.speculate` | `plan_id`, `candidates` | runs what may come after a plan ahead of time |
//! | `plan.clone.list` | `plan_id` | the copies that are ready |
//! | `plan.clone.promote` | `plan_id`, `clone_id`, `wait_s` | makes one real, as a plan of its own that runs no step |
//! | `plan.clone.discard` | `plan_id`, `clone_id` | throws one away |
//! | `plan.check` | `plan` | looks for mistakes and runs nothing |
//! | `plan.get` | `plan_id`, `step_id`, `wait_s` | the report, or one step in full. Without `plan_id` the newest |
//! | `plan.cancel` | `plan_id`, `rollback` | stops it, and takes back what it changed. Also when it has ended |
//! | `plan.resume_after_grant` | `plan_id`, `step_id`, `grant_id` | has a step go on that waits for this permission |
//! | `plan.events.subscribe` | `plan_id`, `events`, `since_seq`, `wait_s` | sends events until the plan has ended |
//! | `health` | | for `okhamctl doctor` |
//!
//! A step runs as the user who submitted the plan. Agent tasks are refused, whatever their
//! token says: the units of a plan are outside of every sandbox, so a task would get out of its
//! own with a plan (ADR-25). Every plan belongs to someone else for them (ST-CAP.14).
//!
//! A failure is a `databus.error.v1` object in `result`, as with the other daemons.

use crate::engine::{Engine, Wanted};
use crate::events::Kind;
use crate::outside;
use crate::plan::{Candidate, Plan};
use crate::report;
use crate::runner::User;
use crate::store::{Key, StepState};
use okham_caps::peer::foreign;
use okham_core::auth::Caller;
use okham_core::health::{HealthReporter, HealthStatus};
use okham_core::ids::{CloneId, GrantId, PlanId, StepId};
use okham_core::ipc::{json_object, to_json_string, Json, Router, Stream};
use okham_databus::error::{Category, ErrorEnvelope};
use std::sync::Arc;
use std::time::Duration;

/// Nobody has to hold a connection longer than this.
const MAX_WAIT_S: u64 = 3600;

type Answer = Result<Json, ErrorEnvelope>;
type Method = fn(&Arc<Engine>, &str, User, &Json) -> Answer;

const METHODS: [(&str, Method); 11] = [
    ("plan.submit", submit),
    ("plan.dry_run", dry_run),
    ("plan.confirm", confirm),
    ("plan.speculate", speculate),
    ("plan.check", check),
    ("plan.get", get),
    ("plan.cancel", cancel),
    ("plan.resume_after_grant", resume),
    ("plan.clone.list", clones),
    ("plan.clone.promote", promote),
    ("plan.clone.discard", discard),
];

fn usage(message: &str) -> ErrorEnvelope {
    let hint = "`plan --help` shows how it is used.";
    ErrorEnvelope::new("PLAN_USAGE", Category::Validation, message, hint).exit(2)
}

/// Something good that is no report about a plan.
fn answer<const N: usize>(fields: [(&str, Json); N]) -> Json {
    let mut all = vec![
        ("ok".to_string(), true.into()),
        ("schema".to_string(), "planbus.answer.v1".into()),
    ];
    all.extend(fields.map(|(key, value)| (key.to_string(), value)));
    Json::Object(all)
}

/// The owner of a plan, and whom its steps run as.
fn admit(caller: &Caller, params: &Json) -> Result<(String, User), ErrorEnvelope> {
    let credentials = caller.credentials();
    if caller.task_id().is_some() {
        if params.get("plan_id").is_some() {
            // It has none itself. `capsd` is not asked, because no token changes that.
            return Err(foreign("plan"));
        }
        let message = "planbusd does not take plans from agent tasks yet, because their steps \
                       would run outside the sandbox.";
        let hint = "Run the commands directly, they stay in the sandbox: CMD1 && CMD2.";
        let error =
            ErrorEnvelope::new("PLAN_TASK_UNSUPPORTED", Category::Permission, message, hint);
        return Err(error.exit(126));
    }
    let user = User {
        uid: credentials.uid,
        gid: credentials.gid,
    };
    Ok((format!("uid:{}", user.uid), user))
}

/// The methods for an `IpcServer`.
pub fn router(engine: &Arc<Engine>) -> Router {
    let mut router = Router::new();
    for (name, method) in METHODS {
        let engine = Arc::clone(engine);
        router.register(name, move |caller, params| {
            let answer = admit(caller, params)
                .and_then(|(owner, user)| method(&engine, &owner, user, params));
            Ok(answer.unwrap_or_else(|error| error.to_json()))
        });
    }
    let events = Arc::clone(engine);
    router.register_stream("plan.events.subscribe", move |caller, params, stream| {
        let answer =
            admit(caller, params).and_then(|(owner, _)| subscribe(&events, &owner, params, stream));
        Ok(answer.unwrap_or_else(|error| error.to_json()))
    });
    let engine = Arc::clone(engine);
    HealthReporter::new("planbusd").register(&mut router, move || HealthStatus {
        queue_depth: engine.load() as u64,
        ..HealthStatus::default()
    });
    router
}

fn wait(params: &Json) -> Result<Duration, ErrorEnvelope> {
    let seconds = match params.get("wait_s") {
        None | Some(Json::Null) => 0,
        Some(value) => {
            let seconds = value
                .as_i64()
                .and_then(|seconds| u64::try_from(seconds).ok());
            let seconds = seconds.filter(|seconds| *seconds <= MAX_WAIT_S);
            let message = format!("\"wait_s\" has to be a whole number from 0 to {MAX_WAIT_S}.");
            seconds.ok_or_else(|| usage(&message))?
        }
    };
    Ok(Duration::from_secs(seconds))
}

fn plan(params: &Json) -> Result<&Json, ErrorEnvelope> {
    params
        .get("plan")
        .ok_or_else(|| usage("\"plan\" is missing."))
}

fn submit(engine: &Arc<Engine>, owner: &str, user: User, params: &Json) -> Answer {
    let wait = wait(params)?;
    let key = engine.submit(owner, user, plan(params)?)?;
    Ok(report::plan(&engine.first(&key, wait)?))
}

fn dry_run(engine: &Arc<Engine>, owner: &str, user: User, params: &Json) -> Answer {
    let wait = wait(params)?;
    let mut plan = plan(params)?.clone();
    if let Json::Object(fields) = &mut plan {
        fields.retain(|(key, _)| key != "mode");
        fields.push(("mode".to_string(), "dry_run".into()));
    }
    let key = engine.submit(owner, user, &plan)?;
    Ok(report::plan(&engine.get(&key, wait)?))
}

fn confirm(engine: &Arc<Engine>, owner: &str, user: User, params: &Json) -> Answer {
    if params.get("plan_id").map_or(true, Json::is_null) {
        return Err(usage("Which plan? `plan confirm` needs its name."));
    }
    let (wait, key) = (wait(params)?, key(engine, owner, params)?);
    engine.confirm_plan(&key, user)?;
    Ok(report::plan(&engine.first(&key, wait)?))
}

fn speculate(engine: &Arc<Engine>, owner: &str, user: User, params: &Json) -> Answer {
    let key = key(engine, owner, params)?;
    engine
        .get(&key, Duration::ZERO)
        .and_then(|_| Candidate::read_all(params))
        .and_then(|candidates| engine.speculate(&key, user, candidates))
        .map(|clones| answer([("clones", Json::Array(clones))]))
}

fn check(engine: &Arc<Engine>, _: &str, _: User, params: &Json) -> Answer {
    let plan = Plan::read(plan(params)?)?;
    let (order, mut warnings) = engine.examine(&plan)?;
    let outside = outside::steps(&plan.steps);
    if !outside.is_empty() {
        let named = outside::sentence(&outside);
        warnings.push(format!("{named} The plan will wait for `plan confirm`."));
    }
    let order = order
        .iter()
        .map(|index| plan.steps[*index].step_id.as_str());
    let order: Vec<Json> = order.map(Json::from).collect();
    Ok(answer([
        ("summary", "The plan is good. Nothing was run.".into()),
        ("order", Json::Array(order)),
        ("warnings", warnings.into()),
    ]))
}

fn key(engine: &Engine, owner: &str, params: &Json) -> Result<Key, ErrorEnvelope> {
    let plan_id = match params.get("plan_id") {
        None | Some(Json::Null) => engine.latest(owner)?,
        Some(id) => {
            let id = id.as_str().and_then(|id| PlanId::parse_canonical(id).ok());
            id.ok_or_else(|| usage("The name of a plan looks like p-nginx."))?
        }
    };
    Ok(Key {
        owner: owner.to_string(),
        plan_id,
    })
}

fn get(engine: &Arc<Engine>, owner: &str, _: User, params: &Json) -> Answer {
    let key = key(engine, owner, params)?;
    let row = engine.get(&key, wait(params)?)?;
    let Some(step) = params.get("step_id").filter(|step| !step.is_null()) else {
        return Ok(report::plan(&row));
    };
    let index = row
        .steps
        .iter()
        .position(|row| Some(row.step_id.as_str()) == step.as_str());
    let index = index.ok_or_else(|| {
        let names: Vec<_> = row.steps.iter().map(|step| step.step_id.as_str()).collect();
        let message = format!("{} has no such step.", key.plan_id);
        let hint = format!("Its steps are: {}.", names.join(", "));
        ErrorEnvelope::new("PLAN_STEP_NOT_FOUND", Category::NotFound, &message, &hint).exit(1)
    })?;
    if let Some(tried) = report::tried_step(&row, index) {
        return Ok(tried);
    }
    if row.steps[index].state == StepState::Pending {
        return Err(usage("This step has not started yet."));
    }
    Ok(report::one_step(&row, index))
}

fn subscribe(engine: &Engine, owner: &str, params: &Json, stream: &mut dyn Stream) -> Answer {
    let given = |name: &str| params.get(name).filter(|value| !value.is_null());
    let names = match given("events") {
        None => &[][..],
        Some(Json::Array(names)) => names,
        Some(_) => return Err(usage("\"events\" has to be a list of names.")),
    };
    let kind = |name: &Json| {
        let kind = name.as_str().and_then(Kind::read);
        kind.ok_or_else(|| {
            let message = format!("There is no event {}.", to_json_string(name));
            let hint = format!("There are {}.", Kind::names());
            ErrorEnvelope::new("PLAN_USAGE", Category::Validation, &message, &hint).exit(2)
        })
    };
    let since = given("since_seq").map(|since| {
        let since = since.as_i64().and_then(|since| u64::try_from(since).ok());
        since.ok_or_else(|| usage("\"since_seq\" has to be the \"seq\" of an event."))
    });
    let wanted = Wanted {
        owner: owner.to_string(),
        plan: match given("plan_id") {
            Some(_) => Some(key(engine, owner, params)?.plan_id),
            None => None,
        },
        kinds: names.iter().map(kind).collect::<Result<_, _>>()?,
        since: since.transpose()?,
        wait: given("wait_s").map(|_| wait(params)).transpose()?,
    };
    engine.events(wanted, stream)
}

fn cancel(engine: &Arc<Engine>, owner: &str, user: User, params: &Json) -> Answer {
    if params.get("plan_id").map_or(true, Json::is_null) {
        return Err(usage("Which plan? `plan cancel` needs its name."));
    }
    let key = key(engine, owner, params)?;
    let was_over = engine.get(&key, Duration::ZERO)?.state.is_final();
    let row = engine.cancel(&key)?;
    if params.get("rollback") != Some(&true.into()) {
        return Ok(report::plan(&row));
    }
    let (mut row, left) = engine.take_back(&key, user)?;
    let all = left.is_empty();
    if was_over {
        row.warnings.clear();
    }
    row.warnings.extend(left);
    let mut report = report::plan(&row);
    if let Json::Object(fields) = &mut report {
        if was_over {
            // Its owner has the report about it already.
            let known = ["steps", "done_without_output", "next"];
            fields.retain(|(key, _)| !known.contains(&key.as_str()));
        }
        // Whoever asks for an undo wants to know whether it was done.
        for (_, value) in fields.iter_mut().filter(|(key, _)| key == "ok") {
            *value = all.into();
        }
        let undone = row.steps.iter().filter(|step| step.is_undone());
        let undone = undone.map(|step| step.step_id.as_str().into());
        let undone = Json::Array(undone.collect());
        fields.push(("rolled_back_steps".to_string(), undone));
    }
    Ok(report)
}

fn clones(engine: &Arc<Engine>, owner: &str, _: User, params: &Json) -> Answer {
    let ready = engine.ready(&key(engine, owner, params)?)?;
    Ok(answer([("clones", Json::Array(ready))]))
}

fn clone(params: &Json) -> Result<CloneId, ErrorEnvelope> {
    let id = params.get("clone_id").and_then(Json::as_str).unwrap_or("");
    let id = CloneId::parse_canonical(id);
    id.map_err(|_| usage("\"clone_id\" has to be the name of a copy, from `plan clone list`."))
}

fn promote(engine: &Arc<Engine>, owner: &str, user: User, params: &Json) -> Answer {
    let (wait, clone) = (wait(params)?, clone(params)?);
    let key = engine.promote(&key(engine, owner, params)?, user, &clone)?;
    let row = engine.first(&key, wait)?;
    let promoted = row
        .steps
        .iter()
        .any(|step| step.result.get("ran_ahead").is_some());
    let before = row.steps.iter().find_map(|step| step.snapshot.clone());
    let mut report = report::plan(&row);
    if let Json::Object(fields) = &mut report {
        // Not known yet if nobody waited.
        if promoted || row.state.is_final() {
            fields.push(("promoted".to_string(), promoted.into()));
        }
        fields.push(("snapshot_id".to_string(), before.into()));
    }
    Ok(report)
}

fn discard(engine: &Arc<Engine>, owner: &str, _: User, params: &Json) -> Answer {
    let freed = engine.discard(&key(engine, owner, params)?, &clone(params)?)?;
    Ok(answer([
        ("discarded", true.into()),
        ("bytes_reclaimed", freed.into()),
    ]))
}

fn resume(engine: &Arc<Engine>, owner: &str, _: User, params: &Json) -> Answer {
    let text = |name: &str| params.get(name).and_then(Json::as_str).unwrap_or("");
    let step = StepId::parse_canonical(text("step_id"));
    let step = step.map_err(|_| usage("\"step_id\" looks like s-01."))?;
    let grant = GrantId::parse_canonical(text("grant_id"));
    let grant = grant.map_err(|_| usage("\"grant_id\" looks like gr-, followed by 26 letters."))?;
    engine.resume(&key(engine, owner, params)?, &step, &grant)?;
    Ok(json_object([
        ("ok", true.into()),
        ("state", "running".into()),
    ]))
}
