//! Tells `objstored` what a step has made (ST-PLN.14).
//!
//! A step is `plan:p-1/step:s-01` there (`DESIGN.md` ADR-38). It comes from its plan, and the
//! packages that it installed come from it. Which files belong to a package `objstored`
//! knows from dpkg. What else a step has written is not known.

use crate::store::Key;
use okham_core::ids::StepId;
use okham_core::ipc::{json_object, IpcClient, Json, TransportError};
use okham_core::redact;
use okham_core::schema::Timestamp;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::time::Duration;

/// What dpkg knows.
pub(crate) const STATUS: &str = "/var/lib/dpkg/status";

/// Characters of a command that are recorded.
const COMMAND: usize = 4000;

/// Takes edges for `provenance.record`. No step waits for this or fails because of it.
pub trait Lineage: Send + Sync {
    /// Record these, in this order.
    fn record(&self, edges: Vec<Json>);
}

/// That a step belongs to a plan, and what it ran in which unit.
pub(crate) fn step(key: &Key, step: &StepId, command: &str, unit: &str) -> Json {
    let command: String = redact::text(command).chars().take(COMMAND).collect();
    json_object([
        (
            "subject_uri",
            format!("plan:{}/step:{step}", key.plan_id).into(),
        ),
        ("relation", "derived_from".into()),
        ("object_uri", format!("plan:{}", key.plan_id).into()),
        ("cmd", command.into()),
        ("unit", unit.into()),
        ("plan_id", key.plan_id.as_str().into()),
        ("step_id", step.as_str().into()),
        ("ts", Timestamp::now().to_rfc3339().into()),
    ])
}

/// Packages with their versions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Installed(BTreeMap<String, String>);

/// Everything that is installed according to the status file of dpkg.
pub fn installed(status: &str) -> Installed {
    let one = |entry: &str| {
        let get = |name: &str| {
            let mut lines = entry.lines();
            lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        };
        let there = get("Status")?.ends_with(" installed");
        there.then_some((get("Package")?.to_string(), get("Version")?.to_string()))
    };
    Installed(status.split("\n\n").filter_map(one).collect())
}

impl Installed {
    /// What is different later: `a 1 -> 2`, `+nginx 1.26` and `-nginx`, as in a trial.
    pub fn changes(&self, later: &Self) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        for (name, new) in &later.0 {
            match self.0.get(name) {
                None => all.push(format!("+{name} {new}")),
                Some(old) if old != new => all.push(format!("{name} {old} -> {new}")),
                Some(_) => {}
            }
        }
        let gone = self.0.keys().filter(|name| !later.0.contains_key(*name));
        all.extend(gone.map(|name| format!("-{name}")));
        all
    }
}

/// The edges for packages that a step has changed. `step` is the edge of the step itself.
pub fn changed(packages: &[String], step: &Json) -> Vec<Json> {
    let one = |change: &String| {
        let new = change.starts_with('+');
        let name = change.trim_start_matches(['+', '-']).split(' ').next()?;
        let mut fields = vec![
            ("subject_uri".to_string(), format!("package:{name}").into()),
            (
                "relation".to_string(),
                if new { "installed_by" } else { "modified_by" }.into(),
            ),
            ("object_uri".to_string(), step.get("subject_uri")?.clone()),
        ];
        // The rest is at the edge of the step.
        fields.extend(step.get("ts").map(|ts| ("ts".to_string(), ts.clone())));
        Some(Json::Object(fields))
    };
    packages.iter().filter_map(one).collect()
}

/// Sends edges to `objstored`, on a thread of its own.
#[derive(Debug)]
pub struct Objstored(SyncSender<Vec<Json>>);

impl Objstored {
    /// `socket` is where it listens. It need not be there yet, or ever.
    ///
    /// # Errors
    ///
    /// Fails when there is no thread.
    pub fn start(socket: PathBuf) -> std::io::Result<Self> {
        /// Steps that can wait. More are dropped.
        const WAITING: usize = 1000;
        /// A restart takes about a second.
        const TIMES: u32 = 5;
        let (sender, receiver) = sync_channel::<Vec<Json>>(WAITING);
        let send = move |edges: &[Json], done: &mut usize| {
            let mut client = IpcClient::connect(&socket).map_err(|error| error.to_string())?;
            for edge in &edges[*done..] {
                let answer = client.call("provenance.record", Some(edge.clone()));
                match answer {
                    Ok(answer) => {
                        let error = answer.get("error").and_then(|error| error.get("message"));
                        if let Some(message) = error.and_then(Json::as_str) {
                            eprintln!("planbusd: not recorded: {message}");
                        }
                    }
                    // It would say the same again.
                    Err(TransportError::Remote { message, .. }) => {
                        eprintln!("planbusd: not recorded: {message}");
                    }
                    Err(error) => return Err(error.to_string()),
                }
                *done += 1;
            }
            Ok::<_, String>(())
        };
        std::thread::Builder::new().spawn(move || {
            // One line in the journal is enough until it works again.
            let mut silent = false;
            for edges in receiver {
                let mut done = 0;
                let mut result = send(&edges, &mut done);
                for _ in 1..if silent { 1 } else { TIMES } {
                    if result.is_ok() {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                    result = send(&edges, &mut done);
                }
                if let (Err(error), false) = (&result, silent) {
                    eprintln!("planbusd: what steps make is not recorded: {error}");
                }
                silent = result.is_err();
            }
        })?;
        Ok(Self(sender))
    }
}

impl Lineage for Objstored {
    fn record(&self, edges: Vec<Json>) {
        if let Err(TrySendError::Full(_)) = self.0.try_send(edges) {
            eprintln!("planbusd: objstored is too slow, a step is not recorded");
        }
    }
}
