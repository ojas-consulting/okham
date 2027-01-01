//! What `audit-ingestd` does with an event (ST-AUD.8): find out who reports it and what it
//! belongs to, take the secrets out, and have it written.
//!
//! There is one method, `audit.append`. Nothing here reads the log, or changes what is in it.

use crate::correlate::{Correlator, Place};
use crate::event::Event;
use crate::fields::Fields;
use crate::intake::{Intake, CANNOT};
use crate::segments::SELF;
use okham_core::auth::{Caller, CgroupReader, ProcCgroupReader};
use okham_core::ids::Ulid;
use okham_core::ipc::{
    json_object, Json, Router, RpcError, RPC_INTERNAL_ERROR, RPC_INVALID_PARAMS,
};
use okham_core::seams::{AuditEvent, AuditSink, SeamError};
use okham_databus::error::ErrorEnvelope;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

/// Takes the events of all daemons.
#[derive(Debug)]
pub struct Ingest {
    correlator: Mutex<Correlator>,
    intake: Intake,
}

impl Ingest {
    /// Write with `intake`.
    pub fn new(intake: Intake) -> Self {
        Self {
            correlator: Mutex::default(),
            intake,
        }
    }

    /// The methods of the socket: `audit.append`.
    pub fn router(self: &Arc<Self>) -> Router {
        let mut router = Router::new();
        let ingest = Arc::clone(self);
        router.register("audit.append", move |caller, params| {
            let (place, event) = read(params).map_err(|error| {
                let message = format!("this is no event: {error}");
                RpcError::new(RPC_INVALID_PARAMS, message)
            })?;
            ingest
                .take(&source(caller), Some(place), event)
                .map_err(|error| {
                    // The daemon says itself that it could not write this down.
                    let why = error.message.strip_prefix(CANNOT);
                    let message = format!("{} {}", why.unwrap_or(&error.message), error.hint);
                    RpcError::new(RPC_INTERNAL_ERROR, message).with_data(error.to_json())
                })?;
            Ok(json_object([("ok", true.into())]))
        });
        router
    }

    /// Have an event written that `source` reports. When this returns, a change is on the disk.
    ///
    /// # Errors
    ///
    /// Fails as [`Intake::append`] does. A change must not happen then.
    pub fn take(
        &self,
        source: &str,
        place: Option<Place>,
        event: Event,
    ) -> Result<(), ErrorEnvelope> {
        let mut correlator = self
            .correlator
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ready = correlator.take(source, place, event, Instant::now());
        drop(correlator);
        self.write(ready)
    }

    /// Write the events of the kernel that have waited long enough. To be called every second.
    pub fn tick(&self) {
        let mut correlator = self
            .correlator
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ready = correlator.expire(Instant::now());
        drop(correlator);
        // Who reported them does not wait. The intake counts what is lost.
        let _ = self.write(ready);
    }

    /// All of them, also if one cannot be written.
    fn write(&self, events: Vec<(String, Event)>) -> Result<(), ErrorEnvelope> {
        let mut result = Ok(());
        for (source, event) in events {
            result = result.and(self.intake.append(event, &source));
        }
        result
    }
}

/// For what the daemon has to say itself, such as whom it did not let in.
#[derive(Debug)]
pub struct Own(pub Arc<Ingest>);

impl AuditSink for Own {
    fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
        let event = Event::from_json(&event.to_json()).map_err(SeamError::InvalidRequest)?;
        let taken = self.0.take(SELF, None, event);
        taken.map_err(|error| SeamError::Unavailable(error.message))
    }
}

fn read(params: &Json) -> Result<(Place, Event), String> {
    let all = Fields::of("", params, &["event", "run", "number", "after"])?;
    let run = |json: &Json| {
        let run = json.as_str().and_then(|run| Ulid::parse(run).ok());
        run.ok_or("has to be a ULID")
    };
    let place = Place {
        run: all.read("run", run)?.to_string(),
        number: all.read("number", crate::fields::number)?,
        after: all.read("after", crate::fields::number)?,
    };
    Ok((place, Event::from_json(all.get("event"))?))
}

/// Who it is, as the kernel and systemd see it. What the caller says is not asked for.
fn source(caller: &Caller) -> String {
    let who = caller.credentials();
    let cgroup = ProcCgroupReader.read(who.pid).unwrap_or_default();
    unit_of(&cgroup).unwrap_or_else(|| match who.uid {
        // `cap` in the shell of an administrator, for example.
        0 => "root".to_string(),
        uid => format!("uid:{uid}"),
    })
}

/// The service in the content of `/proc/PID/cgroup`, if systemd has started it for the system.
pub fn unit_of(cgroup: &str) -> Option<String> {
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    let unit = path.strip_prefix("/system.slice/")?;
    let unit = unit.strip_suffix(".service")?;
    let sign = |b: u8| b.is_ascii_alphanumeric() || b"-_.@".contains(&b);
    let good = (1..=80).contains(&unit.len()) && unit.bytes().all(sign);
    good.then(|| unit.to_string())
}
