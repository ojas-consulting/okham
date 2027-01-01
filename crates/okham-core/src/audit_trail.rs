//! What the daemons use to write the audit log: an [`AuditSink`] that no caller can flood.
//!
//! Every event is flushed to disk and nothing deletes the log. A task that asks as fast
//! as it can must not fill the disk with that, or drown what others did. So of each
//! caller only so many events a minute are written. The rest is counted, and the count
//! is written, too.

use crate::ipc::json_object;
use crate::seams::{AuditEvent, AuditSink, SeamError};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Events of one caller that are written within [`WINDOW`].
pub const PER_WINDOW: u64 = 120;
/// How long [`PER_WINDOW`] is for.
pub const WINDOW: Duration = Duration::from_secs(60);

struct Window {
    start: Instant,
    events: u64,
}

/// Writes events, but not too many of one caller.
pub struct AuditTrail {
    sink: Box<dyn AuditSink>,
    window: Duration,
    callers: Mutex<HashMap<String, Window>>,
}

impl std::fmt::Debug for AuditTrail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditTrail").finish_non_exhaustive()
    }
}

impl AuditTrail {
    /// Write to `sink`.
    pub fn new(sink: Box<dyn AuditSink>) -> Self {
        Self::with_window(sink, WINDOW)
    }

    /// Write to `sink`, with another time for [`PER_WINDOW`] events.
    pub fn with_window(sink: Box<dyn AuditSink>, window: Duration) -> Self {
        Self {
            sink,
            window,
            callers: Mutex::default(),
        }
    }

    /// Write what `caller` did, or count it if that is too much.
    ///
    /// # Errors
    ///
    /// Fails when an event may not have been stored.
    pub fn record(&self, caller: &str, event: &AuditEvent) -> Result<(), SeamError> {
        self.tell()?;
        let write = {
            let mut callers = self.callers.lock().unwrap_or_else(PoisonError::into_inner);
            let window = callers.entry(caller.to_string()).or_insert(Window {
                start: Instant::now(),
                events: 0,
            });
            window.events += 1;
            window.events <= PER_WINDOW
        };
        if write {
            self.sink.append(event)
        } else {
            Ok(())
        }
    }

    /// Write how many events were only counted in the minutes that are over. Every event does
    /// this. A daemon that also calls it now and then says it if nothing more happens, too.
    ///
    /// # Errors
    ///
    /// Fails when a count may not have been stored.
    pub fn tell(&self) -> Result<(), SeamError> {
        let mut skipped = Vec::new();
        let mut callers = self.callers.lock().unwrap_or_else(PoisonError::into_inner);
        callers.retain(|name, window| {
            let over = window.start.elapsed() >= self.window;
            if over && window.events > PER_WINDOW {
                skipped.push((name.clone(), window.events - PER_WINDOW));
            }
            !over
        });
        drop(callers);
        for (name, count) in skipped {
            let count = i64::try_from(count).unwrap_or(i64::MAX);
            let detail = json_object([("caller", name.into()), ("events", count.into())]);
            self.sink
                .append(&AuditEvent::on_host("audit.skipped", detail))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::Json;
    use crate::seams::mock::InMemoryAuditSink;
    use std::sync::Arc;

    struct Shared(Arc<InMemoryAuditSink>);

    impl AuditSink for Shared {
        fn append(&self, event: &AuditEvent) -> Result<(), SeamError> {
            self.0.append(event)
        }
    }

    #[test]
    fn a_flood_is_counted_and_does_not_hide_others() {
        let sink = Arc::new(InMemoryAuditSink::default());
        let window = Duration::from_millis(300);
        let trail = AuditTrail::with_window(Box::new(Shared(Arc::clone(&sink))), window);
        let event = |name: &str| AuditEvent::on_host(name, Json::Null);
        for _ in 0..PER_WINDOW + 7 {
            trail.record("loud", &event("x")).unwrap_or_default();
        }
        trail.record("quiet", &event("y")).unwrap_or_default();
        let count = |name: &str| {
            let events = sink.events();
            events.iter().filter(|e| e.event_type == name).count() as u64
        };
        assert_eq!((count("x"), count("y")), (PER_WINDOW, 1));
        std::thread::sleep(window);
        trail.tell().unwrap_or_default();
        trail.tell().unwrap_or_default();
        assert_eq!(count("audit.skipped"), 1);
        let events = sink.events();
        let skipped = events.iter().find(|e| e.event_type == "audit.skipped");
        let detail = json_object([("caller", "loud".into()), ("events", 7.into())]);
        assert_eq!(skipped.map(|event| &event.detail), Some(&detail));
    }
}
