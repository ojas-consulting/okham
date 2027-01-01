//! Daemon `health` RPC payload and `systemd` notification helpers.
//!
//! Story: **ST-CORE.7** (`TRD.md`: `NFR-OBS-001`, `FR-CORE-003`).
//!
//! * [`HealthReporter`] builds the `core.health.v1` payload and registers the
//!   `health` method on a [`Router`], so every daemon answers in one shape.
//! * [`Notifier`] tells `systemd` that the daemon is ready, alive or stopping.

use crate::ipc::{Json, Router};
use crate::schema::Timestamp;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Schema tag of the `health` payload.
pub const HEALTH_SCHEMA: &str = "core.health.v1";

/// What a daemon knows about itself at one moment.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HealthStatus {
    /// Requests accepted but not finished yet.
    pub queue_depth: u64,
    /// Errors since the daemon started.
    pub errors: u64,
    /// Whether the daemon runs on a fallback backend.
    pub degraded: bool,
    /// Usage of each active quota by name, such as `handles_pct`.
    pub quotas: BTreeMap<String, f64>,
}

/// Builds `health` payloads for one daemon and tracks its uptime.
#[derive(Debug, Clone)]
pub struct HealthReporter {
    daemon: String,
    started: Instant,
}

impl HealthReporter {
    /// Start counting uptime for `daemon`. Call this once, at startup.
    pub fn new(daemon: &str) -> Self {
        Self {
            daemon: daemon.to_string(),
            started: Instant::now(),
        }
    }

    /// Render the `core.health.v1` payload for `status`.
    pub fn snapshot(&self, status: &HealthStatus) -> Json {
        self.payload(status, &Timestamp::now(), self.started.elapsed())
    }

    /// Answer the `health` method on `router`, asking `status` on every call.
    pub fn register(
        self,
        router: &mut Router,
        status: impl Fn() -> HealthStatus + Send + Sync + 'static,
    ) {
        router.register("health", move |_, _| Ok(self.snapshot(&status())));
    }

    fn payload(&self, status: &HealthStatus, now: &Timestamp, uptime: Duration) -> Json {
        let text = |value: &str| Json::String(value.to_string());
        let quotas = status
            .quotas
            .iter()
            .map(|(name, used)| (name.clone(), Json::Number(*used)))
            .collect();
        Json::Object(vec![
            ("schema".to_string(), text(HEALTH_SCHEMA)),
            ("daemon".to_string(), text(&self.daemon)),
            ("ts".to_string(), text(&now.to_rfc3339())),
            ("mono_ns".to_string(), Json::Integer(now.mono_ns().into())),
            (
                "uptime_s".to_string(),
                Json::Integer(uptime.as_secs().into()),
            ),
            (
                "queue_depth".to_string(),
                Json::Integer(status.queue_depth.into()),
            ),
            ("errors".to_string(), Json::Integer(status.errors.into())),
            ("degraded".to_string(), Json::Bool(status.degraded)),
            ("quotas".to_string(), Json::Object(quotas)),
        ])
    }
}

/// How often to send [`Notifier::watchdog`], from `systemd`'s environment values.
///
/// `usec` is `WATCHDOG_USEC` and `pid` is `WATCHDOG_PID`. The result is half the
/// timeout, as `sd_watchdog_enabled(3)` recommends, or `None` when no watchdog is
/// set for the process `own_pid`.
///
/// Send the ping from the loop that does the daemon's work. A separate timer thread
/// would keep reporting a hung daemon as alive.
pub fn watchdog_interval(usec: Option<&str>, pid: Option<&str>, own_pid: u32) -> Option<Duration> {
    if pid.is_some_and(|pid| pid.parse() != Ok(own_pid)) {
        return None;
    }
    match usec?.parse::<u64>() {
        Ok(usec) if usec > 0 => Some(Duration::from_micros(usec) / 2),
        _ => None,
    }
}

#[cfg(unix)]
pub use notify::Notifier;

#[cfg(unix)]
mod notify {
    use std::ffi::OsStr;
    use std::io::{Error, ErrorKind, Result};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    /// Sends state changes to `systemd` over `NOTIFY_SOCKET`.
    ///
    /// Without a socket, as in a local development run, every method does nothing and
    /// returns `Ok(false)`.
    #[derive(Debug)]
    pub struct Notifier {
        target: Option<(UnixDatagram, SocketAddr)>,
    }

    impl Notifier {
        /// Use the `NOTIFY_SOCKET` environment variable.
        ///
        /// # Errors
        ///
        /// Fails when the variable is set to something that is not a socket address.
        pub fn from_env() -> Result<Self> {
            Self::new(std::env::var_os("NOTIFY_SOCKET").as_deref())
        }

        /// Use an explicit address: an absolute path, or `@name` for an abstract socket.
        ///
        /// # Errors
        ///
        /// Fails when `address` is neither.
        pub fn new(address: Option<&OsStr>) -> Result<Self> {
            let target = match address.map(OsStr::as_bytes) {
                None | Some([]) => None,
                Some(address) => Some((UnixDatagram::unbound()?, parse_address(address)?)),
            };
            Ok(Self { target })
        }

        /// Report that startup is finished (`READY=1`).
        ///
        /// # Errors
        ///
        /// Fails when the socket cannot be reached.
        pub fn ready(&self) -> Result<bool> {
            self.send("READY=1")
        }

        /// Report that the daemon is still working (`WATCHDOG=1`).
        ///
        /// See [`watchdog_interval`](super::watchdog_interval) for when to send it.
        ///
        /// # Errors
        ///
        /// Fails when the socket cannot be reached.
        pub fn watchdog(&self) -> Result<bool> {
            self.send("WATCHDOG=1")
        }

        /// Report that shutdown has begun (`STOPPING=1`).
        ///
        /// # Errors
        ///
        /// Fails when the socket cannot be reached.
        pub fn stopping(&self) -> Result<bool> {
            self.send("STOPPING=1")
        }

        fn send(&self, state: &str) -> Result<bool> {
            match &self.target {
                None => Ok(false),
                Some((socket, address)) => {
                    socket.send_to_addr(state.as_bytes(), address)?;
                    Ok(true)
                }
            }
        }
    }

    fn parse_address(address: &[u8]) -> Result<SocketAddr> {
        match address {
            [b'/', ..] => SocketAddr::from_pathname(OsStr::from_bytes(address)),
            #[cfg(target_os = "linux")]
            [b'@', name @ ..] => {
                use std::os::linux::net::SocketAddrExt;
                SocketAddr::from_abstract_name(name)
            }
            _ => Err(Error::new(
                ErrorKind::InvalidInput,
                "NOTIFY_SOCKET is neither an absolute path nor an abstract name",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_is_whole_seconds() {
        let reporter = HealthReporter::new("capsd");
        let payload = reporter.payload(
            &HealthStatus::default(),
            &Timestamp::now(),
            Duration::from_millis(93_784_999),
        );
        assert_eq!(payload.get("uptime_s"), Some(&Json::Integer(93_784)));
    }

    #[test]
    fn quotas_is_an_empty_object_when_there_are_none() {
        let payload = HealthReporter::new("capsd").snapshot(&HealthStatus::default());
        assert_eq!(payload.get("quotas"), Some(&Json::Object(Vec::new())));
    }
}
