//! `okhamctl doctor`: ask every daemon for its health.
//!
//! Story: **ST-CORE.11** (`TRD.md`: `NFR-OBS-001`).
//!
//! Prints one `core.doctor.v1` JSON object per daemon:
//!
//! ```json
//! {"schema":"core.doctor.v1","plane":"caps","status":"unreachable","required":true,"socket":"/run/okham/caps.sock","error":"connect failed: ..."}
//! ```
//!
//! | `status` | Meaning |
//! |---|---|
//! | `healthy` | It sent a `core.health.v1` report. The report is in `health`. Of `audit-ingest`, which has no such method on purpose, only that it answers; then there is a `note`. |
//! | `degraded` | The same, but it runs on a fallback backend. |
//! | `unreachable` | No connection, or no answer in time. |
//! | `invalid` | Something answered, but not with a health report. |
//!
//! The exit code is `0` when every required daemon is healthy, `1` when one is not,
//! and `2` for wrong usage.

/// One daemon that `doctor` knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plane {
    /// The name for `--only`, and of its socket: `<name>.sock`.
    pub name: &'static str,
    /// Whether the system is broken without it.
    pub required: bool,
}

const fn required(name: &'static str) -> Plane {
    Plane {
        name,
        required: true,
    }
}

/// Every daemon with a socket, from the table in `DESIGN.md` §2.4.1.
pub const PLANES: [Plane; 8] = [
    required("objstore"),
    Plane {
        name: "databus",
        required: false,
    },
    required("planbus"),
    required("rollback"),
    required("ctxmgr"),
    required("caps"),
    required("audit-ingest"),
    required("audit"),
];

#[cfg(unix)]
pub use unix::main;

#[cfg(unix)]
mod unix {
    use super::{Plane, PLANES};
    use crate::health::HEALTH_SCHEMA;
    use crate::ipc::{to_json_string, IpcClient, Json, TransportError, RPC_METHOD_NOT_FOUND};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const USAGE: &str = "usage: okhamctl doctor [--only=PLANE]... [--socket-dir=DIR]";
    const DEFAULT_SOCKET_DIR: &str = "/run/okham";

    /// The writer of the audit log. Its socket takes events and nothing else (ST-AUD.8).
    const ONLY_TAKES: &str = "audit-ingest";
    const NOTE: &str = "It answers. It has no health method, because it only takes events. \
                        `journalctl -u audit-ingestd` says whether it can write them.";

    /// How long all daemons together get to answer.
    const DEADLINE: Duration = Duration::from_secs(3);

    /// Run `okhamctl` with `args` (without the program name) and return the exit code.
    pub fn main(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
        let wants_help = |arg: &String| arg == "--help" || arg == "-h";
        let (written, code) = if args.iter().any(wants_help) {
            let names = PLANES.map(|plane| plane.name).join(", ");
            (writeln!(out, "{USAGE}\nplanes: {names}"), 0)
        } else {
            match Options::parse(args) {
                Err(problem) => (writeln!(err, "okhamctl: {problem}\n{USAGE}"), 2),
                Ok(options) => {
                    let reports = examine(&options);
                    let failed = reports.iter().any(|r| r.plane.required && !r.is_healthy());
                    let written = reports
                        .iter()
                        .try_for_each(|r| writeln!(out, "{}", to_json_string(&r.to_json())));
                    (written, failed.into())
                }
            }
        };
        // Nobody saw the result, for example because the pipe was closed.
        if written.is_err() && code == 0 {
            return 1;
        }
        code
    }

    struct Options {
        socket_dir: PathBuf,
        planes: Vec<Plane>,
    }

    impl Options {
        fn parse(args: &[String]) -> Result<Self, String> {
            let (command, rest) = args.split_first().ok_or("no command given")?;
            if command != "doctor" {
                return Err(format!("unknown command {command:?}"));
            }
            let mut socket_dir = PathBuf::from(DEFAULT_SOCKET_DIR);
            let mut only: Vec<String> = Vec::new();
            let mut rest = rest.iter();
            while let Some(arg) = rest.next() {
                let (name, value) = match arg.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_string())),
                    None => (arg.as_str(), None),
                };
                if name != "--only" && name != "--socket-dir" {
                    return Err(format!("unknown argument {arg:?}"));
                }
                let value = value
                    .or_else(|| rest.next().cloned())
                    .ok_or_else(|| format!("{name} needs a value"))?;
                if name == "--socket-dir" {
                    socket_dir = value.into();
                } else if PLANES.iter().any(|plane| plane.name == value) {
                    only.push(value);
                } else {
                    return Err(format!("unknown plane {value:?}"));
                }
            }
            let mut planes = PLANES.to_vec();
            if !only.is_empty() {
                planes.retain(|plane| only.iter().any(|name| name == plane.name));
                // Whoever names an optional daemon wants to know if it is down.
                planes.iter_mut().for_each(|plane| plane.required = true);
            }
            Ok(Self { socket_dir, planes })
        }
    }

    struct Report {
        plane: Plane,
        socket: PathBuf,
        outcome: Outcome,
    }

    enum Outcome {
        /// A valid report, and whether it says `degraded`.
        Answered {
            health: Json,
            degraded: bool,
        },
        /// It is there, and has no such method on purpose.
        Answers,
        Unreachable(String),
        Invalid(String),
    }

    impl Report {
        fn is_healthy(&self) -> bool {
            matches!(
                self.outcome,
                Outcome::Answers
                    | Outcome::Answered {
                        degraded: false,
                        ..
                    }
            )
        }

        fn to_json(&self) -> Json {
            let text = |value: &str| Json::String(value.to_string());
            let (status, key, value) = match &self.outcome {
                Outcome::Answered { health, degraded } => (
                    if *degraded { "degraded" } else { "healthy" },
                    "health",
                    health.clone(),
                ),
                Outcome::Answers => ("healthy", "note", text(NOTE)),
                Outcome::Unreachable(error) => ("unreachable", "error", text(error)),
                Outcome::Invalid(error) => ("invalid", "error", text(error)),
            };
            Json::Object(vec![
                ("schema".to_string(), text("core.doctor.v1")),
                ("plane".to_string(), text(self.plane.name)),
                ("status".to_string(), text(status)),
                ("required".to_string(), Json::Bool(self.plane.required)),
                ("socket".to_string(), text(&self.socket.to_string_lossy())),
                (key.to_string(), value),
            ])
        }
    }

    /// Ask all daemons at once. The reports come in the order of `options.planes`.
    fn examine(options: &Options) -> Vec<Report> {
        let until = Instant::now() + DEADLINE;
        let pending: Vec<_> = options
            .planes
            .iter()
            .map(|plane| {
                let socket = options.socket_dir.join(format!("{}.sock", plane.name));
                let (send, receive) = mpsc::channel();
                let path = socket.clone();
                let only_takes = plane.name == ONLY_TAKES;
                // A thread of its own, because a hung daemon can block connect, write
                // and read alike. One that never returns ends with the process.
                std::thread::spawn(move || send.send(ask(&path, only_takes)));
                (*plane, socket, receive)
            })
            .collect();
        pending
            .into_iter()
            .map(|(plane, socket, receive)| {
                let left = until.saturating_duration_since(Instant::now());
                let outcome = receive.recv_timeout(left).unwrap_or_else(|_| {
                    Outcome::Unreachable(format!("no answer within {} s", DEADLINE.as_secs()))
                });
                Report {
                    plane,
                    socket,
                    outcome,
                }
            })
            .collect()
    }

    fn ask(socket: &Path, only_takes: bool) -> Outcome {
        let answer = IpcClient::connect(socket).and_then(|mut client| client.call("health", None));
        let health = match answer {
            Ok(health) => health,
            Err(error @ (TransportError::Io { .. } | TransportError::Eof)) => {
                return Outcome::Unreachable(error.to_string())
            }
            Err(TransportError::Remote { code, .. })
                if only_takes && code == RPC_METHOD_NOT_FOUND =>
            {
                return Outcome::Answers
            }
            Err(error) => return Outcome::Invalid(error.to_string()),
        };
        let schema = health.get("schema").and_then(Json::as_str);
        match health.get("degraded") {
            Some(&Json::Bool(degraded)) if schema == Some(HEALTH_SCHEMA) => {
                Outcome::Answered { health, degraded }
            }
            _ => Outcome::Invalid(format!("the reply is not a {HEALTH_SCHEMA} report")),
        }
    }
}
