//! `databus.error.v1`: one shape for every failure (ST-DAT.2, `DESIGN.md` §2.4.3).

use okham_core::ids::Ulid;
use okham_core::ipc::{json_object, Json};
use std::io;

/// The schema tag of [`ErrorEnvelope`].
pub const ERROR_SCHEMA: &str = "databus.error.v1";

/// The standard error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)] // the names are the documentation
pub enum Category {
    Validation,
    NotFound,
    Permission,
    Security,
    Budget,
    Conflict,
    Timeout,
    Io,
    Backend,
    Parse,
    Internal,
}

impl Category {
    /// Every category, in the order of the design.
    pub const ALL: [Category; 11] = [
        Category::Validation,
        Category::NotFound,
        Category::Permission,
        Category::Security,
        Category::Budget,
        Category::Conflict,
        Category::Timeout,
        Category::Io,
        Category::Backend,
        Category::Parse,
        Category::Internal,
    ];

    /// The name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Category::Validation => "validation",
            Category::NotFound => "not_found",
            Category::Permission => "permission",
            Category::Security => "security",
            Category::Budget => "budget",
            Category::Conflict => "conflict",
            Category::Timeout => "timeout",
            Category::Io => "io",
            Category::Backend => "backend",
            Category::Parse => "parse",
            Category::Internal => "internal",
        }
    }
}

/// How a command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It exited with this code.
    Exited(i32),
    /// This signal ended it.
    Signaled(i32),
    /// It was stopped after this many seconds.
    TimedOut(u64),
}

impl End {
    /// The exit code a shell would report.
    pub const fn exit_code(self) -> i32 {
        match self {
            End::Exited(code) => code,
            End::Signaled(signal) => 128 + signal,
            End::TimedOut(_) => 124,
        }
    }
}

/// One `databus.error.v1`.
#[derive(Debug, Clone, PartialEq)]
pub struct ErrorEnvelope {
    /// Stable, for programs: `DATABUS_COMMAND_NOT_FOUND`.
    pub code: String,
    /// What kind of failure.
    pub category: Category,
    /// One sentence.
    pub message: String,
    /// The operating system's error number.
    pub errno: Option<i32>,
    /// What the process exits with.
    pub exit_code: Option<i32>,
    /// Whether the same call can work later without changing anything.
    pub retryable: bool,
    /// What to do about it. Never empty.
    pub hint: String,
    /// To find this failure in other logs: `tr-<ULID>`.
    pub trace_id: String,
    /// More, depending on `code`.
    pub details: Json,
    /// Where the complete output is.
    pub raw_handle: Option<String>,
}

impl ErrorEnvelope {
    /// An error that is not retryable and has no details yet.
    pub fn new(code: &str, category: Category, message: &str, hint: &str) -> Self {
        let hint = match hint.trim() {
            "" => "No specific advice. Read `message` and `details`.",
            hint => hint,
        };
        Self {
            code: code.to_string(),
            category,
            message: message.to_string(),
            errno: None,
            exit_code: None,
            retryable: false,
            hint: hint.to_string(),
            trace_id: format!("tr-{}", Ulid::generate()),
            details: Json::Null,
            raw_handle: None,
        }
    }

    /// Set the exit code.
    pub fn exit(mut self, code: i32) -> Self {
        self.exit_code = Some(code);
        self
    }

    /// Mark the error as worth trying again.
    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    /// Add details.
    pub fn details(mut self, details: Json) -> Self {
        self.details = details;
        self
    }

    /// `program` could not be started.
    pub fn cannot_start(program: &str, error: &io::Error) -> Self {
        let mut envelope = match error.kind() {
            io::ErrorKind::NotFound => Self::new(
                "DATABUS_COMMAND_NOT_FOUND",
                Category::NotFound,
                &format!("There is no program {program:?}."),
                "Check the spelling, or install the package that has it: apt-get install <package>.",
            )
            .exit(127),
            _ => Self::new(
                "DATABUS_COMMAND_NOT_EXECUTABLE",
                Category::Permission,
                &format!("{program:?} cannot be run: {error}."),
                "Give the path of a program that this user may execute.",
            )
            .exit(126),
        };
        envelope.errno = error.raw_os_error();
        envelope
    }

    /// A system call failed with `errno` while doing `what`.
    pub fn from_errno(errno: i32, what: &str) -> Self {
        const NOT_FOUND: &str = "Check the path.";
        const DENIED: &str = "Use a path this user may access, or ask for the permission.";
        const LATER: &str = "Something else is using it. Try again in a few seconds.";
        let (category, exit_code, retryable, hint) = match errno {
            2 | 3 | 6 | 19 | 20 => (Category::NotFound, 1, false, NOT_FOUND),
            13 => (Category::Permission, 126, false, DENIED),
            1 | 30 => (Category::Permission, 1, false, DENIED),
            110 => (
                Category::Timeout,
                124,
                true,
                "Try again, or allow more time.",
            ),
            4 | 11 | 16 | 26 => (Category::Conflict, 1, true, LATER),
            7 | 22 | 36 => (Category::Validation, 2, false, "Correct the arguments."),
            28 | 122 => (Category::Io, 1, false, "Free some disk space first."),
            32 | 104 | 111 => (
                Category::Backend,
                1,
                true,
                "Check that the service is running.",
            ),
            _ => (Category::Io, 1, false, "See `errno`."),
        };
        let reason = io::Error::from_raw_os_error(errno);
        let mut envelope = Self::new("DATABUS_OS_ERROR", category, "", hint).exit(exit_code);
        envelope.message = format!("Failed while {what}: {reason}.");
        envelope.errno = Some(errno);
        envelope.retryable = retryable;
        envelope
    }

    /// `program` ran and did not succeed. `stderr` is the end of what it said.
    pub fn command_failed(program: &str, end: End, stderr: &str) -> Self {
        let envelope = match end {
            End::TimedOut(seconds) => Self::new(
                "DATABUS_COMMAND_TIMEOUT",
                Category::Timeout,
                &format!("{program} was still running after {seconds} s and was stopped."),
                "Allow more time with --timeout, or ask it to do less.",
            )
            .retryable(),
            End::Signaled(signal) => Self::new(
                "DATABUS_COMMAND_KILLED",
                Category::Internal,
                &format!("{program} was ended by {}.", signal_name(signal)),
                if signal == 9 {
                    "Out of memory is the usual reason: see `journalctl -k`."
                } else {
                    "It crashed or something stopped it: see `journalctl`."
                },
            ),
            End::Exited(code) => {
                let (name, category, retryable, hint) = classify(program, code, stderr);
                let mut envelope = Self::new(
                    name,
                    category,
                    &format!("{program} exited with {code}."),
                    hint,
                );
                envelope.retryable = retryable;
                envelope
            }
        };
        envelope.exit(end.exit_code())
    }

    /// The envelope. Fields that are not known are left out.
    pub fn to_json(&self) -> Json {
        let mut error: Vec<(String, Json)> = Vec::new();
        let mut add = |key: &str, value: Json| {
            if !value.is_null() {
                error.push((key.to_string(), value));
            }
        };
        add("code", self.code.as_str().into());
        add("category", self.category.name().into());
        add("message", self.message.as_str().into());
        add("errno", self.errno.into());
        add("exit_code", self.exit_code.into());
        add("retryable", self.retryable.into());
        add("hint", self.hint.as_str().into());
        add("trace_id", self.trace_id.as_str().into());
        add("details", self.details.clone());
        add("raw_handle", self.raw_handle.clone().into());
        json_object([
            ("ok", false.into()),
            ("schema", ERROR_SCHEMA.into()),
            ("error", Json::Object(error)),
        ])
    }

    /// Read an envelope back, for example from another daemon.
    pub fn from_json(json: &Json) -> Option<Self> {
        let error = json.get("error")?;
        let text = |key: &str| error.get(key).and_then(Json::as_str).map(str::to_string);
        let number = |key: &str| {
            let value = error.get(key).and_then(Json::as_i64)?;
            i32::try_from(value).ok()
        };
        let category = text("category")?;
        Some(Self {
            code: text("code")?,
            category: Category::ALL
                .into_iter()
                .find(|known| known.name() == category)?,
            message: text("message")?,
            errno: number("errno"),
            exit_code: number("exit_code"),
            retryable: error.get("retryable") == Some(&Json::Bool(true)),
            hint: text("hint")?,
            trace_id: text("trace_id")?,
            details: error.get("details").cloned().unwrap_or(Json::Null),
            raw_handle: text("raw_handle"),
        })
    }
}

/// Code, category, retryable and hint for a command that exited with `code`.
fn classify(
    program: &str,
    code: i32,
    stderr: &str,
) -> (&'static str, Category, bool, &'static str) {
    const FAILED: &str = "DATABUS_COMMAND_FAILED";
    let says = |parts: &[&str]| parts.iter().any(|part| stderr.contains(part));
    if says(&[
        "/dev/tty",
        "a terminal is required",
        "not a tty",
        "Not a tty",
        "no tty present",
        "unable to read password",
        "Unable to initialize device PROMPT",
    ]) {
        return (
            "DATABUS_INTERACTIVE_PROMPT",
            Category::Validation,
            false,
            "It wanted to ask a question. Give the answer as an option or in its configuration.",
        );
    }
    if says(&["Do you want to continue?", "[Y/n]", "[y/N]"]) {
        return (
            "DATABUS_INTERACTIVE_PROMPT",
            Category::Validation,
            false,
            "It asked for confirmation. If you do want this, run it again with -y.",
        );
    }
    let known = match (program.rsplit('/').next().unwrap_or(program), code) {
        ("diff" | "cmp", 1) => Some("Exit code 1 means that the files differ."),
        ("systemctl", 3) => Some("Exit code 3 means that the unit is not active."),
        ("systemctl", 4) => Some("Exit code 4 means that there is no such unit."),
        _ => None,
    };
    if let Some(hint) = known {
        return (FAILED, Category::Internal, false, hint);
    }
    if says(&[
        "Could not get lock",
        "is locked by another process",
        "Unable to acquire the dpkg",
    ]) {
        return (
            FAILED,
            Category::Conflict,
            true,
            "Another package operation is running. Try again when it is done.",
        );
    }
    if says(&["Unable to locate package"]) {
        return (
            FAILED,
            Category::NotFound,
            false,
            "Run `apt-get update` first; without it apt may not know any package. Then check the name.",
        );
    }
    if says(&[
        "Permission denied",
        "Operation not permitted",
        "are you root",
    ]) {
        return (
            FAILED,
            Category::Permission,
            false,
            "This user may not do that. Use an account that may, or ask for the permission.",
        );
    }
    if says(&["No such file or directory", "could not be found"]) {
        return (
            FAILED,
            Category::NotFound,
            false,
            "Check the name or path in the stderr record.",
        );
    }
    (
        FAILED,
        Category::Internal,
        false,
        "The stderr record says why.",
    )
}

fn signal_name(signal: i32) -> String {
    let name = match signal {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        6 => "SIGABRT",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => return format!("signal {signal}"),
    };
    name.to_string()
}
