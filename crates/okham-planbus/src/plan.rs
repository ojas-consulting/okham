//! `planbus.plan.v1`: what an agent submits (ST-PLN.1, `DESIGN.md` §3.3.3).
//!
//! Reading a plan finds every problem in it, not only the first one, because each
//! answer costs the agent a round trip. A field that is not known is a problem, too:
//! ignoring a misspelled `checks` would run the step without them.

use crate::events::Kind;
use okham_core::ids::{PlanId, StepId};
use okham_core::ipc::{json_object, to_json_string, Json};
use okham_core::redact;
use okham_databus::error::{Category, ErrorEnvelope};
use std::path::PathBuf;

/// The schema tag of a plan.
pub const PLAN_SCHEMA: &str = "planbus.plan.v1";

/// Candidates of one plan.
const MAX_CANDIDATES: usize = 4;
/// More steps than this are more than one plan.
pub const MAX_STEPS: usize = 64;
/// Checks of one step.
const MAX_CHECKS: usize = 32;
/// Seconds that one step may take. A day.
pub const MAX_TIME_S: u64 = 86_400;

/// Shown with every error about the form of a plan, so that the next try can work.
pub const EXAMPLE: &str =
    r#"{"steps":[{"cmd":"apt-get install -y nginx","checks":["systemctl is-active nginx"]}]}"#;

/// A whole plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// Given by the agent, or a new one.
    pub plan_id: PlanId,
    /// Whether to run it.
    pub mode: Mode,
    /// Simulate before running.
    pub dry_run_first: bool,
    /// At least one.
    pub steps: Vec<Step>,
    /// The events that the agent wants to hear of.
    pub notify: Vec<String>,
    /// Whether steps may be tried ahead of time.
    pub speculative: bool,
    /// What may come after this plan.
    pub candidates: Vec<Candidate>,
    /// How sure a guess has to be.
    pub speculative_min_confidence: f64,
    /// How much of the budget guesses may use.
    pub speculative_budget_fraction: f64,
    /// Copies of the system to race in.
    pub clone_count: u32,
}

/// Steps that may come after a plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    /// `B1`, `B2` and so on if the agent gives none.
    pub branch_id: String,
    /// How likely they are, from 0 to 1.
    pub confidence: f64,
    /// At least one.
    pub steps: Vec<Step>,
    /// The same as they were given.
    pub source: Json,
}

/// Whether a plan runs or is only simulated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Run it.
    Execute,
    /// Only show what it would do.
    DryRun,
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    /// `s-01`, `s-02` and so on if the agent gives none.
    pub step_id: StepId,
    /// What to run.
    pub run: Run,
    /// Where to run it.
    pub cwd: PathBuf,
    /// Steps that have to succeed before.
    pub depends_on: Vec<StepId>,
    /// Hard limits.
    pub budget: Budget,
    /// How to find out whether it worked.
    pub checks: Vec<Check>,
    /// Seconds for each check.
    pub check_timeout_s: u64,
    /// `None` if the plan does not say.
    pub rollback_on_fail: Option<bool>,
    /// Whether it changes something that no snapshot has. `None` if the plan does not say.
    pub non_snapshot_atomic: Option<bool>,
    /// What kind of change this is.
    pub impact_class: Option<Impact>,
    /// Untrusted inputs that went into the command.
    pub taint_inputs: Vec<Json>,
}

/// What a step runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Run {
    /// A line for `bash`.
    Shell(String),
    /// A program with its arguments, without a shell.
    Argv(Vec<String>),
}

impl Run {
    /// The command line.
    pub fn argv(&self) -> Vec<String> {
        match self {
            Run::Shell(line) => shell(line),
            // `env` looks the program up and says so if there is none.
            Run::Argv(argv) => {
                let mut all = vec!["/usr/bin/env".to_string(), "--".to_string()];
                all.extend_from_slice(argv);
                all
            }
        }
    }

    /// For people and logs, without the passwords in it. In a list of words one can have spaces.
    pub fn shown(&self) -> String {
        match self {
            Run::Shell(line) => redact::text(line),
            Run::Argv(argv) => redact::command(argv.iter().map(String::as_str)),
        }
    }
}

/// The command line that runs `line` in a shell.
pub fn shell(line: &str) -> Vec<String> {
    ["/bin/bash", "-c", line].map(str::to_string).to_vec()
}

/// Limits that a plan asks for. The only one that a step has without asking is on its time,
/// so that a command that hangs ends some day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Seconds until it is stopped.
    pub time_s: u64,
    /// MiB of memory, without swap. `None` is no limit.
    pub mem_mb: Option<u64>,
    /// Percent of one processor. `None` is no limit.
    pub cpu_quota_pct: Option<u32>,
    /// Processes and threads. `None` is no limit.
    pub pids: Option<u32>,
    /// Model tokens. Nothing counts them.
    pub tokens: u64,
    /// Millionths of a US dollar. Nothing counts them.
    pub cost_microusd: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            time_s: 3600,
            mem_mb: None,
            cpu_quota_pct: None,
            pids: None,
            tokens: 0,
            cost_microusd: 0,
        }
    }
}

macro_rules! impacts {
    ($($name:ident = $text:literal, $about:literal;)*) => {
        /// What kind of change a step makes.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Impact { $(#[doc = $about] $name,)* }

        impl Impact {
            /// All of them.
            pub const ALL: &'static [Impact] = &[$(Impact::$name),*];

            /// The name in a plan.
            pub const fn name(self) -> &'static str {
                match self { $(Impact::$name => $text,)* }
            }
        }
    };
}
impacts! {
    ReadOnly = "read_only", "Nothing changes.";
    UserTmp = "user_tmp", "Temporary files.";
    UserData = "user_data", "Files of a user.";
    SystemPackage = "system_package", "Packages.";
    SystemConfig = "system_config", "Configuration of the system.";
    SystemService = "system_service", "Services.";
}

impl Impact {
    /// Whether it changes the system itself.
    pub fn is_system(self) -> bool {
        self.name().starts_with("system_")
    }
}

/// How to find out whether a step did what it should.
#[derive(Debug, Clone, PartialEq)]
pub enum Check {
    /// A line for `bash` that has to exit with 0.
    Shell(String),
    /// The first value that a query gives.
    ObjstoreSql {
        /// The query.
        sql: String,
        /// What it has to be.
        expect: Expect,
    },
    /// A systemd unit is active.
    SystemdActive {
        /// Its name.
        unit: String,
    },
    /// A web server answers.
    Http {
        /// `http://` only.
        url: String,
        /// The status code.
        status: u16,
    },
    /// A value in the JSON that a command prints.
    JsonAssert {
        /// The command.
        cmd: String,
        /// Where in it: `a.b[0].c`. Empty for all of it.
        path: String,
        /// What it has to be.
        expect: Expect,
    },
    /// A file is there, and has this content.
    FileExistsHash {
        /// The file.
        path: String,
        /// The SHA-256 of its content.
        sha256: Option<String>,
    },
}

/// The types of checks that are objects, with their fields.
const CHECKS: [(&str, &[&str]); 5] = [
    ("objstore_sql", &["sql", "expect"]),
    ("systemd_active", &["unit"]),
    ("http", &["url", "status"]),
    ("json_assert", &["cmd", "path", "expect"]),
    ("file_exists_hash", &["path", "sha256"]),
];

impl Check {
    /// A short name for people and reports.
    pub fn text(&self) -> String {
        match self {
            Check::Shell(line) => line.clone(),
            Check::ObjstoreSql { sql, expect } => format!("{sql} {expect}"),
            Check::SystemdActive { unit } => format!("{unit} is active"),
            Check::Http { url, status } => format!("{url} answers {status}"),
            Check::JsonAssert { cmd, path, expect } => format!("{cmd}: {path} {expect}"),
            Check::FileExistsHash { path, sha256: None } => format!("{path} exists"),
            Check::FileExistsHash { path, .. } => format!("{path} has the right content"),
        }
    }
}

/// A comparison: `>= 1`, `!= failed`, or only `running`.
#[derive(Debug, Clone, PartialEq)]
pub struct Expect {
    op: &'static str,
    value: Json,
}

impl std::fmt::Display for Expect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.op, to_json_string(&self.value))
    }
}

fn number(value: &Json) -> Option<f64> {
    match value {
        Json::Integer(number) => Some(*number as f64),
        Json::Number(number) => Some(*number),
        Json::String(text) => text.trim().parse().ok().filter(|n: &f64| n.is_finite()),
        _ => None,
    }
}

impl Expect {
    fn read(value: &Json) -> Option<Self> {
        let Json::String(text) = value else {
            return match value {
                Json::Array(_) | Json::Object(_) => None,
                value => Some(Self {
                    op: "==",
                    value: value.clone(),
                }),
            };
        };
        let text = text.trim();
        // The long ones first, or `>=` would be read as `>`.
        let found = [">=", "<=", "!=", "==", ">", "<", "="]
            .into_iter()
            .find_map(|op| Some((op, text.strip_prefix(op)?.trim())));
        let (op, rest) = found.unwrap_or(("==", text));
        let op = if op == "=" { "==" } else { op };
        let value = Json::from(rest);
        // Only numbers have an order.
        (!op.contains(['<', '>']) || number(&value).is_some()).then_some(Self { op, value })
    }

    /// Whether `actual` is as expected.
    pub fn holds(&self, actual: &Json) -> bool {
        let equal = match (number(actual), number(&self.value)) {
            (Some(a), Some(b)) => match self.op {
                ">=" => return a >= b,
                "<=" => return a <= b,
                ">" => return a > b,
                "<" => return a < b,
                _ => a == b,
            },
            _ => match (actual, self.value.as_str()) {
                (Json::String(text), Some(value)) => text == value,
                (Json::Bool(_) | Json::Null, Some(value)) => to_json_string(actual) == value,
                _ => *actual == self.value,
            },
        };
        match self.op {
            "==" => equal,
            "!=" => !equal,
            _ => false,
        }
    }
}

/// Collects what is wrong with a plan.
struct Reader {
    problems: Vec<String>,
}

impl Reader {
    fn problem(&mut self, at: &str, what: &str) {
        self.problems.push(format!("{at}: {what}"));
    }

    /// The fields of an object. Those that are not in `known` are problems.
    fn known(&mut self, at: &str, value: &Json, known: &[&str]) {
        let Json::Object(fields) = value else { return };
        for (index, (key, _)) in fields.iter().enumerate() {
            if !known.contains(&key.as_str()) {
                let what = format!("there is no field {key:?}. There are: {}", known.join(", "));
                self.problem(at, &what);
            } else if fields[..index].iter().any(|(other, _)| other == key) {
                self.problem(at, &format!("{key:?} is there twice"));
            }
        }
    }

    /// A field that may be missing or `null`.
    fn field<T>(
        &mut self,
        at: &str,
        object: &Json,
        key: &str,
        what: &str,
        read: impl Fn(&Json) -> Option<T>,
    ) -> Option<T> {
        let value = object.get(key).filter(|value| !value.is_null())?;
        let found = read(value);
        if found.is_none() {
            let at = if at.is_empty() {
                key.to_string()
            } else {
                format!("{at}.{key}")
            };
            self.problem(&at, &format!("has to be {what}"));
        }
        found
    }

    fn flag(&mut self, at: &str, object: &Json, key: &str) -> Option<bool> {
        self.field(at, object, key, "true or false", |value| match value {
            Json::Bool(value) => Some(*value),
            _ => None,
        })
    }

    fn text(&mut self, at: &str, object: &Json, key: &str) -> Option<String> {
        self.field(at, object, key, "a text that is not empty", |value| {
            let text = value.as_str()?;
            (!text.trim().is_empty() && !text.contains('\0')).then(|| text.to_string())
        })
    }

    /// Like [`Reader::text`], but it has to be there.
    fn need(&mut self, at: &str, object: &Json, key: &str) -> Option<String> {
        if object.get(key).map_or(true, Json::is_null) {
            self.problem(at, &format!("{key:?} is missing"));
            return None;
        }
        self.text(at, object, key)
    }

    fn whole(&mut self, at: &str, object: &Json, key: &str, least: u64, most: u64) -> Option<u64> {
        let what = format!("a whole number from {least} to {most}");
        self.field(at, object, key, &what, |value| {
            let number = u64::try_from(value.as_i64()?).ok()?;
            (least..=most).contains(&number).then_some(number)
        })
    }

    fn small(&mut self, at: &str, object: &Json, key: &str, least: u32, most: u32) -> Option<u32> {
        let number = self.whole(at, object, key, least.into(), most.into())?;
        u32::try_from(number).ok()
    }

    fn fraction(&mut self, at: &str, object: &Json, key: &str) -> Option<f64> {
        self.field(at, object, key, "a number from 0 to 1", |value| {
            number(value).filter(|number| (0.0..=1.0).contains(number))
        })
    }

    fn list<'a>(&mut self, at: &str, object: &'a Json, key: &str) -> &'a [Json] {
        match object.get(key) {
            None | Some(Json::Null) => &[],
            Some(Json::Array(items)) => items,
            Some(_) => {
                self.problem(&format!("{at}.{key}"), "has to be a list");
                &[]
            }
        }
    }

    fn budget(&mut self, at: &str, step: &Json) -> Budget {
        const KEYS: [&str; 6] = [
            "time_s",
            "mem_mb",
            "cpu_quota_pct",
            "pids",
            "tokens",
            "cost_usd",
        ];
        let default = Budget::default();
        let Some(budget) = step.get("budget").filter(|budget| !budget.is_null()) else {
            return default;
        };
        let at = format!("{at}.budget");
        if !matches!(budget, Json::Object(_)) {
            self.problem(
                &at,
                "has to be an object such as {\"time_s\": 120, \"mem_mb\": 512}",
            );
            return default;
        }
        self.known(&at, budget, &KEYS);
        let cost = self.field(
            &at,
            budget,
            "cost_usd",
            "a number that is not negative",
            |value| {
                let micros = match value {
                    Json::Integer(_) | Json::Number(_) => number(value)? * 1e6,
                    _ => return None,
                };
                // Beyond this an f64 is not exact.
                (0.0..=9e15)
                    .contains(&micros)
                    .then_some(micros.ceil() as u64)
            },
        );
        Budget {
            time_s: self
                .whole(&at, budget, "time_s", 1, MAX_TIME_S)
                .unwrap_or(default.time_s),
            mem_mb: self.whole(&at, budget, "mem_mb", 1, 1 << 24),
            cpu_quota_pct: self.small(&at, budget, "cpu_quota_pct", 1, 102_400),
            pids: self.small(&at, budget, "pids", 1, 1 << 22),
            tokens: self.whole(&at, budget, "tokens", 0, 1 << 53).unwrap_or(0),
            cost_microusd: cost.unwrap_or(0),
        }
    }

    fn check(&mut self, at: &str, check: &Json) -> Option<Check> {
        // Empty ones too: the linter has something to say about them.
        if let Json::String(line) = check {
            if line.contains('\0') {
                self.problem(at, "contains a NUL");
            }
            return Some(Check::Shell(line.clone()));
        }
        let kind = check.get("type").and_then(Json::as_str);
        let found = CHECKS.iter().find(|(name, _)| Some(*name) == kind);
        let Some((kind, fields)) = found else {
            let names: Vec<_> = CHECKS.iter().map(|(name, _)| *name).collect();
            let what = format!(
                "has to be a shell command or an object whose \"type\" is one of: {}",
                names.join(", ")
            );
            self.problem(at, &what);
            return None;
        };
        let known: Vec<_> = ["type"].iter().chain(*fields).copied().collect();
        self.known(at, check, &known);
        const COMPARE: &str = "a value, or a comparison such as \">= 1\"";
        let expect = |reader: &mut Self| {
            if check.get("expect").is_none() {
                reader.problem(at, "\"expect\" is missing");
            }
            reader.field(at, check, "expect", COMPARE, Expect::read)
        };
        Some(match *kind {
            "objstore_sql" => {
                let (sql, expect) = (self.need(at, check, "sql"), expect(self));
                Check::ObjstoreSql {
                    sql: sql?,
                    expect: expect?,
                }
            }
            "systemd_active" => Check::SystemdActive {
                unit: self.need(at, check, "unit")?,
            },
            "http" => {
                let url = self.need(at, check, "url");
                if url
                    .as_ref()
                    .is_some_and(|url| crate::check::address(url).is_none())
                {
                    let what = "has to look like http://host:port/path. For https use the shell \
                                check \"curl -fsS https://...\"";
                    self.problem(&format!("{at}.url"), what);
                }
                let status = self.small(at, check, "status", 100, 599);
                let status = status.and_then(|status| u16::try_from(status).ok());
                Check::Http {
                    url: url?,
                    status: status.unwrap_or(200),
                }
            }
            "json_assert" => {
                let (cmd, expect) = (self.need(at, check, "cmd"), expect(self));
                let path = match check.get("path") {
                    Some(Json::String(path)) => path.clone(),
                    None => String::new(),
                    Some(_) => {
                        self.problem(at, "\"path\" has to be a text such as \"a.b[0].c\"");
                        String::new()
                    }
                };
                Check::JsonAssert {
                    cmd: cmd?,
                    path,
                    expect: expect?,
                }
            }
            _ => {
                let path = self.need(at, check, "path");
                if path.as_ref().is_some_and(|path| !path.starts_with('/')) {
                    self.problem(&format!("{at}.path"), "has to start with /");
                }
                let sha256 = self.field(at, check, "sha256", "64 hexadecimal digits", |value| {
                    let hash = value.as_str()?.to_ascii_lowercase();
                    let good = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
                    good.then_some(hash)
                });
                Check::FileExistsHash {
                    path: path?,
                    sha256,
                }
            }
        })
    }

    fn step_id(&mut self, at: &str, value: &Json) -> Option<StepId> {
        let id = value
            .as_str()
            .and_then(|id| StepId::parse_canonical(id).ok());
        if id.is_none() {
            self.problem(
                at,
                "has to look like \"s-install\": s- and then a-z, 0-9, - or _",
            );
        }
        id
    }

    fn step(&mut self, at: &str, index: usize, step: &Json) -> Option<Step> {
        const KEYS: [&str; 12] = [
            "step_id",
            "cmd",
            "argv",
            "cwd",
            "depends_on",
            "budget",
            "checks",
            "check_timeout_s",
            "rollback_on_fail",
            "non_snapshot_atomic",
            "impact_class",
            "taint_inputs",
        ];
        let at = format!("{at}[{index}]");
        if !matches!(step, Json::Object(_)) {
            self.problem(&at, "has to be an object with at least \"cmd\"");
            return None;
        }
        self.known(&at, step, &KEYS);
        let step_id = match step.get("step_id") {
            None | Some(Json::Null) => StepId::from_slug(&format!("{:02}", index + 1)).ok(),
            Some(id) => self.step_id(&format!("{at}.step_id"), id),
        };
        let argv = self.field(
            &at,
            step,
            "argv",
            "a list of texts, the program first",
            |value| {
                let Json::Array(words) = value else {
                    return None;
                };
                let words = words.iter().map(|word| word.as_str().map(str::to_string));
                let words: Vec<_> = words.collect::<Option<_>>()?;
                // `env` would take a first word with "=" for a variable.
                let program = words.first()?;
                let good = !program.is_empty() && !program.contains('=');
                (good && !words.iter().any(|word| word.contains('\0'))).then_some(words)
            },
        );
        // With both, `argv` is what runs and `cmd` describes it.
        let has_argv = step.get("argv").is_some_and(|argv| !argv.is_null());
        let run = if has_argv {
            self.text(&at, step, "cmd");
            argv.map(Run::Argv)
        } else {
            self.need(&at, step, "cmd").map(Run::Shell)
        };
        let cwd = self.field(&at, step, "cwd", "a path that starts with /", |value| {
            let path = value.as_str()?;
            (path.starts_with('/') && !path.contains('\0')).then(|| PathBuf::from(path))
        });
        let depends_on = self.list(&at, step, "depends_on").iter().enumerate();
        let depends_on: Vec<_> = depends_on
            .filter_map(|(n, id)| self.step_id(&format!("{at}.depends_on[{n}]"), id))
            .collect();
        let checks = self.list(&at, step, "checks");
        if checks.len() > MAX_CHECKS {
            self.problem(&at, &format!("has more than {MAX_CHECKS} checks"));
        }
        let checks = checks.iter().enumerate();
        let checks: Vec<_> = checks
            .filter_map(|(n, check)| self.check(&format!("{at}.checks[{n}]"), check))
            .collect();
        let names: Vec<_> = Impact::ALL.iter().map(|impact| impact.name()).collect();
        let what = format!("one of: {}", names.join(", "));
        let impact_class = self.field(&at, step, "impact_class", &what, |value| {
            let name = value.as_str()?;
            Impact::ALL
                .iter()
                .find(|impact| impact.name() == name)
                .copied()
        });
        let budget = self.budget(&at, step);
        let check_timeout_s = self.whole(&at, step, "check_timeout_s", 1, 3600);
        let rollback_on_fail = self.flag(&at, step, "rollback_on_fail");
        let non_snapshot_atomic = self.flag(&at, step, "non_snapshot_atomic");
        let taint_inputs = self.list(&at, step, "taint_inputs").to_vec();
        Some(Step {
            step_id: step_id?,
            run: run?,
            cwd: cwd.unwrap_or_else(|| PathBuf::from("/")),
            depends_on,
            budget,
            checks,
            check_timeout_s: check_timeout_s.unwrap_or(15),
            rollback_on_fail,
            non_snapshot_atomic,
            impact_class,
            taint_inputs,
        })
    }

    /// The steps of `whole`, which is called `at`. `name` is what the list is called.
    fn steps(&mut self, at: &str, name: &str, whole: &Json) -> Vec<Step> {
        let before = self.problems.len();
        let items = match whole.get("steps") {
            None => {
                self.problem(at, "\"steps\" is missing");
                &[]
            }
            Some(_) => self.list(at, whole, "steps"),
        };
        if items.is_empty() && self.problems.len() == before {
            self.problem(name, "has to have at least one step");
        }
        if items.len() > MAX_STEPS {
            self.problem(name, &format!("has more than {MAX_STEPS} steps"));
        }
        let steps = items.iter().take(MAX_STEPS).enumerate();
        let steps = steps.filter_map(|(n, step)| self.step(name, n, step));
        let steps: Vec<_> = steps.collect();
        for (index, step) in steps.iter().enumerate() {
            if steps[..index]
                .iter()
                .any(|other| other.step_id == step.step_id)
            {
                let what = format!("{} is the name of two steps", step.step_id);
                self.problem(name, &what);
            }
        }
        steps
    }

    fn candidates(&mut self, whole: &Json) -> Vec<Candidate> {
        let items = self.list("the plan", whole, "candidates");
        if items.len() > MAX_CANDIDATES {
            self.problem("candidates", &format!("has more than {MAX_CANDIDATES}"));
        }
        let mut all: Vec<Candidate> = Vec::new();
        for (index, item) in items.iter().take(MAX_CANDIDATES).enumerate() {
            let at = format!("candidates[{index}]");
            if !matches!(item, Json::Object(_)) {
                self.problem(&at, "has to be an object with \"confidence\" and \"steps\"");
                continue;
            }
            self.known(&at, item, &["branch_id", "confidence", "steps"]);
            let what = "a short name of a-z, A-Z, 0-9, - or _";
            let branch_id = self.field(&at, item, "branch_id", what, |id| {
                let id = id.as_str()?;
                let plain = |c: char| c.is_ascii_alphanumeric() || "-_".contains(c);
                (!id.is_empty() && id.len() <= 64 && id.chars().all(plain)).then(|| id.to_string())
            });
            let branch_id = branch_id.unwrap_or_else(|| format!("B{}", index + 1));
            if all.iter().any(|other| other.branch_id == branch_id) {
                self.problem(&at, &format!("{branch_id} is the name of two candidates"));
            }
            if item.get("confidence").map_or(true, Json::is_null) {
                self.problem(
                    &at,
                    "\"confidence\" is missing: how likely it is, from 0 to 1",
                );
            }
            let confidence = self.fraction(&at, item, "confidence").unwrap_or(0.0);
            let steps = self.steps(&at, &format!("{at}.steps"), item);
            if steps.iter().any(|step| !step.taint_inputs.is_empty()) {
                self.problem(&at, "with \"taint_inputs\" nothing can run ahead");
            }
            all.push(Candidate {
                branch_id,
                confidence,
                steps,
                source: item.get("steps").cloned().unwrap_or(Json::Null),
            });
        }
        all
    }

    fn plan(&mut self, plan: &Json) -> Option<Plan> {
        const KEYS: [&str; 11] = [
            "schema",
            "plan_id",
            "mode",
            "dry_run_first",
            "steps",
            "notify",
            "speculative",
            "candidates",
            "speculative_min_confidence",
            "speculative_budget_fraction",
            "clone_count",
        ];
        if !matches!(plan, Json::Object(_)) {
            self.problem("the plan", "has to be a JSON object with \"steps\"");
            return None;
        }
        self.known("the plan", plan, &KEYS);
        let schema = format!("{PLAN_SCHEMA:?}, or left out");
        self.field("", plan, "schema", &schema, |value| {
            (value.as_str() == Some(PLAN_SCHEMA)).then_some(())
        });
        let what = "a name such as \"p-nginx\": p- and then a-z, 0-9, - or _. Or leave it out";
        let given = plan.get("plan_id").is_some_and(|id| !id.is_null());
        let plan_id = self.field("", plan, "plan_id", what, |value| {
            PlanId::parse_canonical(value.as_str()?).ok()
        });
        let mode = self.field(
            "",
            plan,
            "mode",
            "\"execute\" or \"dry_run\"",
            |value| match value.as_str()? {
                "execute" => Some(Mode::Execute),
                "dry_run" => Some(Mode::DryRun),
                _ => None,
            },
        );
        let steps = self.steps("the plan", "steps", plan);
        let candidates = self.candidates(plan);
        let speculative = self.flag("", plan, "speculative").unwrap_or(false);
        if !speculative && !candidates.is_empty() {
            self.problem("candidates", "needs \"speculative\": true");
        }
        let notify = self.field("", plan, "notify", "a list of event names", |value| {
            let Json::Array(names) = value else {
                return None;
            };
            let names = names.iter().map(|name| name.as_str().map(str::to_string));
            names.collect::<Option<Vec<_>>>()
        });
        for name in notify.iter().flatten() {
            if Kind::read(name).is_none() {
                let what = format!("{name:?} is no event. There are {}", Kind::names());
                self.problem("notify", &what);
            }
        }
        Some(Plan {
            plan_id: match plan_id {
                Some(id) => id,
                None if given => return None,
                None => PlanId::generate(),
            },
            mode: mode.unwrap_or(Mode::Execute),
            dry_run_first: self.flag("", plan, "dry_run_first").unwrap_or(false),
            steps,
            notify: notify.unwrap_or_default(),
            speculative,
            candidates,
            speculative_min_confidence: self
                .fraction("", plan, "speculative_min_confidence")
                .unwrap_or(0.75),
            speculative_budget_fraction: self
                .fraction("", plan, "speculative_budget_fraction")
                .unwrap_or(0.20),
            clone_count: self.small("", plan, "clone_count", 1, 64).unwrap_or(1),
        })
    }
}

impl Plan {
    /// Read a plan.
    ///
    /// # Errors
    ///
    /// `PLAN_INVALID` with every problem that was found, and an example of a good plan.
    pub fn read(json: &Json) -> Result<Self, ErrorEnvelope> {
        let mut reader = Reader {
            problems: Vec::new(),
        };
        let plan = reader.plan(json);
        match plan {
            Some(plan) if reader.problems.is_empty() => Ok(plan),
            _ => Err(invalid(&reader.problems)),
        }
    }
}

impl Candidate {
    /// Read the candidates in `whole`, which come after a plan that is known already.
    ///
    /// # Errors
    ///
    /// `PLAN_INVALID` with every problem that was found.
    pub fn read_all(whole: &Json) -> Result<Vec<Self>, ErrorEnvelope> {
        let mut reader = Reader {
            problems: Vec::new(),
        };
        let candidates = reader.candidates(whole);
        if candidates.is_empty() && reader.problems.is_empty() {
            reader.problem("candidates", "has to have at least one");
        }
        match reader.problems.is_empty() {
            true => Ok(candidates),
            false => Err(invalid(&reader.problems)),
        }
    }
}

fn invalid(problems: &[String]) -> ErrorEnvelope {
    const SHOWN: usize = 12;
    let mut shown: Vec<String> = problems.iter().take(SHOWN).cloned().collect();
    if problems.len() > SHOWN {
        shown.push(format!("and {} more", problems.len() - SHOWN));
    }
    let message = format!("The plan was not run. {}.", shown.join("; "));
    let hint = format!("Correct all of this and submit it again. A good plan: {EXAMPLE}");
    ErrorEnvelope::new("PLAN_INVALID", Category::Validation, &message, &hint)
        .exit(2)
        .details(json_object([("problems", shown.into())]))
}
