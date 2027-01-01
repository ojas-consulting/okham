//! What an action would change, without doing it (ST-RLB.11, `DESIGN.md` ADR-61).
//!
//! `apt-get`, `dpkg` and `systemctl` have simulations of their own. They are fast, but some do
//! what they should only simulate (`systemctl --dry-run mask`), and some say yes to what fails
//! (`dpkg --dry-run -i`). So only commands that are known to be good are asked, as a user who
//! can write nothing. Everything else runs in a copy of the system, which is gone afterwards.

use crate::clones::Clones;
use crate::diff::MAX_INLINE;
use crate::runner::Runner;
use okham_core::ids::CloneId;
use okham_core::ipc::{json_object, Json};
use okham_core::seams::{CloneBackend, SeamError};
use okham_planbus::plan::{Run, Step};
use okham_planbus::report::shorten;
use okham_planbus::runner::User;
use okham_planbus::trial::{request, Trier};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

/// Becomes `nobody`, and cannot become anybody else.
const NOBODY: [&str; 4] = [
    "--reuid=65534",
    "--regid=65534",
    "--clear-groups",
    "--no-new-privs",
];

/// Bytes of output in an answer.
const OUTPUT: usize = 2 * 1024;

const PLANNED: &str = "This is only a plan. Files, services and the scripts of the packages were \
                       not tried.";

/// Whether this is the name of a package, with a version, release or architecture if need be.
fn is_package(word: &str) -> bool {
    let good = |c: char| c.is_ascii_alphanumeric() || "+-.:=~/".contains(c);
    word.starts_with(|c: char| c.is_ascii_alphanumeric()) && word.chars().all(good)
}

fn apt(args: &[&str]) -> Option<()> {
    const OPTIONS: [&str; 15] = [
        "-y",
        "--yes",
        "--assume-yes",
        "-q",
        "-qq",
        "--quiet",
        "--no-install-recommends",
        "--install-recommends",
        "--reinstall",
        "--allow-downgrades",
        "--allow-remove-essential",
        "--only-upgrade",
        "--purge",
        "--autoremove",
        "--auto-remove",
    ];
    const VERBS: [&str; 9] = [
        "install",
        "reinstall",
        "remove",
        "purge",
        "autoremove",
        "autopurge",
        "upgrade",
        "dist-upgrade",
        "full-upgrade",
    ];
    let mut verb = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            // Any other setting could turn the simulation off, or name a program.
            "-o" => {
                args.next()
                    .filter(|value| value.starts_with("Dpkg::Options::=--force-conf"))?;
            }
            arg if OPTIONS.contains(&arg) => {}
            arg if verb.is_none() => verb = Some(VERBS.iter().find(|verb| **verb == arg)?),
            arg => is_package(arg).then_some(())?,
        }
    }
    verb.map(|_| ())
}

fn dpkg(args: &[&str]) -> Option<()> {
    let (verb, names) = args.split_first()?;
    let good = ["-r", "--remove", "-P", "--purge"].contains(verb);
    let good = good && !names.is_empty() && names.iter().all(|name| is_package(name));
    good.then_some(())
}

/// The others do nothing with `--dry-run`, or do it all the same.
fn systemctl(args: &[&str]) -> Option<()> {
    const VERBS: [&str; 12] = [
        "halt",
        "poweroff",
        "reboot",
        "kexec",
        "suspend",
        "hibernate",
        "hybrid-sleep",
        "suspend-then-hibernate",
        "default",
        "rescue",
        "emergency",
        "exit",
    ];
    matches!(args, [verb] if VERBS.contains(verb)).then_some(())
}

/// The simulation of a command, if it has one that can be trusted.
pub fn native(run: &Run) -> Option<Vec<String>> {
    let words: Vec<&str> = match run {
        // A shell gives these words to the program as they are.
        Run::Shell(line) => {
            let plain = |c: char| c.is_ascii_alphanumeric() || " +-.:=/_".contains(c);
            // At the start of a word it is a home directory.
            let good = |(at, c): (usize, char)| {
                plain(c) || (c == '~' && at > 0 && !line[..at].ends_with([' ', ':', '=']))
            };
            line.char_indices().all(good).then(|| line.split(' '))?
        }
        .filter(|word| !word.is_empty())
        .collect(),
        Run::Argv(argv) => argv.iter().map(String::as_str).collect(),
    };
    let words = words.strip_prefix(&["sudo"]).unwrap_or(&words);
    let (program, args) = words.split_first()?;
    let name = program.strip_prefix("/usr/bin/").unwrap_or(program);
    let flags: &[&str] = match name {
        // In a step `apt` takes a yes for granted.
        "apt" | "apt-get" => apt(args).map(|()| &["-s", "-y"][..]),
        "dpkg" => dpkg(args).map(|()| &["--dry-run"][..]),
        "systemctl" => systemctl(args).map(|()| &["--dry-run"][..]),
        _ => None,
    }?;
    let all = std::iter::once(&name).chain(flags).chain(args);
    Some(all.map(|word| word.to_string()).collect())
}

/// What `apt-get -s` says about packages, as a trial says it. `None` if some of it is not clear.
fn of_apt(out: &str) -> Option<Vec<Json>> {
    let mut all = BTreeMap::new();
    for line in out.lines() {
        let Some((what, rest)) = line.split_once(' ') else {
            continue;
        };
        if !["Inst", "Conf", "Remv", "Purg"].contains(&what) {
            continue;
        }
        let (name, rest) = rest.split_once(' ')?;
        let old = rest.strip_prefix('[').and_then(|rest| rest.split_once(']'));
        let text = match what {
            "Inst" => {
                let rest = old.map_or(rest, |(_, rest)| rest.trim_start());
                let new = rest.strip_prefix('(')?.split_whitespace().next()?;
                match old {
                    None => format!("+{name} {new}"),
                    Some((old, _)) if old == new => format!("{name} {new} again"),
                    Some((old, _)) => format!("{name} {old} -> {new}"),
                }
            }
            // It was unpacked before. What becomes of it only its scripts can say.
            "Conf" if !all.contains_key(name) => return None,
            "Conf" => continue,
            _ => format!("-{name}"),
        };
        all.insert(name.to_string(), text);
    }
    Some(all.into_values().map(Json::from).collect())
}

fn of_dpkg(out: &str) -> Option<Vec<Json>> {
    let lines = out.lines().filter(|line| !line.starts_with("(Reading "));
    let name = |line: &str| {
        let rest = line.strip_prefix("Would remove or purge ")?;
        Some(format!("-{}", rest.split(' ').next()?))
    };
    let mut all = lines.map(name).collect::<Option<Vec<_>>>()?;
    all.sort();
    Some(all.into_iter().map(Json::from).collect())
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let fields = fields.into_iter();
    Json::Object(
        fields
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

/// A clone that goes when nobody needs it any more, whatever happened.
struct Clone<'a> {
    clones: &'a Clones,
    id: Option<CloneId>,
}

impl Clone<'_> {
    /// Says what is left if it does not go.
    fn end(&mut self) -> Option<String> {
        let id = self.id.take()?;
        let error = self.clones.destroy(&id).err()?;
        Some(format!("{id} is still there: {error}"))
    }
}

impl Drop for Clone<'_> {
    fn drop(&mut self) {
        self.end();
    }
}

/// Says what actions would change.
pub struct DryRun<'a> {
    clones: &'a Clones,
    runner: &'a dyn Runner,
    program: PathBuf,
}

impl<'a> DryRun<'a> {
    /// `program` is the one that `clones` was opened with.
    pub fn new(clones: &'a Clones, runner: &'a dyn Runner, program: PathBuf) -> Self {
        Self {
            clones,
            runner,
            program,
        }
    }

    /// Say what a step would change, as `rollback.preview.v1`. With `plan` a simulation of the
    /// program itself is good enough, if it has one. That is faster and says less.
    ///
    /// # Errors
    ///
    /// Fails when there can be no copy, or when it does not work. That says nothing about the
    /// step. A step that fails is an answer.
    pub fn run(
        &self,
        step: &Step,
        user: User,
        plan: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Json, SeamError> {
        // A simulation says yes to those who may not do it, and knows nothing about checks.
        let good = plan && user.uid == 0 && step.checks.is_empty() && step.cwd.is_dir();
        let asked = native(&step.run).filter(|_| good);
        match asked.and_then(|argv| self.ask(&argv)) {
            Some(answer) => Ok(answer),
            None => self.attempt(step, user, cancelled),
        }
    }

    /// `None` if it fails, or if it is not clear what it says. Then only a copy can tell.
    fn ask(&self, argv: &[String]) -> Option<Json> {
        let args = NOBODY.iter().map(OsString::from);
        let args: Vec<_> = args.chain(argv.iter().map(OsString::from)).collect();
        let said = self.runner.run("setpriv", &args).ok()?;
        let out = said.ok.then(|| String::from_utf8(said.out).ok())??;
        let mut answer = vec![
            ("schema", Json::from("rollback.preview.v1")),
            ("how", argv[..2].join(" ").into()),
            ("ok", true.into()),
        ];
        let mut packages = match argv[0].as_str() {
            "systemctl" => {
                let services = argv[2..].iter().map(|word| word.as_str().into());
                answer.push(("services", Json::Array(services.collect())));
                return Some(object(answer));
            }
            "dpkg" => of_dpkg(&out)?,
            _ => of_apt(&out)?,
        };
        self.cut(&mut packages, &mut answer);
        answer.push(("packages", Json::Array(packages)));
        answer.push(("note", PLANNED.into()));
        Some(object(answer))
    }

    /// Leave only the first ones of a long list, and store all of them.
    fn cut(&self, packages: &mut Vec<Json>, answer: &mut Vec<(&str, Json)>) {
        if packages.len() <= MAX_INLINE {
            return;
        }
        let rows = packages.iter().cloned();
        let rows = rows.map(|text| json_object([("package", text)])).collect();
        let more = match self.clones.store(rows) {
            Ok(handle) => handle,
            Err(why) => format!("The list is not stored: {why}"),
        };
        answer.push(("more_packages", more.into()));
        let rest = packages.split_off(MAX_INLINE).len();
        packages.push(format!("... and {rest} more").into());
    }

    fn attempt(
        &self,
        step: &Step,
        user: User,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Json, SeamError> {
        let made = self.clones.create(&request())?.remove(0);
        let mut clone = Clone {
            clones: self.clones,
            id: Some(made.clone_id.clone()),
        };
        let trier = Trier {
            clones: self.clones,
            clone: &made.clone_id,
            user,
            cancelled,
            program: &self.program,
            pretend: true,
        };
        let trial = trier.run(std::slice::from_ref(step), &[0])?;
        let diff = self.clones.diff(&made.clone_id)?;
        let mut notes: Vec<String> = clone.end().into_iter().collect();

        let Some(Json::Array(steps)) = trial.result.get("steps") else {
            return Err(SeamError::Unavailable("no result".to_string()));
        };
        let Some(Json::Object(said)) = steps.first() else {
            return Err(SeamError::Unavailable("it was cancelled".to_string()));
        };
        let counts = [
            ("added", diff.added.len()),
            ("modified", diff.modified.len()),
            ("removed", diff.removed.len()),
        ];
        if diff.handle.is_none() && counts.iter().any(|(_, count)| *count > 0) {
            notes.push("The whole list of files is not stored.".to_string());
        }
        let mut answer = vec![
            ("schema", Json::from("rollback.preview.v1")),
            ("how", "clone".into()),
            ("ok", trial.failed.is_none().into()),
        ];
        if made.degraded {
            answer.push(("degraded", true.into()));
        }
        let counts = counts.map(|(key, count)| (key, count.into()));
        answer.push(("files", json_object(counts)));
        let has_packages = said.iter().any(|(key, _)| key == "packages");
        for (key, value) in said {
            match (key.as_str(), value) {
                ("step_id", _) => {}
                // It is about how these packages came or went.
                ("output", _) if has_packages && trial.failed.is_none() => {}
                ("output" | "downloads", Json::String(text)) => {
                    let (text, lines) = shorten(text, OUTPUT);
                    answer.push((key, text.into()));
                    if lines > 0 && key == "output" {
                        answer.push(("omitted_lines", lines.into()));
                    }
                }
                ("packages", Json::Array(all)) => {
                    let mut all = all.clone();
                    self.cut(&mut all, &mut answer);
                    answer.push((key, Json::Array(all)));
                }
                _ => answer.push((key, value.clone())),
            }
        }
        if !notes.is_empty() {
            answer.push(("note", notes.join(" ").into()));
        }
        Ok(object(answer))
    }
}
