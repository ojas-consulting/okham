//! Tries a plan in a copy of the system and shows what every step would change (ST-PLN.10).
//!
//! A copy has the files of the system, but no network and no running services. What depends
//! on these cannot be tried, and the answer names it instead of guessing. There are two ways
//! around that, because nearly every plan needs them:
//!
//! - `apt` has a network for its downloads, and only for them ([`downloads`]).
//! - `systemctl` believes that it is in an image that is not running. Then it enables units
//!   and says yes to everything else.

use crate::budget::limits;
use crate::check;
use crate::engine::CHECK_WORDS;
use crate::outside;
use crate::packages::{commands, program};
use crate::plan::{Check, Run, Step};
use crate::report::shorten;
use crate::runner::{End, Outcome, Output, User};
use okham_core::ids::{CloneId, TaskId};
use okham_core::ipc::{json_object, Json};
use okham_core::seams::{
    CloneBackend, CloneCommand, CloneDiff, CloneRequest, Limits, NetMode, SeamError,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Tells `systemctl` that there is no systemd to talk to.
const OFFLINE: (&str, &str) = ("SYSTEMD_OFFLINE", "1");

/// Paths of one list that are kept.
const PATHS: usize = 1000;
/// The same, if all of them are behind a handle.
const PATHS_WITH_HANDLE: usize = 50;

/// A copy that nobody destroyed does not live longer.
const TTL: Duration = Duration::from_secs(86_400);

/// Programs that ask what is running or on the network. In a copy their answer means nothing.
const LIVE: [&str; 24] = [
    "systemctl",
    "service",
    "journalctl",
    "curl",
    "wget",
    "nc",
    "ncat",
    "ping",
    "ss",
    "netstat",
    "lsof",
    "fuser",
    "pgrep",
    "pidof",
    "ps",
    "ssh",
    "docker",
    "podman",
    "psql",
    "mysql",
    "redis-cli",
    "obj",
    "dig",
    "host",
];

/// Programs that change what is running and leave nothing in a file.
const ACTS: [&str; 24] = [
    "kill",
    "pkill",
    "killall",
    "mount",
    "umount",
    "swapon",
    "swapoff",
    "sysctl",
    "modprobe",
    "rmmod",
    "ip",
    "iptables",
    "ip6tables",
    "nft",
    "ufw",
    "reboot",
    "shutdown",
    "poweroff",
    "halt",
    "hostnamectl",
    "timedatectl",
    "loginctl",
    "machinectl",
    "at",
];

/// What `systemctl` does without a running systemd.
const FILES_ONLY: [&str; 12] = [
    "enable",
    "disable",
    "reenable",
    "preset",
    "mask",
    "unmask",
    "link",
    "is-enabled",
    "cat",
    "list-unit-files",
    "set-default",
    "get-default",
];

/// The packages that steps have changed, with the version that each has now.
type Versions = BTreeMap<String, Option<String>>;

/// The versions of these packages, if they are installed. `line` is what `dpkg-query` prints.
fn version(line: &str) -> Option<(&str, Option<&str>)> {
    let mut words = line.split_whitespace();
    let (name, version, status) = (words.next()?, words.next()?, words.next()?);
    // The second letter is what it is now, the first what somebody wants.
    let installed = status.get(1..2) == Some("i");
    Some((name, installed.then_some(version)))
}

/// The name of a package as `apt` shows it: without the architecture of this system.
fn short(name: &str) -> &str {
    let own = match std::env::consts::ARCH {
        "x86_64" => ":amd64",
        "aarch64" => ":arm64",
        _ => return name,
    };
    name.strip_suffix(own).unwrap_or(name)
}

const QUERY: &str = "${binary:Package} ${Version} ${db:Status-Abbrev}\\n";

/// How a trial went.
#[derive(Debug, Clone, PartialEq)]
pub struct Trial {
    /// `None` if all went well, or the step that did not.
    pub failed: Option<usize>,
    /// What the plan keeps about it.
    pub result: Json,
}

/// The words of a command without what comes before the program.
fn bare<'a>(words: &'a [&'a str]) -> &'a [&'a str] {
    let before = |word: &&str| {
        word.contains('=')
            || ["sudo", "env", "exec", "then", "do", "else", "if", "!"].contains(word)
    };
    let start = words.iter().take_while(|word| before(word)).count();
    &words[start..]
}

/// The commands that only download what the `apt` commands in a step need. Everything that is
/// not plain is left out: the network must not be open for anything else.
pub fn downloads(run: &Run) -> Vec<Vec<String>> {
    const NAMES: [&str; 4] = ["apt", "apt-get", "/usr/bin/apt", "/usr/bin/apt-get"];
    const GETS: [&str; 7] = [
        "install",
        "reinstall",
        "upgrade",
        "dist-upgrade",
        "full-upgrade",
        "build-dep",
        "satisfy",
    ];
    const OPTIONS: [&str; 11] = [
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
        "--only-upgrade",
    ];
    let one = |words: Vec<&str>| {
        // Where the output goes does not matter here.
        let words: Vec<_> = words
            .into_iter()
            .filter(|word| !word.contains(['<', '>']))
            .collect();
        let (first, rest) = bare(&words).split_first()?;
        let mut args = Vec::new();
        let mut rest = rest.iter();
        while let Some(word) = rest.next() {
            if *word == "-o" {
                // Any other option could name a program.
                let value = rest
                    .next()
                    .filter(|value| value.starts_with("Dpkg::Options::="))?;
                args.extend([*word, *value]);
                continue;
            }
            let plain = |c: char| c.is_ascii_alphanumeric() || "._+:=/~-".contains(c);
            let good = !word.starts_with('-') || OPTIONS.contains(word);
            if !good || !word.chars().all(plain) {
                return None;
            }
            args.push(word);
        }
        let what = args
            .iter()
            .find(|word| !word.starts_with('-') && !word.contains("::"))?;
        let gets = GETS.contains(what);
        if !NAMES.contains(first) || !(gets || *what == "update") {
            return None;
        }
        let all = std::iter::once(first)
            .chain(&args)
            .map(|word| (*word).to_string());
        Some(
            all.chain(gets.then(|| "--download-only".to_string()))
                .collect(),
        )
    };
    commands(run).into_iter().filter_map(one).collect()
}

/// What a step asks of systemd: `restart nginx`.
pub fn services(run: &Run) -> Vec<String> {
    let one = |words: Vec<&str>| {
        let (first, rest) = bare(&words).split_first()?;
        let only_files =
            rest.iter().any(|word| FILES_ONLY.contains(word)) && !rest.contains(&"--now");
        let rest: Vec<_> = rest
            .iter()
            .copied()
            .filter(|word| !word.contains(['<', '>']))
            .collect();
        let live = ["systemctl", "service"].contains(&program(first));
        (live && !only_files && !rest.is_empty()).then(|| rest.join(" "))
    };
    commands(run).into_iter().filter_map(one).collect()
}

/// Whether a step may see all files in `/tmp`, and not only some that it names.
pub fn reads_all_of_tmp(step: &Step) -> bool {
    const TMP: &str = "/tmp";
    let here = |line: &str| {
        line.match_indices(TMP).any(|(at, _)| {
            let before = line[..at].strip_suffix("/var").unwrap_or(&line[..at]);
            let part_of_a_name = |c: char| c.is_alphanumeric() || "._-".contains(c);
            let mut after = line[at + TMP.len()..].chars();
            let named = match after.next() {
                Some('/') => after.next().is_some_and(part_of_a_name),
                next => next.is_some_and(part_of_a_name),
            };
            !before.ends_with(part_of_a_name) && !named
        })
    };
    here(&step.cwd.to_string_lossy())
        || match &step.run {
            Run::Shell(line) => here(line),
            Run::Argv(argv) => argv.iter().any(|word| here(word)),
        }
}

/// The first program in a step that asks for or changes what is running.
pub fn about_running(run: &Run) -> Option<String> {
    let all = commands(run);
    let mut names = all.iter().filter_map(|words| bare(words).first());
    let found = names.find(|word| {
        let name = program(word);
        LIVE.contains(&name) || ACTS.contains(&name)
    });
    found.map(|word| program(word).to_string())
}

/// `enable --now` is refused where nothing can be started.
fn without_now(run: &Run) -> Run {
    let any = commands(run).iter().any(|words| words.contains(&"--now"));
    if !any || services(run).is_empty() {
        return run.clone();
    }
    match run {
        Run::Shell(line) => Run::Shell(line.replace(" --now", "")),
        Run::Argv(argv) => Run::Argv(
            argv.iter()
                .filter(|word| *word != "--now")
                .cloned()
                .collect(),
        ),
    }
}

/// Whether the answer to a check would say something about a copy.
fn can_be_tried(check: &Check) -> bool {
    match check {
        Check::Shell(line) | Check::JsonAssert { cmd: line, .. } => {
            let run = Run::Shell(line.clone());
            let all = commands(&run);
            !all.iter()
                .flatten()
                .any(|word| LIVE.contains(&program(word)))
        }
        Check::FileExistsHash { .. } => true,
        Check::ObjstoreSql { .. } | Check::SystemdActive { .. } | Check::Http { .. } => false,
    }
}

/// What changed from one difference of a clone to a later one.
fn since(before: &CloneDiff, now: &CloneDiff) -> CloneDiff {
    fn set(paths: &[PathBuf]) -> BTreeSet<&PathBuf> {
        paths.iter().collect()
    }
    let (old_added, old_removed) = (set(&before.added), set(&before.removed));
    let (old_modified, new_added) = (set(&before.modified), set(&now.added));
    let touched = |path: &PathBuf| before.versions.get(path) != now.versions.get(path);
    let mut diff = CloneDiff::default();
    for path in &now.added {
        if !old_added.contains(path) {
            diff.added.push(path.clone());
        } else if touched(path) {
            diff.modified.push(path.clone());
        }
    }
    for path in &now.modified {
        if old_removed.contains(path) {
            diff.added.push(path.clone());
        } else if !old_modified.contains(path) || touched(path) {
            diff.modified.push(path.clone());
        }
    }
    let gone = before.added.iter().filter(|path| !new_added.contains(path));
    let lost = now
        .removed
        .iter()
        .filter(|path| !old_removed.contains(path));
    diff.removed.extend(lost.chain(gone).cloned());
    for paths in [&mut diff.added, &mut diff.modified, &mut diff.removed] {
        paths.sort();
    }
    diff
}

/// Whether only `apt` and `dpkg` care about a file.
fn of_packages(path: &Path) -> bool {
    const DIRS: [&str; 9] = [
        "/usr",
        "/boot",
        "/var/lib/dpkg",
        "/var/lib/apt",
        "/var/cache",
        "/var/log/apt",
        "/var/log/dpkg.log",
        "/var/lib/systemd",
        "/etc/alternatives",
    ];
    let init = path.to_string_lossy();
    (DIRS.iter().any(|dir| path.starts_with(dir)) && !path.starts_with("/usr/local"))
        || init.starts_with("/etc/rc")
        || init.starts_with("/etc/init.d")
        || path == Path::new("/etc/ld.so.cache")
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    let fields = fields.into_iter();
    Json::Object(
        fields
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

/// The paths as an answer: a directory stands for everything in it.
fn fold(paths: &[PathBuf], most: usize) -> Vec<Json> {
    let mut shown: Vec<(&PathBuf, usize)> = Vec::new();
    for path in paths {
        match shown.last_mut() {
            Some((top, inside)) if path.starts_with(&**top) => *inside += 1,
            _ => shown.push((path, 0)),
        }
    }
    let text = |(path, inside): (&PathBuf, usize)| match inside {
        0 => path.display().to_string(),
        n => format!("{}/ ({n})", path.display()),
    };
    let mut all: Vec<Json> = shown
        .iter()
        .take(most)
        .map(|one| text(*one).into())
        .collect();
    if shown.len() > most {
        all.push(format!("... and {} more", shown.len() - most).into());
    }
    all
}

/// A plan while it is tried.
pub struct Trier<'a> {
    /// Where the copy is.
    pub clones: &'a dyn CloneBackend,
    /// Which one.
    pub clone: &'a CloneId,
    /// Whom the steps run as.
    pub user: User,
    /// Whether the plan was cancelled.
    pub cancelled: &'a dyn Fn() -> bool,
    /// `planbusd`, which checks need.
    pub program: &'a Path,
    /// Whether `systemctl` says yes to what it cannot do.
    pub pretend: bool,
}

/// The copy for a trial.
pub fn request() -> CloneRequest {
    CloneRequest {
        base: None,
        count: 1,
        net: NetMode::None,
        ttl: TTL,
        task_id: TaskId::generate(),
    }
}

impl Trier<'_> {
    fn exec(
        &self,
        argv: Vec<String>,
        step: &Step,
        limits: Limits,
        net: NetMode,
    ) -> Result<Outcome, SeamError> {
        let start = Instant::now();
        let command = CloneCommand {
            argv,
            env: match self.pretend {
                true => [(OFFLINE.0.to_string(), OFFLINE.1.to_string())].into(),
                false => Default::default(),
            },
            limits,
            user: Some((self.user.uid, self.user.gid)),
            cwd: Some(step.cwd.clone()),
            net,
        };
        let done = self.clones.exec(self.clone, &command)?;
        Ok(Outcome {
            end: End::Exited(done.exit_code),
            output: Output {
                stdout: done.output.clone(),
                text: done.output,
                ..Output::default()
            },
            ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// As root, whatever the plan runs as.
    fn ask(&self, line: String) -> Result<String, SeamError> {
        let command = CloneCommand {
            argv: crate::plan::shell(&line),
            ..CloneCommand::default()
        };
        Ok(self.clones.exec(self.clone, &command)?.output)
    }

    /// What happened to packages: `+nginx 1.26`, `-nginx`, `nginx 1.26 -> 1.27`.
    fn packages(&self, diff: &CloneDiff, versions: &mut Versions) -> Result<Vec<Json>, SeamError> {
        let name = |path: &PathBuf| {
            let dir = path.parent() == Some(Path::new("/var/lib/dpkg/info"));
            let list = path.extension().is_some_and(|end| end == "list");
            let name = path.file_stem().filter(|_| dir && list)?.to_str()?;
            let plain = |c: char| c.is_ascii_alphanumeric() || "+-.:".contains(c);
            name.chars().all(plain).then(|| name.to_string())
        };
        let names = |paths: &[PathBuf]| paths.iter().filter_map(name).collect::<BTreeSet<_>>();
        let gone = names(&diff.removed);
        let changed: Vec<_> = names(&diff.added)
            .union(&names(&diff.modified))
            .cloned()
            .collect();
        let new: Vec<_> = changed.iter().chain(&gone).collect();
        let new: Vec<_> = new
            .into_iter()
            .filter(|name| !versions.contains_key(*name))
            .collect();
        if !new.is_empty() {
            // This only reads, and says nothing about those that are not there.
            let mut query = Command::new("dpkg-query");
            query.arg("-W").arg(format!("-f={QUERY}")).args(new);
            let output = query.stdin(Stdio::null()).stderr(Stdio::null()).output();
            let output = output.map(|output| output.stdout).unwrap_or_default();
            for line in String::from_utf8_lossy(&output).lines() {
                if let Some((name, now)) = version(line) {
                    versions.insert(name.to_string(), now.map(str::to_string));
                }
            }
        }
        let mut all: Vec<String> = Vec::new();
        for name in gone {
            // Without an old version only its configuration was there.
            if let Some(Some(_)) = versions.insert(name.clone(), None) {
                all.push(format!("-{}", short(&name)));
            }
        }
        if !changed.is_empty() {
            let line = format!("dpkg-query -W -f='{QUERY}' {}", changed.join(" "));
            for line in self.ask(line)?.lines() {
                let Some((name, now)) = version(line) else {
                    continue;
                };
                let old = versions.insert(name.to_string(), now.map(str::to_string));
                let name = short(name);
                all.push(match (old.flatten(), now) {
                    (None, Some(new)) => format!("+{name} {new}"),
                    (Some(_), None) => format!("-{name}"),
                    (Some(old), Some(new)) if old != new => format!("{name} {old} -> {new}"),
                    (Some(_), Some(new)) => format!("{name} {new} again"),
                    (None, None) => continue,
                });
            }
        }
        Ok(all.into_iter().map(Json::from).collect())
    }

    fn checks(&self, step: &Step) -> Result<(Vec<Json>, Vec<Json>), SeamError> {
        let (mut failed, mut open) = (Vec::new(), Vec::new());
        for one in &step.checks {
            if !can_be_tried(one) {
                open.push(one.text().into());
                continue;
            }
            let limits = Limits {
                time_s: Some(step.check_timeout_s),
                ..Limits::default()
            };
            let outcome = self.exec(check::argv(one, self.program), step, limits, NetMode::None)?;
            if let Err(why) = check::verdict(one, &outcome, step.check_timeout_s) {
                let mut fields = vec![("check", Json::from(one.text())), ("why", why.into())];
                let words = outcome.output.text.trim_end();
                if !words.is_empty() {
                    fields.push(("output", shorten(words, CHECK_WORDS).0.into()));
                }
                failed.push(object(fields));
            }
        }
        Ok((failed, open))
    }

    /// Try one step. Gives back what there is to say about it, and whether it went well.
    fn step(
        &self,
        step: &Step,
        before: &mut CloneDiff,
        versions: &mut Versions,
    ) -> Result<(Json, bool), SeamError> {
        let limits = limits(&step.budget);
        let mut fetched = String::new();
        for argv in downloads(&step.run) {
            // If this fails the step will say so.
            fetched = self.exec(argv, step, limits, NetMode::Routed)?.output.text;
        }
        let outcome = self.exec(without_now(&step.run).argv(), step, limits, NetMode::None)?;
        let End::Exited(code) = outcome.end else {
            return Err(SeamError::Unavailable("no exit code".to_string()));
        };
        let (failed, open) = match code {
            0 => self.checks(step)?,
            _ => Default::default(),
        };
        let now = self.clones.diff(self.clone)?;
        let mut diff = since(before, &now);
        *before = now;
        let handle = before
            .handle
            .clone()
            .filter(|_| diff != CloneDiff::default());
        let packages = self.packages(&diff, versions)?;

        let mut fields: Vec<(&str, Json)> = vec![("step_id", step.step_id.as_str().into())];
        let good = code == 0 && failed.is_empty();
        if code != 0 {
            fields.push(("why", format!("Exit code {code}.").into()));
        } else if !good {
            fields.push((
                "why",
                format!("{} of its checks failed.", failed.len()).into(),
            ));
        }
        if !good {
            let hint = "The copy has no network and no running services. If the step needs one \
                        of them, this says nothing about the real run.";
            fields.push(("hint", hint.into()));
        }
        let said = outcome.output.text;
        if !said.is_empty() {
            fields.push(("output", said.as_str().into()));
        }
        if code != 0 && !fetched.is_empty() && fetched != said {
            fields.push(("downloads", fetched.into()));
        }
        if !packages.is_empty() {
            let mut files = 0;
            for paths in [&mut diff.added, &mut diff.modified, &mut diff.removed] {
                let all = paths.len();
                paths.retain(|path| !of_packages(path));
                files += all - paths.len();
            }
            fields.push(("packages", Json::Array(packages)));
            fields.push(("package_files", files.into()));
        }
        let most = match handle {
            Some(_) => PATHS_WITH_HANDLE,
            None => PATHS,
        };
        for (key, paths) in [
            ("added", &diff.added),
            ("modified", &diff.modified),
            ("removed", &diff.removed),
        ] {
            if !paths.is_empty() {
                fields.push((key, Json::Array(fold(paths, most))));
            }
        }
        if let Some(handle) = handle {
            // Every file that is different since the copy was made.
            fields.push(("handle", handle.as_str().into()));
        }
        let services: Vec<Json> = services(&step.run).into_iter().map(Json::from).collect();
        for (key, list) in [
            ("services", services),
            ("checks_failed", failed),
            ("checks_not_tried", open),
        ] {
            if !list.is_empty() {
                fields.push((key, Json::Array(list)));
            }
        }
        Ok((object(fields), good))
    }

    /// Try the steps in this order until one fails.
    ///
    /// # Errors
    ///
    /// Fails when the copy does not work. That says nothing about the plan.
    pub fn run(&self, plan: &[Step], order: &[usize]) -> Result<Trial, SeamError> {
        let start = Instant::now();
        let (mut before, mut versions) = (CloneDiff::default(), Versions::new());
        let mut steps = Vec::new();
        let mut failed = None;
        for index in order {
            if (self.cancelled)() {
                break;
            }
            // Not even in a copy: it could get out, or fail and say nothing about the rest.
            if let Some(why) = outside::reason(&plan[*index]) {
                steps.push(object(vec![
                    ("step_id", plan[*index].step_id.as_str().into()),
                    ("warning", outside::warning(&why).into()),
                ]));
                continue;
            }
            let (step, good) = self.step(&plan[*index], &mut before, &mut versions)?;
            steps.push(step);
            if !good {
                failed = Some(*index);
                break;
            }
        }
        let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let result = json_object([("steps", Json::Array(steps)), ("time_ms", ms.into())]);
        Ok(Trial { failed, result })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diff(
        added: &[&str],
        modified: &[&str],
        removed: &[&str],
        versions: &[(&str, i64)],
    ) -> CloneDiff {
        let paths = |all: &[&str]| all.iter().map(PathBuf::from).collect();
        CloneDiff {
            added: paths(added),
            modified: paths(modified),
            removed: paths(removed),
            versions: versions.iter().map(|(path, n)| (path.into(), *n)).collect(),
            handle: None,
        }
    }

    #[test]
    fn a_step_answers_only_for_what_it_did() {
        let before = diff(
            &["/a", "/b", "/c"],
            &["/m", "/n"],
            &["/r", "/s"],
            &[("/a", 1), ("/b", 1), ("/m", 1), ("/n", 1)],
        );
        let now = diff(
            &["/a", "/b", "/d"],
            &["/m", "/n", "/r"],
            &["/s", "/t"],
            &[("/a", 1), ("/b", 2), ("/m", 1), ("/n", 2), ("/r", 2)],
        );
        // `/r` was removed by an earlier step and is there again.
        assert_eq!(
            since(&before, &now),
            diff(&["/d", "/r"], &["/b", "/n"], &["/c", "/t"], &[])
        );
        assert_eq!(since(&now, &now), CloneDiff::default());
    }

    #[test]
    fn a_directory_stands_for_what_is_in_it() {
        let paths = ["/a", "/a/b", "/a/b/c", "/ab", "/d"].map(PathBuf::from);
        assert_eq!(fold(&paths, 9), ["/a/ (2)", "/ab", "/d"].map(Json::from));
    }

    #[test]
    fn only_a_foreign_architecture_is_named() {
        let own = match cfg!(target_arch = "aarch64") {
            true => "arm64",
            false => "amd64",
        };
        assert_eq!(short(&format!("libc6:{own}")), "libc6");
        assert_eq!(
            (short("libc6:i386"), short("nginx")),
            ("libc6:i386", "nginx")
        );
    }

    #[test]
    fn a_package_without_its_files_is_not_installed() {
        assert_eq!(version("nginx 1.2-3 ii "), Some(("nginx", Some("1.2-3"))));
        assert_eq!(version("nginx 1.2-3 rc "), Some(("nginx", None)));
        assert_eq!(version("nginx  un "), None);
    }
}
