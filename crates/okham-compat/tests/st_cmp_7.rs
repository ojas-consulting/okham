//! ST-CMP.7 — one hint per task for a command that has a better replacement.
//!
//! Acceptance criteria (STORIES.md):
//! - Calling a renamed alias 3 times in one task emits exactly 1 `compat.alias_used`
//!   advisory record.
//! - Different `task_id` gets its own advisory once.
//! - Advisory carries `old_name`, `replaced_by`, and `kind: "advisory"`.
//!
//! The command itself stays the same: its output, and its exit code.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_compat::alias::{first_time, RENAMED};
use okham_compat::registry::{Registry, Status};
use okham_core::ids::TaskId;
use okham_core::ipc::{parse_json, Json};
use okham_databus::registry::Registry as Schemas;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_okham-shim");
const USUAL: &str = "/usr/bin:/bin";

/// A task with a directory of its own, in which the shims are.
struct Task {
    id: String,
    dir: PathBuf,
}

impl Task {
    fn new() -> Self {
        let id = TaskId::generate().as_str().to_string();
        let dir = std::env::temp_dir().join(format!("compat7-{id}"));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        for (name, _) in RENAMED {
            symlink(LAUNCHER, dir.join("bin").join(name)).unwrap();
        }
        std::fs::write(dir.join("text"), "one\ntwo\n").unwrap();
        Self { id, dir }
    }

    fn command(&self, line: &str, env: &[(&str, &str)]) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", line])
            .current_dir(&self.dir)
            .env_clear()
            .env(
                "PATH",
                format!("{}:{USUAL}", self.dir.join("bin").display()),
            )
            .env("OKHAM_MODE", "agent")
            .env("OKHAM_TASK_ID", &self.id)
            .envs(env.iter().copied())
            .stdin(Stdio::null());
        command
    }

    fn run(&self, line: &str) -> Output {
        self.command(line, &[]).output().unwrap()
    }

    /// The same without shims.
    fn plain(&self, line: &str) -> Output {
        self.command(line, &[("PATH", USUAL)]).output().unwrap()
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        for (name, _) in RENAMED {
            let _ = std::fs::remove_file(format!("/tmp/.okham-alias-{}-{name}", self.id));
        }
    }
}

/// The hints in what a command said to the agent.
fn hints(output: &Output) -> Vec<Json> {
    let text = String::from_utf8(output.stderr.clone()).unwrap();
    let lines = text.lines().filter(|line| line.starts_with('{'));
    let lines = lines.map(|line| parse_json(line).unwrap());
    lines
        .filter(|line| line.get("schema") == Some(&"compat.alias_used.v1".into()))
        .collect()
}

#[test]
fn three_calls_in_one_task_give_one_hint_and_the_output_stays_the_same() {
    let task = Task::new();
    let plain = task.plain("more text");
    let calls: Vec<Output> = (0..3).map(|_| task.run("more text")).collect();
    let counts: Vec<usize> = calls.iter().map(|call| hints(call).len()).collect();
    assert_eq!(counts, [1, 0, 0]);
    for call in &calls {
        assert_eq!(call.stdout, plain.stdout);
        assert_eq!(call.status.code(), Some(0));
    }
    assert_eq!(calls[1].stderr, plain.stderr);
}

#[test]
fn another_task_and_another_command_get_their_own_hint() {
    let (one, other) = (Task::new(), Task::new());
    for task in [&one, &other] {
        assert_eq!(hints(&task.run("more text")).len(), 1);
        assert_eq!(hints(&task.run("more text")).len(), 0);
    }
    assert_eq!(hints(&one.run("less text")).len(), 1);
    assert_eq!(hints(&one.run("less text; more text")).len(), 0);
}

#[test]
fn the_hint_names_both_commands_and_is_short() {
    let task = Task::new();
    let output = task.run("more text");
    let hint = &hints(&output)[0];
    assert_eq!(hint.get("kind"), Some(&"advisory".into()));
    let data = hint.get("data").unwrap_or(hint);
    assert_eq!(data.get("old_name"), Some(&"more".into()));
    assert_eq!(data.get("replaced_by"), Some(&"cat".into()));
    assert!(output.stderr.len() < 160, "{}", output.stderr.len());

    let full = task.command("less text", &[("OKHAM_OUTPUT", "full")]);
    let full = { full }.output().unwrap();
    let line = String::from_utf8(full.stderr).unwrap();
    let line = line.lines().next().unwrap();
    let json = parse_json(line).unwrap();
    assert_eq!(json.get("schema"), Some(&"databus.record.v1".into()));
    assert_eq!(json.get("task_id"), Some(&task.id.as_str().into()));
    let schemas = Schemas::load(None).unwrap();
    let data = okham_core::ipc::to_json_string(json.get("data").unwrap());
    let valid = schemas.validate("compat.alias_used.v1", &mut data.as_bytes());
    assert!(valid.is_ok(), "{valid:?}");
}

#[test]
fn the_exit_code_is_that_of_the_command() {
    let task = Task::new();
    for line in [
        "more missing",
        "more --no-such-option",
        "more text",
        "printf 'a\\nb\\n' | more",
        "less missing",
        "less text | wc -l",
        "nano --no-such-option",
    ] {
        // The first call gives the hint and the second does not.
        for _ in 0..2 {
            let (shim, plain) = (task.run(line), task.plain(line));
            assert_eq!(shim.status.code(), plain.status.code(), "{line}");
            assert_eq!(shim.stdout, plain.stdout, "{line}");
        }
    }
}

#[test]
fn a_command_that_is_not_installed_gives_the_hint_too() {
    // Its own view of the system, with nothing in `/usr/bin`. From in there the shim cannot
    // look into the other tests, and each in its session could be the reader of a pipeline.
    let task = Task::new();
    let nano = task.dir.join("bin/nano");
    let line = format!("mount -t tmpfs none /usr/bin && exec {}", nano.display());
    let line = format!("exec setsid unshare -rm /bin/sh -c '{line}'");
    let (first, second) = (task.run(&line), task.run(&line));
    assert_eq!(first.status.code(), Some(127));
    assert_eq!((hints(&first).len(), hints(&second).len()), (1, 0));
}

#[test]
fn only_an_agent_that_can_read_it_gets_the_hint() {
    let task = Task::new();
    let plain = task.plain("more text").stdout;
    let without = |env: &[(&str, &str)]| {
        let output = task.command("more text", env).output().unwrap();
        assert_eq!(output.stdout, plain, "{env:?}");
        assert!(output.stderr.is_empty(), "{env:?}: {output:?}");
    };
    without(&[("OKHAM_MODE", "human")]);
    without(&[("OKHAM_COMPAT", "passthrough")]);
    without(&[("OKHAM_SHIM_DEPTH", "1")]);
    without(&[("OKHAM_OUTPUT", "text")]);
    without(&[("OKHAM_TASK_ID", "")]);
    without(&[("OKHAM_TASK_ID", "../../tmp/x")]);
    // A pipeline gets what it would get without a shim.
    let output = task.run("more text 2>&1 | wc -l; more missing 2>/dev/null");
    let plain = task.plain("more text | wc -l").stdout;
    assert_eq!(output.stdout, plain);
    assert!(output.stderr.is_empty(), "{output:?}");
    // None of that counts as told.
    assert_eq!(hints(&task.run("more text")).len(), 1);
}

#[test]
fn the_text_never_becomes_records() {
    let task = Task::new();
    let env = [("OKHAM_OUTPUT", "json"), ("OKHAM_STRUCTURED_PIPE", "1")];
    let output = task.command("more text", &env).output().unwrap();
    assert_eq!(output.stdout, task.plain("more text").stdout);
    assert_eq!(hints(&output).len(), 1);
}

#[test]
fn calls_at_the_same_moment_give_one_hint() {
    let task = Task::new();
    let start = |_| {
        let mut command = task.command("more text", &[]);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.spawn().unwrap()
    };
    let calls: Vec<_> = (0..12).map(start).collect();
    let calls = calls
        .into_iter()
        .map(|call| call.wait_with_output().unwrap());
    assert_eq!(calls.map(|call| hints(&call).len()).sum::<usize>(), 1);
}

#[test]
fn it_remembers_in_the_first_directory_that_it_can_write_to() {
    let task = Task::new();
    // In the sandbox nobody can write to /tmp.
    let dirs = [Path::new("/nonexistent"), &task.dir];
    assert!(first_time(&dirs, &task.id, "less"));
    assert!(!first_time(&dirs, &task.id, "less"));
    assert!(first_time(&dirs, &task.id, "more"));
    // Rather no hint than one with every call.
    assert!(!first_time(&dirs[..1], &task.id, "vi"));
    // Nor does it follow a link that somebody else put there.
    let mark = task.dir.join(format!(".okham-alias-{}-nano", task.id));
    symlink(task.dir.join("victim"), mark).unwrap();
    assert!(!first_time(&dirs, &task.id, "nano"));
    assert!(!task.dir.join("victim").exists());
}

#[test]
fn the_launcher_knows_the_same_commands_as_the_registry() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../share/compat/registry.json"
    );
    let registry = Registry::load(Path::new(file)).unwrap();
    let entries = registry.entries().iter();
    let renamed = entries.filter(|entry| entry.status == Status::RenamedAlias);
    let renamed: Vec<_> = renamed
        .map(|entry| {
            assert!(entry.shim_path.is_some(), "{}", entry.name);
            let replaced_by = entry.json.get("replaced_by").and_then(Json::as_str);
            (entry.name.as_str(), replaced_by.unwrap())
        })
        .collect();
    assert_eq!(renamed, RENAMED);
}
