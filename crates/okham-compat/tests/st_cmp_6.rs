//! ST-CMP.6 — a person who logs in gets the system as they know it.
//!
//! Acceptance criteria (STORIES.md):
//! - Simulated interactive SSH/login shell sets `OKHAM_MODE=human` without prepending
//!   `/usr/local/okham/bin`.
//! - Script passes `sh -n` and `shellcheck` (when installed) with zero warnings.
//! - Test verifies passthrough mode performs zero cgroup/namespace/audit bypass changes.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_okham-shim");
const PROFILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../etc/okham-compat.sh");
const PATH_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/path.sh");
const USUAL: &str = "/usr/local/bin:/usr/bin:/bin";

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// What a login shell with this environment has after the script. With `terminal` it is
/// one that a person types into.
fn login(shell: &str, terminal: bool, env: &[(&str, &str)]) -> Vec<String> {
    let show = "for v in OKHAM_MODE PATH TERM PAGER NO_COLOR; do \
                printenv $v || echo unset; done";
    let line = format!("set -eu; . '{PROFILE}'; {show}");
    let mut command = if terminal {
        let mut command = Command::new("/usr/bin/script");
        let line = line.replace('$', "\\$");
        command.args(["-qec", &format!("{shell} -ic \"{line}\""), "/dev/null"]);
        command
    } else {
        let mut command = Command::new(shell);
        command.args(["-c", &line]);
        command
    };
    let output = command
        .env_clear()
        .envs([("PATH", USUAL), ("TERM", "xterm-256color")])
        .env("HOME", "/nonexistent")
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "{shell} {env:?}: {output:?}");
    text(&output)
        .lines()
        .map(|line| line.trim_end().to_string())
        .collect()
}

/// `dash` and `bash` as Debian has them.
const SHELLS: [&str; 2] = ["/bin/dash", "/bin/bash --norc"];

// 1. Who logs in.

#[test]
fn a_person_at_a_terminal_gets_human_mode_and_nothing_else() {
    for shell in SHELLS {
        let seen = login(shell, true, &[]);
        let expected = ["human", USUAL, "xterm-256color", "unset", "unset"];
        assert_eq!(seen, expected, "{shell}");
    }
}

#[test]
fn a_shell_that_nobody_types_into_stays_as_it_is() {
    let seen = login("/bin/sh", false, &[]);
    assert_eq!(seen, ["unset", USUAL, "xterm-256color", "unset", "unset"]);
}

#[test]
fn an_agent_with_a_terminal_stays_an_agent() {
    for shell in SHELLS {
        let seen = login(shell, true, &[("OKHAM_MODE", "agent")]);
        assert_eq!(seen[0], "agent", "{shell}");
    }
}

#[test]
fn a_login_shell_that_wants_the_shims_gets_them_back() {
    // `/etc/profile` of Debian sets `PATH` anew. `path.sh` decides who gets the shims.
    let script = std::fs::read_to_string(PROFILE).unwrap();
    let dir = Scratch::new("back");
    let path_script = dir.0.join("path.sh");
    std::fs::write(&path_script, "PATH=/shims:$PATH\n").unwrap();
    let script = script.replace(okham_compat::PATH_SCRIPT, path_script.to_str().unwrap());
    let line = format!("{script}\nprintf %s \"$PATH\"");
    let run = || {
        Command::new("/bin/sh")
            .args(["-euc", &line])
            .env("PATH", USUAL)
            .output()
    };
    assert_eq!(text(&run().unwrap()), format!("/shims:{USUAL}"));
    // A package that was removed leaves its files in /etc.
    std::fs::remove_file(&path_script).unwrap();
    let output = run().unwrap();
    assert_eq!((text(&output).as_str(), output.stderr.len()), (USUAL, 0));
}

// 2. The scripts themselves.

#[test]
fn the_scripts_are_clean() {
    for script in [PROFILE, PATH_SCRIPT] {
        for shell in ["sh", "bash"] {
            let output = Command::new(shell).args(["-n", script]).output().unwrap();
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{output:?}"
            );
        }
        match Command::new("shellcheck")
            .args(["-s", "sh", script])
            .output()
        {
            Ok(output) => assert!(output.status.success(), "{}", text(&output)),
            Err(_) => eprintln!("shellcheck is not installed"),
        }
    }
}

// 3. Passing by the format is not passing by the sandbox.

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("compat6-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn no_way_to_call_a_command_changes_what_holds_it() {
    let dir = Scratch::new("held");
    let shim = dir.0.join("find");
    symlink(LAUNCHER, &shim).unwrap();
    // Namespaces, cgroup, who the audit log takes it for, and every limit of the process.
    let look = "readlink /proc/self/ns/* | sort; cat /proc/self/cgroup /proc/self/loginuid; \
                grep -E '^(Cap|NoNewPrivs|Seccomp|Uid|Gid|Groups)' /proc/self/status; \
                cat /proc/self/attr/current; cat /proc/self/limits; umask";
    let seen = |program: &str, env: &[(&str, &str)]| {
        let mut command = Command::new(program);
        command.args([".", "-maxdepth", "0", "-exec", "sh", "-c", look, ";"]);
        command.current_dir(&dir.0).envs(env.iter().copied());
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        text(&output)
    };
    let held = seen("/usr/bin/find", &[]);
    assert!(
        held.contains("mnt:[") && held.contains("Seccomp:"),
        "{held}"
    );
    let shim = shim.to_str().unwrap();
    let agent = ("OKHAM_MODE", "agent");
    for env in [
        &[agent, ("OKHAM_COMPAT", "passthrough")][..],
        &[agent, ("OKHAM_OUTPUT", "text")],
        &[("OKHAM_MODE", "human")],
    ] {
        assert_eq!(seen(shim, env), held, "{env:?}");
    }
    assert_eq!(seen("/usr/bin/find", &[agent]), held);
}
