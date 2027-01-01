//! ST-CMP.1 — the shim directory and the sentinel against recursion.
//!
//! Acceptance criteria (STORIES.md):
//! - Invoking a shim with `OKHAM_SHIM_DEPTH=1` execs the canonical `/usr/bin/<cmd>`
//!   directly without looping.
//! - No path of the layout is in `/bin` or `/usr/bin`, and nothing calls `dpkg-divert`.
//! - The `PATH` overlay script activates only inside agent task environments and
//!   opted-in shells.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_compat::{overlay, real_command, LAYOUT, SHIM_DIR};
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_okham-shim");
const USUAL: &str = "/usr/local/bin:/usr/bin:/bin";

/// A root directory with an empty shim directory in it, all of it with safe permissions.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("compat-{}-{n}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o755);
        builder.create(root.join(&SHIM_DIR[1..])).unwrap();
        Self(root)
    }

    fn at(&self, path: &str) -> PathBuf {
        self.0.join(path.trim_start_matches('/'))
    }

    fn shims(&self) -> String {
        self.at(SHIM_DIR).to_str().unwrap().to_string()
    }

    fn shim(&self, name: &str) -> PathBuf {
        let shim = self.at(SHIM_DIR).join(name);
        symlink(LAUNCHER, &shim).unwrap();
        shim
    }

    fn owner(&self) -> u32 {
        std::fs::metadata(&self.0).unwrap().uid()
    }

    /// `PATH` as `cap` would set it for a task.
    fn for_a_task(&self) -> String {
        overlay(&self.0, self.owner(), USUAL)
    }

    /// `PATH` after a shell with this environment has read the script.
    fn in_a_shell(&self, env: &[(&str, &str)]) -> String {
        self.in_a_shell_with(USUAL, env)
    }

    fn in_a_shell_with(&self, path: &str, env: &[(&str, &str)]) -> String {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("path.sh");
        let script = std::fs::read_to_string(script).unwrap();
        // The same script for this root and this user.
        let script = script
            .replace("/usr", &format!("{}/usr", self.0.display()))
            .replace("'0 d", &format!("'{} d", self.owner()));
        let output = Command::new("/bin/sh")
            .args(["-euc", &format!("{script}\nprintf %s \"$PATH\"")])
            .env_clear()
            .env("PATH", path)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        text(&output)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// Run a shim with the shim directory first in `PATH`. A loop ends as exit code 124.
fn run(root: &Root, shim: &Path, depth: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new("timeout");
    command.arg("10").arg(shim).args(args);
    command.env("PATH", format!("{}:{USUAL}", root.shims()));
    command.env_remove("OKHAM_SHIM_DEPTH");
    if let Some(depth) = depth {
        command.env("OKHAM_SHIM_DEPTH", depth);
    }
    command.output().unwrap()
}

const IN_A_TASK: [(&str, &str); 2] = [
    ("OKHAM_MODE", "agent"),
    ("OKHAM_TASK_ID", "t-01ARZ3NDEKTSV4RRFFQ69G5FAV"),
];

// 1. The sentinel.

#[test]
fn a_shim_becomes_the_real_command_at_any_depth() {
    let root = Root::new();
    let shim = root.shim("readlink");
    // The program that runs says itself which one it is.
    for depth in [Some("1"), Some("2"), Some("nonsense"), Some("0"), None] {
        let output = run(&root, &shim, depth, &["/proc/self/exe"]);
        let expected = std::fs::canonicalize("/usr/bin/readlink").unwrap();
        assert_eq!(
            text(&output).trim(),
            expected.to_str().unwrap(),
            "{depth:?}"
        );
        assert_eq!(output.status.code(), Some(0), "{depth:?}");
    }
}

#[test]
fn what_a_shim_starts_knows_that_it_is_below_one() {
    let root = Root::new();
    let shim = root.shim("printenv");
    for (depth, expected) in [
        (None, "1"),
        (Some("0"), "1"),
        (Some("1"), "1"),
        (Some("2"), "2"),
    ] {
        let output = run(&root, &shim, depth, &["OKHAM_SHIM_DEPTH"]);
        assert_eq!(text(&output).trim(), expected, "{depth:?}");
    }
}

#[test]
fn a_real_command_that_looks_in_path_does_not_loop() {
    let root = Root::new();
    let shim = root.shim("env");
    // `env` finds the shim of `env` first in PATH, and that one again.
    let output = run(&root, &shim, None, &["env", "env", "echo", "done"]);
    assert_eq!(text(&output), "done\n", "{output:?}");
}

#[test]
fn a_real_command_that_is_the_launcher_again_is_refused() {
    let root = Root::new();
    let bin = root.at("bin");
    std::fs::create_dir(&bin).unwrap();
    symlink(LAUNCHER, bin.join("ls")).unwrap();
    std::fs::hard_link(LAUNCHER, bin.join("ps"))
        .or_else(|_| symlink(LAUNCHER, bin.join("ps")))
        .unwrap();
    for name in ["ls", "ps"] {
        let error = real_command(OsStr::new(name), &bin, Path::new(LAUNCHER)).unwrap_err();
        assert_ne!(error.kind(), ErrorKind::NotFound, "{name}");
    }
}

#[test]
fn only_the_name_counts_and_not_where_it_was_called() {
    let usr_bin = Path::new("/usr/bin");
    let real = |argv0: &str| real_command(OsStr::new(argv0), usr_bin, Path::new(LAUNCHER));
    assert_eq!(real("ls").unwrap(), Path::new("/usr/bin/ls"));
    assert_eq!(real("/tmp/x/ls").unwrap(), Path::new("/usr/bin/ls"));
    for bad in ["", "/", "..", "ls/.."] {
        assert!(real(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn arguments_and_exit_codes_stay_as_they_are() {
    let root = Root::new();
    let sh = root.shim("sh");
    let output = run(
        &root,
        &sh,
        None,
        &["-c", "echo \"$0|$1\"; exit 42", "a b", ""],
    );
    assert_eq!(
        (text(&output).as_str(), output.status.code()),
        ("a b|\n", Some(42))
    );

    let output = Command::new(&sh)
        .arg0("sh")
        .args(["-c", "kill -9 $$"])
        .output();
    let status = output.unwrap().status;
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );

    let missing = run(&root, &root.shim("no-such-command"), None, &[]);
    assert_eq!(missing.status.code(), Some(127));
    let message = String::from_utf8(missing.stderr).unwrap();
    assert!(message.contains("/usr/bin/no-such-command"), "{message}");
}

// 2. The layout.

#[test]
fn nothing_goes_to_the_directories_of_debian() {
    assert_eq!(SHIM_DIR, "/usr/local/okham/bin");
    assert!(LAYOUT.contains(&SHIM_DIR));
    for path in LAYOUT {
        assert!(path.starts_with("/usr/local/okham/"), "{path}");
        assert!(!path.contains(".."), "{path}");
    }
}

#[test]
fn nothing_calls_dpkg_divert() {
    fn scan(path: &Path, seen: &mut u32) {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                scan(&entry.unwrap().path(), seen);
            }
        } else {
            let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
            assert!(!text.contains("dpkg-divert"), "{}", path.display());
            *seen += 1;
        }
    }
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut seen = 0;
    for dir in ["debian", "scripts", "systemd", "crates/okham-compat/src"] {
        scan(&repo.join(dir), &mut seen);
    }
    scan(&repo.join("crates/okham-compat/path.sh"), &mut seen);
    assert!(seen > 10, "{seen}");
}

// 3. PATH.

#[test]
fn a_task_gets_the_shims_first() {
    let root = Root::new();
    let expected = format!("{}:{USUAL}", root.shims());
    assert_eq!(root.for_a_task(), expected);
    assert_eq!(root.in_a_shell(&IN_A_TASK), expected);
}

#[test]
fn a_shell_gets_the_shims_only_when_asked() {
    let root = Root::new();
    let with = format!("{}:{USUAL}", root.shims());
    // Opted in, also as a person.
    assert_eq!(root.in_a_shell(&[("OKHAM_SHIMS", "1")]), with);
    let person = [("OKHAM_SHIMS", "1"), ("OKHAM_MODE", "human")];
    assert_eq!(root.in_a_shell(&person), with);

    let others: [&[(&str, &str)]; 7] = [
        &[],
        &[("OKHAM_SHIMS", "")],
        &[("OKHAM_SHIMS", "0")],
        &[("OKHAM_MODE", "human")],
        // One of the two alone is not a task.
        &IN_A_TASK[..1],
        &IN_A_TASK[1..],
        &[("OKHAM_MODE", "human"), IN_A_TASK[1]],
    ];
    for env in others {
        assert_eq!(root.in_a_shell(env), USUAL, "{env:?}");
    }
}

#[test]
fn reading_the_script_twice_changes_nothing() {
    let root = Root::new();
    let once = root.in_a_shell(&IN_A_TASK);
    assert!(once.starts_with(&root.shims()), "{once}");
    assert_eq!(root.in_a_shell_with(&once, &IN_A_TASK), once);
}

#[test]
fn planted_directories_are_not_used() {
    fn refused(root: &Root, why: &str) {
        assert_eq!(root.for_a_task(), USUAL, "task: {why}");
        assert_eq!(root.in_a_shell(&IN_A_TASK), USUAL, "shell: {why}");
    }
    let chain = ["/usr", "/usr/local", "/usr/local/okham", SHIM_DIR];
    for place in chain {
        for mode in [0o775, 0o757, 0o1777] {
            let root = Root::new();
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(root.at(place), permissions).unwrap();
            refused(&root, &format!("{place} has mode {mode:o}"));
        }
        let root = Root::new();
        std::fs::rename(root.at(place), root.at("elsewhere")).unwrap();
        refused(&root, &format!("{place} is not there"));
        symlink(root.at("elsewhere"), root.at(place)).unwrap();
        refused(&root, &format!("{place} is a link"));
    }
    let root = Root::new();
    std::fs::remove_dir(root.at(SHIM_DIR)).unwrap();
    std::fs::write(root.at(SHIM_DIR), "").unwrap();
    refused(&root, "it is a file");
}

#[test]
fn a_directory_of_another_user_is_not_used() {
    let root = Root::new();
    let other = root.owner() + 1;
    assert_eq!(overlay(&root.0, other, USUAL), USUAL);
}

#[test]
fn the_script_wants_root_as_the_owner() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("path.sh");
    let script = std::fs::read_to_string(script).unwrap();
    // The other tests put their own user here.
    assert_eq!(script.matches("'0 d").count(), 1, "{script}");
}
