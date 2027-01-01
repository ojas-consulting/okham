//! ST-CMP.5 — the shims for ten commands of Debian.
//!
//! Acceptance criteria (STORIES.md):
//! - Every shim passes `OKHAM_SHIM_DEPTH` anti-recursion check.
//! - `apt-get`/`dpkg` shims always leave maintainer scripts seeing untouched system `PATH`.
//! - All 10 shims pass exit-code parity checks against `/usr/bin/*` binaries.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_compat::{LAUNCHER as LAUNCHER_PATH, SHIM_DIR};
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const LAUNCHER: &str = env!("CARGO_BIN_EXE_okham-shim");
const COMPAT: &str = env!("CARGO_BIN_EXE_compat");
const USUAL: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const AGENT: (&str, &str) = ("OKHAM_MODE", "agent");
const TEN: [&str; 10] = [
    "apt-get",
    "df",
    "dpkg",
    "find",
    "journalctl",
    "ls",
    "ps",
    "ss",
    "stat",
    "systemctl",
];

/// A system with the launcher and the registry, and the shims that `compat link` made.
struct Root(PathBuf);

impl Root {
    fn unlinked() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("compat5-{}-{n}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o755);
        for dir in ["usr/local/okham", "etc/okham/compat", "work"] {
            builder.create(root.join(dir)).unwrap();
        }
        symlink(LAUNCHER, root.join(&LAUNCHER_PATH[1..])).unwrap();
        let registry = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../share/compat/registry.json"
        );
        std::fs::copy(registry, root.join("etc/okham/compat/registry.json")).unwrap();
        Self(root)
    }

    fn new() -> Self {
        let root = Self::unlinked();
        let output = root.link();
        assert!(output.status.success(), "{output:?}");
        root
    }

    fn link(&self) -> Output {
        let root = format!("--root={}", self.0.display());
        Command::new(COMPAT).args([&root, "link"]).output().unwrap()
    }

    fn shims(&self) -> PathBuf {
        self.0.join(&SHIM_DIR[1..])
    }

    fn work(&self) -> PathBuf {
        self.0.join("work")
    }

    fn command(&self, program: &str, env: &[(&str, &str)]) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(self.work())
            .env_clear()
            .env("PATH", format!("{}:{USUAL}", self.shims().display()))
            .env("HOME", self.work())
            .env("OKHAM_OBJSTORE_SOCKET", "/nonexistent.sock")
            .stdin(Stdio::null())
            .envs(env.iter().copied());
        command
    }

    fn shim(&self, name: &str, args: &[&str], env: &[(&str, &str)]) -> Output {
        let shim = self.shims().join(name);
        let mut command = self.command(shim.to_str().unwrap(), env);
        command.args(args).output().unwrap()
    }

    fn line(&self, line: &str, env: &[(&str, &str)]) -> Output {
        let output = self.command("/bin/sh", env).args(["-c", line]).output();
        output.unwrap()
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

// The links.

#[test]
fn compat_link_makes_the_shims() {
    let root = Root::new();
    let files = std::fs::read_dir(root.shims()).unwrap();
    let mut names: Vec<_> = files.map(|f| f.unwrap().file_name()).collect();
    names.sort();
    // The ten, and the four of ST-CMP.7.
    let mut expected = [&TEN[..], &["less", "more", "nano", "vi"]].concat();
    expected.sort_unstable();
    assert_eq!(names, expected);
    for name in expected {
        // It works in any root.
        let target = std::fs::read_link(root.shims().join(name)).unwrap();
        assert_eq!(target, PathBuf::from("../shim"), "{name}");
    }
    let mode = std::fs::metadata(root.shims()).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o755);
}

#[test]
fn compat_link_adds_what_is_missing_and_replaces_nothing() {
    let root = Root::new();
    std::fs::remove_file(root.shims().join("ls")).unwrap();
    assert!(root.link().status.success());
    assert!(root.shims().join("ls").is_symlink());

    std::fs::remove_file(root.shims().join("ps")).unwrap();
    std::fs::write(root.shims().join("ps"), "mine").unwrap();
    let output = root.link();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output).contains("/usr/local/okham/bin/ps"),
        "{output:?}"
    );
    let ps = std::fs::read_to_string(root.shims().join("ps")).unwrap();
    assert_eq!(ps, "mine");
}

#[test]
fn compat_link_without_the_launcher_makes_no_dead_links() {
    let root = Root::unlinked();
    std::fs::remove_file(root.0.join(&LAUNCHER_PATH[1..])).unwrap();
    assert_eq!(root.link().status.code(), Some(1));
    assert!(!root.shims().join("ls").is_symlink());
}

// 1. The sentinel.

#[test]
fn below_a_shim_every_shim_is_the_real_command() {
    let root = Root::new();
    for name in TEN {
        let mut real = root.command(&format!("/usr/bin/{name}"), &[("PATH", USUAL)]);
        let real = real.arg("--version").output().unwrap();
        for depth in ["1", "2"] {
            let env = [AGENT, ("OKHAM_SHIM_DEPTH", depth)];
            let output = root.shim(name, &["--version"], &env);
            assert_eq!(output.stdout, real.stdout, "{name}");
            assert_eq!(output.status.code(), real.status.code(), "{name}");
        }
    }
}

// 2. What a command starts.

/// `PATH` in what a shim starts, for every way to call it.
const WAYS: [&[(&str, &str)]; 5] = [
    &[AGENT],
    &[AGENT, ("OKHAM_OUTPUT", "text")],
    &[AGENT, ("OKHAM_COMPAT", "passthrough")],
    &[AGENT, ("OKHAM_SHIM_DEPTH", "1")],
    &[],
];

#[test]
fn a_maintainer_script_of_dpkg_sees_the_path_of_the_system() {
    let root = Root::new();
    let package = root.work().join("p/DEBIAN");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::write(
        package.join("control"),
        "Package: okham-probe\nVersion: 1\nArchitecture: all\nMaintainer: nobody <n@localhost>\n\
         Description: probe\n",
    )
    .unwrap();
    let seen = root.work().join("seen");
    let script = format!(
        "#!/bin/sh\n{{ echo \"$PATH\"; command -v ls; }} > {}\n",
        seen.display()
    );
    std::fs::write(package.join("postinst"), script).unwrap();
    let executable = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(package.join("postinst"), executable).unwrap();
    let line = "dpkg-deb --root-owner-group -b p p.deb && mkdir -p r/var/lib/dpkg/updates \
                r/var/lib/dpkg/info && : > r/var/lib/dpkg/status";
    let built = root.command("/bin/sh", &[]).args(["-c", line]).output();
    assert!(built.unwrap().status.success());
    for env in WAYS {
        let _ = std::fs::remove_file(&seen);
        let args = [
            "--root=r",
            "--force-not-root",
            "--force-script-chrootless",
            "--log=/dev/null",
            "-i",
            "p.deb",
        ];
        let output = root.shim("dpkg", &args, env);
        assert_eq!(output.status.code(), Some(0), "{env:?}: {output:?}");
        let seen = std::fs::read_to_string(&seen).unwrap();
        assert_eq!(seen, format!("{USUAL}\n/usr/bin/ls\n"), "{env:?}");
    }
}

#[test]
fn what_apt_get_starts_sees_the_path_of_the_system() {
    let root = Root::new();
    let seen = root.work().join("seen");
    for dir in ["state/lists/partial", "cache/archives/partial", "etc"] {
        std::fs::create_dir_all(root.work().join(dir)).unwrap();
    }
    let at = |path: &str| root.work().join(path).display().to_string();
    let options = [
        format!("Dir::State={}", at("state")),
        format!("Dir::Cache={}", at("cache")),
        format!("Dir::Etc={}", at("etc")),
        format!(
            "APT::Update::Pre-Invoke::=echo \"$PATH\" > {}",
            seen.display()
        ),
    ];
    let mut args: Vec<&str> = options.iter().flat_map(|o| ["-o", o.as_str()]).collect();
    args.push("update");
    for env in WAYS {
        let _ = std::fs::remove_file(&seen);
        let output = root.shim("apt-get", &args, env);
        let seen = std::fs::read_to_string(&seen);
        let seen = seen.unwrap_or_else(|error| panic!("{error}: {output:?}"));
        assert_eq!(seen, format!("{USUAL}\n"), "{env:?}");
    }
}

// 3. Exit codes.

#[test]
fn exit_codes_are_those_of_the_command() {
    let root = Root::new();
    let calls: [(&str, &[&str]); 34] = [
        ("ls", &["/etc"]),
        ("ls", &["-l", "/etc", "/nonexistent"]),
        ("ls", &["--nonsense"]),
        ("stat", &["/etc"]),
        ("stat", &["-c", "%s", "/etc"]),
        ("stat", &["/etc", "/nonexistent"]),
        ("stat", &[]),
        ("ps", &["-e"]),
        ("ps", &["-p", "999999999"]),
        ("ps", &["--nonsense"]),
        ("ss", &["-tln"]),
        ("ss", &["--nonsense"]),
        ("df", &[]),
        ("df", &["-h", "/nonexistent"]),
        ("df", &["--output=pcent", "/"]),
        ("find", &["/etc/apt", "-maxdepth", "1"]),
        ("find", &["/nonexistent"]),
        ("find", &["/etc", "-nonsense"]),
        (
            "find",
            &["/etc", "-maxdepth", "0", "-exec", "false", "{}", "+"],
        ),
        ("apt-get", &["-s", "install", "no-such-package-okham"]),
        ("apt-get", &["install", "no-such-package-okham"]),
        ("apt-get", &["--nonsense"]),
        ("apt-get", &["nonsense"]),
        ("dpkg", &["-l", "dpkg"]),
        ("dpkg", &["-l", "no-such-package-okham"]),
        ("dpkg", &["-s", "no-such-package-okham"]),
        ("dpkg", &["-S", "/usr/bin/dpkg"]),
        ("dpkg", &["--compare-versions", "1", "gt", "2"]),
        ("dpkg", &["-i", "/nonexistent.deb"]),
        ("systemctl", &["is-active", "no-such-unit"]),
        ("systemctl", &["show", "no-such-unit"]),
        ("systemctl", &["nonsense"]),
        ("journalctl", &["-n", "1"]),
        ("journalctl", &["--nonsense"]),
    ];
    for (name, args) in calls {
        let mut real = root.command(&format!("/usr/bin/{name}"), &[("PATH", USUAL)]);
        let real = real.args(args).output().unwrap();
        for env in [&[AGENT][..], &[AGENT, ("OKHAM_OUTPUT", "text")]] {
            let output = root.shim(name, args, env);
            let codes = (output.status.code(), real.status.code());
            assert_eq!(codes.0, codes.1, "{name} {args:?} {env:?}: {output:?}");
        }
    }
}

// What the caller does with a command.

#[test]
fn input_from_a_script_reaches_the_command() {
    let root = Root::new();
    std::fs::write(root.work().join("names"), "/etc\0").unwrap();
    for line in [
        "printf '/etc\\0' | find -files0-from - -maxdepth 0",
        "find -files0-from - -maxdepth 0 < names",
        "echo /etc | find . -maxdepth 0 -exec cat {} - \\; 2>&1",
    ] {
        let output = root.line(line, &[AGENT]);
        let text = text(&output);
        assert!(
            text.starts_with('{') && text.contains("\"exit\":"),
            "{line}: {text}"
        );
        assert!(text.contains("/etc"), "{line}: {text}");
    }
}

#[test]
fn a_command_does_not_wait_for_input_that_only_the_agent_could_give() {
    let root = Root::new();
    let shim = root.shims().join("find");
    let mut command = root.command("timeout", &[AGENT]);
    command.arg("10").arg(shim);
    command.args([".", "-maxdepth", "0", "-exec", "cat", ";"]);
    // It stays open and nobody writes to it.
    let child = command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = child.spawn().unwrap();
    let input = child.stdin.take();
    let status = child.wait().unwrap();
    drop(input);
    assert_eq!(status.code(), Some(0));
}

#[test]
fn a_command_without_an_end_shows_what_it_says_at_once() {
    let root = Root::new();
    for (name, args) in [
        ("journalctl", &["-f"][..]),
        ("journalctl", &["-n0", "-fu", "no-such-unit"]),
        ("journalctl", &["--follow"]),
        ("ss", &["-E"]),
    ] {
        let shim = root.shims().join(name);
        let mut command = root.command(shim.to_str().unwrap(), &[AGENT]);
        command
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().unwrap();
        // It became the command. What nobody holds back needs no other test.
        let program = format!("/proc/{}/exe", child.id());
        let real = std::fs::canonicalize(format!("/usr/bin/{name}")).unwrap();
        let start = Instant::now();
        let mut became = false;
        while !became && start.elapsed() < Duration::from_secs(5) {
            became = std::fs::read_link(&program).is_ok_and(|now| now == real);
            // It may have ended, as `ss -E` does where it has no right to look.
            became = became
                || child
                    .try_wait()
                    .unwrap()
                    .is_some_and(|status| !status.success());
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(became, "{name} {args:?}");
    }
}

#[test]
fn who_stops_a_shim_stops_the_command_too() {
    if std::fs::File::open("/dev/tty").is_ok() {
        return; // With a terminal the command gets a session of its own.
    }
    let root = Root::new();
    let line = "timeout 0.5 find . -maxdepth 0 -exec sh -c 'echo $$ > pid; exec sleep 30' \\;";
    let output = root.line(line, &[AGENT]);
    assert_eq!(output.status.code(), Some(124), "{output:?}");
    let pid = std::fs::read_to_string(root.work().join("pid")).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let state = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
    assert!(state.map_or(true, |state| state.contains(") Z ")));
}

#[test]
fn questions_are_off_in_agent_mode_only() {
    let root = Root::new();
    let line = "find . -maxdepth 0 -exec printenv DEBIAN_FRONTEND \\; | cat";
    let with = |env: &[(&str, &str)]| text(&root.line(line, env));
    assert_eq!(with(&[AGENT]), "noninteractive\n");
    assert_eq!(
        with(&[AGENT, ("DEBIAN_FRONTEND", "teletype")]),
        "teletype\n"
    );
    assert_eq!(with(&[]), "");
    assert_eq!(with(&[("OKHAM_MODE", "human")]), "");
    assert_eq!(with(&[AGENT, ("OKHAM_COMPAT", "passthrough")]), "");
}
