//! Real commands in the real sandbox, trying to get out. This needs root and systemd, so
//! it is not part of the normal run:
//!
//! ```text
//! cargo test -p okham-caps --test live_sandbox -- --ignored
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::TaskId;
use okham_core::ipc::{json_object, IpcClient, Json};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Whether the system can limit memory and processes. Some containers cannot.
fn has_limits() -> bool {
    let file = std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
    let has = |name| file.split_whitespace().any(|one| one == name);
    ["memory", "pids", "cpu"].into_iter().all(has)
}

struct Task {
    dir: PathBuf,
    id: TaskId,
    /// The socket of a `capsd`, for a task with a token.
    capsd: Option<PathBuf>,
}

impl Task {
    /// `more` is more of the manifest, `DIR` in it is the directory of this test.
    fn new(more: &str) -> Self {
        let id = TaskId::generate();
        let dir = PathBuf::from(format!("/srv/cap-{}", id.body()));
        std::fs::create_dir_all(&dir).unwrap();
        let more = more.replace("DIR", dir.to_str().unwrap());
        let text = format!(
            r#"{{"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z",
                "task_id": "{id}"{more}}}"#
        );
        std::fs::write(dir.join("task.json"), text).unwrap();
        Self {
            dir,
            id,
            capsd: None,
        }
    }

    fn command(&self, command: &[&str]) -> Command {
        let mut cap = Command::new(env!("CARGO_BIN_EXE_cap"));
        cap.args(["task", "run"]);
        cap.arg(format!("--manifest={}/task.json", self.dir.display()));
        if !has_limits() {
            cap.arg("--without-limits");
        }
        if !okham_caps::apparmor::available() {
            cap.arg("--without-apparmor");
        }
        match &self.capsd {
            Some(socket) => cap.env("OKHAM_CAPS_SOCKET", socket),
            None => cap.arg("--without-token"),
        };
        cap.arg("--").args(command);
        cap.env("SECRET", "s3cr3t").stdin(Stdio::null());
        cap
    }

    /// Exit code, output and errors.
    fn run(&self, command: &[&str]) -> (i32, String, String) {
        let output = self.command(command).output().unwrap();
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
        (
            output.status.code().unwrap(),
            text(output.stdout),
            text(output.stderr),
        )
    }

    /// These tests read the text of `ls` and others, also where okham-compat is installed.
    fn sh(&self, script: &str) -> (i32, String, String) {
        let script = format!("export OKHAM_COMPAT=passthrough; {script}");
        self.run(&["bash", "-c", &script])
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Whether a process with this argument runs anywhere.
fn runs(argument: &str) -> bool {
    let processes = std::fs::read_dir("/proc").unwrap().flatten();
    let files = processes.map(|entry| entry.path().join("cmdline"));
    files
        .filter_map(|file| std::fs::read(file).ok())
        .any(|line| {
            line.starts_with(b"sleep\0")
                && line.split(|b| *b == 0).any(|a| a == argument.as_bytes())
        })
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(15), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start(task: &Task, argument: &str) -> Child {
    let mut command = task.command(&["sleep", argument]);
    let child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until("it starts", || runs(argument));
    child
}

#[test]
#[ignore = "needs root and systemd"]
fn the_command_runs_as_nobody_special() {
    let task = Task::new("");
    let (code, out, err) = task.sh("cat /proc/self/status; id -u; id -G; env; exit 7");
    assert_eq!(code, 7, "{err}");
    for line in [
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "NoNewPrivs:\t1",
        "Seccomp:\t2",
        &format!("OKHAM_TASK_ID={}", task.id),
    ] {
        assert!(out.contains(line), "{line} in {out}");
    }
    assert!(!out.lines().any(|line| line == "0"), "{out}");
    assert!(!out.contains("s3cr3t"), "{out}");
}

/// ST-CMP.1, in a real task.
#[test]
#[ignore = "needs root and systemd"]
fn the_shims_come_first_in_path_if_only_root_can_change_them() {
    const USUAL: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n";
    let shims = Path::new(okham_compat::SHIM_DIR);
    let installed = shims.exists();
    std::fs::create_dir_all(shims).unwrap();
    let mode = |mode| std::fs::set_permissions(shims, std::fs::Permissions::from_mode(mode));
    let path = || Task::new("").run(&["printenv", "PATH"]).1;

    mode(0o755).unwrap();
    let safe = path();
    mode(0o777).unwrap();
    let planted = path();
    mode(0o755).unwrap();
    if !installed {
        std::fs::remove_dir(shims).unwrap();
        let _ = std::fs::remove_dir(shims.parent().unwrap());
    }
    assert_eq!(safe, format!("{}:{USUAL}", shims.display()));
    assert_eq!(planted, USUAL);
}

#[test]
#[ignore = "needs root and systemd"]
fn the_host_is_not_there() {
    let task = Task::new("");
    let secret = task.dir.join("secret");
    std::fs::write(&secret, "hidden").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (_, out, _) = task.sh(&format!(
        "cat {}; ls -A /srv /home /boot /opt /mnt /var/lib /var/log /etc/shadow /etc/ssh; \
         ls /run /run/dbus /run/systemd/private /run/systemd/journal; find /dev -type b",
        secret.display()
    ));
    assert_eq!(out.trim(), "/run:\nhost\nokham\nsystemd");
    let (_, out, _) =
        task.sh("ls /proc | grep '^[0-9]' | while read p; do cat /proc/$p/cgroup; done");
    let own = okham_caps::sandbox::control_group(&task.id);
    let groups: Vec<_> = out.lines().filter(|line| line.starts_with("0::")).collect();
    assert!(
        !groups.is_empty() && groups.iter().all(|group| group.ends_with(&own)),
        "{out}"
    );
}

#[test]
#[ignore = "needs root and systemd"]
fn files_are_as_the_manifest_says() {
    let fs = r#", "capabilities": {"fs": [{"path": "DIR/ro", "mode": "ro"}, {"path": "DIR/rw", "mode": "rw"}]}"#;
    let task = Task::new(fs);
    for name in ["ro", "rw"] {
        let dir = task.dir.join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::write(dir.join("file"), name).unwrap();
        std::fs::set_permissions(dir.join("file"), std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    let script = "cat ro/file rw/file; echo new > rw/new; echo x > ro/file; echo x > ro/new; \
                  ls ..; for d in / /usr /etc /tmp /usr/bin; do touch $d/x; done; echo a > ~/a; cat ~/a";
    let (_, out, err) = task.sh(&format!("cd {} && {script}", task.dir.display()));
    let name = task.dir.file_name().unwrap().to_str().unwrap();
    assert_eq!(out, format!("rorw{name}\na\n"), "{err}");
    assert_eq!(
        std::fs::read_to_string(task.dir.join("rw/new")).unwrap(),
        "new\n"
    );
    assert_eq!(
        std::fs::read_to_string(task.dir.join("ro/file")).unwrap(),
        "ro"
    );
    assert!(!task.dir.join("ro/new").exists());
    assert_eq!(err.matches("Read-only file system").count(), 7, "{err}");
}

#[test]
#[ignore = "needs root and systemd"]
fn a_link_in_the_manifest_is_not_followed() {
    let task = Task::new(r#", "capabilities": {"fs": [{"path": "DIR/link", "mode": "ro"}]}"#);
    std::os::unix::fs::symlink("/run", task.dir.join("link")).unwrap();
    let (code, out, err) = task.sh("echo started");
    assert_eq!((code, out.as_str()), (126, ""));
    assert!(err.contains("CAP_SANDBOX_INIT_FAILED"), "{err}");
}

#[test]
#[ignore = "needs root and systemd"]
fn dangerous_system_calls_are_refused() {
    let task = Task::new("");
    let numbers = if cfg!(target_arch = "x86_64") {
        [
            ("ptrace", 101),
            ("mount", 165),
            ("bpf", 321),
            ("io_uring_setup", 425),
            ("keyctl", 250),
        ]
    } else {
        [
            ("ptrace", 117),
            ("mount", 40),
            ("bpf", 280),
            ("io_uring_setup", 425),
            ("keyctl", 219),
        ]
    };
    for (name, number) in numbers {
        let script = format!("syscall({number}, 0, 0, 0, 0, 0); print $!+0");
        let (_, out, err) = task.run(&["perl", "-e", &script]);
        assert_eq!(out, "1", "{name} has to fail with EPERM {err}");
    }
    let (code, _, err) = task.run(&["unshare", "--user", "true"]);
    assert!(code != 0 && err.contains("not permitted"), "{err}");
}

#[test]
#[ignore = "needs root and systemd"]
fn there_is_no_network_but_the_gate() {
    let listen = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (allowed, other) = (listen(), listen());
    let ports = (
        allowed.local_addr().unwrap().port(),
        other.local_addr().unwrap().port(),
    );
    std::thread::spawn(move || {
        for mut client in allowed.incoming().flatten() {
            let _ = std::io::Write::write_all(&mut client, b"welcome\n");
        }
    });
    let direct = format!("exec 3<>/dev/tcp/127.0.0.1/{} && head -1 <&3", ports.0);
    let through = |port: u16| {
        format!(
            "p=${{https_proxy##*:}}; exec 3<>/dev/tcp/127.0.0.1/$p; \
             printf 'CONNECT 127.0.0.1:{port} HTTP/1.1\\r\\n\\r\\n' >&3; timeout 5 cat <&3"
        )
    };
    let closed = Task::new("");
    let (code, out, _) = closed.sh(&direct);
    assert!(code != 0 && out.is_empty(), "{out}");

    let net = format!(
        r#", "capabilities": {{"net": {{"egress_allow": ["127.0.0.1:{}"]}}}}"#,
        ports.0
    );
    let open = Task::new(&net);
    let (code, out, _) = open.sh(&direct);
    assert!(code != 0 && out.is_empty(), "not past the gate: {out}");
    let (_, out, err) = open.sh(&through(ports.0));
    assert!(
        out.contains(" 200 OK") && out.contains("welcome"),
        "{out}{err}"
    );
    let (_, out, _) = open.sh(&through(ports.1));
    assert!(
        out.contains(" 403 ") && out.contains("CAP_EGRESS_DENIED"),
        "{out}"
    );
}

#[test]
#[ignore = "needs root and systemd"]
fn only_listed_programs_start() {
    let bins = r#", "capabilities": {"allow_exec_bins": ["/usr/bin/bash", "/usr/bin/cp"]}"#;
    let task = Task::new(bins);
    let (_, out, err) =
        task.sh("echo good; id; cp /usr/bin/id . ; ./id; /lib*/ld-linux* /usr/bin/id");
    assert_eq!(out, "good\n", "{err}");
}

#[test]
#[ignore = "needs root and systemd"]
fn nothing_outlives_the_command() {
    let task = Task::new("");
    let (code, _, _) = task.sh("setsid sleep 98701 > /dev/null 2>&1 & sleep 0.3; exit 0");
    assert_eq!(code, 0);
    wait_until("the child ends", || !runs("98701"));
}

#[test]
#[ignore = "needs root and systemd"]
fn the_time_limit_stops_everything() {
    let task = Task::new(r#", "budgets": {"wall_time_s": 1}"#);
    let start = Instant::now();
    let (code, _, err) = task.sh("trap '' TERM; setsid sleep 98702 & while :; do echo x; done");
    assert_eq!(code, 124);
    assert!(err.contains("CAP_BUDGET_EXHAUSTED"), "{err}");
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}",
        start.elapsed()
    );
    assert!(!runs("98702"));
}

#[test]
#[ignore = "needs root and systemd"]
fn it_ends_when_cap_ends() {
    let task = Task::new("");
    let mut child = start(&task, "98703");
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until("the task ends", || !runs("98703"));
    // What the dead one left does not block the next.
    wait_until("it starts again", || task.sh("exit 5").0 == 5);
}

#[test]
#[ignore = "needs root and systemd"]
fn the_next_task_clears_up_after_a_dead_one() {
    let dead = Task::new("");
    let mut child = start(&dead, "98707");
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until("the task ends", || !runs("98707"));

    let (code, _, err) = Task::new("").sh("true");
    assert_eq!(code, 0, "{err}");
    let dir = Path::new("/run/okham/tasks").join(dead.id.as_str());
    assert!(!dir.exists(), "its directory is still there");
    let slice = okham_core::auth::task_slice(&dead.id);
    let group = Path::new("/sys/fs/cgroup/okham.slice").join(slice);
    assert!(!group.exists(), "its slice is still there");
    if okham_caps::apparmor::available() {
        let profiles = std::fs::read_to_string("/sys/kernel/security/apparmor/profiles").unwrap();
        let name = okham_caps::apparmor::name(&dead.id);
        assert!(!profiles.contains(&name), "its profile is still there");
    }
    let log = std::fs::read_to_string("/var/log/okham/caps/audit.jsonl").unwrap();
    let ends = log
        .lines()
        .filter(|line| line.contains(dead.id.as_str()) && line.contains("task.ended"));
    assert_eq!(
        ends.count(),
        1,
        "the audit log has to say once that it ended"
    );
}

#[test]
#[ignore = "needs root and systemd"]
fn tasks_leave_each_other_alone() {
    let running = Task::new("");
    let mut child = start(&running, "98708");
    // Together, so that some of them look around while others are half started.
    let tasks: Vec<_> = (0..8).map(|_| Task::new("")).collect();
    let started: Vec<_> = tasks
        .iter()
        .map(|task| {
            let mut command = task.command(&["true"]);
            command.stdout(Stdio::null()).stderr(Stdio::piped());
            command.spawn().unwrap()
        })
        .collect();
    for one in started {
        let output = one.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{err}");
    }
    assert!(runs("98708"), "a running task was stopped");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
#[ignore = "needs root and systemd"]
fn it_can_be_revoked_and_runs_only_once() {
    let task = Task::new("");
    let mut child = start(&task, "98704");
    let (code, _, err) = task.sh("true");
    assert!(code == 1 && err.contains("CAP_TASK_EXISTS"), "{err}");
    let revoke = Command::new(env!("CARGO_BIN_EXE_cap"))
        .args(["task", "revoke", task.id.as_str()])
        .output()
        .unwrap();
    assert!(revoke.status.success(), "{revoke:?}");
    assert!(!child.wait().unwrap().success());
    assert!(!runs("98704"));
    assert!(!Path::new("/run/okham/tasks")
        .join(task.id.as_str())
        .exists());
}

#[test]
#[ignore = "needs root and systemd"]
fn others_do_not_see_the_command_in_systemd() {
    let task = Task::new("");
    let mut child = start(&task, "98705");
    let output = Command::new("systemctl")
        .args(["show", &okham_caps::sandbox::unit(&task.id)])
        .output()
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(shown.contains("ActiveState=active"), "{shown}");
    assert!(!shown.contains("98705"), "{shown}");
}

#[test]
#[ignore = "needs root and systemd"]
fn without_limits_it_does_not_start() {
    if has_limits() {
        return;
    }
    let task = Task::new("");
    let mut cap = Command::new(env!("CARGO_BIN_EXE_cap"));
    cap.args(["task", "run"]);
    cap.arg(format!("--manifest={}/task.json", task.dir.display()));
    if !okham_caps::apparmor::available() {
        cap.arg("--without-apparmor");
    }
    let output = cap.args(["--", "true"]).output().unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(126));
    assert!(err.contains("there is no limit in memory.max"), "{err}");
}

#[test]
#[ignore = "needs root, systemd and a system that can limit memory"]
fn too_much_memory_ends_the_whole_task() {
    if !has_limits() {
        return;
    }
    let task = Task::new(r#", "budgets": {"mem_mb": 64, "wall_time_s": 60}"#);
    let (code, _, err) = task.sh("echo fits");
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = task.sh(
        "setsid sleep 98706 & x=$(head -c 200M /dev/zero | tr '\\0' x); echo survived; sleep 9",
    );
    assert!(!out.contains("survived"), "{out}");
    assert_eq!(code, 137, "{err}");
    assert!(err.contains("CAP_BUDGET_EXHAUSTED"), "{err}");
    assert!(err.contains("mem_mb"), "{err}");
    assert!(!runs("98706"));
    // And nothing stays behind.
    let slice = okham_core::auth::task_slice(&task.id);
    assert!(!Path::new("/sys/fs/cgroup/okham.slice").join(slice).exists());
}

#[test]
#[ignore = "needs root, systemd and a system that can limit memory"]
fn files_in_memory_count_as_memory() {
    if !has_limits() {
        return;
    }
    let task = Task::new(r#", "budgets": {"mem_mb": 64, "wall_time_s": 60}"#);
    // Each place holds half of the limit, so filling one is an error of the program.
    let (_, out, err) = task.sh("head -c 100M /dev/zero > /work/x; stat -c %s /work/x");
    let size: u64 = out.trim().parse().unwrap();
    assert!(size <= 32 << 20, "{size} {err}");
}

#[test]
#[ignore = "needs root, systemd and a system that can limit processes"]
fn a_fork_bomb_stays_small() {
    if !has_limits() {
        return;
    }
    let task = Task::new(r#", "budgets": {"pids": 20, "wall_time_s": 5}"#);
    let group = format!(
        "/sys/fs/cgroup{}",
        okham_caps::sandbox::control_group(&task.id)
    );
    let number = |name: &str| -> Option<u64> {
        let text = std::fs::read_to_string(format!("{group}/{name}")).ok()?;
        text.trim().trim_start_matches("max ").parse().ok()
    };
    let mut child = task
        .command(&["bash", "-c", "f() { f | f & }; f; sleep 60"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until("the bomb hits the limit", || {
        number("pids.events").is_some_and(|refused| refused > 0)
    });
    assert!(number("pids.current").is_some_and(|count| count <= 20));
    child.wait().unwrap();
    assert!(!Path::new(&group).exists());
}

#[test]
#[ignore = "needs root, systemd and a system that can limit processor time"]
fn it_gets_only_its_share_of_the_processor() {
    if !has_limits() {
        return;
    }
    // A tenth of one processor, for a command that wants all of two.
    let task = Task::new(r#", "budgets": {"cpu_s": 4, "wall_time_s": 40}"#);
    let (_, out, err) =
        task.sh("for i in 1 2; do timeout 4 bash -c 'while :; do :; done' & done; wait; times");
    // The second line is about the children: `0m0.360s 0m0.040s`.
    let seconds = |text: &str| -> f64 {
        let (minutes, rest) = text.trim_end_matches('s').split_once('m').unwrap();
        minutes.parse::<f64>().unwrap() * 60.0 + rest.parse::<f64>().unwrap()
    };
    let children = out.lines().nth(1).unwrap();
    let used: f64 = children.split_whitespace().map(seconds).sum();
    assert!(used > 0.1 && used < 1.2, "{used} s of 8 s. {err}");
}

#[test]
#[ignore = "needs root, systemd and AppArmor"]
fn the_profile_is_on_while_the_task_runs() {
    if !okham_caps::apparmor::available() {
        return;
    }
    let bins = r#", "capabilities": {"allow_exec_bins": ["/usr/bin/bash", "/usr/bin/cat"]}"#;
    let task = Task::new(bins);
    let name = okham_caps::apparmor::name(&task.id);
    let loaded = || {
        std::fs::read_to_string("/sys/kernel/security/apparmor/profiles")
            .unwrap()
            .contains(&name)
    };
    // The loader of the libraries is a program, too, and would start any other.
    let (_, out, err) = task.sh(
        "cat /proc/self/attr/apparmor/current; /usr/lib64/ld-linux-x86-64.so.2 /usr/bin/cat /etc/hosts",
    );
    assert_eq!(out.trim(), format!("{name} (enforce)"), "{err}");
    assert!(err.contains("Permission denied"), "{err}");
    assert!(!loaded());

    // Nobody can leave it out by accident.
    let output = Command::new(env!("CARGO_BIN_EXE_cap"))
        .args(["task", "run"])
        .arg(format!("--manifest={}/task.json", task.dir.display()))
        .args(["--without-apparmor", "--", "true"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
#[ignore = "needs root and systemd"]
fn input_and_output_can_be_files_of_the_host() {
    let task = Task::new("");
    let (from, to) = (task.dir.join("from"), task.dir.join("to"));
    std::fs::write(&from, "hello\n").unwrap();
    let status = task
        .command(&["tr", "a-z", "A-Z"])
        .stdin(std::fs::File::open(&from).unwrap())
        .stdout(std::fs::File::create(&to).unwrap())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(std::fs::read_to_string(&to).unwrap(), "HELLO\n");
}

#[test]
#[ignore = "needs root and systemd"]
fn the_audit_log_says_what_ran_and_how_it_ended() {
    let net = r#", "capabilities": {"net": {"egress_allow": ["192.0.2.1:443"]}}"#;
    let task = Task::new(net);
    let ask = "exec 3<>/dev/tcp/127.0.0.1/${https_proxy##*:}; \
               printf 'CONNECT evil.example:443 HTTP/1.1\r\n\r\n' >&3; head -n 1 <&3; exit 3";
    let (code, out, err) = task.run(&["bash", "-c", ask, "--token=S3CR3T"]);
    assert_eq!(code, 3, "{out} {err}");
    let log = std::fs::read_to_string("/var/log/okham/caps/audit.jsonl").unwrap();
    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains(task.id.as_str()))
        .collect();
    let has = |index: usize, text: &str| assert!(lines[index].contains(text), "{lines:#?}");
    assert_eq!(lines.len(), 3, "{lines:#?}");
    has(0, "task.started");
    has(0, "--token=***");
    has(1, "egress.refused");
    has(1, "evil.example");
    has(2, "task.ended");
    has(2, r#""exit_code":3"#);
    assert!(!log.contains("S3CR3T"), "{log}");
    // The task cannot read it, not even through what it may see of the system.
    let mode = std::fs::metadata("/var/log/okham/caps").unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o700);
}

/// A `capsd` of its own for one test.
struct Capsd {
    dir: PathBuf,
    process: Child,
}

impl Capsd {
    fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("capsd-{}", TaskId::generate().body()));
        std::fs::create_dir(&dir).unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_capsd"))
            .arg(format!("--socket={}/caps.sock", dir.display()))
            .arg(format!("--audit-log={}/audit", dir.display()))
            .arg(concat!("--cap=", env!("CARGO_BIN_EXE_cap")))
            .spawn()
            .unwrap();
        let capsd = Self { dir, process };
        wait_until("capsd starts", || {
            IpcClient::connect(&capsd.socket()).is_ok()
        });
        capsd
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("caps.sock")
    }

    fn task(&self, more: &str) -> Task {
        let mut task = Task::new(more);
        task.capsd = Some(self.socket());
        task
    }

    /// What it says about a process with this token: `ok`, or the code of the error.
    fn verdict(&self, pid: u32, token: &str) -> String {
        let params = json_object([("pid", pid.into()), ("cap_token", token.into())]);
        let mut client = IpcClient::connect(&self.socket()).unwrap();
        let answer = client.call("task.validate_peer", Some(params)).unwrap();
        let error = answer.get("error").and_then(|error| error.get("code"));
        let code = error.map_or("ok", |code| code.as_str().unwrap());
        assert_eq!(answer.get("valid").is_some(), code == "ok", "{answer:?}");
        code.to_string()
    }
}

impl Drop for Capsd {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
#[ignore = "needs root and systemd"]
fn a_capsd_that_hangs_does_not_delay_a_revocation() {
    let capsd = Capsd::start();
    let task = capsd.task("");
    let (mut child, _, _) = start_with_token(&task);
    let signal = |name: &str| {
        let pid = capsd.process.id().to_string();
        let sent = Command::new("kill").args([name, &pid]).status();
        assert!(sent.unwrap().success());
    };
    signal("-STOP");
    let start = Instant::now();
    let revoke = Command::new(env!("CARGO_BIN_EXE_cap"))
        .args(["task", "revoke", task.id.as_str()])
        .env("OKHAM_CAPS_SOCKET", capsd.socket())
        .output();
    let took = start.elapsed();
    signal("-CONT");
    assert!(revoke.unwrap().status.success());
    // capsd is given five seconds to answer.
    assert!(took < Duration::from_secs(4), "{took:?}");
    child.wait().unwrap();
}

/// A task that runs until it is stopped, with its token and one of its processes.
fn start_with_token(task: &Task) -> (Child, String, u32) {
    let script = "echo $OKHAM_CAP_TOKEN; exec sleep 600";
    let mut command = task.command(&["bash", "-c", script]);
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut token = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut token).unwrap();
    let group = okham_caps::sandbox::control_group(&task.id);
    let processes = std::fs::read_to_string(format!("/sys/fs/cgroup{group}/cgroup.procs"));
    let processes = processes.unwrap();
    let pid = processes.lines().last().unwrap().parse().unwrap();
    (child, token.trim().to_string(), pid)
}

#[test]
#[ignore = "needs root and systemd"]
fn a_token_is_good_for_its_own_task_and_only_while_it_runs() {
    let capsd = Capsd::start();
    let (one, two) = (capsd.task(""), capsd.task(""));
    let (mut first, token, pid) = start_with_token(&one);
    let (mut second, other_token, other_pid) = start_with_token(&two);
    assert_eq!(capsd.verdict(pid, &token), "ok");
    assert_eq!(capsd.verdict(other_pid, &other_token), "ok");
    assert_eq!(capsd.verdict(other_pid, &token), "CAP_TOKEN_MISMATCH");
    let own = std::process::id();
    assert_eq!(capsd.verdict(own, &token), "CAP_PEER_NOT_IN_TASK");

    let revoked = Command::new(env!("CARGO_BIN_EXE_cap"))
        .args(["task", "revoke", one.id.as_str()])
        .env("OKHAM_CAPS_SOCKET", capsd.socket())
        .output()
        .unwrap();
    assert!(revoked.status.success(), "{revoked:?}");
    first.wait().unwrap();
    assert_eq!(capsd.verdict(pid, &token), "CAP_PEER_NOT_IN_TASK");
    assert_eq!(capsd.verdict(other_pid, &other_token), "ok");
    let log = std::fs::read_to_string(capsd.dir.join("audit")).unwrap();
    assert!(log.contains("token.issued"), "{log}");
    assert!(!log.contains(&token), "{log}");

    // The same task once more has a new control group.
    let (mut again, new, pid) = start_with_token(&one);
    assert_eq!(capsd.verdict(pid, &token), "CAP_TOKEN_MISMATCH");
    assert_eq!(capsd.verdict(pid, &new), "ok");
    for child in [&mut again, &mut second] {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

#[test]
#[ignore = "needs root and systemd"]
fn without_capsd_nothing_starts() {
    let mut task = Task::new("");
    task.capsd = Some(task.dir.join("nobody.sock"));
    let (code, out, err) = task.sh("echo started");
    assert_eq!((code, out.as_str()), (126, ""), "{err}");
    assert!(err.contains("CAP_SANDBOX_INIT_FAILED"), "{err}");
    assert!(err.contains("--without-token"), "{err}");
    let slice = okham_caps::sandbox::control_group(&task.id);
    assert!(!Path::new("/sys/fs/cgroup").join(&slice[1..]).exists());
}

#[test]
#[ignore = "needs root and systemd"]
fn a_task_reaches_neither_capsd_nor_its_key() {
    let capsd = Capsd::start();
    let task = capsd.task("");
    let (_, out, _) = task.sh("ls /run/okham; cat /run/okham/caps/token.key; env");
    assert!(!out.contains("caps\n"), "{out}");
    assert!(out.contains("OKHAM_CAP_TOKEN=v1."), "{out}");
    let (_, out, _) = Task::new("").sh("env");
    assert!(!out.contains("OKHAM_CAP_TOKEN"), "{out}");
}

/// Nobody waits for it (ST-CAP.13).
#[test]
#[ignore = "needs root and systemd"]
fn capsd_starts_a_task_and_takes_all_of_it_away() {
    let capsd = Capsd::start();
    let call = |method: &str, params: Json| {
        let mut client = IpcClient::connect(&capsd.socket()).unwrap();
        client.call(method, Some(params)).unwrap()
    };
    let create = |more: &str| {
        let manifest = format!(
            r#"{{"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z"{more}}}"#
        );
        let params = [
            ("manifest", manifest.into()),
            ("command", vec!["sleep", "60"].into()),
        ];
        call("task.create", json_object(params))
    };
    let failed = create(r#", "capabilities": {"fs": [{"path": "/no/such", "mode": "ro"}]}"#);
    let error = failed.get("error").unwrap().get("message").unwrap();
    assert!(
        error.as_str().unwrap().contains("/no/such is not there"),
        "{failed:?}"
    );

    // At once, when the command may not have started yet.
    for _ in 0..10 {
        let made = create("");
        let id = made.get("task_id").unwrap_or_else(|| panic!("{made:?}"));
        let gone = call("task.revoke", json_object([("task_id", id.clone())]));
        assert_eq!(gone.get("cleared"), Some(&true.into()), "{gone:?}");
        let slice = format!(
            "/sys/fs/cgroup{}",
            made.get("cgroup_path").unwrap().as_str().unwrap()
        );
        assert!(!Path::new(&slice).exists());
    }
    for killed in [false, true] {
        let made = create("");
        let text = |key: &str| {
            made.get(key)
                .unwrap_or_else(|| panic!("{made:?}"))
                .as_str()
                .unwrap()
        };
        let (id, token) = (text("task_id"), text("cap_token"));
        let cgroup = PathBuf::from(format!("/sys/fs/cgroup{}", text("cgroup_path")));
        let procs = || {
            std::fs::read_dir(&cgroup)
                .into_iter()
                .flatten()
                .flatten()
                .find_map(|unit| {
                    let procs = std::fs::read_to_string(unit.path().join("cgroup.procs")).ok()?;
                    procs.lines().next()?.parse::<u32>().ok()
                })
        };
        wait_until("the task runs", || procs().is_some());
        let pid = procs().unwrap();
        assert_eq!(capsd.verdict(pid, token), "ok");
        let profile = || {
            let all = std::fs::read_to_string("/sys/kernel/security/apparmor/profiles");
            all.unwrap_or_default().contains(text("apparmor_profile"))
        };
        assert_eq!(profile(), okham_caps::apparmor::available());
        assert!(!capsd
            .dir
            .join("manifests")
            .join(format!("{id}.json"))
            .exists());
        if killed {
            let unit = okham_caps::start::unit(&TaskId::parse_canonical(id).unwrap());
            let mut kill = Command::new("systemctl");
            assert!(kill
                .args(["kill", "--signal=KILL", &unit])
                .status()
                .unwrap()
                .success());
        }
        let gone = call("task.revoke", json_object([("task_id", id.into())]));
        assert_eq!(gone.get("ok"), Some(&true.into()), "{gone:?}");
        assert_eq!(gone.get("cleared"), Some(&true.into()), "{gone:?}");
        assert!(!profile() && !Path::new("/run/okham/tasks").join(id).exists());
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert_ne!(capsd.verdict(pid, token), "ok");
    }
}
