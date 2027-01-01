//! ST-CAP.2 — the sandbox. What it does is in `live_sandbox.rs`, which needs root.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::inside::{problems, Expected};
use okham_caps::manifest::Manifest;
use okham_caps::sandbox::{control_group, properties, unit};
use std::path::Path;

fn manifest(more: &str) -> Manifest {
    let text = format!(
        r#"{{"schema": "caps.manifest.v1", "expires_at": "2026-12-24T04:00:00Z",
            "task_id": "t-01ARZ3NDEKTSV4RRFFQ69G5FAV"{more}}}"#
    );
    Manifest::parse(&text, 1_798_081_200).unwrap()
}

fn of(manifest: &Manifest) -> Vec<String> {
    let all = properties(
        manifest,
        Path::new("/run/x"),
        Path::new("/usr/bin/cap"),
        true,
    );
    all.into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

#[test]
fn the_properties_are_those_of_the_manifest() {
    let all = of(&manifest(
        r#", "budgets": {"wall_time_s": 600, "cpu_s": 120, "mem_mb": 512, "pids": 50},
            "capabilities": {"fs": [{"path": "/srv/app", "mode": "rw"},
                                    {"path": "/etc/nginx", "mode": "ro"}],
                             "ipc_scopes": ["objstore:ro", "ctxmgr:notes"]}"#,
    ));
    for property in [
        "DynamicUser=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "ProtectSystem=strict",
        "RootDirectory=/run/x/root",
        "PrivateNetwork=yes",
        "InaccessiblePaths=-+/run/systemd/journal",
        "PrivateDevices=yes",
        "MemoryMax=512M",
        "MemorySwapMax=0",
        "TasksMax=50",
        "CPUQuota=20.00%", // 120 s of processor time in 600 s
        "RuntimeMaxSec=600s",
        "BindPaths=/srv/app",
        "BindReadOnlyPaths=/etc/nginx",
        "BindReadOnlyPaths=/run/okham/objstore",
        // Without notes a task still starts.
        "BindReadOnlyPaths=-/run/okham/ctxmgr",
    ] {
        assert!(
            all.iter().any(|one| one == property),
            "{property} in {all:#?}"
        );
    }
}

#[test]
fn the_default_gives_nothing_away() {
    let all = of(&manifest(""));
    assert!(
        !all.iter().any(|one| one.starts_with("BindPaths=")),
        "{all:#?}"
    );
    assert!(!all.iter().any(|one| one.contains("objstore")), "{all:#?}");
    assert!(!all.iter().any(|one| one.contains("ctxmgr")), "{all:#?}");
    // The whole of /etc or /run would be more than files to start programs with.
    for one in all.iter().filter(|one| one.starts_with("Bind")) {
        assert!(!one.ends_with("=/etc") && !one.ends_with("=/run"), "{one}");
    }
}

#[test]
fn the_unit_is_where_the_daemons_look_for_a_task() {
    let task = manifest("").task_id;
    assert_eq!(unit(&task), "okham-t01ARZ3NDEKTSV4RRFFQ69G5FAV.service");
    let credentials = okham_core::auth::PeerCredentials {
        pid: 1,
        uid: 1,
        gid: 1,
    };
    let file = format!("0::{}\n", control_group(&task));
    let caller = okham_core::auth::identify(&credentials, &file).unwrap();
    assert_eq!(caller.task_id(), Some(&task));
}

/// The check has to notice when there is no sandbox at all, such as here.
#[test]
fn a_process_without_a_sandbox_is_not_taken_for_one() {
    let bins = r#", "capabilities": {"allow_exec_bins": ["/usr/bin/id"]}"#;
    let found = problems(&Expected::of(&manifest(bins), true, true));
    for problem in [
        "it can gain privileges",
        "it is not in the control group of the task",
        "it shares the net namespace",
        "it shares the mnt namespace",
        "there is no limit in memory.max",
        "temporary files have no limit",
        "it can start any program from /work",
    ] {
        assert!(
            found.iter().any(|one| one == problem),
            "{problem} in {found:#?}"
        );
    }
    assert!(found
        .iter()
        .any(|one| one.starts_with("it sees more than it should in /")));
}

#[test]
fn without_root_or_systemd_nothing_is_started() {
    let dir = std::env::temp_dir().join(format!("cap-init-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("task.json");
    let text = r#"{"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z"}"#;
    std::fs::write(&file, text).unwrap();
    let trace = dir.join("started");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cap"))
        .args(["task", "run"])
        .arg(format!("--manifest={}", file.display()))
        .args(["--", "touch"])
        .arg(&trace)
        // Without systemd-run this fails for root, too.
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    let started = trace.exists();
    std::fs::remove_dir_all(&dir).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(126), "{stderr}");
    assert!(stderr.contains("CAP_SANDBOX_INIT_FAILED"), "{stderr}");
    assert!(!started);
}
