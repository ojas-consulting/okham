//! ST-CAP.3 — the filter for system calls. systemd compiles it with libseccomp. What it
//! stops is in `live_sandbox.rs`, which needs root.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::manifest::Manifest;
use okham_caps::sandbox::properties;
use std::path::Path;

fn with_profile(profile: &str) -> Result<Manifest, String> {
    let text = format!(
        r#"{{"schema": "caps.manifest.v1", "expires_at": "2026-12-24T04:00:00Z",
            "capabilities": {{"syscall_profile": "{profile}"}}}}"#
    );
    Manifest::parse(&text, 1_798_081_200).map_err(|error| error.code)
}

#[test]
fn an_unknown_profile_does_not_start() {
    for wrong in ["okham-default-v2", "", "none", "unconfined"] {
        assert_eq!(with_profile(wrong).unwrap_err(), "CAP_SANDBOX_INIT_FAILED");
    }
}

#[test]
fn the_filter_is_a_list_of_what_is_allowed() {
    let manifest = with_profile("okham-default-v1").unwrap();
    let all = properties(
        &manifest,
        Path::new("/run/x"),
        Path::new("/usr/bin/cap"),
        true,
    );
    let of = |name: &str| {
        let values = all.iter().filter(|(key, _)| key == name);
        values.map(|(_, value)| value.as_str()).collect::<Vec<_>>()
    };
    let filter = of("SystemCallFilter");
    // If the first one started with "~", everything else would be allowed.
    assert_eq!(filter[0], "@system-service");
    assert!(filter[1].starts_with('~'));
    for group in [
        "@mount",
        "@debug",
        "@module",
        "@reboot",
        "@privileged",
        "bpf",
    ] {
        assert!(filter[1].contains(group), "{group}");
    }
    assert_eq!(of("SystemCallErrorNumber"), ["EPERM"]);
    assert_eq!(of("SystemCallArchitectures"), ["native"]);
}
