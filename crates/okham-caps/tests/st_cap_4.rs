//! ST-CAP.4 — the AppArmor profile. That it is enforced is in `live_sandbox.rs`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::apparmor::profile;
use okham_caps::manifest::Manifest;

fn of(capabilities: &str) -> Vec<String> {
    let text = format!(
        r#"{{"schema": "caps.manifest.v1", "expires_at": "2026-12-24T04:00:00Z",
            "task_id": "t-01ARZ3NDEKTSV4RRFFQ69G5FAV", "capabilities": {capabilities}}}"#
    );
    let manifest = Manifest::parse(&text, 1_798_081_200).unwrap();
    let text = profile(&manifest, std::path::Path::new("/run/x"));
    text.lines().map(|line| line.trim().to_string()).collect()
}

fn has(rules: &[String], rule: &str) -> bool {
    rules.iter().any(|one| one == rule)
}

#[test]
fn only_the_paths_of_the_manifest_are_added() {
    let rules = of(r#"{"fs": [{"path": "/srv/app", "mode": "rw"},
                              {"path": "/etc/nginx", "mode": "ro"}]}"#);
    assert_eq!(
        rules[0],
        "profile okham-t01ARZ3NDEKTSV4RRFFQ69G5FAV flags=(attach_disconnected) {"
    );
    assert!(has(&rules, "\"/srv/app{,/,/**}\" rwklmix,"), "{rules:#?}");
    assert!(has(&rules, "\"/etc/nginx{,/,/**}\" rmix,"), "{rules:#?}");
    let default = of("{}");
    let more: Vec<_> = rules.iter().filter(|r| !default.contains(r)).collect();
    // And the names of `/srv/` and `/etc/`.
    assert_eq!(more.len(), 4, "{more:#?}");
}

#[test]
fn only_the_sockets_of_the_manifest_are_added() {
    let default = of("{}");
    for (scope, socket) in [
        ("objstore:ro", "/run/okham/objstore/objstore.sock"),
        ("ctxmgr:notes", "/run/okham/ctxmgr/ctxmgr.sock"),
    ] {
        let rules = of(&format!(r#"{{"ipc_scopes": ["{scope}"]}}"#));
        let more: Vec<_> = rules.iter().filter(|r| !default.contains(r)).collect();
        assert_eq!(more, [&format!("{socket} rw,")], "{scope}");
    }
}

#[test]
fn only_the_listed_programs_start() {
    let rules = of(r#"{"fs": [{"path": "/srv/app", "mode": "rw"}],
                       "allow_exec_bins": ["/usr/bin/git"]}"#);
    let start: Vec<_> = rules
        .iter()
        .filter(|r| r.ends_with("ix,") && r.contains('/'))
        .collect();
    assert_eq!(start, ["/run/okham/cap mrix,", "\"/usr/bin/git\" ix,"]);
    assert!(has(&rules, "\"/srv/app{,/,/**}\" rwkl,"), "{rules:#?}");
}

#[test]
fn nothing_gives_power_over_the_system() {
    for rule in of("{}") {
        let words = [
            "capability",
            "mount",
            "pivot_root",
            "change_profile",
            "ux",
            "raw",
        ];
        assert!(!words.iter().any(|word| rule.contains(word)), "{rule}");
        // Changing files is for the places of the task.
        if rule.starts_with('/') && rule.ends_with("rwkl,") {
            assert!(
                rule.starts_with("/work/") || rule.starts_with("/dev/shm/"),
                "{rule}"
            );
        }
    }
}
