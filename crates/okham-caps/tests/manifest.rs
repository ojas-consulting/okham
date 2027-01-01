//! ST-CAP.1: what a manifest may say. `st_cap_1.rs` is about the tokens.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::manifest::{Endpoint, Manifest};

const NOW: u64 = 1_798_081_200; // 2026-12-24T03:00:00Z

fn parse(more: &str) -> Result<Manifest, String> {
    let text =
        format!(r#"{{"schema": "caps.manifest.v1", "expires_at": "2026-12-24T04:00:00Z"{more}}}"#);
    Manifest::parse(&text, NOW).map_err(|error| error.code)
}

fn capabilities(content: &str) -> Result<Manifest, String> {
    parse(&format!(r#", "capabilities": {{{content}}}"#))
}

#[test]
fn a_small_manifest_allows_nothing_and_has_limits() {
    let manifest = parse("").unwrap();
    assert!(manifest.mounts.is_empty() && manifest.egress.is_empty() && !manifest.objstore);
    assert!(!manifest.ctxmgr);
    assert_eq!(manifest.budgets.mem_mb, 1024);
    assert_ne!(manifest.task_id, parse("").unwrap().task_id);
}

#[test]
fn nobody_gets_root() {
    for value in ["true", "1", "\"no\""] {
        let error = parse(&format!(r#", "allow_ambient_root": {value}"#)).unwrap_err();
        assert_eq!(error, "CAP_AMBIENT_ROOT_DENIED");
    }
    assert!(parse(r#", "allow_ambient_root": false"#).is_ok());
}

#[test]
fn it_has_to_expire_and_limits_end_with_it() {
    let at = |time: &str| {
        let text = format!(r#"{{"schema": "caps.manifest.v1", "expires_at": {time}}}"#);
        Manifest::parse(&text, NOW)
    };
    for wrong in [
        "null",
        "\"2026-12-24T03:00:00Z\"",
        "\"2020-01-01T00:00:00Z\"",
        "\"soon\"",
        "5",
    ] {
        assert_eq!(
            at(wrong).unwrap_err().code,
            "CAP_MANIFEST_INVALID",
            "{wrong}"
        );
    }
    let short = at("\"2026-12-24T03:00:05Z\"").unwrap();
    assert_eq!(short.budgets.wall_time_s, 5);
}

#[test]
fn what_is_not_known_is_refused() {
    for wrong in [
        r#", "extra": 1"#,
        r#", "budgets": {"memory_mb": 5}"#,
        r#", "budgets": {"mem_mb": 0}"#,
        r#", "budgets": {"mem_mb": -5}"#,
        r#", "budgets": {"mem_mb": 1.5}"#,
        r#", "budgets": {"mem_mb": "64"}"#,
        r#", "budgets": {"mem_mb": 64, "mem_mb": 9999}"#,
        r#", "budgets": []"#,
        r#", "task_id": "t-../../etc""#,
        r#", "task_id": "p-01ARZ3NDEKTSV4RRFFQ69G5FAV""#,
        r#", "capabilities": {"root": true}"#,
        r#", "capabilities": {"fs": [{"path": "/srv", "mode": "rwx"}]}"#,
        r#", "capabilities": {"fs": [{"path": "/srv"}]}"#,
        r#", "capabilities": {"allow_exec_bins": ["bash"]}"#,
    ] {
        assert_eq!(parse(wrong).unwrap_err(), "CAP_MANIFEST_INVALID", "{wrong}");
    }
}

#[test]
fn what_nothing_would_enforce_is_refused() {
    for wrong in [
        r#", "budgets": {"tokens": 50000}"#,
        r#", "budgets": {"cost_usd": 1.0}"#,
        r#", "budgets": {"disk_mb": 100}"#,
        r#", "capabilities": {"devices": ["/dev/sda"]}"#,
        r#", "capabilities": {"net": {"listen_ports": [80]}}"#,
        r#", "capabilities": {"net": {"egress_deny": ["10.0.0.0/8"]}}"#,
        r#", "capabilities": {"ipc_scopes": ["planbus:submit"]}"#,
    ] {
        assert_eq!(
            parse(wrong).unwrap_err(),
            "CAP_MANIFEST_UNSUPPORTED",
            "{wrong}"
        );
    }
}

#[test]
fn paths_cannot_smuggle_anything() {
    let fs = |path: &str, mode: &str| {
        capabilities(&format!(
            r#""fs": [{{"path": "{path}", "mode": "{mode}"}}]"#
        ))
    };
    for wrong in [
        "/",
        "srv",
        "",
        "/srv/../etc",
        "/srv/./x",
        "//srv",
        "/srv/",
        "/srv:/etc",
        "/srv /etc",
        "/srv%h",
        "/srv\\n",
        "/srv\\u0000",
        "/srv'",
        "/sr\u{f6}",
    ] {
        assert_eq!(
            fs(wrong, "ro").unwrap_err(),
            "CAP_MANIFEST_INVALID",
            "{wrong}"
        );
    }
    for closed in [
        "/run",
        "/run/docker.sock",
        "/var/run/dbus",
        "/proc/1",
        "/dev/sda",
        "/sys",
        "/tmp/x",
    ] {
        assert_eq!(fs(closed, "ro").unwrap_err(), "CAP_PATH_DENIED", "{closed}");
    }
    for system in ["/etc", "/usr/lib", "/boot", "/home", "/lib/systemd"] {
        assert_eq!(fs(system, "rw").unwrap_err(), "CAP_PATH_DENIED", "{system}");
    }
    let good = fs("/srv/my-app_1.0", "rw").unwrap();
    assert!(good.mounts[0].writable);
    assert!(!fs("/etc/nginx", "ro").unwrap().mounts[0].writable);
}

#[test]
fn hosts_are_read_exactly() {
    let good = |text: &str| Endpoint::parse(text).map(|e| (e.host, e.port));
    let is = |host: &str, port| Some((host.to_string(), port));
    assert_eq!(good("Deb.Debian.org:443"), is("deb.debian.org", 443));
    assert_eq!(good("deb.debian.org.:443"), is("deb.debian.org", 443));
    assert_eq!(good("[2001:DB8::1]:443"), is("2001:db8::1", 443));
    for wrong in [
        "deb.debian.org",
        "deb.debian.org:",
        "deb.debian.org:0",
        "deb.debian.org:70000",
        "*.debian.org:443",
        "a b:443",
        ":443",
        "2001:db8::1:443",
        "[x]:443",
        "user@host:443",
        "host:+443",
        "host/x:443",
        ".:443",
    ] {
        assert_eq!(good(wrong), None, "{wrong}");
    }
}
