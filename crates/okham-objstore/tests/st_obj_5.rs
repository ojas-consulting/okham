//! ST-OBJ.5 — `packages`.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

mod common;
use common::*;
use okham_objstore::table::Value;
use okham_objstore::tables::packages::Packages;

const STATUS: &str = "Package: nginx
Status: install ok installed
Section: httpd
Installed-Size: 129
Architecture: amd64
Version: 1.26.3-3
Conffiles:
 /etc/default/nginx 74e19f3b5119f6060a8bce31c2502f30
Description: small, powerful web server
 Version: this is a continuation line, not a field
 .
 More text.

Package: old-tool
Status: deinstall ok config-files
Architecture: all
Version: 0.9

";

#[test]
fn fields_are_read_and_continuation_lines_are_not() {
    let dpkg = Dir::new("dpkg");
    dpkg.file("status", STATUS);
    dpkg.file("info/nginx.list", "");
    let engine = engine(Packages::with_dpkg(&dpkg.0));
    let found = rows(&engine, "SELECT name, version, arch, status, section, size_bytes, summary, nix_store_path, installed_ts IS NOT NULL FROM packages ORDER BY name");
    assert_eq!(
        found[0],
        [
            "nginx".into(),
            "1.26.3-3".into(),
            "amd64".into(),
            "installed".into(),
            "httpd".into(),
            Value::Int(132_096),
            "small, powerful web server".into(),
            Value::Null,
            Value::Int(1),
        ]
    );
    assert_eq!(
        found[1][..4],
        [
            "old-tool".into(),
            "0.9".into(),
            "all".into(),
            "config-files".into()
        ]
    );
}

/// `apt-mark hold` writes down a package that was never installed. dpkg does not list it either.
#[test]
fn a_package_that_was_never_installed_is_none() {
    let dpkg = Dir::new("held");
    let held = "Package: hello\nStatus: hold ok not-installed\nArchitecture: amd64\n\n";
    let half = "Package: broken\nStatus: install reinstreq half-installed\nVersion: 1\n\n";
    dpkg.file("status", &format!("{held}{STATUS}{half}"));
    let engine = engine(Packages::with_dpkg(&dpkg.0));
    let found = column(&engine, "SELECT name FROM packages ORDER BY name");
    assert_eq!(found, ["broken", "nginx", "old-tool"]);
}

#[test]
fn it_agrees_with_dpkg() {
    let Ok(output) = std::process::Command::new("dpkg-query")
        .args(["-W", "-f", "${Package} ${Version} ${db:Status-Status}\n"])
        .output()
    else {
        eprintln!("this is not a Debian system: not checked");
        return;
    };
    let mut expected: Vec<_> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    expected.sort();
    let engine = engine(Packages::default());
    let mut found = column(
        &engine,
        "SELECT name || ' ' || version || ' ' || status FROM packages",
    );
    found.sort();
    assert_eq!(found, expected);
}

#[test]
fn without_dpkg_it_says_so() {
    let error = ask(
        &engine(Packages::with_dpkg("/nonexistent".as_ref())),
        "SELECT * FROM packages",
    )
    .unwrap_err();
    assert_eq!(error.code, "OBJ_BACKEND_UNAVAILABLE");
    assert!(error.hint.contains("dpkg"));
}
