//! The real attribute of the trust tags, which only root can write:
//!
//! ```text
//! cargo test -p okham-caps --test live_taint -- --ignored
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::taint::ATTRIBUTE;
use okham_core::ids::TaskId;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

struct File(PathBuf);

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Run a program and give back whether it succeeded, and what it printed.
fn run(command: &[&str]) -> (bool, String) {
    let output = Command::new(command[0])
        .args(&command[1..])
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[test]
#[ignore = "needs root"]
fn only_root_changes_a_tag_and_everybody_reads_it() {
    let name = format!("live-taint-{}", TaskId::generate().body());
    let file = File(PathBuf::from("/var/tmp").join(name));
    std::fs::write(&file.0, "from the web").unwrap();
    std::os::unix::fs::chown(&file.0, Some(65534), Some(65534)).unwrap();
    std::fs::set_permissions(&file.0, PermissionsExt::from_mode(0o666)).unwrap();
    let path = file.0.to_str().unwrap();
    let cap = env!("CARGO_BIN_EXE_cap");
    let tag = |more: &[&str]| run(&[&[cap, "taint", "tag", path], more].concat());

    let (ok, text) = tag(&["--source=web", "--url=https://example.invalid/"]);
    assert!(ok, "{text}");
    let (ok, text) = tag(&["--source=root", "--taint=trusted_system"]);
    assert!(ok && text.contains(r#""taint":"external""#), "{text}");

    // The owner of the file, with no more rights than a task has.
    let nobody = |script: &str| {
        let user = [
            "setpriv",
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
        ];
        let python = ["python3", "-c", script, path, ATTRIBUTE];
        run(&[&user[..], &python[..]].concat())
    };
    let (ok, text) = nobody("import os,sys; print(os.getxattr(sys.argv[1], sys.argv[2]))");
    assert!(ok && text.contains("external"), "{text}");
    for change in [
        "os.removexattr(sys.argv[1], sys.argv[2])",
        "os.setxattr(sys.argv[1], sys.argv[2], b'{}')",
    ] {
        let (ok, text) = nobody(&format!("import os,sys; {change}"));
        assert!(!ok && text.contains("PermissionError: [Errno 1]"), "{text}");
    }
    // It can write to the file, and that takes nothing away.
    let (ok, text) = nobody("import sys; open(sys.argv[1], 'w').write('new')");
    assert!(ok, "{text}");
    let (ok, text) = run(&[cap, "taint", "get", path]);
    assert!(ok && text.contains("https://example.invalid/"), "{text}");
}
