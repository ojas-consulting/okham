//! ST-CORE.1 — Initialize workspace scaffold and CI check target.
//!
//! Acceptance criteria (STORIES.md):
//! - `Cargo.toml` defines workspace members layout (`crates/okham-core` ready
//!   for plane crates).
//! - Clean build and unit test invocation exits `0` on stock Debian stable
//!   without custom kernel headers. (This file compiling and running is the
//!   build half; `testbed/` runs it on Debian stable's own toolchain.)
//! - README/layout comment documents that `/bin` and `/usr/bin` are never
//!   modified.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root resolves")
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Return the bracketed `members = [ ... ]` list from the workspace manifest,
/// ignoring commented-out lines.
fn workspace_members(manifest: &str) -> Vec<String> {
    let start = manifest
        .find("members")
        .expect("workspace manifest has `members`");
    let open = start + manifest[start..].find('[').expect("members list opens");
    let close = open + manifest[open..].find(']').expect("members list closes");
    manifest[open + 1..close]
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .flat_map(|line| line.split(','))
        .map(|item| item.trim().trim_matches('"').to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

#[test]
fn workspace_manifest_lists_okham_core() {
    let manifest = read("Cargo.toml");
    assert!(
        manifest.contains("[workspace]"),
        "root Cargo.toml is a workspace"
    );
    let members = workspace_members(&manifest);
    assert!(
        members.iter().any(|m| m == "crates/okham-core"),
        "workspace members {members:?} must include crates/okham-core"
    );
    for member in &members {
        assert!(
            repo_root().join(member).join("Cargo.toml").is_file(),
            "workspace member {member} has no Cargo.toml"
        );
    }
}

#[test]
fn okham_core_depends_on_rustix_and_nothing_else() {
    // DESIGN.md ADR-09. Every further crate is more code to trust in every daemon,
    // so adding one is a decision to write down, not a side effect.
    let manifest = read("crates/okham-core/Cargo.toml");
    let mut section = String::new();
    let mut found = Vec::new();
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            section = line.to_string();
        } else if section.contains("dependencies") && !line.is_empty() {
            let name = line.split(['=', '.', ' ']).next().unwrap_or("");
            found.push((section.clone(), name.to_string()));
        }
    }
    let linux = "[target.'cfg(target_os = \"linux\")'.dependencies]".to_string();
    assert_eq!(found, [(linux, "rustix".to_string())]);
    assert!(
        read("Cargo.toml").contains("unsafe_code = \"forbid\""),
        "rustix is there so that this can stay"
    );
}

#[test]
fn readme_documents_bin_layout_policy() {
    let readme = read("README.md");
    assert!(readme.contains("/bin"), "README mentions /bin");
    assert!(readme.contains("/usr/bin"), "README mentions /usr/bin");
    let lower = readme.to_lowercase();
    assert!(
        lower.contains("never modif") || lower.contains("never modified"),
        "README states that /bin and /usr/bin are never modified"
    );
}

#[test]
fn check_target_exists_and_never_touches_system_bin() {
    let script = read("scripts/check.sh");
    for step in ["cargo build", "cargo test"] {
        assert!(script.contains(step), "scripts/check.sh runs `{step}`");
    }
    // The check target may *mention* /bin in comments, but no command line may
    // write to it.
    for line in script.lines() {
        let code = line.split('#').next().unwrap_or("");
        for dir in ["/bin", "/usr/bin"] {
            if code.contains(dir) {
                assert!(
                    code.contains("command -v") || code.starts_with("#!"),
                    "scripts/check.sh command touches {dir}: `{line}`"
                );
            }
        }
    }
}

/// Run `scripts/check.sh` where `cargo` always succeeds and neither rustfmt nor
/// Clippy is installed.
#[cfg(unix)]
fn run_check_without_linters(ci: bool) -> std::process::Output {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let bin = std::env::temp_dir().join(format!("okham-check-{}-{ci}", std::process::id()));
    let _ = std::fs::remove_dir_all(&bin);
    std::fs::create_dir_all(&bin).expect("temp dir");
    let cargo = bin.join("cargo");
    std::fs::write(&cargo, "#!/bin/sh\nexit 0\n").expect("fake cargo");
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    symlink("/usr/bin/dirname", bin.join("dirname")).expect("dirname");

    let mut command = std::process::Command::new("/bin/sh");
    command
        .arg(repo_root().join("scripts/check.sh"))
        .env_clear()
        .env("PATH", &bin);
    if ci {
        command.env("CI", "true");
    }
    let output = command.output().expect("run check.sh");
    let _ = std::fs::remove_dir_all(&bin);
    output
}

#[cfg(unix)]
#[test]
fn check_target_fails_in_ci_when_a_linter_is_missing() {
    let output = run_check_without_linters(true);
    assert!(!output.status.success(), "a skipped lint must not pass CI");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("rustfmt"),
        "names what to install: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn check_target_reports_skipped_linters_locally() {
    let output = run_check_without_linters(false);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let last = stdout.lines().last().unwrap_or("");
    assert!(
        last.contains("skipped") && last.contains("rustfmt") && last.contains("clippy"),
        "the last line says what was not checked: {last}"
    );
}

/// Git for Windows checks text files out with CRLF unless the repository says
/// otherwise, and `sh` stops at the first such line. The testbed mounts that very
/// checkout into its container, so the gate would not start on a Windows host.
#[test]
fn a_windows_checkout_leaves_the_shell_scripts_runnable() {
    let root = repo_root();
    let dir = std::env::temp_dir().join(format!("okham-crlf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .args(["-c", "core.autocrlf=true", "-c", "core.safecrlf=false"])
            .args(args)
            .current_dir(&dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("run git (Debian package: git)");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "git {args:?}: {stderr}");
    };

    let scripts = [
        "scripts/check.sh",
        "testbed/ci.sh",
        "testbed/run.sh",
        "testbed/setup-debian.sh",
    ];
    if let Ok(attributes) = std::fs::read(root.join(".gitattributes")) {
        std::fs::write(dir.join(".gitattributes"), attributes).expect("copy .gitattributes");
    }
    for script in scripts {
        let copy = dir.join(script);
        std::fs::create_dir_all(copy.parent().expect("parent")).expect("script dir");
        std::fs::write(&copy, read(script)).expect("copy script");
    }
    git(&["init", "--quiet"]);
    git(&["add", "."]);
    for script in scripts {
        std::fs::remove_file(dir.join(script)).expect("remove script");
    }
    git(&["checkout", "--quiet", "--", "."]);

    let with_cr: Vec<_> = scripts
        .into_iter()
        .filter(|script| {
            std::fs::read(dir.join(script))
                .expect("checked out script")
                .contains(&b'\r')
        })
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(with_cr.is_empty(), "sh cannot run {with_cr:?} with CRLF");
}
