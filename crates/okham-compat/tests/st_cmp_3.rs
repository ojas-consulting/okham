//! ST-CMP.3 — the `compat` program.
//!
//! Acceptance criteria (STORIES.md):
//! - `compat check` exits with 0 when all shims match the registry.
//! - A shim that is not registered and a `legacy_path` that does not exist make it fail, and
//!   it says exactly what does not match.
//! - `list --status=structured_default` filters.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_compat::registry::{Registry, REGISTRY};
use okham_compat::{LAUNCHER, SHIM_DIR};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_databus::registry::Registry as Schemas;
use std::fs::{create_dir_all, remove_file, set_permissions, write, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// A small system with the registry, its programs and its shims.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let root =
            Self(std::env::temp_dir().join(format!("compat-cli-{}-{n}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../share/compat/registry.json");
        let text = std::fs::read_to_string(file).unwrap();
        root.program(LAUNCHER);
        create_dir_all(root.at(SHIM_DIR)).unwrap();
        for entry in Registry::parse(&text).unwrap().entries() {
            root.program(entry.legacy_path.to_str().unwrap());
            if let Some(shim) = &entry.shim_path {
                symlink("../shim", root.at(shim.to_str().unwrap())).unwrap();
            }
        }
        for dir in ["/usr", "/usr/local", "/usr/local/okham", SHIM_DIR] {
            set_permissions(root.at(dir), Permissions::from_mode(0o755)).unwrap();
        }
        create_dir_all(root.at(REGISTRY).parent().unwrap()).unwrap();
        write(root.at(REGISTRY), text).unwrap();
        root
    }

    fn at(&self, path: &str) -> PathBuf {
        self.0.join(path.trim_start_matches('/'))
    }

    fn program(&self, path: &str) {
        let path = self.at(path);
        create_dir_all(path.parent().unwrap()).unwrap();
        write(&path, path.to_str().unwrap()).unwrap();
        set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }

    fn compat(&self, args: &[&str]) -> (i32, Vec<Json>) {
        compat(&[&[format!("--root={}", self.0.display()).as_str()], args].concat())
    }

    /// What `check` finds, as `problem path`.
    fn mismatches(&self) -> Vec<String> {
        let (code, lines) = self.compat(&["check"]);
        assert_eq!((code, lines.len()), (1, 1), "{lines:?}");
        let error = lines[0].get("error").unwrap();
        assert_eq!(error.get("code"), Some(&"COMPAT_MISMATCH".into()));
        let Some(Json::Array(list)) = error.get("details").and_then(|d| d.get("mismatches")) else {
            panic!("{lines:?}")
        };
        let text = |item: &Json, key: &str| item.get(key).unwrap().as_str().unwrap().to_string();
        list.iter()
            .map(|item| format!("{} {}", text(item, "problem"), text(item, "path")))
            .collect()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run it; every line that it prints has to be valid.
fn compat(args: &[&str]) -> (i32, Vec<Json>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_compat"));
    let output = command
        .args(args)
        .env("OKHAM_OUTPUT", "full")
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<_> = text.lines().map(|line| parse_json(line).unwrap()).collect();
    let schemas = Schemas::load(None).unwrap();
    for line in &lines {
        let schema = line.get("schema").and_then(Json::as_str).unwrap();
        let text = to_json_string(line) + "\n";
        assert!(
            schemas.validate(schema, &mut text.as_bytes()).is_ok(),
            "{text}"
        );
    }
    (output.status.code().unwrap(), lines)
}

/// The rows of the only record, after a look at its schema.
fn rows(lines: &[Json], schema: &str) -> Vec<Vec<Json>> {
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].get("payload_schema"), Some(&schema.into()));
    let Some(Json::Array(rows)) = lines[0].get("data").and_then(|data| data.get("rows")) else {
        panic!("{lines:?}")
    };
    rows.iter()
        .map(|row| match row {
            Json::Array(cells) => cells.clone(),
            _ => panic!("{row:?}"),
        })
        .collect()
}

#[test]
fn a_system_that_matches_passes() {
    let (code, lines) = Root::new().compat(&["check"]);
    assert_eq!(code, 0, "{lines:?}");
    let data = to_json_string(lines[0].get("data").unwrap());
    assert_eq!(data, r#"{"commands":19,"shims":14}"#);
}

#[test]
fn a_command_that_an_agent_should_not_use_need_not_be_installed() {
    // The registry says that an agent cannot use nano. That is so without nano as well.
    let root = Root::new();
    for name in ["nano", "vi", "less", "rm"] {
        remove_file(root.at("/usr/bin").join(name)).unwrap();
        assert_eq!(root.compat(&["check"]).0, 0, "{name}");
    }
}

#[test]
fn every_mismatch_is_named() {
    let root = Root::new();
    let shim = |name: &str| format!("{SHIM_DIR}/{name}");
    symlink("../shim", root.at(&shim("cat"))).unwrap();
    assert_eq!(
        root.mismatches(),
        [format!("shim_not_registered {}", shim("cat"))]
    );
    // Registered, but not as a command with a shim.
    remove_file(root.at(&shim("cat"))).unwrap();
    symlink("../shim", root.at(&shim("rm"))).unwrap();
    assert_eq!(
        root.mismatches(),
        [format!("shim_not_registered {}", shim("rm"))]
    );
    remove_file(root.at(&shim("rm"))).unwrap();

    remove_file(root.at("/usr/bin/ps")).unwrap();
    assert_eq!(root.mismatches(), ["command_missing /usr/bin/ps"]);
    write(root.at("/usr/bin/ps"), "").unwrap();
    assert_eq!(root.mismatches(), ["command_not_executable /usr/bin/ps"]);
    remove_file(root.at("/usr/bin/ps")).unwrap();
    symlink("../local/okham/shim", root.at("/usr/bin/ps")).unwrap();
    assert_eq!(root.mismatches(), ["command_is_the_shim /usr/bin/ps"]);

    // Several at once, and a file that is not the launcher.
    remove_file(root.at(&shim("ls"))).unwrap();
    root.program(&shim("ls"));
    remove_file(root.at(&shim("df"))).unwrap();
    let expected = [
        format!("shim_is_something_else {}", shim("ls")),
        "command_is_the_shim /usr/bin/ps".to_string(),
        format!("shim_missing {}", shim("df")),
    ];
    assert_eq!(root.mismatches(), expected);
}

#[test]
fn a_directory_that_nobody_would_use_is_a_mismatch() {
    let root = Root::new();
    set_permissions(root.at(SHIM_DIR), Permissions::from_mode(0o777)).unwrap();
    assert_eq!(root.mismatches(), [format!("directory_unsafe {SHIM_DIR}")]);
}

#[test]
fn list_is_short_and_filters() {
    let root = Root::new();
    let schema = "compat.command.v1";
    let (code, lines) = root.compat(&["list"]);
    let all = rows(&lines, schema);
    assert_eq!((code, all.len()), (0, 19));
    assert!(to_json_string(&lines[0]).len() < 1200);
    let ls: Vec<Json> = vec!["ls".into(), "structured_default".into(), true.into()];
    assert!(all.contains(&ls), "{all:?}");
    for (status, count) in [
        ("structured_default", 10),
        ("dry_run_default", 4),
        ("renamed_alias", 4),
    ] {
        let (_, lines) = root.compat(&["list", &format!("--status={status}")]);
        let some = rows(&lines, schema);
        assert_eq!(some.len(), count, "{status}");
        assert!(some.iter().all(|row| row[1] == status.into()));
    }
    let (_, one) = root.compat(&["list", "--status=identical"]);
    assert_eq!(one[0].get("data").unwrap().get("name"), Some(&"obj".into()));
}

#[test]
fn describe_gives_the_whole_entry() {
    let root = Root::new();
    let (code, lines) = root.compat(&["describe", "rm"]);
    assert_eq!(code, 0);
    assert_eq!(
        lines[0].get("payload_schema"),
        Some(&"compat.entry.v1".into())
    );
    let data = lines[0].get("data").unwrap();
    assert_eq!(data.get("semantic_status"), Some(&"dry_run_default".into()));
    assert!(data.get("notes_for_agent").is_some());
    let (code, lines) = root.compat(&["describe", "nothing"]);
    let error = lines[0].get("error").unwrap();
    assert_eq!(
        (code, error.get("code")),
        (1, Some(&"COMPAT_NOT_FOUND".into()))
    );
}

#[test]
fn wrong_calls_and_a_broken_registry() {
    let root = Root::new();
    for args in [
        &[][..],
        &["lst"],
        &["list", "--status=harmless"],
        &["list", "x"],
        &["describe"],
        &["describe", "a", "b"],
        &["check", "--fix"],
    ] {
        let (code, lines) = root.compat(args);
        assert_eq!((code, lines.len()), (2, 1), "{args:?} {lines:?}");
        let error = lines[0].get("error").unwrap();
        assert_eq!(error.get("code"), Some(&"COMPAT_USAGE".into()));
    }
    write(root.at(REGISTRY), "[").unwrap();
    for args in [&["check"][..], &["list"], &["describe", "ls"]] {
        let (code, lines) = root.compat(args);
        let error = lines[0].get("error").unwrap();
        assert_eq!(
            (code, error.get("code")),
            (1, Some(&"COMPAT_REGISTRY_BROKEN".into()))
        );
        let message = error.get("message").and_then(Json::as_str).unwrap();
        assert!(message.contains("registry.json"), "{message}");
    }
}
