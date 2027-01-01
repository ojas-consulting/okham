//! ST-CAP.8 — Tags that say how far a file can be trusted.
//!
//! Acceptance criteria (STORIES.md):
//! - The minimal tag of SPEC.md §8 becomes a full one and is kept.
//! - Tagging as `trusted_system` does not lower a file that is `external`.
//! - A task cannot take a tag away (`tests/live_taint.rs`, which needs root), and a file on
//!   a file system that keeps no tags is `external`.
//!
//! The tags are in `security.okham.taint` and there is no database beside them, see
//! `DESIGN.md` ADR-20. These tests use an attribute that needs no root.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::taint::{Tag, Tagger};
use okham_core::ids::TaskId;
use okham_core::ipc::{parse_json, Json};
use okham_core::taint::{LabelFlags, MinimalTaint, Taint, TaintLabel, TaintLevel};
use std::path::{Path, PathBuf};

const HERE: &str = "user.okham.test";

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let name = format!("st-cap-8-{}", TaskId::generate().body());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        let file = self.0.join(name);
        std::fs::write(&file, "content").unwrap();
        file
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tagger() -> Tagger {
    Tagger::with_attribute(HERE)
}

fn web() -> Taint {
    let tag = MinimalTaint::new("web", "external")
        .with_url("https://example.invalid/page")
        .with_verdict("data-only");
    Taint::normalize(&tag).unwrap()
}

fn read(file: &Path) -> Taint {
    tagger().read(file).unwrap().expect("a tag").taint
}

#[test]
fn a_minimal_tag_becomes_a_full_one_and_is_kept() {
    let dir = Dir::new();
    let file = dir.file("page.html");
    assert!(tagger().read(&file).unwrap().is_none());
    assert_eq!(tagger().tag(&file, &web()).unwrap(), web());
    assert_eq!(read(&file), web());
    let mut raw = [0; 4096];
    let length = rustix::fs::getxattr(&file, HERE, &mut raw).unwrap();
    let json = parse_json(std::str::from_utf8(&raw[..length]).unwrap()).unwrap();
    let text = |key: &str| json.get(key).and_then(Json::as_str);
    assert_eq!(text("schema"), Some("caps.taint.v1"));
    assert_eq!(text("taint"), Some("external"));
    assert_eq!(text("url"), Some("https://example.invalid/page"));
}

#[test]
fn a_tag_never_gets_lower() {
    let dir = Dir::new();
    let labels = [LabelFlags::EMPTY, LabelFlags::SECRET, LabelFlags::PII];
    for (number, first) in TaintLevel::ALL.into_iter().enumerate() {
        for second in TaintLevel::ALL {
            let label = labels[number % labels.len()];
            let file = dir.file(&format!("{first}-{second}"));
            tagger()
                .tag(&file, &Taint::from_level(first).with_labels(label))
                .unwrap();
            let both = tagger().tag(&file, &Taint::from_level(second)).unwrap();
            assert_eq!(both.level(), first.max(second), "{first} then {second}");
            assert_eq!(both.labels(), label);
            assert_eq!(read(&file), both);
        }
    }
}

#[test]
fn many_at_once_lose_nothing() {
    let dir = Dir::new();
    let file = dir.file("busy");
    std::thread::scope(|scope| {
        for label in TaintLabel::ALL {
            let file = &file;
            let taint = Taint::from_level(TaintLevel::External).with_label(label);
            scope.spawn(move || tagger().tag(file, &taint).unwrap());
        }
    });
    assert_eq!(read(&file).labels(), LabelFlags::ALL);
}

#[test]
fn trust_is_only_for_the_content_that_was_looked_at() {
    let dir = Dir::new();
    let file = dir.file("config");
    tagger()
        .tag(&file, &Taint::from_level(TaintLevel::UserHuman))
        .unwrap();
    let tag = tagger().read(&file).unwrap().unwrap();
    // `printf content | sha256sum`
    let digest = "ed7002b439e9ac845f22357d822bac1444730fbdb6016d3ec9432297b9ec9f73";
    assert_eq!(tag.digest.as_deref(), Some(digest));
    // For a directory there is no such thing.
    let error = tagger().tag(&dir.0, &Taint::from_level(TaintLevel::UserHuman));
    assert_eq!(error.unwrap_err().code, "CAP_TAINT_REFUSED");
    assert!(tagger().tag(&dir.0, &web()).is_ok());
}

#[test]
fn what_cannot_be_read_is_external() {
    for broken in [
        "",
        "{}",
        "external",
        "\u{0}",
        r#"{"schema":"caps.taint.v2","taint":"trusted_system","levels":[],"labels":[]}"#,
        r#"{"schema":"caps.taint.v1","taint":"trusted","levels":["trusted"],"labels":[]}"#,
        r#"{"schema":"caps.taint.v1","taint":"user_human","levels":["external"],"labels":[]}"#,
        r#"{"schema":"caps.taint.v1","taint":"user_human","levels":["user_human"],"labels":["new"]}"#,
    ] {
        let tag = Tag::parse(broken.as_bytes());
        assert_eq!(tag.taint.level(), TaintLevel::External, "{broken}");
    }
}

#[test]
fn a_file_that_cannot_keep_a_tag_is_refused_with_what_that_means() {
    // /proc has no attributes.
    let error = tagger()
        .tag(Path::new("/proc/version"), &web())
        .unwrap_err();
    assert_eq!(error.code, "CAP_TAINT_REFUSED");
    assert!(error.hint.contains("external"), "{}", error.hint);
    let long = web().with_url(&"x".repeat(5000));
    let dir = Dir::new();
    let error = tagger().tag(&dir.file("long"), &long).unwrap_err();
    assert_eq!(error.code, "CAP_TAINT_REFUSED");
}

#[test]
fn a_link_is_not_followed() {
    let dir = Dir::new();
    let file = dir.file("target");
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(tagger().tag(&link, &web()).is_err());
    assert!(tagger().read(&file).unwrap().is_none());
}

fn cap(args: &[&str]) -> (i32, Json) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cap"))
        .args(args)
        .output()
        .unwrap();
    let text = if output.status.success() {
        output.stdout
    } else {
        output.stderr
    };
    let text = String::from_utf8(text).unwrap();
    (output.status.code().unwrap(), parse_json(&text).unwrap())
}

#[test]
fn the_command_says_when_a_file_has_no_tag() {
    let dir = Dir::new();
    let file = dir.file("plain").display().to_string();
    let (code, answer) = cap(&["taint", "get", &file]);
    assert_eq!(code, 0, "{answer:?}");
    assert_eq!(answer.get("tag"), Some(&Json::Null));
    let (code, _) = cap(&["taint", "get", "/no/such/file"]);
    assert_eq!(code, 1);
}

#[test]
fn the_command_does_not_guess() {
    for wrong in [
        &["taint", "tag", "/tmp"][..],
        &["taint", "tag", "--source=web"],
        &["taint", "tag", "/tmp", "--source=web", "--taint=none"],
        &["taint", "tag", "/tmp", "--source=web", "--label=none"],
        &["taint", "tag", "/tmp", "--source=web", "--color=red"],
        &["taint", "tag", "/tmp", "/etc", "--source=web"],
        &["taint", "get"],
    ] {
        let (code, answer) = cap(wrong);
        assert_eq!(code, 2, "{wrong:?} {answer:?}");
    }
}
