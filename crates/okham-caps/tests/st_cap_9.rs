//! ST-CAP.9 — Trust in files, found quickly and never raised by accident.
//!
//! Acceptance criteria (STORIES.md):
//! - Another `ctime` or `sha256` makes a cached entry worthless at once.
//! - No way to join taints or to raise the mark of a task lowers anything.
//! - A cached check of a file up to 64 KiB takes at most 1 ms in 99 of 100 cases.
//!
//! `tests/st_cap_1.rs` has how a mark sticks to a task, because the `capsd` for tests is there.
//! `tests/file_trust.rs` of `okham-objstore` has what this does to answers.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_caps::taint::{Cache, File, Identity, Judge, Mark, Tagger, ATTRIBUTE};
use okham_core::ids::TaskId;
use okham_core::taint::{LabelFlags, LevelMask, Taint, TaintLevel};
use rustix::io::Errno;
use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let name = format!("st-cap-9-{}", TaskId::generate().body());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn identity(ctime: i64) -> Identity {
    Identity {
        dev: 1,
        ino: 100,
        ctime,
        ctime_nsec: 0,
    }
}

fn mark(level: TaintLevel) -> Mark {
    Mark::from(level)
}

#[test]
fn another_ctime_or_digest_ends_an_entry() {
    let mut cache = Cache::new(16);
    cache.put(identity(5), "aa", mark(TaintLevel::UserHuman));
    assert_eq!(
        cache.get(&identity(5), "aa"),
        Some(mark(TaintLevel::UserHuman))
    );
    assert_eq!(cache.get(&identity(6), "aa"), None);
    assert_eq!(cache.get(&identity(5), "bb"), None);
    // The other digest was not only no match. It showed that the entry is wrong.
    assert_eq!(cache.get(&identity(5), "aa"), None);
}

#[test]
fn a_cache_has_an_end() {
    let mut cache = Cache::new(3);
    for time in 0..10 {
        cache.put(identity(time), "aa", mark(TaintLevel::External));
        assert!(
            cache.get(&identity(0), "aa").is_some() == (time < 3),
            "{time}"
        );
    }
    let kept = (0..10).filter(|time| cache.get(&identity(*time), "aa").is_some());
    assert_eq!(kept.collect::<Vec<_>>(), [7, 8, 9]);
}

/// Every mark there is: 32 sets of levels with 8 sets of labels.
fn marks() -> Vec<Mark> {
    let levels = (0..=LevelMask::ALL.bits()).map(LevelMask::from_bits);
    levels
        .flat_map(|levels| {
            let labels = (0..=LabelFlags::ALL.bits()).map(LabelFlags::from_bits);
            labels.map(move |labels| Mark::new(levels, labels))
        })
        .collect()
}

#[test]
fn no_join_lowers_anything() {
    let marks = marks();
    assert_eq!(marks.len(), 256);
    for a in &marks {
        assert_eq!(a.join(*a), *a);
        for b in &marks {
            let both = a.join(*b);
            assert_eq!(both, b.join(*a));
            assert_eq!(both.level(), a.level().max(b.level()));
            for one in [a, b] {
                assert_eq!(both.labels().join(one.labels()), both.labels());
                // Once in, for ever in: a mark that sticks to a task works like this.
                assert_eq!(both.join(*one), both);
            }
        }
    }
}

#[test]
fn a_mark_says_the_same_as_the_full_tag() {
    for level in TaintLevel::ALL {
        for labels in (0..=LabelFlags::ALL.bits()).map(LabelFlags::from_bits) {
            let taint = Taint::from_level(level).with_labels(labels);
            let mark = Mark::of(&taint);
            assert_eq!((mark.level(), mark.labels()), (level, labels));
        }
    }
}

/// How a judge sees a file whose attribute and digest are made up.
struct Fake<'a> {
    path: &'a Path,
    attribute: Result<Vec<u8>, Errno>,
    claim: &'a str,
    digest: &'a str,
    /// How often the digest was asked for.
    read: Cell<u32>,
}

impl<'a> Fake<'a> {
    fn new(path: &'a Path) -> Self {
        Self {
            path,
            attribute: Err(Errno::NODATA),
            claim: "",
            digest: "",
            read: Cell::new(0),
        }
    }

    fn judge(&self, judge: &mut Judge, packaged: bool) -> TaintLevel {
        let meta = std::fs::symlink_metadata(self.path).unwrap();
        let attribute = |name: &str, buffer: &mut [u8]| {
            let value = match name {
                ATTRIBUTE => self.attribute.clone()?,
                _ if self.claim.is_empty() => return Err(Errno::NODATA),
                _ => self.claim.as_bytes().to_vec(),
            };
            buffer
                .get_mut(..value.len())
                .ok_or(Errno::RANGE)?
                .copy_from_slice(&value);
            Ok(value.len())
        };
        let digest = || {
            self.read.set(self.read.get() + 1);
            Some(self.digest.to_string())
        };
        let file = File {
            path: self.path,
            meta: &meta,
            attribute: &attribute,
            digest: &digest,
        };
        judge.judge(&file, &|_| packaged).mark.level()
    }
}

/// `/usr/bin` is there on every Debian, and only root can change it.
const SYSTEM: &str = "/usr/bin/dpkg";

#[test]
fn files_of_the_system_are_trusted_and_others_are_not() {
    let dir = Dir::new();
    let own = dir.0.join("own");
    std::fs::write(&own, "x").unwrap();
    let mut judge = Judge::default();
    let system = Fake::new(Path::new(SYSTEM));
    assert_eq!(system.judge(&mut judge, true), TaintLevel::TrustedSystem);
    assert_eq!(system.judge(&mut judge, false), TaintLevel::External);
    // Everybody can write to /tmp, whoever owns the file.
    std::fs::set_permissions(&dir.0, PermissionsExt::from_mode(0o755)).unwrap();
    assert_eq!(
        Fake::new(&own).judge(&mut judge, true),
        TaintLevel::External
    );
    // It could lead anywhere.
    let link = dir.0.join("usr");
    std::os::unix::fs::symlink("/usr", &link).unwrap();
    let through = link.join("bin/dpkg");
    assert_eq!(
        Fake::new(&through).judge(&mut judge, true),
        TaintLevel::External
    );
}

#[test]
fn a_tag_counts_whatever_the_file_is() {
    let mut judge = Judge::default();
    let mut file = Fake::new(Path::new(SYSTEM));
    file.attribute = Ok(Taint::from_level(TaintLevel::External).to_json().into());
    assert_eq!(file.judge(&mut judge, true), TaintLevel::External);
    file.attribute = Ok(Taint::from_level(TaintLevel::RestrictedSecret)
        .to_json()
        .into());
    assert_eq!(file.judge(&mut judge, true), TaintLevel::RestrictedSecret);
    // Not readable, too long, or on a file system without tags: nobody can say.
    for error in [Errno::RANGE, Errno::IO, Errno::OPNOTSUPP, Errno::ACCESS] {
        file.attribute = Err(error);
        assert_eq!(
            file.judge(&mut judge, true),
            TaintLevel::External,
            "{error}"
        );
    }
}

#[test]
fn an_owner_can_warn_and_not_vouch() {
    let mut judge = Judge::default();
    let mut file = Fake::new(Path::new(SYSTEM));
    file.claim = "restricted_secret";
    assert_eq!(file.judge(&mut judge, true), TaintLevel::RestrictedSecret);
    file.claim = "trusted_system";
    assert_eq!(file.judge(&mut judge, false), TaintLevel::External);
}

#[test]
fn trust_by_a_tag_needs_the_same_content_and_is_looked_up_once() {
    let vouched = |digest: &str| {
        let tag = Taint::from_level(TaintLevel::UserHuman);
        let tag = okham_caps::taint::Tag {
            taint: tag,
            digest: Some(digest.to_string()),
        };
        Ok(tag.to_json().into_bytes())
    };
    let mut judge = Judge::default();
    let mut file = Fake::new(Path::new(SYSTEM));
    file.digest = "aa";
    file.attribute = vouched("aa");
    for _ in 0..3 {
        assert_eq!(file.judge(&mut judge, false), TaintLevel::UserHuman);
    }
    assert_eq!(file.read.get(), 1, "the file is read once");
    // The tag is about something else now.
    file.attribute = vouched("bb");
    assert_eq!(file.judge(&mut judge, false), TaintLevel::External);
    assert_eq!(file.read.get(), 2);
    // Where others can write, content can change right after it was looked at.
    let dir = Dir::new();
    let own = dir.0.join("own");
    std::fs::write(&own, "x").unwrap();
    let mut file = Fake::new(&own);
    file.digest = "aa";
    file.attribute = vouched("aa");
    assert_eq!(file.judge(&mut judge, true), TaintLevel::External);
}

#[test]
fn a_cached_check_takes_less_than_a_millisecond() {
    let dir = Dir::new();
    let path = dir.0.join("page");
    std::fs::write(&path, vec![b'x'; 64 * 1024]).unwrap();
    let name = "user.okham.test";
    let tagger = Tagger::with_attribute(name);
    tagger
        .tag(&path, &Taint::from_level(TaintLevel::External))
        .unwrap();
    let mut judge = Judge::default();
    let mut times: Vec<_> = (0..1000)
        .map(|_| {
            let start = Instant::now();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let attribute = |asked: &str, buffer: &mut [u8]| {
                let name = if asked == ATTRIBUTE { name } else { asked };
                rustix::fs::lgetxattr(&path, name, buffer)
            };
            let file = File {
                path: &path,
                meta: &meta,
                attribute: &attribute,
                digest: &|| None,
            };
            assert_eq!(
                judge.judge(&file, &|_| true).mark.level(),
                TaintLevel::External
            );
            start.elapsed()
        })
        .collect();
    times.sort();
    assert!(times[989].as_micros() <= 1000, "{:?}", times[989]);
}
