//! ST-RLB.2 with real subvolumes. This needs root, `btrfs-progs` and a loop device:
//!
//! ```text
//! cargo test -p okham-rollback --test live_scopes -- --ignored
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_rollback::driver::Backend;
use okham_rollback::scope::Scopes;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(program: &str, args: &[&str]) {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
}

/// A btrfs in a file, mounted.
struct Pool(PathBuf);

impl Pool {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("rlb2-live-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("mnt")).unwrap();
        let image = dir.join("image");
        std::fs::File::create(&image)
            .unwrap()
            .set_len(1 << 28)
            .unwrap();
        run("mkfs.btrfs", &["-q", image.to_str().unwrap()]);
        let pool = Self(dir);
        run(
            "mount",
            &["-o", "loop", image.to_str().unwrap(), pool.at("")],
        );
        pool
    }

    /// Lives as long as the program, which is a test.
    fn at(&self, path: &str) -> &'static str {
        let path = self.0.join("mnt").join(path).display().to_string();
        Box::leak(path.into_boxed_str())
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(self.0.join("mnt")).status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "needs root and btrfs-progs"]
fn a_subvolume_of_its_own_is_not_shared() {
    let pool = Pool::new();
    for dir in ["etc", "var/lib/okham", "var/log/okham"] {
        std::fs::create_dir_all(pool.at(dir)).unwrap();
    }
    let root = Path::new(pool.at(""));
    let both = ["/var/log/okham/audit", "/var/lib/okham/rollback"].map(PathBuf::from);
    assert_eq!(Scopes::default().shared(root).unwrap(), both);
    run(
        "btrfs",
        &["-q", "subvolume", "create", pool.at("var/log/okham/audit")],
    );
    assert_eq!(Scopes::default().shared(root).unwrap(), both[1..]);
    assert!(Scopes::default().ready(root, Backend::Btrfs).is_err());
    run(
        "btrfs",
        &[
            "-q",
            "subvolume",
            "create",
            pool.at("var/lib/okham/rollback"),
        ],
    );
    assert!(Scopes::default().shared(root).unwrap().is_empty());
    assert_eq!(Scopes::default().ready(root, Backend::Btrfs), Ok(()));
}
