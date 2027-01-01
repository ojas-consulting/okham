//! ST-RLB.5 with the real clones, on the file system that `/var/tmp` is on, and on a tmpfs.
//! Needs root, systemd and a `planbusd`: that of the package, or the one in `OKHAM_PROGRAM`.
//!
//! ```text
//! cargo test -p okham-rollback --test live_overlay -- --ignored
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::CloneId;
use okham_core::seams::{CloneBackend, CloneCommand};
use okham_planbus::clone::OverlayClones;
use okham_planbus::runner::SystemdRunner;
use okham_rollback::driver::{Change, StorageDriver};
use okham_rollback::overlay::Overlay;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
#[ignore = "needs root, systemd and a planbusd"]
fn a_clone_on_any_file_system_is_made_compared_and_removed() {
    let id = std::process::id();
    fs::create_dir_all("/srv/rlb5").unwrap();
    fs::write("/srv/rlb5/old", "one").unwrap();
    fs::write("/srv/rlb5/gone", "one").unwrap();
    for home in ["/var/tmp", "/tmp"] {
        let home = PathBuf::from(format!("{home}/rlb5-{id}"));
        let runner = Arc::new(SystemdRunner { objstore: None });
        let program = std::env::var_os("OKHAM_PROGRAM")
            .map_or_else(|| "/usr/libexec/okham/planbusd".into(), PathBuf::from);
        let clones = Arc::new(OverlayClones::open(&home, runner, &program).unwrap());
        let driver = Overlay::new(Arc::clone(&clones) as Arc<dyn CloneBackend>, &home);
        let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
        let script = "echo two > /srv/rlb5/old; rm /srv/rlb5/gone; echo one > /srv/rlb5/new";
        let command = CloneCommand {
            argv: ["/bin/sh", "-c", script].map(String::from).to_vec(),
            ..CloneCommand::default()
        };
        let done = clones
            .exec(&CloneId::parse(&clone).unwrap(), &command)
            .unwrap();
        assert_eq!(done.exit_code, 0, "{}", done.output);
        assert_eq!(fs::read_to_string("/srv/rlb5/old").unwrap(), "one\n".trim());
        let at = |name: &str| PathBuf::from("/srv/rlb5").join(name);
        assert_eq!(
            driver.snapshot_diff(&clone, None).unwrap(),
            [
                Change::Added(at("new")),
                Change::Modified(at("old")),
                Change::Deleted(at("gone")),
            ],
            "{}",
            home.display()
        );
        assert!(driver.clone_destroy(&clone).unwrap() > 0);
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
        fs::remove_dir(&home).unwrap();
    }
    fs::remove_dir_all("/srv/rlb5").unwrap();
}
