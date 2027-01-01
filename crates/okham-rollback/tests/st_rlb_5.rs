//! ST-RLB.5 — any other file system, ext4 for example: copies to try something in, and no undo.
//!
//! Acceptance criteria (STORIES.md):
//! - `is_degraded()` returns `true` and every snapshot record stamps `degraded: true`.
//! - Clone create/diff/destroy pass on plain ext4/tmpfs temp dirs.
//! - Full-system root rollback request rejects explicitly unless preview mode is specified.
//!
//! There is no snapshot that a record could be about, and a record that says otherwise is
//! refused. The preview is a clone. `live_overlay.rs` does the second point with the real ones.

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::{CloneId, SnapshotId};
use okham_core::seams::mock::InMemoryCloneBackend;
use okham_core::seams::{CloneBackend, CloneCommand};
use okham_rollback::driver::{Backend, Change, DriverError, StorageDriver};
use okham_rollback::overlay::Overlay;
use okham_rollback::scope::Scopes;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn driver() -> (Overlay, Arc<InMemoryCloneBackend>) {
    let clones = Arc::new(InMemoryCloneBackend::default());
    let backend = Arc::clone(&clones) as Arc<dyn CloneBackend>;
    (Overlay::new(backend, &std::env::temp_dir()), clones)
}

#[test]
fn it_never_says_that_something_can_be_undone() {
    let (driver, _) = driver();
    assert_eq!(
        (driver.backend(), driver.is_degraded()),
        (Backend::Overlayfs, true)
    );
    let scopes = Scopes::default().list().to_vec();
    let id = SnapshotId::generate();
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    for refused in [
        driver.snapshot_create(&id, &scopes).map(|_| ()),
        driver.snapshot_restore(id.as_str(), &scopes).map(|_| ()),
        driver.snapshot_restore(&clone, &["/".into()]).map(|_| ()),
        driver
            .clone_create(&CloneId::generate(), Some(id.as_str()))
            .map(|_| ()),
    ] {
        let error = refused.unwrap_err();
        assert!(matches!(error, DriverError::Unsupported(_)), "{error}");
        // It says what is possible instead.
        let text = error.to_string();
        assert!(text.contains("undo") && text.contains("clone"), "{text}");
    }
    assert_eq!(
        driver.snapshot_delete(id.as_str()),
        Err(DriverError::NotFound(id.to_string()))
    );
    // Whoever asks what an undo would miss hears: everything.
    assert_eq!(driver.uncovered(&scopes).unwrap(), scopes);
}

#[test]
fn a_clone_shows_what_a_command_would_change() {
    let (driver, clones) = driver();
    let clone = driver.clone_create(&CloneId::generate(), None).unwrap();
    assert_eq!(driver.snapshot_diff(&clone, None).unwrap(), []);
    let command = CloneCommand {
        argv: ["touch", "/etc/new"].map(String::from).to_vec(),
        ..CloneCommand::default()
    };
    clones
        .exec(&CloneId::parse(&clone).unwrap(), &command)
        .unwrap();
    let new = [Change::Added("/etc/new".into())];
    assert_eq!(driver.snapshot_diff(&clone, None).unwrap(), new);
    assert!(driver.snapshot_diff(&clone, Some(&clone)).is_err());
    // Only a command in it can look into it.
    let error = driver.path_in(&clone, Path::new("/etc/new")).unwrap_err();
    assert!(matches!(error, DriverError::Unsupported(_)), "{error}");

    let done = driver
        .clone_promote(&clone, &[PathBuf::from("/etc")])
        .unwrap();
    assert_eq!((done.reboot_required, done.replaced), (false, None));
    driver.clone_destroy(&clone).unwrap();
    let gone = Err(DriverError::NotFound(clone.clone()));
    assert_eq!(driver.clone_destroy(&clone), gone);
    assert!(matches!(
        driver.snapshot_diff(&clone, None),
        Err(DriverError::NotFound(_))
    ));
    for wrong in ["", "x", "clone-x", "../x"] {
        assert_eq!(
            driver.clone_destroy(wrong),
            Err(DriverError::NotFound(wrong.into()))
        );
    }
}

#[test]
fn the_disk_says_how_full_it_is() {
    let usage = driver().0.usage().unwrap();
    assert!(usage.total > 0 && usage.free <= usage.total);
}
