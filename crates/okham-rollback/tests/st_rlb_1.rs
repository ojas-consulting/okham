//! ST-RLB.1 — the records about snapshots, and what a file system has to be able to do.
//!
//! Acceptance criteria (STORIES.md):
//! - Schemas match `DESIGN.md` §3.4.3 and validate sample payloads cleanly.
//! - `StorageDriver` trait supports both `degraded: false` (CoW) and `degraded: true`
//!   (overlayfs) modes.
//! - Unit tests verify default GC policy values (`keep_last_n_per_task: 20`, `high: 85%`,
//!   `low: 70%`).

#![allow(clippy::expect_used, clippy::unwrap_used)] // panicking on bad input is the point of a test
#![cfg(target_os = "linux")]

use okham_core::ids::{CloneId, SnapshotId};
use okham_core::ipc::{parse_json, to_json_string, Json};
use okham_databus::registry::Registry;
use okham_rollback::driver::{Backend, Change, DriverError, Restored, StorageDriver, Usage};
use okham_rollback::policy::GcPolicy;
use okham_rollback::snapshot::{CheckOutcome, Kind, Snapshot};
use std::path::{Path, PathBuf};

/// The JSON block of `DESIGN.md` that has `marker`, with ids that are complete.
fn sample(marker: &str) -> Json {
    let design = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../DESIGN.md");
    let design = std::fs::read_to_string(design).unwrap();
    let mut blocks = design.split("```json\n").skip(1);
    let block = blocks.find(|block| block.split("```").next().unwrap().contains(marker));
    let block = block.unwrap().split("```").next().unwrap();
    let body = "01JD0000000000000000000000";
    let block = block.replace("01JD...", body).replace("01JC...", body);
    parse_json(&block).unwrap()
}

/// `json` with one field changed.
fn with(json: &Json, key: &str, value: Json) -> Json {
    let Json::Object(mut fields) = json.clone() else {
        panic!("not an object")
    };
    fields.retain(|(name, _)| name != key);
    fields.push((key.to_string(), value));
    Json::Object(fields)
}

fn valid(schema: &str, json: &Json) -> bool {
    let schemas = Registry::load(None).unwrap();
    let schema = schemas.get(schema).unwrap();
    schema.check(json).is_ok()
}

const SNAPSHOT: &str = "rollback.snapshot.v1";
const POLICY: &str = "rollback.gc_policy.v1";

#[test]
fn the_samples_of_the_design_are_valid_and_come_back_the_same() {
    let json = sample("\"schema\": \"rollback.snapshot.v1\"");
    assert!(valid(SNAPSHOT, &json));
    let snapshot = Snapshot::from_json(&json).unwrap();
    assert_eq!(snapshot.kind, Kind::PreStep);
    assert_eq!(snapshot.check_outcome, CheckOutcome::Passed);
    assert_eq!(snapshot.backend, Backend::Btrfs);
    assert_eq!(to_json_string(&snapshot.to_json()), to_json_string(&json));

    let json = sample("\"keep_last_n_per_task\"");
    assert!(valid(POLICY, &json));
    let policy = GcPolicy::from_json(&json).unwrap();
    assert_eq!(to_json_string(&policy.to_json()), to_json_string(&json));
}

#[test]
fn a_snapshot_by_hand_belongs_to_no_task() {
    let mut json = sample("\"schema\": \"rollback.snapshot.v1\"");
    for key in [
        "parent_id",
        "task_id",
        "plan_id",
        "step_id",
        "nix_generation",
        "expires_at",
    ] {
        json = with(&json, key, Json::Null);
    }
    let json = with(&json, "kind", "manual".into());
    assert!(valid(SNAPSHOT, &json));
    let snapshot = Snapshot::from_json(&json).unwrap();
    assert_eq!(
        (snapshot.task_id.as_ref(), snapshot.expires_at.as_ref()),
        (None, None)
    );
    assert!(valid(SNAPSHOT, &snapshot.to_json()));
}

#[test]
fn a_wrong_snapshot_is_refused_and_the_field_is_named() {
    let good = sample("\"schema\": \"rollback.snapshot.v1\"");
    for (key, value) in [
        ("schema", "rollback.snapshot.v2".into()),
        ("snapshot_id", "clone-01JD0000000000000000000000".into()),
        ("backend", "ext4".into()),
        ("kind", "whenever".into()),
        ("check_outcome", "fine".into()),
        ("scopes", "/etc".into()),
        ("scopes", Json::Array(vec!["etc".into()])),
        ("scopes", Json::Array(vec!["/etc/../root".into()])),
        ("exclusive_bytes", Json::from(-1)),
        ("created_at", Json::Null),
        ("degraded", "no".into()),
    ] {
        let error = Snapshot::from_json(&with(&good, key, value.clone())).unwrap_err();
        assert!(error.contains(key), "{key} {value:?}: {error}");
    }
}

/// `overlayfs` cannot bring back a system after a crash. No record may say that it can.
#[test]
fn only_a_real_snapshot_may_say_that_it_is_not_degraded() {
    let good = sample("\"schema\": \"rollback.snapshot.v1\"");
    let overlay = with(&good, "backend", "overlayfs".into());
    let error = Snapshot::from_json(&overlay).unwrap_err();
    assert!(error.contains("degraded"), "{error}");
    let honest = with(&overlay, "degraded", true.into());
    assert!(Snapshot::from_json(&honest).unwrap().degraded);
}

#[test]
fn the_policy_that_nobody_changed() {
    let policy = GcPolicy::default();
    assert_eq!(policy.keep_last_n_per_task, 20);
    assert_eq!(
        (policy.high_watermark_pct, policy.low_watermark_pct),
        (85, 70)
    );
    assert_eq!(policy.passed_ttl_s, 7 * 24 * 3600);
    assert_eq!(policy.failed_ttl_s, 24 * 3600);
    assert_eq!(policy.speculative_ttl_s, 3600);
    assert!(policy.protect_pinned && policy.protect_pending_merge);
    assert_eq!(
        policy,
        GcPolicy::from_json(&sample("\"keep_last_n_per_task\"")).unwrap()
    );
}

#[test]
fn a_policy_that_could_not_work_is_refused() {
    let good = GcPolicy::default().to_json();
    for (key, value) in [
        ("low_watermark_pct", 85),
        ("low_watermark_pct", 90),
        ("high_watermark_pct", 93),
        ("high_watermark_pct", 101),
        ("low_watermark_pct", 0),
        ("passed_ttl_s", -1),
    ] {
        let error = GcPolicy::from_json(&with(&good, key, Json::from(value))).unwrap_err();
        assert!(
            error.contains("watermark") || error.contains(key),
            "{key}: {error}"
        );
    }
    let unknown = with(&good, "keep_all", true.into());
    assert!(GcPolicy::from_json(&unknown)
        .unwrap_err()
        .contains("keep_all"));
}

/// One of each kind, without a file system.
struct Paper(Backend);

impl StorageDriver for Paper {
    fn backend(&self) -> Backend {
        self.0
    }
    fn reference(&self, id: &SnapshotId) -> String {
        id.to_string()
    }

    fn snapshot_create(&self, id: &SnapshotId, _: &[PathBuf]) -> Result<String, DriverError> {
        Ok(format!("snaps/{id}"))
    }
    fn path_in(&self, reference: &str, path: &Path) -> Result<PathBuf, DriverError> {
        Ok(Path::new("/pool").join(reference).join(path))
    }
    fn uncovered(&self, _: &[PathBuf]) -> Result<Vec<PathBuf>, DriverError> {
        Ok(Vec::new())
    }
    fn snapshot_restore(&self, _: &str, _: &[PathBuf]) -> Result<Restored, DriverError> {
        match self.is_degraded() {
            true => Err(DriverError::Unsupported("no snapshots here".to_string())),
            false => Ok(Restored {
                reboot_required: true,
                replaced: None,
            }),
        }
    }
    fn snapshot_delete(&self, _: &str) -> Result<(), DriverError> {
        Ok(())
    }
    fn snapshot_diff(&self, _: &str, _: Option<&str>) -> Result<Vec<Change>, DriverError> {
        Err(DriverError::Unsupported("compare the files".to_string()))
    }
    fn clone_create(&self, id: &CloneId, _: Option<&str>) -> Result<String, DriverError> {
        Ok(format!("clones/{id}"))
    }
    fn clone_promote(&self, _: &str, _: &[PathBuf]) -> Result<Restored, DriverError> {
        Err(DriverError::Busy("/etc".to_string()))
    }
    fn clone_destroy(&self, reference: &str) -> Result<u64, DriverError> {
        Err(DriverError::NotFound(reference.to_string()))
    }
    fn usage(&self) -> Result<Usage, DriverError> {
        Ok(Usage {
            total: 1000,
            free: 145,
        })
    }
}

#[test]
fn both_kinds_of_file_system_fit_the_same_trait() {
    let drivers = [Backend::Btrfs, Backend::Zfs, Backend::Overlayfs];
    let drivers = drivers.map(|backend| Box::new(Paper(backend)) as Box<dyn StorageDriver>);
    let degraded = drivers.each_ref().map(|driver| driver.is_degraded());
    assert_eq!(degraded, [false, false, true]);
    let id = SnapshotId::generate();
    for driver in &drivers {
        let reference = driver.snapshot_create(&id, &["/etc".into()]).unwrap();
        let restored = driver.snapshot_restore(&reference, &["/etc".into()]);
        assert_eq!(restored.is_err(), driver.is_degraded());
        // Rounded up: 85.1 % is above a watermark of 85.
        assert_eq!(driver.usage().unwrap().used_pct(), 86);
    }
    assert_eq!(
        Usage { total: 0, free: 0 }.used_pct(),
        100,
        "a pool that does not say"
    );
}
