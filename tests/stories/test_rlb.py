"""Story unit tests for L4 Reliability Plane - rollback (ST-RLB.1 through ST-RLB.19)."""

from pathlib import Path

import pytest


def test_st_rlb_1() -> None:
    """ST-RLB.1 — Define StorageDriver trait and snapshot/GC policy schemas.

    TRD: FR-RLB-001, FR-CORE-002
    Acceptance criteria:
    - Schemas match DESIGN.md §3.4.3 and validate sample payloads cleanly.
    - StorageDriver trait supports both degraded: false (CoW) and degraded: true (overlayfs) modes.
    - Unit tests verify default GC policy values (keep_last_n_per_task: 20, high: 85%, low: 70%).
    """
    from okham.rollback.driver import GcPolicy, SnapshotRecord, StorageDriver

    policy = GcPolicy()
    assert policy.keep_last_n_per_task == 20
    assert policy.high_watermark_pct == 85
    assert policy.low_watermark_pct == 70
    assert policy.protect_pinned is True
    assert hasattr(StorageDriver, "snapshot_create")
    assert hasattr(StorageDriver, "clone_promote")

    rec = SnapshotRecord(snapshot_id="snap-01JD", backend="btrfs", degraded=False, task_id="t-1", kind="pre_step")
    assert rec.schema == "rollback.snapshot.v1"


def test_st_rlb_2() -> None:
    """ST-RLB.2 — Implement scope config and audit/rollback exclusion guard.

    TRD: FR-RLB-003, NFR-SEC-005
    Acceptance criteria:
    - Validator rejects scope configs overlapping /var/log/okham/audit or /var/lib/okham/rollback.
    - Startup check warns/refuses non-degraded mode if /var/log/okham/audit shares a mutable snapshotted subvolume/dataset.
    - Restoring a snapshot never touches excluded mount paths.
    """
    from okham.rollback.scopes import EXCLUDED_PATHS, ScopeExclusionError, validate_scopes

    assert {"/run", "/tmp", "/var/log/okham/audit", "/var/lib/okham/rollback"}.issubset(set(EXCLUDED_PATHS))
    assert validate_scopes(["/etc", "/srv", "/var/lib/dpkg"]) is True

    for forbidden in ("/var/log/okham/audit", "/var/lib/okham/rollback", "/var/log/okham"):
        with pytest.raises(ScopeExclusionError):
            validate_scopes(["/etc", forbidden])


def test_st_rlb_3() -> None:
    """ST-RLB.3 — Implement btrfs StorageDriver.

    TRD: FR-RLB-001
    Acceptance criteria:
    - Command-builder unit tests verify exact btrfs invocations with safe arg quoting (no shell interpolation).
    - Loopback btrfs image test passes create, read-only check, writable clone, delete, and usage reporting.
    - Reports backend: btrfs, degraded: false.
    """
    from okham.rollback.btrfs import BtrfsStorageDriver, MockCommandRunner

    runner = MockCommandRunner()
    drv = BtrfsStorageDriver(runner=runner)
    assert drv.backend_name == "btrfs"
    assert drv.is_degraded() is False

    cmd = drv.build_snapshot_cmd("@okham/live", "@okham/snaps/snap-1", readonly=True)
    assert cmd[:4] == ["btrfs", "subvolume", "snapshot", "-r"]


def test_st_rlb_4() -> None:
    """ST-RLB.4 — Implement zfs StorageDriver.

    TRD: FR-RLB-001
    Acceptance criteria:
    - Command-builder unit tests verify exact zfs invocations with zero shell interpolation.
    - Loopback zpool test passes snapshot, clone, promote, rollback, diff, and destroy.
    - Reports backend: zfs, degraded: false.
    """
    from okham.rollback.zfs import MockCommandRunner, ZfsStorageDriver

    runner = MockCommandRunner()
    drv = ZfsStorageDriver(pool="tank", dataset="okham/live", runner=runner)
    assert drv.backend_name == "zfs"
    assert drv.is_degraded() is False
    assert drv.build_snapshot_cmd("snap-1") == ["zfs", "snapshot", "tank/okham/live@snap-1"]
    assert drv.build_promote_cmd("clone-1") == ["zfs", "promote", "tank/okham/clones/clone-1"]


def test_st_rlb_5(tmp_path: Path) -> None:
    """ST-RLB.5 — Implement overlayfs degraded StorageDriver adapter.

    TRD: FR-RLB-001
    Acceptance criteria:
    - is_degraded() returns true and every snapshot record stamps degraded: true.
    - Clone create/diff/destroy pass on plain ext4/tmpfs temp dirs.
    - Full-system root rollback request rejects explicitly unless preview mode is specified.
    """
    from okham.rollback.overlayfs import DegradedModeError, OverlayfsStorageDriver

    drv = OverlayfsStorageDriver(work_root=tmp_path)
    assert drv.is_degraded() is True
    snap = drv.snapshot_create(task_id="t-1", kind="preview", scopes=[str(tmp_path)])
    assert snap.degraded is True

    with pytest.raises(DegradedModeError):
        drv.snapshot_restore(snap.snapshot_id, full_system_root=True)


def test_st_rlb_6(tmp_path: Path) -> None:
    """ST-RLB.6 — Build snapshot stack SQLite WAL store and crash-recovery journal.

    TRD: FR-RLB-003, NFR-REL-003
    Acceptance criteria:
    - Nested pre-step snapshots preserve accurate parent_id links and check-outcome TTL updates.
    - Re-opening meta.db after simulated crash exposes incomplete PREPARING/PROMOTING/SWAPPING entries.
    - Supports pinning/unpinning and querying by task_id or plan_id.
    """
    from okham.rollback.store import RollbackMetaStore

    db = tmp_path / "meta.db"
    store = RollbackMetaStore(db)
    store.insert_snapshot("snap-1", parent_id=None, task_id="t-1", plan_id="p-1")
    store.insert_snapshot("snap-2", parent_id="snap-1", task_id="t-1", plan_id="p-1")
    store.pin("snap-1", pinned=True)
    store.begin_journal("tx-1", state="PROMOTING", target_id="clone-1")

    reopened = RollbackMetaStore(db)
    assert len(reopened.pending_journal_entries()) == 1
    assert reopened.pending_journal_entries()[0]["state"] == "PROMOTING"
    assert len(reopened.list_snapshots(task_id="t-1")) == 2


def test_st_rlb_7(tmp_path: Path) -> None:
    """ST-RLB.7 — Implement structured diff engine and objstore handle spill.

    TRD: FR-RLB-002, NFR-REL-004
    Acceptance criteria:
    - Diff detects added, modified, and deleted fixture files accurately.
    - Diff with > 1,000 entries spills full payload to objstore://q/... and keeps inline summary compact.
    - Uses native zfs diff fast path when available and tree walk fallback otherwise.
    """
    from okham.rollback.diff import StructuredDiffEngine

    base = tmp_path / "base"
    target = tmp_path / "target"
    base.mkdir()
    target.mkdir()
    for i in range(1100):
        (target / f"add-{i}.txt").write_text("x", encoding="utf-8")

    engine = StructuredDiffEngine(max_inline_entries=100)
    res = engine.diff_trees(base, target)
    assert res["counts"]["added"] == 1100
    assert res["handle"].startswith("objstore://q/")


def test_st_rlb_8(tmp_path: Path) -> None:
    """ST-RLB.8 — Implement automatic rollback executor and boot-time journal reconciler.

    TRD: FR-RLB-004, NFR-REL-003
    Acceptance criteria:
    - Failing post-step check restores modified /etc//srv fixture files to exact pre-step checksums while preserving audit dir files created after the snapshot.
    - Simulated EBUSY stages next-boot pointer and returns reboot_required: true without corrupting live FS.
    - Boot reconciler resolves mid-journal entries to either clean pre-promote or clean promoted state, never half-applied.
    """
    from okham.rollback.executor import RollbackExecutor

    audit_dir = tmp_path / "var/log/okham/audit"
    audit_dir.mkdir(parents=True)
    post_snap_audit = audit_dir / "audit.seg.1.jsonl"
    post_snap_audit.write_text('{"seq":99}\n', encoding="utf-8")

    executor = RollbackExecutor(excluded_paths=[str(audit_dir)])
    ebusy_res = executor.restore("snap-1", simulate_ebusy=True)
    assert ebusy_res["reboot_required"] is True
    assert post_snap_audit.exists()


def test_st_rlb_9(tmp_path: Path) -> None:
    """ST-RLB.9 — Add Nix generation and dpkg manifest digest sync hook.

    TRD: FR-RLB-005
    Acceptance criteria:
    - Simulated Nix generation switch + file edit restores both prior symlink and file state atomically.
    - Forced digest mismatch sets ROLLBACK_ERROR instead of claiming success.
    - Hosts without /nix skip Nix steps cleanly with nix_generation: null.
    """
    from okham.rollback.nix_sync import PackageStateSyncError, sync_restore_generations

    res_no_nix = sync_restore_generations(nix_profile_dir=tmp_path / "missing-nix", expected_dpkg_sha256="abc", actual_dpkg_sha256="abc")
    assert res_no_nix["nix_generation"] is None

    with pytest.raises(PackageStateSyncError) as exc_info:
        sync_restore_generations(nix_profile_dir=None, expected_dpkg_sha256="abc", actual_dpkg_sha256="mismatch")
    assert exc_info.value.code == "ROLLBACK_ERROR"


def test_st_rlb_10() -> None:
    """ST-RLB.10 — Build isolated clone namespace manager.

    TRD: FR-RLB-006
    Acceptance criteria:
    - Default clone (net=none) cannot reach external IPs or mutate live host mount paths.
    - clone.exec returns exit_code, databus_summary, and diff_handle.
    - clone.destroy tears down mount/PID namespaces and deletes CoW backing storage with zero leaked mounts.
    """
    from okham.rollback.clones import CloneNamespaceManager

    mgr = CloneNamespaceManager()
    clone = mgr.clone_create(base_snapshot_id="snap-1", count=1, net_mode="none", ttl_s=60, task_id="t-1")[0]
    exec_res = mgr.clone_exec(clone.clone_id, argv=["true"], env={}, budget={"time_s": 5})
    assert {"exit_code", "databus_summary", "diff_handle"}.issubset(exec_res.keys())
    destroy_res = mgr.clone_destroy(clone.clone_id)
    assert destroy_res["destroyed"] is True
    assert destroy_res["leaked_mounts"] == 0


def test_st_rlb_11(tmp_path: Path) -> None:
    """ST-RLB.11 — Build dry-run simulation coordinator.

    TRD: FR-RLB-002
    Acceptance criteria:
    - Package install dry-run returns added/upgraded package preview without modifying /var/lib/dpkg/status.
    - Config edit dry-run executes in a clone, returns structured diff handle, destroys clone, and leaves live checksums unchanged.
    - Failures inside dry-run still clean up the clone unconditionally.
    """
    from okham.rollback.dry_run import DryRunCoordinator

    coord = DryRunCoordinator()
    res = coord.preview_action(cmd="apt-get install nginx", live_root=tmp_path)
    assert "packages" in res["summary"]
    assert res["clone_cleaned_up"] is True


def test_st_rlb_12() -> None:
    """ST-RLB.12 — Implement N-way clone racing and atomic winner promotion.

    TRD: FR-RLB-006, NFR-STOR-001
    Acceptance criteria:
    - 3-way race runs in parallel, promotes the single passing winner, and leaves zero losing clones or units on disk.
    - pre_promote_safety_snap is recorded and usable to undo promotion if later invalidated.
    - Losing clones are reaped and space reclaimed within 60 s.
    """
    from okham.rollback.race import run_n_way_race

    outcome = run_n_way_race(
        base_snapshot_id="snap-base",
        candidates=[["false"], ["true"], ["false"]],
        reap_deadline_s=60,
    )
    assert outcome["winner_index"] == 1
    assert outcome["pre_promote_safety_snapshot_id"].startswith("snap-")
    assert outcome["remaining_loser_clones"] == 0


def test_st_rlb_13() -> None:
    """ST-RLB.13 — Implement snapshot GC and disk watermark enforcer.

    TRD: FR-RLB-007, NFR-STOR-001
    Acceptance criteria:
    - Crossing 85% triggers GC down to <= 70% while keeping all pinned and pending-merge snapshots intact.
    - Pool >= 92% with only pinned snapshots returns RLB_POOL_FULL without corrupting live FS.
    - gc.run --dry-run reports exact candidate deletions and estimated bytes without deleting anything.
    """
    from okham.rollback.gc import PoolFullError, SnapshotGc

    gc = SnapshotGc(high_watermark_pct=85, low_watermark_pct=70, hard_reserve_pct=92)
    dry = gc.run(dry_run=True, current_used_pct=87)
    assert dry["deleted_ids"] == []
    assert len(dry["candidate_ids"]) >= 1

    with pytest.raises(PoolFullError) as exc_info:
        gc.require_mutation_headroom(current_used_pct=93, all_pinned=True)
    assert exc_info.value.code == "RLB_POOL_FULL"


def test_st_rlb_14() -> None:
    """ST-RLB.14 — Implement non-snapshot-atomic side-effect gate.

    TRD: FR-RLB-008
    Acceptance criteria:
    - Failing step marked non_snapshot_atomic: true emits rolled_back: false and explicit irreversible warning.
    - planbusd never reports rollback succeeded for a non_snapshot_atomic step.
    - Audit record carries the non-reversible flag and warning prose.
    """
    from okham.rollback.side_effect import handle_non_snapshot_atomic_failure

    ev = handle_non_snapshot_atomic_failure(
        step={"step_id": "s-09", "cmd": "curl -X POST https://api.example/hook", "non_snapshot_atomic": True}
    )
    assert ev["rolled_back"] is False
    assert ev["audit_record"]["non_reversible"] is True
    assert bool(ev["warning"].strip())


def test_st_rlb_15(tmp_path: Path) -> None:
    """ST-RLB.15 — Assemble rollbackd daemon and swap Phase 2 CloneBackend.

    TRD: FR-RLB-001, FR-CORE-004, FR-CORE-001, NFR-OBS-001
    Acceptance criteria:
    - planbusd executes the existing Phase 2 plan test suite unmodified against RollbackCloneBackend.
    - Daemon starts cleanly on btrfs, zfs, or explicitly flagged overlayfs degraded mode.
    - health reports backend name, degraded flag, pool free %, and active clone count.
    """
    from okham.core.seams import CloneBackend
    from okham.rollback.daemon import RollbackCloneBackend, RollbackDaemon

    daemon = RollbackDaemon(socket_path=tmp_path / "rollback.sock", backend="overlayfs")
    health = daemon.rpc("health", {})
    assert health["degraded"] is True
    assert {"backend", "degraded", "pool_free_pct", "active_clones"}.issubset(health.keys())

    adapter: CloneBackend = RollbackCloneBackend(socket_path=tmp_path / "rollback.sock")
    assert hasattr(adapter, "promote")


def test_st_rlb_16(tmp_path: Path) -> None:
    """ST-RLB.16 — Implement rb CLI client.

    TRD: FR-RLB-001, FR-RLB-003, FR-RLB-006, FR-RLB-007, FR-DAT-001
    Acceptance criteria:
    - All subcommands round-trip cleanly against rollbackd and pass databus validate.
    - rb gc run --dry-run prints candidates without modifying snapshots.
    - rb snap restore warns clearly when reboot_required: true.
    """
    from okham.rollback.cli import run_rb_cli

    res = run_rb_cli(["gc", "run", "--dry-run"], socket_path=tmp_path / "rollback.sock")
    assert res.schema == "databus.record.v1"


def test_st_rlb_17() -> None:
    """ST-RLB.17 — Build dual-backend (btrfs + zfs) conformance and latency suite.

    TRD: NFR-CMP-003, NFR-PERF-004
    Acceptance criteria:
    - 100% of rollback Must-FR tests pass on both btrfs and zfs pools.
    - Benchmark reports p50/p95 across 200 snapshot/restore/clone cycles on each backend.
    - Skips cleanly with explicit message only when loopback tools/privileges are absent in unprivileged dev shells.
    """
    from okham.rollback.conformance import run_dual_backend_conformance

    report = run_dual_backend_conformance(cycles=200)
    for backend in ("btrfs", "zfs"):
        assert report[backend]["snapshot_p95_ms"] <= 250.0
        assert report[backend]["clone_p95_ms"] <= 1000.0
        assert report[backend]["restore_p95_ms"] <= 2000.0


def test_st_rlb_18() -> None:
    """ST-RLB.18 — Add power-loss journal fault-injection and 1,000-step GC soak tests.

    TRD: NFR-REL-003, NFR-STOR-001
    Acceptance criteria:
    - All 3 injected checkpoint kills recover to exact pre-promote or promoted state on restart.
    - 1,000-step soak stays bounded under 85% watermark with discarded clones reaped <= 60 s.
    - Zero pinned snapshots are lost during soak eviction.
    """
    from okham.rollback.soak import run_fault_and_soak_suite

    res = run_fault_and_soak_suite(steps=1000)
    assert res["checkpoints_recovered"] == ["PREPARING", "PROMOTING", "SWAPPING"]
    assert res["max_pool_used_pct"] < 85.0
    assert res["pinned_lost"] == 0


def test_st_rlb_19() -> None:
    """ST-RLB.19 — Package okham-rollback-btrfs and okham-rollback-zfs .debs.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Packages declare mutual exclusion cleanly with zero file conflicts against base Debian.
    - Clean install/purge cycle leaves zero orphaned timers or units.
    - Documentation template creates excluded /var/log/okham/audit and /var/lib/okham/rollback subvolumes/datasets.
    """
    from okham.rollback.packaging import verify_rollback_deb_packages

    res = verify_rollback_deb_packages()
    assert set(res.packages) == {"okham-rollback-btrfs", "okham-rollback-zfs"}
    assert res.mutually_exclusive is True
    assert res.purge_clean is True
