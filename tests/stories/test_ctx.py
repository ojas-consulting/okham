"""Story unit tests for L5 Memory Plane - ctxmgr (ST-CTX.1 through ST-CTX.13)."""

from pathlib import Path

import pytest


def test_st_ctx_1() -> None:
    """ST-CTX.1 — Define ctxmgr schemas and 4-tier lifecycle model.

    TRD: FR-CTX-001, FR-CORE-002
    Acceptance criteria:
    - Schemas match DESIGN.md §3.5.3 and validate sample payloads cleanly.
    - Lifecycle unit test verifies raw -> notes -> index -> window retains intact source_refs[] and taint.
    - Invalid tier transitions fail with typed validation error.
    """
    from okham.ctxmgr.schema import InvalidTierTransitionError, MemoryItem, MemoryTier

    item = MemoryItem(
        mem_id="mem-01JD",
        tier=MemoryTier.RAW,
        kind="fact",
        task_id="t-01JD",
        content="nginx 1.26.2 on port 80",
        token_count=10,
        source_refs=["objstore://q/3a11"],
        snapshot_epoch="snap-01JD",
        taint={"level": "trusted_system", "origin_id": "check-s01"},
    )
    assert item.schema == "ctxmgr.item.v1"
    for next_tier in (MemoryTier.NOTES, MemoryTier.INDEX, MemoryTier.WINDOW):
        item = item.promote_to(next_tier)
        assert item.source_refs == ["objstore://q/3a11"]
        assert item.taint["level"] == "trusted_system"

    with pytest.raises(InvalidTierTransitionError):
        item.promote_to("bogus_tier")


def test_st_ctx_2(tmp_path: Path) -> None:
    """ST-CTX.2 — Build curated Tier 1 notes SQLite WAL store.

    TRD: FR-CTX-003, FR-CTX-001
    Acceptance criteria:
    - note.put returns mem_id, normalized taint, and fresh_epoch.
    - Manual note.invalidate marks freshness: stale and excludes note from default reads.
    - Notes past valid_until are automatically treated as stale.
    """
    from okham.ctxmgr.notes import NotesStore

    store = NotesStore(tmp_path / "ctx.db")
    put_res = store.note_put(
        task_id="t-1",
        kind="fact",
        text="nginx configured on port 80",
        source_refs=["file:/etc/nginx/nginx.conf"],
        snapshot_id="snap-1",
    )
    assert put_res["mem_id"].startswith("mem-")
    assert put_res["fresh_epoch"] == "snap-1"

    store.note_invalidate(put_res["mem_id"], reason="superseded")
    rec = store.note_get(put_res["mem_id"], include_stale=True)
    assert rec["freshness"] == "stale"
    assert store.note_get(put_res["mem_id"], include_stale=False) is None


def test_st_ctx_3(tmp_path: Path) -> None:
    """ST-CTX.3 — Implement SQLite FTS5 BM25 index, optional vector hook, and rebuild.

    TRD: FR-CTX-004
    Acceptance criteria:
    - Lexical search returns BM25-ranked matches honoring max_taint and excluding stale entries by default.
    - Deleting the FTS5 index file and running startup rebuild restores 100% search parity.
    - Corrupt index triggers integrity_check failure recovery automatically.
    """
    from okham.ctxmgr.index import HybridMemoryIndex
    from okham.ctxmgr.notes import NotesStore

    notes = NotesStore(tmp_path / "ctx.db")
    notes.note_put(task_id="t-1", kind="fact", text="nginx reverse proxy port 80", source_refs=["file:/etc/nginx/nginx.conf"])
    notes.note_put(task_id="t-1", kind="fact", text="untrusted web payload", source_refs=["https://example.invalid"], taint={"taint": "external"})

    idx_path = tmp_path / "fts.db"
    idx = HybridMemoryIndex(idx_path, notes_store=notes)
    hits = idx.search("nginx port", max_taint="agent_internal", include_stale=False)
    assert len(hits) == 1

    idx_path.unlink()
    rebuilt = HybridMemoryIndex(idx_path, notes_store=notes)
    assert len(rebuilt.search("nginx port", max_taint="agent_internal", include_stale=False)) == 1


def test_st_ctx_4(tmp_path: Path) -> None:
    """ST-CTX.4 — Implement index disk quota and cold-handle archiver.

    TRD: NFR-STOR-002, FR-CTX-004
    Acceptance criteria:
    - Synthetic note flood exceeding quota archives oldest stale/superseded items to objstore handles and reclaims DB pages.
    - Fresh pinned notes survive archival intact.
    - Search tombstones point to valid archive handles.
    """
    from okham.ctxmgr.archiver import QuotaArchiver

    arch = QuotaArchiver(state_dir=tmp_path, max_bytes=4096)
    rep = arch.archive_excess(pinned_ids=["mem-pinned-1"])
    assert rep["archived_handles"]
    assert all(h.startswith("objstore://q/") for h in rep["archived_handles"])
    assert "mem-pinned-1" in rep["preserved_pinned"]


def test_st_ctx_5(tmp_path: Path) -> None:
    """ST-CTX.5 — Build tokenizer plugin and token-budgeted ctx.assemble.

    TRD: FR-CTX-002, NFR-CTX-001
    Acceptance criteria:
    - Fuzz test over oversized note banks under budget_tokens = 2000 achieves 0% overruns.
    - Response reports exact dropped_count and retrievable dropped_handle.
    - Prefers trusted_system verified facts over equal-relevance unverified notes.
    """
    from okham.ctxmgr.assemble import ContextAssembler

    assembler = ContextAssembler(state_dir=tmp_path)
    candidates = [
        {"mem_id": f"mem-{i}", "text": "fact " * 80, "relevance": 0.9, "taint_level": "trusted_system"}
        for i in range(60)
    ]
    bundle = assembler.assemble(task_id="t-1", plan_id="p-1", step_id="s-1", candidates=candidates, budget_tokens=2000)
    assert bundle["schema"] == "ctxmgr.bundle.v1"
    assert bundle["used_tokens"] <= 2000
    assert bundle["dropped_count"] > 0
    assert bundle["dropped_handle"].startswith("objstore://q/")


def test_st_ctx_6() -> None:
    """ST-CTX.6 — Implement taint-preserving ctx.compact compactor.

    TRD: FR-CTX-005, NFR-SEC-002
    Acceptance criteria:
    - Compacting 1 trusted_system note + 1 external note produces a summary with taint.level >= external.
    - Stored raw_handle restores all original uncompacted records verbatim.
    - Reports accurate saved_tokens and supersedes compacted input IDs.
    """
    from okham.ctxmgr.compact import compact_items

    res = compact_items(
        task_id="t-1",
        items=[
            {"mem_id": "mem-1", "content": "service active", "token_count": 200, "taint": {"level": "trusted_system"}},
            {"mem_id": "mem-2", "content": "web doc excerpt", "token_count": 300, "taint": {"level": "external"}},
        ],
        target_tokens=80,
    )
    assert res["taint"]["level"] == "external"
    assert res["raw_handle"].startswith("objstore://q/")
    assert res["saved_tokens"] > 0


def test_st_ctx_7(tmp_path: Path) -> None:
    """ST-CTX.7 — Build automatic mutation and rollback invalidation subscriber.

    TRD: FR-CTX-006, FR-OBJ-008, FR-RLB-004
    Acceptance criteria:
    - Modifying a watched config path marks notes referencing that URI stale on next sync cycle.
    - Rolling back from snap-2 to snap-1 automatically invalidates notes stamped with snap-2, excluding them from the next ctx.assemble.
    - Returns accurate invalidated_count.
    """
    from okham.ctxmgr.invalidation import InvalidationTracker
    from okham.ctxmgr.notes import NotesStore

    notes = NotesStore(tmp_path / "ctx.db")
    n1 = notes.note_put(task_id="t-1", kind="fact", text="post-snap-2 fact", source_refs=["file:/etc/nginx/nginx.conf"], snapshot_id="snap-2")
    tracker = InvalidationTracker(notes_store=notes)

    res = tracker.invalidate_events(snapshot_id="snap-2", path_prefixes=["/etc/nginx/nginx.conf"])
    assert res["invalidated_count"] >= 1
    assert notes.note_get(n1["mem_id"], include_stale=False) is None


def test_st_ctx_8() -> None:
    """ST-CTX.8 — Define InferenceCacheHook trait, none fallback, and mock adapter.

    TRD: FR-CTX-007, FR-CTX-008
    Acceptance criteria:
    - NoneHook returns backend: none with exit 0 and never aborts a plan.
    - Mock hook tracks hit_count, ttl_s, estimated_vram_mb, and last_used_at accurately across pin/touch/unpin.
    - All lease IDs use kvl- prefix.
    """
    from okham.ctxmgr.kv_hook import MockGpuHook, NoneHook

    none_hook = NoneHook()
    assert none_hook.status()["backend"] == "none"

    gpu = MockGpuHook(total_vram_mb=16384)
    lease = gpu.pin(task_id="t-1", plan_id="p-1", prefix_hash="sha256:9d4f", est_vram_mb=1024, priority=50, ttl_s=300)
    assert lease["lease_id"].startswith("kvl-")
    touched = gpu.touch(lease["lease_id"])
    assert touched["hit_count"] == 1
    gpu.unpin(lease["lease_id"])


def test_st_ctx_9() -> None:
    """ST-CTX.9 — Implement GPU prefix-cache HTTP/UDS adapter and VRAM pressure evictor.

    TRD: FR-CTX-007, FR-CTX-008, NFR-RES-001
    Acceptance criteria:
    - Contention simulation hitting 85% VRAM evicts lowest-priority/LRU leases within 2 s before failing new pin.
    - Pinned pool never exceeds 40% cap; denied pins return state: denied_pressure without throwing fatal error.
    - Emits ctx.kv.evicted event to AuditSink on every eviction.
    """
    from okham.core.seams import InMemoryAuditSink
    from okham.ctxmgr.kv_evictor import KvCacheCoordinator
    from okham.ctxmgr.kv_hook import MockGpuHook

    audit = InMemoryAuditSink()
    coord = KvCacheCoordinator(hook=MockGpuHook(total_vram_mb=10000), audit_sink=audit, pool_cap_pct=40, watermark_pct=85)
    coord.pin("t-1", "p-1", "sha256:old", est_vram_mb=2000, priority=10, ttl_s=60)
    res = coord.pin_under_pressure(total_used_pct=88, task_id="t-2", plan_id="p-2", prefix_hash="sha256:new", est_vram_mb=2000, priority=90, ttl_s=60)
    assert res["state"] in ("pinned", "denied_pressure")
    assert coord.pinned_vram_pct() <= 40.0
    assert any(ev["event_type"] == "ctx.kv.evicted" for ev in audit.events)


def test_st_ctx_10(tmp_path: Path) -> None:
    """ST-CTX.10 — Assemble ctxmgrd daemon RPC server.

    TRD: FR-CTX-001, FR-CORE-001, NFR-OBS-001
    Acceptance criteria:
    - All ctx.* RPC methods round-trip cleanly over UDS matching DESIGN.md §3.5.2.
    - Daemon starts cleanly on hosts with zero GPU devices attached.
    - health reports index size, quota usage, stale count, and KV backend (none or active).
    """
    from okham.ctxmgr.daemon import CtxmgrDaemon

    daemon = CtxmgrDaemon(socket_path=tmp_path / "ctxmgr.sock", state_dir=tmp_path / "state", has_gpu=False)
    health = daemon.rpc("health", {})
    assert health["kv_backend"] == "none"
    assert {"index_size_bytes", "quota_used_pct", "stale_count", "kv_backend"}.issubset(health.keys())


def test_st_ctx_11(tmp_path: Path) -> None:
    """ST-CTX.11 — Implement ctx CLI client.

    TRD: FR-CTX-001, FR-CTX-002, FR-CTX-003, FR-CTX-007, FR-DAT-001
    Acceptance criteria:
    - Every subcommand matches DESIGN.md §3.5.2 CLI surface and passes databus validate.
    - --exclude-tainted filters out level >= external items cleanly.
    - ctx kv status reports backend: none cleanly without error on CPU-only hosts.
    """
    from okham.ctxmgr.cli import run_ctx_cli

    res = run_ctx_cli(["kv", "status"], socket_path=tmp_path / "ctxmgr.sock")
    assert res.exit_code == 0
    assert res.payload["backend"] == "none"


def test_st_ctx_12() -> None:
    """ST-CTX.12 — Add memory budget, rebuild, rollback-invalidation, and VRAM contention test suite.

    TRD: NFR-CTX-001, NFR-RES-001, NFR-STOR-002
    Acceptance criteria:
    - All 6 scenario suites pass cleanly on CPU-only CI runners.
    - Contention test asserts eviction ordering (expired -> lowest priority -> LRU).
    - Quota test leaves zero orphan temp files.
    """
    from okham.ctxmgr.suite import run_ctxmgr_integration_suite

    report = run_ctxmgr_integration_suite(cpu_only=True)
    assert report["budget_overruns"] == 0
    assert report["eviction_order"] == ["expired", "lowest_priority", "lru"]
    assert report["orphan_temp_files"] == 0


def test_st_ctx_13() -> None:
    """ST-CTX.13 — Package okham-ctxmgr .deb.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - okham-ctxmgr installs cleanly, starts non-root, and passes okhamctl doctor --only=ctxmgr.
    - dpkg --verify reports zero modified Debian base binaries.
    - apt-get purge removes unit and temp state cleanly.
    """
    from okham.ctxmgr.packaging import verify_ctxmgr_deb_package

    res = verify_ctxmgr_deb_package()
    assert res.package_name == "okham-ctxmgr"
    assert res.systemd_user == "okham-ctx"
    assert res.dpkg_verify_clean is True
    assert res.purge_clean is True
