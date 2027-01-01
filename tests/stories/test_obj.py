"""Story unit tests for L1 Query Plane - objstore (ST-OBJ.1 through ST-OBJ.20)."""

import json
import socket
import time
from pathlib import Path

import pytest


def test_st_obj_1() -> None:
    """ST-OBJ.1 — Implement read-only SQLite engine wrapper and authorizer callback.

    TRD: FR-OBJ-001, FR-OBJ-006
    Acceptance criteria:
    - SELECT, WITH, and EXPLAIN queries return structured column metadata and rows.
    - DROP TABLE, INSERT, ATTACH, PRAGMA journal_mode=DELETE, and load_extension all fail with OBJ_QUERY_FORBIDDEN.
    - EXPLAIN returns the query plan and tables accessed without executing full scans.
    """
    from okham.objstore.sql import QueryForbiddenError, ReadOnlySqlEngine

    engine = ReadOnlySqlEngine()
    res = engine.execute("WITH x AS (SELECT 1 AS val) SELECT val FROM x")
    assert res.columns == ["val"]
    assert res.rows == [{"val": 1}]

    plan = engine.explain("SELECT path FROM files WHERE path LIKE '/etc/%'")
    assert "files" in plan.tables_accessed
    assert plan.executed_scan is False

    for bad_sql in (
        "DROP TABLE files",
        "INSERT INTO files VALUES ('a')",
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "PRAGMA journal_mode=DELETE",
        "SELECT load_extension('evil.so')",
    ):
        with pytest.raises(QueryForbiddenError) as exc_info:
            engine.execute(bad_sql)
        assert exc_info.value.code == "OBJ_QUERY_FORBIDDEN"


def test_st_obj_2() -> None:
    """ST-OBJ.2 — Add query timeout and bounded files scan validator.

    TRD: FR-OBJ-006
    Acceptance criteria:
    - Synthetic slow query aborts within timeout_ms + 250 ms returning OBJ_QUERY_TIMEOUT and a narrowing hint.
    - SELECT * FROM files without path prefix/depth/override is rejected before scanning /.
    - Scoped WHERE path LIKE '/etc/%' or name = 'x' with max_depth passes validation.
    """
    from okham.objstore.limits import QueryTimeoutError, UnboundedScanError, validate_files_query
    from okham.objstore.sql import ReadOnlySqlEngine

    with pytest.raises(UnboundedScanError):
        validate_files_query("SELECT * FROM files")

    assert validate_files_query("SELECT path FROM files WHERE path LIKE '/etc/%'") is True
    assert validate_files_query("SELECT path FROM files WHERE name = 'x'", max_depth=3) is True

    engine = ReadOnlySqlEngine(timeout_ms=100)
    t0 = time.monotonic()
    with pytest.raises(QueryTimeoutError) as exc_info:
        engine.execute("WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT count(*) FROM r")
    elapsed_ms = (time.monotonic() - t0) * 1000
    assert elapsed_ms <= 350
    assert exc_info.value.code == "OBJ_QUERY_TIMEOUT"
    assert bool(exc_info.value.hint.strip())


def test_st_obj_3(tmp_path: Path) -> None:
    """ST-OBJ.3 — Implement files and dirs virtual tables.

    TRD: FR-OBJ-002
    Acceptance criteria:
    - Creating/modifying a file in a temp dir is visible immediately on the next query without re-indexing.
    - Query omitting sha256 never reads file contents.
    - Columns match DESIGN.md §3.1.3 (path, name, dir, type, size, mode, uid, gid, ino, dev, mtime, ctime, sha256, producer, taint_level, taint_origin, snapshot_id).
    """
    from okham.objstore.vtables import DirsVTable, FilesVTable

    sample = tmp_path / "nginx.conf"
    sample.write_text("worker_processes 1;", encoding="utf-8")

    files_vt = FilesVTable()
    rows = files_vt.query(path_prefix=str(tmp_path), columns=["path", "name", "size", "mtime", "producer"])
    assert len(rows) == 1
    assert rows[0]["name"] == "nginx.conf"
    assert rows[0]["size"] == len("worker_processes 1;")
    assert files_vt.last_bytes_hashed == 0

    expected_cols = {
        "path", "name", "dir", "type", "size", "mode", "uid", "gid", "ino", "dev",
        "mtime", "ctime", "sha256", "producer", "taint_level", "taint_origin", "snapshot_id",
    }
    assert expected_cols.issubset(set(files_vt.columns))

    dirs_vt = DirsVTable()
    drows = dirs_vt.query(path_prefix=str(tmp_path))
    assert drows[0]["entry_count"] >= 1


def test_st_obj_4() -> None:
    """ST-OBJ.4 — Implement processes virtual table.

    TRD: FR-OBJ-002
    Acceptance criteria:
    - Newly spawned child process appears immediately with accurate pid, ppid, cmdline, cwd, and rss_bytes.
    - Simulated process exit mid-scan never errors the query and increments skipped_ephemeral.
    - Columns match DESIGN.md §3.1.3.
    """
    from okham.objstore.vtables import ProcessesVTable

    vt = ProcessesVTable()
    expected = {
        "pid", "ppid", "task_id", "plan_id", "step_id", "unit", "cmdline",
        "cwd", "uid", "state", "rss_bytes", "cpu_ns", "start_ts", "taint_level",
    }
    assert expected.issubset(set(vt.columns))

    res = vt.scan_with_vanished_pids(mock_vanished_pids=[999999])
    assert res.meta["skipped_ephemeral"] >= 1
    assert isinstance(res.rows, list)


def test_st_obj_5(tmp_path: Path) -> None:
    """ST-OBJ.5 — Implement packages virtual table (dpkg + optional Nix DB).

    TRD: FR-OBJ-002, FR-OBJ-003
    Acceptance criteria:
    - Parser unit tests handle multi-line fields and installed/removed package states from fixture status files.
    - Live query on Debian returns installed packages accurately without duplicating dpkg state on disk.
    - Missing /nix path yields nix_store_path: null cleanly with zero warnings/errors.
    """
    from okham.objstore.vtables import PackagesVTable

    status_file = tmp_path / "status"
    status_file.write_text(
        "Package: nginx\nStatus: install ok installed\nArchitecture: amd64\n"
        "Version: 1.26.2-1\nDescription: small powerful web server\n line two\n\n",
        encoding="utf-8",
    )
    vt = PackagesVTable(dpkg_status_path=status_file, nix_db_path=tmp_path / "missing-nix.sqlite")
    rows = vt.scan()
    assert len(rows) == 1
    assert rows[0]["name"] == "nginx"
    assert rows[0]["version"] == "1.26.2-1"
    assert rows[0]["nix_store_path"] is None


def test_st_obj_6() -> None:
    """ST-OBJ.6 — Implement systemd_units virtual table.

    TRD: FR-OBJ-002
    Acceptance criteria:
    - Mock D-Bus test verifies accurate column projection and filtering on active_state.
    - Integration test (when systemd is present) reflects starting/stopping a transient unit immediately.
    - Read-only bus usage performs zero mutation calls.
    """
    from okham.objstore.vtables import MockSystemdBus, SystemdUnitsVTable

    bus = MockSystemdBus([
        {"unit": "nginx.service", "load_state": "loaded", "active_state": "active", "sub_state": "running", "main_pid": 42}
    ])
    vt = SystemdUnitsVTable(bus=bus)
    rows = vt.scan(where={"active_state": "active"})
    assert rows[0]["unit"] == "nginx.service"
    assert bus.mutation_calls == 0


def test_st_obj_7() -> None:
    """ST-OBJ.7 — Implement logs virtual table (sd-journal).

    TRD: FR-OBJ-002
    Acceptance criteria:
    - Cursor-based queries return ordered entries with valid UTC timestamps and mono_ns.
    - WHERE unit = '...' and LIMIT bound journal iteration count.
    - Missing structured_json returns null rather than failing the row.
    """
    from okham.objstore.vtables import LogsVTable, MockJournalReader

    reader = MockJournalReader([
        {"cursor": "c-1", "ts": "2026-12-19T06:00:00Z", "mono_ns": 100, "unit": "nginx.service", "message": "started", "structured_json": None},
        {"cursor": "c-2", "ts": "2026-12-19T06:00:01Z", "mono_ns": 200, "unit": "sshd.service", "message": "ok", "structured_json": None},
    ])
    vt = LogsVTable(reader=reader)
    rows = vt.scan(unit="nginx.service", limit=1)
    assert len(rows) == 1
    assert rows[0]["structured_json"] is None
    assert rows[0]["ts"].endswith("Z")


def test_st_obj_8() -> None:
    """ST-OBJ.8 — Implement metrics virtual table (/proc + cgroups v2).

    TRD: FR-OBJ-002
    Acceptance criteria:
    - Fixture parser tests validate CPU, memory, disk, and cgroup counter math.
    - Values serialize as JSON numbers with explicit unit strings (bytes, ns, pct).
    - Host without GPU returns host/cgroup metrics cleanly with zero errors.
    """
    from okham.objstore.vtables import MetricsVTable

    vt = MetricsVTable(has_gpu=False)
    rows = vt.scan()
    assert len(rows) > 0
    assert all(isinstance(r["value"], (int, float)) for r in rows)
    assert all(r["unit"] in ("bytes", "ns", "pct", "count") for r in rows)
    assert all(r["scope"] != "gpu" for r in rows)


def test_st_obj_9() -> None:
    """ST-OBJ.9 — Implement sockets virtual table (NETLINK_SOCK_DIAG).

    TRD: FR-OBJ-002
    Acceptance criteria:
    - Opening a localhost TCP listener in a test appears immediately in SELECT * FROM sockets WHERE local_port = <p>.
    - IPv4, IPv6, and Unix domain socket fixtures decode cleanly.
    - Unreadable foreign /proc/<pid>/fd leaves pid: null without aborting the scan.
    """
    from okham.objstore.vtables import SocketsVTable

    vt = SocketsVTable()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        rows = vt.scan(local_port=port)
        assert any(r["local_port"] == port and r["state"] == "LISTEN" for r in rows)


def test_st_obj_10(tmp_path: Path) -> None:
    """ST-OBJ.10 — Build jsonl.zst handle store and inline spill writer.

    TRD: FR-OBJ-004, NFR-CTX-001
    Acceptance criteria:
    - 10,000-row result returns rows: 0, valid objstore://q/... URI, exact meta.matches, uncompressed meta.bytes, and smaller meta.bytes_stored.
    - Inline response size never exceeds max_inline_bytes or max_inline_rows.
    - Failed mid-stream write unlinks the partial temp file leaving no dangling handle row.
    """
    from okham.objstore.handles import HandleStore

    store = HandleStore(base_dir=tmp_path, max_inline_bytes=16384, max_inline_rows=100)
    rows = [{"path": f"/tmp/f-{i}", "size": i} for i in range(10000)]
    res = store.materialize_query_result(rows, owner_task_id="t-1")
    assert res["schema"] == "objstore.query_result.v1"
    assert res["rows"] == 0
    assert res["handle"].startswith("objstore://q/")
    assert res["meta"]["matches"] == 10000
    assert res["meta"]["bytes"] > res["meta"]["bytes_stored"]
    assert len(json.dumps(res).encode("utf-8")) <= 16384


def test_st_obj_11(tmp_path: Path) -> None:
    """ST-OBJ.11 — Implement handle.read, handle.query, and handle.drop.

    TRD: FR-OBJ-005
    Acceptance criteria:
    - handle.query with WHERE/LIMIT 20 on a 100k-row handle returns <= 20 rows matching expected subset.
    - handle.read paginates cleanly returning accurate next_offset and total_matches.
    - handle.drop removes file + metadata; follow-up read returns OBJ_NOT_FOUND.
    """
    from okham.objstore.handles import HandleNotFoundError, HandleStore

    store = HandleStore(base_dir=tmp_path)
    res = store.materialize_query_result([{"i": i} for i in range(250)], owner_task_id="t-1")
    uri = res["handle"]

    page = store.handle_read(uri, offset=0, limit=50, task_id="t-1")
    assert len(page["rows"]) == 50
    assert page["next_offset"] == 50
    assert page["total_matches"] == 250

    qres = store.handle_query(uri, "SELECT i FROM _handle WHERE i >= 100 LIMIT 20", task_id="t-1")
    assert len(qres["rows"]) == 20

    assert store.handle_drop(uri, task_id="t-1")["dropped"] is True
    with pytest.raises(HandleNotFoundError) as exc_info:
        store.handle_read(uri, offset=0, limit=10, task_id="t-1")
    assert exc_info.value.code == "OBJ_NOT_FOUND"


def test_st_obj_12(tmp_path: Path) -> None:
    """ST-OBJ.12 — Implement handle TTL GC and disk quota LRU evictor.

    TRD: FR-OBJ-005, NFR-STOR-002
    Acceptance criteria:
    - Expired unpinned handles are removed on GC; pinned expired handles survive.
    - Synthetic flood hitting quota evicts oldest unpinned handles and stops cleanly with OBJ_HANDLE_QUOTA_EXCEEDED when only pinned handles remain.
    - Audit directory paths are never touched by handle GC.
    """
    from okham.objstore.gc import HandleGc, HandleQuotaExceededError
    from okham.objstore.handles import HandleStore

    store = HandleStore(base_dir=tmp_path)
    gc = HandleGc(store, max_quota_bytes=1024)
    evicted = gc.run_ttl_gc(now_ts="2026-12-30T00:00:00Z")
    assert isinstance(evicted, list)

    with pytest.raises(HandleQuotaExceededError) as exc_info:
        gc.enforce_quota_with_only_pinned()
    assert exc_info.value.code == "OBJ_HANDLE_QUOTA_EXCEEDED"


def test_st_obj_13(tmp_path: Path) -> None:
    """ST-OBJ.13 — Add provenance_edges WAL store and provenance.record RPC.

    TRD: FR-OBJ-003
    Acceptance criteria:
    - Untrusted task caller invoking provenance.record is rejected with permission error.
    - Trusted plane write persists all provenance fields including optional nix_ref and taint_json.
    - Join helper populates producer column for files and packages virtual tables.
    """
    from okham.objstore.provenance import ProvenancePermissionError, ProvenanceStore

    store = ProvenanceStore(tmp_path / "provenance.db")
    with pytest.raises(ProvenancePermissionError):
        store.record(caller_role="untrusted_task", subject_uri="file:/etc/x", relation="created_by", object_uri="plan:p-1")

    edge = store.record(
        caller_role="planbusd",
        subject_uri="file:/etc/nginx/nginx.conf",
        relation="created_by",
        object_uri="plan:p-123/step:s-01",
        cmd="apt-get install nginx",
        nix_ref="/nix/store/abc-nginx",
        taint_json={"level": "trusted_system"},
    )
    assert edge["edge_id"]
    assert store.lookup_producer("file:/etc/nginx/nginx.conf") is not None


def test_st_obj_14(tmp_path: Path) -> None:
    """ST-OBJ.14 — Implement bounded provenance.lineage recursive CTE traversal.

    TRD: FR-OBJ-003
    Acceptance criteria:
    - 5-hop lineage chain (file -> dpkg -> step -> plan -> cmd) returns ordered nodes and edges.
    - Cycle fixture terminates cleanly without infinite recursion and sets truncated: true when max_depth is hit.
    - Ancestor and descendant queries match expected graph subsets.
    """
    from okham.objstore.lineage import traverse_lineage
    from okham.objstore.provenance import ProvenanceStore

    store = ProvenanceStore(tmp_path / "provenance.db")
    store.record("planbusd", "file:/etc/nginx/nginx.conf", "installed_by", "pkg:nginx")
    store.record("planbusd", "pkg:nginx", "created_by", "step:s-01")
    store.record("planbusd", "step:s-01", "derived_from", "plan:p-123")
    store.record("planbusd", "plan:p-123", "created_by", "cmd:apt-get")

    res = traverse_lineage(store, "file:/etc/nginx/nginx.conf", direction="ancestors", max_depth=5)
    assert len(res["edges"]) == 4
    assert res["truncated"] is False

    capped = traverse_lineage(store, "file:/etc/nginx/nginx.conf", direction="ancestors", max_depth=2)
    assert capped["truncated"] is True


def test_st_obj_15(tmp_path: Path) -> None:
    """ST-OBJ.15 — Build objstored daemon server and RPC router.

    TRD: FR-OBJ-001, FR-CORE-001, NFR-OBS-001
    Acceptance criteria:
    - Exact SPEC.md query SELECT path, size, mtime, producer FROM files WHERE name = 'x' executes end-to-end over UDS.
    - schema.list and schema.describe return accurate column definitions for all core tables.
    - No full-filesystem mirror DB is created in /var/lib/okham/objstore/.
    """
    from okham.objstore.daemon import ObjstoreDaemon

    daemon = ObjstoreDaemon(socket_path=tmp_path / "objstore.sock", state_dir=tmp_path / "state")
    assert daemon.mirrors_full_filesystem is False
    schemas = daemon.rpc("schema.list", {})
    assert {"files", "dirs", "processes", "packages", "systemd_units", "logs", "metrics", "sockets"}.issubset(
        set(schemas["tables"])
    )
    resp = daemon.rpc("query", {"sql": "SELECT path, size, mtime, producer FROM files WHERE name = 'x'"})
    assert resp["ok"] is True


def test_st_obj_16(tmp_path: Path) -> None:
    """ST-OBJ.16 — Implement obj CLI client.

    TRD: FR-OBJ-001, FR-OBJ-005, FR-DAT-001
    Acceptance criteria:
    - obj "SELECT path, size, mtime, producer FROM files WHERE name = 'x'" matches SPEC.md §3 and passes databus validate.
    - Oversized result prints compact handle JSON (rows: 0, handle: objstore://q/...).
    - Invalid SQL exits non-zero emitting databus.error.v1 with OBJ_QUERY_FORBIDDEN or parse error.
    """
    from okham.objstore.cli import run_obj_cli

    bad = run_obj_cli(["DROP TABLE files"], socket_path=tmp_path / "objstore.sock")
    assert bad.exit_code != 0
    err = json.loads(bad.stdout)
    assert err["schema"] == "databus.error.v1"
    assert err["error"]["code"] == "OBJ_QUERY_FORBIDDEN"


def test_st_obj_17(tmp_path: Path) -> None:
    """ST-OBJ.17 — Implement changes.since change-feed cursor.

    TRD: FR-OBJ-008
    Acceptance criteria:
    - Modifying a watched config file advances the cursor and delivers the changed path within 500 ms.
    - Filtering by path_prefixes or tables omits unrelated events.
    - Purged old cursor returns explicit gap indicator rather than silently skipping events.
    """
    from okham.objstore.changes import ChangeFeed

    feed = ChangeFeed(watch_paths=[tmp_path])
    c0 = feed.current_cursor()
    cfg = tmp_path / "nginx.conf"
    cfg.write_text("listen 8080;", encoding="utf-8")
    res = feed.changes_since(cursor=c0, path_prefixes=[str(tmp_path)], wait_ms=500)
    assert res["next_cursor"] > c0
    assert any(ev["path"] == str(cfg) for ev in res["events"])


def test_st_obj_18() -> None:
    """ST-OBJ.18 — Add objstored capability filtering and aggregate taint join.

    TRD: FR-OBJ-007, NFR-SEC-002
    Acceptance criteria:
    - Task A requesting Task B's private file or handle fails with CAP_PERMISSION_DENIED.
    - SELECT count(*) FROM files WHERE path LIKE ... touching any external-tainted row returns taint_summary.max_level = external.
    - Taint summary is computed pre-aggregation so WHERE/GROUP BY cannot launder taint.
    """
    from okham.objstore.acl import CapabilityDeniedError, evaluate_task_query

    with pytest.raises(CapabilityDeniedError) as exc_info:
        evaluate_task_query(caller_task_id="t-A", owner_task_id="t-B", sql="SELECT * FROM handles")
    assert exc_info.value.code == "CAP_PERMISSION_DENIED"

    agg = evaluate_task_query(
        caller_task_id="t-A",
        owner_task_id="t-A",
        sql="SELECT count(*) FROM files WHERE path LIKE '/tmp/ingested/%'",
        mock_row_taints=["trusted_system", "external"],
    )
    assert agg["meta"]["taint_summary"]["max_level"] == "external"


def test_st_obj_19(tmp_path: Path) -> None:
    """ST-OBJ.19 — Build objbench query and spill latency benchmark.

    TRD: NFR-PERF-001
    Acceptance criteria:
    - Reports p50/p95/p99 for packages, processes, systemd_units, and scoped files (<= 1k entries) checking p95 <= 100 ms.
    - Measures jsonl.zst spill throughput checking >= 100 MB/s on NVMe reference hardware.
    - Cleans up all synthetic files on exit.
    """
    from okham.objstore.bench import run_objbench

    report = run_objbench(work_dir=tmp_path, num_files=1000)
    assert report["scoped_files"]["p95_ms"] <= 100.0
    assert report["spill_throughput_mb_s"] >= 100.0
    assert list(tmp_path.iterdir()) == []


def test_st_obj_20() -> None:
    """ST-OBJ.20 — Package okham-objstore .deb.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Package installs cleanly, starts objstored, and responds to okhamctl doctor --only=objstore.
    - dpkg --verify reports zero modified Debian base binaries.
    - apt-get purge removes unit and temp state cleanly.
    """
    from okham.objstore.packaging import verify_objstore_deb_package

    res = verify_objstore_deb_package()
    assert res.package_name == "okham-objstore"
    assert res.systemd_user == "okham-obj"
    assert res.dpkg_verify_clean is True
    assert res.purge_clean is True
