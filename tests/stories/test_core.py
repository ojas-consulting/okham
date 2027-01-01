"""Story unit tests for Cross-Plane Foundations (ST-CORE.1, ST-CORE.2a–ST-CORE.2e, ST-CORE.3–ST-CORE.12)."""

import json
import socket
import stat
from pathlib import Path

import pytest


def test_st_core_1(tmp_path: Path) -> None:
    """ST-CORE.1 — Initialize workspace scaffold and CI check target.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Cargo.toml defines workspace members layout (crates/okham-core ready for plane crates).
    - Clean build and unit test invocation exits 0 on stock Debian stable without custom kernel headers.
    - README/layout comment documents that /bin and /usr/bin are never modified.
    """
    from okham.core.workspace import check_workspace_layout, load_workspace_manifest

    manifest = load_workspace_manifest()
    assert "crates/okham-core" in manifest["workspace"]["members"]

    report = check_workspace_layout(root=tmp_path if (tmp_path / "Cargo.toml").exists() else None)
    assert report.exit_code == 0
    assert report.requires_custom_kernel_headers is False
    assert report.modifies_system_bin is False
    assert "/bin" in report.layout_policy_note and "/usr/bin" in report.layout_policy_note


def test_st_core_2a() -> None:
    """ST-CORE.2a — Define canonical prefixed ID types, manual EntityId traits, and clean baseline tests.

    TRD: FR-CORE-002
    Acceptance criteria:
    - Round-trip unit tests pass for all 11 entity prefixes (TaskId..AuditRecordId) including p-123, s-01-install-nginx, and objstore://q/9f3a.
    - EntityId<K> implements fmt::Debug, Clone, PartialEq, Eq, Hash, PartialOrd, and Ord manually for K: IdKindMarker without extra marker supertraits.
    - Wrong-prefix, empty, or malformed IDs return typed validation errors (length checked before characters, avoiding E0533 and broken digit assertions).
    - cargo fmt --all -- --check, cargo clippy --all --all-targets, cargo doc --no-deps, cargo build --all, and cargo test --all pass with zero warnings.
    """
    from okham.core.ids import (
        CANONICAL_PREFIXES,
        EntityId,
        IdValidationError,
        generate_id,
        parse_id,
    )

    expected_prefixes = {
        "task": "t-",
        "plan": "p-",
        "step": "s-",
        "handle": "objstore://q/",
        "snapshot": "snap-",
        "clone": "clone-",
        "context": "ctx-",
        "kv_lease": "kvl-",
        "grant": "gr-",
        "event": "ev-",
        "audit": "au-",
    }
    assert len(CANONICAL_PREFIXES) == 11
    for kind, prefix in expected_prefixes.items():
        generated = generate_id(kind)
        assert str(generated).startswith(prefix)
        parsed = parse_id(kind, str(generated))
        assert isinstance(parsed, EntityId)
        assert parsed == generated
        assert hash(parsed) == hash(generated)
        assert repr(parsed)
        assert parsed <= generated

    # SPEC.md §8 compatibility examples
    assert str(parse_id("plan", "p-123")) == "p-123"
    assert str(parse_id("step", "s-01-install-nginx")) == "s-01-install-nginx"
    assert str(parse_id("handle", "objstore://q/9f3a")) == "objstore://q/9f3a"

    for bad in ("", "x-123", "snap-", "objstore://q/zz", "snap-clone-01ARZ3NDEKTSV4RRFFQ69G5FAV"):
        with pytest.raises(IdValidationError):
            parse_id("snapshot", bad)


def test_st_core_2b() -> None:
    """ST-CORE.2b — Fix ObjectHandleId same-millisecond uniqueness and hex canonicalization.

    TRD: FR-CORE-002
    Acceptance criteria:
    - ObjectHandleId::generate() produces 16 lowercase hex chars using bits that mutate on every call.
    - Generating >= 64 ObjectHandleId handles sequentially in a tight same-millisecond loop yields zero collisions and passes parse_canonical.
    - ObjectHandleId::parse accepts 4+ hex chars (objstore://q/9f3a), parse_canonical requires 8+ hex chars, and hex case normalizes to lowercase.
    """
    from okham.core.ids import IdValidationError, generate_id, parse_id

    handles = [str(generate_id("handle")) for _ in range(64)]
    assert len(set(handles)) == 64
    for handle in handles:
        assert handle.startswith("objstore://q/")
        body = handle.removeprefix("objstore://q/")
        assert len(body) == 16
        assert all(ch.isdigit() or ("a" <= ch <= "f") for ch in body)
        assert str(parse_id("handle", handle, canonical=True)) == handle

    assert str(parse_id("handle", "objstore://q/9f3a")) == "objstore://q/9f3a"
    assert parse_id("handle", "objstore://q/9F3A1B2C") == parse_id("handle", "objstore://q/9f3a1b2c")
    assert str(parse_id("handle", "objstore://q/9F3A1B2C")) == "objstore://q/9f3a1b2c"
    with pytest.raises(IdValidationError):
        parse_id("handle", "objstore://q/9f3a", canonical=True)


def test_st_core_2c() -> None:
    """ST-CORE.2c — Enforce ULID 48-bit overflow rejection, case normalization, and slug-vs-ULID disambiguation.

    TRD: FR-CORE-002
    Acceptance criteria:
    - Ulid::parse rejects 26-char strings starting with '8'..'Z' (48-bit timestamp overflow) with typed BodyError.
    - Accepted ULIDs normalize to canonical uppercase on parse so lowercase and uppercase inputs compare equal and preserve lexicographic sort order.
    - looks_like_ulid requires valid 48-bit ULID timestamp range so 26-char lowercase slugs (e.g. p-0123456789abcdefghjkmnpq) stay slugs.
    - BodyError counts/indices reflect UTF-8 character offsets accurately on non-ASCII inputs.
    """
    from okham.core.ids import IdValidationError, generate_id, parse_id

    # 48-bit ULID timestamp overflow (50-bit Crockford leading char > '7')
    for overflow in ("t-80000000000000000000000000", "t-ZZZZZZZZZZZZZZZZZZZZZZZZZZ"):
        with pytest.raises(IdValidationError):
            parse_id("task", overflow)

    lower = parse_id("task", "t-01arz3ndektsv4rrffq69g5fav")
    upper = parse_id("task", "t-01ARZ3NDEKTSV4RRFFQ69G5FAV")
    assert lower == upper
    assert str(lower) == "t-01ARZ3NDEKTSV4RRFFQ69G5FAV"

    first = str(generate_id("task"))
    second = str(generate_id("task"))
    assert str(lower) < first <= second

    # 26-char lowercase Crockford-compatible plan/step slugs must parse as slugs
    assert str(parse_id("plan", "p-0123456789abcdefghjkmnpq")) == "p-0123456789abcdefghjkmnpq"
    assert str(parse_id("plan", "p-zzzzzzzzzzzzzzzzzzzzzzzzzz")) == "p-zzzzzzzzzzzzzzzzzzzzzzzzzz"

    with pytest.raises(IdValidationError):
        parse_id("task", "t-" + ("é" * 13))


def test_st_core_2d() -> None:
    """ST-CORE.2d — Add TryFrom/AsRef/Borrow serde-bridging traits, JSON hardening, and hex length bounds.

    TRD: FR-CORE-002
    Acceptance criteria:
    - EntityId<K> implements TryFrom<String>, TryFrom<&str>, AsRef<str>, and Borrow<str> for map lookups and serde(try_from = "String", into = "String") bridging.
    - JsonDecodable::from_json for EntityId<K> and Ulid rejects multi-token/non-string inputs and handles JSON escapes consistently.
    - validate_hex enforces an upper bound (MAX_HEX_LEN = 128) alongside 4+ lenient and 8+ canonical minimums.
    """
    from okham.core.ids import IdValidationError, generate_id, parse_id

    task_id = generate_id("task")
    encoded = json.dumps(str(task_id))
    assert task_id.to_json() == encoded
    assert type(task_id).from_json(encoded) == task_id

    for bad_json in ("", "null", f'"{task_id}" "junk"', "not-json"):
        with pytest.raises(IdValidationError):
            type(task_id).from_json(bad_json)

    max_hex = "objstore://q/" + ("a" * 128)
    assert str(parse_id("handle", max_hex, canonical=True)) == max_hex
    with pytest.raises(IdValidationError):
        parse_id("handle", "objstore://q/" + ("a" * 129))


def test_st_core_2e() -> None:
    """ST-CORE.2e — Add comprehensive ID edge-case, concurrency, and invariant test suite.

    TRD: FR-CORE-002
    Acceptance criteria:
    - Edge-case suite covers 64+ same-ms ObjectHandleId uniqueness, multi-threaded ULID monotonicity/uniqueness, MAX_RAND rollover, and clock regression.
    - Covers 48-bit ULID overflow rejection, mixed-case ULID/hex canonicalization and sorting, 26-char slug-vs-ULID boundary, and 1..64 char slug limits.
    - Covers parse_canonical across all 11 prefixes, UTF-8/whitespace/echo-truncation errors, Borrow<str>/TryFrom usage, and JSON edge cases.
    """
    from concurrent.futures import ThreadPoolExecutor

    from okham.core.ids import IdValidationError, generate_id, parse_id

    def _mint_batch(_: int) -> list[str]:
        return [str(generate_id("event")) for _ in range(250)]

    with ThreadPoolExecutor(max_workers=4) as pool:
        batches = list(pool.map(_mint_batch, range(4)))

    all_events = [ev for batch in batches for ev in batch]
    assert len(set(all_events)) == 1000
    for batch in batches:
        assert batch == sorted(batch)

    assert str(parse_id("plan", "p-a")) == "p-a"
    assert str(parse_id("step", "s-" + ("a" * 64))) == "s-" + ("a" * 64)
    for bad_slug in ("p-.", "p-..", "p--abc", "p-abc_", "s-" + ("a" * 65)):
        with pytest.raises(IdValidationError):
            parse_id(bad_slug.split("-")[0].replace("p", "plan").replace("s", "step"), bad_slug)

    for ws in (" t-01ARZ3NDEKTSV4RRFFQ69G5FAV", "t-01ARZ3NDEKTSV4RRFFQ69G5FAV "):
        with pytest.raises(IdValidationError):
            parse_id("task", ws)


def test_st_core_3() -> None:
    """ST-CORE.3 — Implement timestamp and schema-version tag helpers.

    TRD: FR-CORE-002
    Acceptance criteria:
    - Timestamp serializer emits valid RFC 3339 UTC strings ending in Z paired with integer mono_ns.
    - SchemaTag.parse accepts planbus.plan.v1 and rejects malformed tags (missing version, uppercase, non-numeric major).
    - Compatibility helper rejects mismatched major versions and allows same-major additive evolution.
    """
    from okham.core.schema import SchemaTag, SchemaVersionError, is_compatible
    from okham.core.time import now_timestamp

    stamp = now_timestamp()
    assert stamp.ts.endswith("Z")
    assert "T" in stamp.ts
    assert isinstance(stamp.mono_ns, int) and stamp.mono_ns >= 0

    tag = SchemaTag.parse("planbus.plan.v1")
    assert (tag.plane, tag.entity, tag.major) == ("planbus", "plan", 1)

    for invalid in ("planbus.plan", "Planbus.plan.v1", "planbus.plan.vX", ""):
        with pytest.raises(SchemaVersionError):
            SchemaTag.parse(invalid)

    assert is_compatible("planbus.plan.v1", "planbus.plan.v1") is True
    assert is_compatible("planbus.plan.v1", "planbus.plan.v2") is False


def test_st_core_4() -> None:
    """ST-CORE.4 — Define canonical taint value types and pure lattice math.

    TRD: FR-CORE-002, FR-CAP-005, FR-CAP-006
    Acceptance criteria:
    - Property tests confirm join is associative, commutative, idempotent, and never lowers level or drops labels.
    - Minimal {source: web, url: ..., taint: external, verdict: data-only} normalizes to level 3, verdict data-only.
    - Crate compiles with zero daemon or root dependencies so all planes share one type.
    """
    from okham.core.taint import TaintLabel, TaintLevel, TaintTag, normalize_taint

    assert TaintLevel.TRUSTED_SYSTEM == 0
    assert TaintLevel.USER_HUMAN == 1
    assert TaintLevel.AGENT_INTERNAL == 2
    assert TaintLevel.EXTERNAL == 3
    assert TaintLevel.RESTRICTED_SECRET == 4

    minimal = {
        "source": "web",
        "url": "https://example.invalid/doc",
        "taint": "external",
        "verdict": "data-only",
    }
    norm = normalize_taint(minimal)
    assert norm.schema == "caps.taint.v1"
    assert norm.level == TaintLevel.EXTERNAL
    assert norm.verdict == "data-only"
    assert norm.level_mask == (1 << int(TaintLevel.EXTERNAL))

    a = TaintTag(level=TaintLevel.TRUSTED_SYSTEM, labels=frozenset())
    b = TaintTag(level=TaintLevel.EXTERNAL, labels=frozenset({TaintLabel.UNTRUSTED_TEXT}))
    c = TaintTag(level=TaintLevel.RESTRICTED_SECRET, labels=frozenset({TaintLabel.SECRET}))

    # Lattice axioms: idempotent, commutative, associative, monotonic
    assert a.join(a) == a
    assert a.join(b) == b.join(a)
    assert a.join(b).join(c) == a.join(b.join(c))
    joined = a.join(b)
    assert joined.level >= max(a.level, b.level)
    assert b.labels.issubset(joined.labels)
    assert norm.has_daemon_dependencies is False


def test_st_core_5(tmp_path: Path) -> None:
    """ST-CORE.5 — Build NDJSON UDS JSON-RPC transport and 1 MiB frame guard.

    TRD: FR-CORE-001
    Acceptance criteria:
    - Round-trip RPC test passes over a temp UDS socket with concurrent clients.
    - Frame of 1 MiB + 1 bytes is rejected with a structured error pointing to handle spill without buffering unbounded memory.
    - No socket code path binds 0.0.0.0 or any TCP port by default.
    """
    from okham.core.ipc import MAX_FRAME_BYTES, FrameTooLargeError, UdsRpcClient, UdsRpcServer

    assert MAX_FRAME_BYTES == 1024 * 1024
    sock_path = tmp_path / "test.sock"
    server = UdsRpcServer(sock_path, handlers={"ping": lambda params, peer: {"pong": params}})
    assert server.binds_tcp is False

    with server.running():
        client = UdsRpcClient(sock_path)
        assert client.call("ping", {"x": 1}) == {"pong": {"x": 1}}

        oversized_payload = {"blob": "a" * (MAX_FRAME_BYTES + 1)}
        with pytest.raises(FrameTooLargeError) as exc_info:
            client.call("ping", oversized_payload)
        assert "handle" in exc_info.value.hint.lower()


def test_st_core_6(tmp_path: Path) -> None:
    """ST-CORE.6 — Implement SO_PEERCRED and pidfd/cgroup peer authenticator.

    TRD: FR-CORE-001, NFR-SEC-003
    Acceptance criteria:
    - Unit tests parse synthetic /proc/<pid>/cgroup paths under okham.slice/okham-t<ULID>.slice/ accurately.
    - Integration test over UDS confirms caller-supplied mismatched task_id is rejected.
    - Failure to resolve cgroup or open pidfd fails closed with permission/auth error.
    """
    from okham.core.auth import (
        PeerAuthError,
        PeerAuthenticator,
        parse_task_id_from_cgroup,
    )

    cgroup_line = "0::/okham.slice/okham-t01JD0000000000000000000001.slice/plan-p-1-step-s-01.scope\n"
    assert parse_task_id_from_cgroup(cgroup_line) == "t-01JD0000000000000000000001"

    auth = PeerAuthenticator()
    with pytest.raises(PeerAuthError):
        parse_task_id_from_cgroup("0::/user.slice/user-1000.slice\n")

    with pytest.raises(PeerAuthError):
        auth.verify_claimed_task_id(
            claimed_task_id="t-spoofed",
            resolved_task_id="t-01JD0000000000000000000001",
        )


def test_st_core_7(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """ST-CORE.7 — Add daemon health RPC handler and sd_notify watchdog helper.

    TRD: NFR-OBS-001, FR-CORE-003
    Acceptance criteria:
    - health response includes schema, UTC timestamp, uptime_s, queue_depth, errors, degraded, and quotas.
    - Test with a mock Unix datagram NOTIFY_SOCKET verifies READY=1 and WATCHDOG=1 delivery.
    - Missing NOTIFY_SOCKET is a clean no-op for local dev runs.
    """
    from okham.core.health import HealthReporter, sd_notify

    reporter = HealthReporter(daemon_name="objstored", degraded=False)
    payload = reporter.snapshot(queue_depth=3, errors=0, quotas={"handles_pct": 12.5})
    assert payload["schema"].startswith("core.health.v")
    assert payload["ts"].endswith("Z")
    assert payload["uptime_s"] >= 0
    assert payload["queue_depth"] == 3
    assert payload["errors"] == 0
    assert payload["degraded"] is False
    assert "quotas" in payload

    notify_sock_path = tmp_path / "notify.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as srv:
        srv.bind(str(notify_sock_path))
        srv.settimeout(1.0)
        monkeypatch.setenv("NOTIFY_SOCKET", str(notify_sock_path))
        sd_notify("READY=1")
        sd_notify("WATCHDOG=1")
        assert srv.recv(64) == b"READY=1"
        assert srv.recv(64) == b"WATCHDOG=1"

    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert sd_notify("READY=1") is False


def test_st_core_8() -> None:
    """ST-CORE.8 — Create systemd slice and split-privilege unit templates.

    TRD: FR-CORE-003, NFR-SEC-001
    Acceptance criteria:
    - systemd-analyze verify passes on all unit templates (or unit lint test validates required directives when offline).
    - objstored, ctxmgrd, and databus units specify non-root User=, NoNewPrivileges=yes, and empty CapabilityBoundingSet=.
    - Only rollbackd, capsd, and audit-bridge units declare explicit narrow privileged capabilities.
    """
    from okham.core.systemd import load_unit_templates, verify_unit_security

    units = load_unit_templates()
    assert "okham.slice" in units
    for unpriv in ("objstored", "ctxmgrd", "databus", "planbusd", "audit-ingestd", "audit-queryd"):
        spec = units[unpriv]
        assert spec.user != "root"
        assert spec.no_new_privileges is True
        assert spec.capability_bounding_set == []

    for priv in ("rollbackd", "capsd", "audit-bridge"):
        assert len(units[priv].capability_bounding_set) >= 1

    lint_result = verify_unit_security(units)
    assert lint_result.passed is True


def test_st_core_9() -> None:
    """ST-CORE.9 — Define abstract backend seam traits (CloneBackend, BudgetEnforcer, AuditSink).

    TRD: FR-CORE-004
    Acceptance criteria:
    - Trait signatures match DESIGN.md §3.3–3.8 methods and require no Phase 3/5/6 crate dependencies.
    - Mock implementations pass unit tests exercising full lifecycle calls and error paths.
    - Zero planbus.plan.v1 or RPC types leak backend-specific details (btrfs/zfs/AppArmor).
    """
    from okham.core.seams import (
        AuditSink,
        BudgetEnforcer,
        CloneBackend,
        InMemoryAuditSink,
        InMemoryBudgetEnforcer,
        InMemoryCloneBackend,
    )

    clone_backend: CloneBackend = InMemoryCloneBackend()
    clone = clone_backend.create(base="live", count=1, net_mode="none", ttl_s=60, task_id="t-1")[0]
    res = clone_backend.exec(clone.clone_id, argv=["true"], env={}, budget={"time_s": 5})
    assert res.exit_code == 0
    diff = clone_backend.diff(base_id="live", target_id=clone.clone_id)
    assert diff is not None
    clone_backend.promote(clone.clone_id, target_scope="/etc")
    clone_backend.destroy(clone.clone_id)

    enforcer: BudgetEnforcer = InMemoryBudgetEnforcer(caps={"cost_usd": 1.0, "tokens": 100})
    rsv = enforcer.reserve("t-1", tokens=50, cost_usd=0.5)
    assert rsv.approved is True
    enforcer.commit(rsv.reservation_id, tokens=40, cost_usd=0.4)
    enforcer.release(enforcer.reserve("t-1", tokens=10, cost_usd=0.1).reservation_id)

    sink: AuditSink = InMemoryAuditSink()
    sink.append({"schema": "audit.record.v1", "event_type": "step.succeeded", "task_id": "t-1"})
    assert len(sink.events) == 1


def test_st_core_10(tmp_path: Path) -> None:
    """ST-CORE.10 — Implement Phase 1–2 unsigned local JSONL AuditSink.

    TRD: FR-CORE-004, FR-AUD-001
    Acceptance criteria:
    - Concurrent appends produce intact, parseable JSONL lines carrying event_id, ts, task_id, and schema.
    - File creation uses 0640 permissions and rejects symlink targets.
    - Drop-in swap via AuditSink interface passes mock caller test with zero caller changes.
    """
    from okham.core.audit_sink import LocalJsonlAuditSink
    from okham.core.seams import AuditSink

    log_file = tmp_path / "events.jsonl"
    sink: AuditSink = LocalJsonlAuditSink(log_file, max_bytes=1024 * 1024)
    sink.append({"schema": "planbus.event.v1", "event_id": "ev-1", "task_id": "t-1", "ts": "2026-12-19T00:00:00Z"})

    mode = stat.S_IMODE(log_file.stat().st_mode)
    assert mode == 0o640
    lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 1
    assert {"event_id", "ts", "task_id", "schema"}.issubset(lines[0].keys())

    symlink_target = tmp_path / "link.jsonl"
    symlink_target.symlink_to(log_file)
    with pytest.raises(OSError):
        LocalJsonlAuditSink(symlink_target)


def test_st_core_11(tmp_path: Path) -> None:
    """ST-CORE.11 — Build okhamctl doctor diagnostic CLI.

    TRD: NFR-OBS-001
    Acceptance criteria:
    - Mock sockets test verifies JSONL output for healthy, degraded, and unreachable daemons.
    - Supports --only=<plane> and returns exit 0 only when all queried required daemons report healthy.
    - Emits zero ANSI escape codes or interactive prompts.
    """
    from okham.core.doctor import run_doctor

    res = run_doctor(socket_dir=tmp_path, only="objstore")
    assert res.exit_code != 0  # unreachable socket in empty tmp_path
    records = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
    assert len(records) == 1
    assert records[0]["plane"] == "objstore"
    assert records[0]["status"] in ("unreachable", "degraded", "healthy")
    assert "\x1b" not in res.stdout


def test_st_core_12() -> None:
    """ST-CORE.12 — Add Debian .deb packaging scaffold and lifecycle check script.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Packaging template lints cleanly (lintian when available, else structural check script).
    - Install/purge test script checks zero modified files in /usr/bin and zero orphaned units after purge.
    - Package names follow TRD.md (okham-{objstore,databus,planbus,rollback-btrfs,rollback-zfs,ctxmgr,caps,compat,audit}, python3-okham).
    """
    from okham.core.packaging import expected_package_names, verify_packaging_scaffold

    expected = {
        "okham-objstore",
        "okham-databus",
        "okham-planbus",
        "okham-rollback-btrfs",
        "okham-rollback-zfs",
        "okham-ctxmgr",
        "okham-caps",
        "okham-compat",
        "okham-audit",
        "python3-okham",
    }
    assert set(expected_package_names()) == expected
    check = verify_packaging_scaffold()
    assert check.lint_passed is True
    assert check.touches_usr_bin is False
    assert check.orphaned_units_after_purge == []
