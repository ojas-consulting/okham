"""Story unit tests for L8 Audit Plane - audit (ST-AUD.1 through ST-AUD.14)."""

from pathlib import Path

import pytest


def test_st_aud_1() -> None:
    """ST-AUD.1 — Define audit.record.v1 / audit.policy.v1 schemas and canonical JSON serializer.

    TRD: FR-AUD-005, FR-CORE-002
    Acceptance criteria:
    - Schemas match DESIGN.md §3.8.3 and validate sample records cleanly.
    - Canonical serializer yields byte-identical output regardless of map insertion order.
    - Hash/sign helper excludes record_hash and sig_ed25519 during digest calculation.
    """
    from okham.audit.schema import AuditRecord, canonical_json_bytes, digest_payload

    a = {"b": 2, "a": {"y": 1, "x": 0}, "record_hash": "ignore-me", "sig_ed25519": "ignore-me"}
    b = {"a": {"x": 0, "y": 1}, "b": 2, "record_hash": "other", "sig_ed25519": "other"}
    assert canonical_json_bytes({"z": 1, "a": 2}) == canonical_json_bytes({"a": 2, "z": 1})
    assert digest_payload(a) == digest_payload(b)

    rec = AuditRecord(audit_id="au-01JD", seq=1, segment_epoch=1, task_id="t-1", event_type="plan.step.succeeded")
    assert rec.schema == "audit.record.v1"


def test_st_aud_2() -> None:
    """ST-AUD.2 — Implement multi-stage redact-before-sign engine and salted commitments.

    TRD: FR-AUD-003, NFR-SEC-006
    Acceptance criteria:
    - Redacts secret/pii-tagged values 100% of the time with zero plaintext leaks.
    - Produces deterministic salted SHA-256 commitments verifying redacted span integrity without revealing plaintext.
    - Supports policy loading from /etc/okham/audit/redaction.json and dry-run testing.
    """
    from okham.audit.redactor import RedactionEngine

    engine = RedactionEngine(entropy_threshold_bits=4.5)
    raw = {
        "env": {"API_TOKEN": "sk_live_supersecret_value_123456"},
        "taint_labels": ["secret"],
        "blob": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----",
    }
    redacted, commitments = engine.redact(raw, salt=b"fixed-salt")
    serialized = str(redacted)
    assert "sk_live_supersecret_value_123456" not in serialized
    assert "MIIEvQIBADANBg" not in serialized
    assert "[REDACTED:" in serialized
    assert len(commitments) >= 2


def test_st_aud_3() -> None:
    """ST-AUD.3 — Build authoritative deterministic template humanizer.

    TRD: FR-AUD-002
    Acceptance criteria:
    - Snapshot tests pass for all core event types with deterministic prose and valid raw links.
    - Never reads pre-redaction fields, guaranteeing zero secret leaks in prose.
    - Sets summary_authoritative: true and derived_narrative: null.
    """
    from okham.audit.humanizer import CORE_EVENT_TYPES, render_authoritative_summary

    expected = {"step.succeeded", "step.rolled_back", "taint.blocked", "grant.resolved", "budget.exhausted", "ctx.kv.evicted"}
    assert expected.issubset(set(CORE_EVENT_TYPES))

    for ev_type in expected:
        rendered = render_authoritative_summary(
            event_type=ev_type,
            task_id="t-01JD",
            plan_id="p-123",
            step_id="s-01",
            links={"raw_event_handle": "objstore://q/8b22", "snapshot_id": "snap-01JD"},
        )
        assert rendered["summary_authoritative"] is True
        assert rendered["derived_narrative"] is None
        assert "objstore://q/8b22" in str(rendered["links"])
        assert bool(rendered["summary_prose"].strip())


def test_st_aud_4(tmp_path: Path) -> None:
    """ST-AUD.4 — Build Ed25519 hash-chained append-only segment store.

    TRD: FR-AUD-005, NFR-SEC-005
    Acceptance criteria:
    - Every written record links prev_hash to prior record_hash and validates with the public Ed25519 key.
    - chattr +a helper sets append-only flag cleanly on supported filesystems (logs clear note if tmpfs in tests).
    - Unprivileged task cannot unlink or truncate active segment files.
    """
    from okham.audit.segment_store import Ed25519Signer, SegmentStore

    signer = Ed25519Signer.generate_ephemeral(key_id="audit-key-2026-12")
    store = SegmentStore(audit_dir=tmp_path / "audit", signer=signer)
    r1 = store.append({"task_id": "t-1", "event_type": "step.succeeded", "summary_prose": "ok"})
    r2 = store.append({"task_id": "t-1", "event_type": "plan.done", "summary_prose": "done"})
    assert r2["prev_hash"] == r1["record_hash"]
    assert signer.verify_record(r2) is True


def test_st_aud_5(tmp_path: Path) -> None:
    """ST-AUD.5 — Implement epoch-linked segment rotation and per-class backpressure.

    TRD: FR-AUD-008, NFR-SEC-003
    Acceptance criteria:
    - Forced multi-epoch rotation preserves unbroken chain verification across segment boundaries.
    - Simulated full-disk/queue-saturated error blocks mutation/grant appends fail-closed while telemetry emits explicit gap counter.
    - Config exposes human_log_ttl_d, raw_vault_ttl_d, and key_rotation_d.
    """
    from okham.audit.rotation import AuditUnavailableError, RotatingAuditWriter

    writer = RotatingAuditWriter(audit_dir=tmp_path, segment_max_bytes=256)
    e1 = writer.append(event_class="mutation", payload={"summary_prose": "a" * 200})
    e2 = writer.append(event_class="mutation", payload={"summary_prose": "b" * 200})
    assert e2["segment_epoch"] > e1["segment_epoch"]
    assert e2["prev_hash"] == e1["record_hash"]

    with pytest.raises(AuditUnavailableError):
        writer.append(event_class="mutation", payload={"summary_prose": "x"}, simulate_disk_full=True)

    telemetry_res = writer.append(event_class="read_telemetry", payload={"summary_prose": "q"}, simulate_disk_full=True)
    assert telemetry_res["dropped_gap_count"] >= 1


def test_st_aud_6() -> None:
    """ST-AUD.6 — Build auditd/audisp kernel ingestion bridge.

    TRD: FR-AUD-001
    Acceptance criteria:
    - Fixture parser converts realistic auditd SYSCALL/EXECVE/SOCKADDR records into correlated JSON events with pid, task_id, exe, and argv.
    - Rules filter strictly to agent cgroup/slice rather than all host processes.
    - Detects auditd backlog overflow flags and signals gap event upstream.
    """
    from okham.audit.bridge import load_okham_audit_rules, parse_audisp_record

    rules = load_okham_audit_rules()
    assert "okham.slice" in rules
    parsed = parse_audisp_record(
        'type=SYSCALL msg=audit(1700000000.123:45): arch=c000003e syscall=59 pid=1001 exe="/usr/bin/apt-get" '
        'subj=okham.slice/okham-t1.slice\n'
        'type=EXECVE msg=audit(1700000000.123:45): argc=3 a0="apt-get" a1="install" a2="nginx"\n'
    )
    assert parsed["pid"] == 1001
    assert parsed["exe"] == "/usr/bin/apt-get"
    assert parsed["argv"] == ["apt-get", "install", "nginx"]


def test_st_aud_7() -> None:
    """ST-AUD.7 — Implement event normalizer, correlator, and gap detector.

    TRD: FR-AUD-001, FR-AUD-006
    Acceptance criteria:
    - Simulated execve + planbus step + check + snapshot events correlate under shared trace_id/step_id.
    - Skipped sequence number or auditd overflow flag immediately emits audit.gap_detected.
    - Stale unmatched kernel events flush cleanly after window expiry without leaking memory.
    """
    from okham.audit.correlator import EventCorrelator

    corr = EventCorrelator()
    corr.ingest({"source": "auditd", "trace_id": "tr-1", "step_id": "s-1", "seq": 1, "kind": "execve"})
    corr.ingest({"source": "planbus", "trace_id": "tr-1", "step_id": "s-1", "seq": 1, "kind": "step.succeeded"})
    bundle = corr.flush_trace("tr-1")
    assert len(bundle["events"]) == 2

    gap = corr.ingest({"source": "planbus", "trace_id": "tr-1", "step_id": "s-1", "seq": 4, "kind": "step.check.passed"})
    assert any(a["event_type"] == "audit.gap_detected" for a in gap["alarms"])


def test_st_aud_8(tmp_path: Path) -> None:
    """ST-AUD.8 — Build audit-ingestd append-only daemon and replace interim AuditSink.

    TRD: FR-AUD-007, FR-CORE-004, FR-CORE-001
    Acceptance criteria:
    - Any non-audit.append RPC sent to audit-ingest.sock is rejected unconditionally.
    - All plane daemons emit through AuditdSink with zero caller API changes.
    - Mutation/grant events wait for durable append acknowledgment and fail closed if ingest is down.
    """
    from okham.audit.ingest_daemon import AuditdSink, AuditIngestDaemon
    from okham.core.seams import AuditSink

    daemon = AuditIngestDaemon(socket_path=tmp_path / "audit-ingest.sock")
    for forbidden in ("audit.query", "audit.delete", "audit.truncate"):
        resp = daemon.rpc(forbidden, {})
        assert resp["ok"] is False

    sink: AuditSink = AuditdSink(socket_path=tmp_path / "missing-ingest.sock")
    with pytest.raises(RuntimeError):
        sink.append({"event_class": "mutation", "event_type": "step.succeeded"})


def test_st_aud_9(tmp_path: Path) -> None:
    """ST-AUD.9 — Implement audit.verify checker and external anchor exporter.

    TRD: FR-AUD-006, NFR-SEC-005
    Acceptance criteria:
    - Clean multi-epoch log reports VERIFIED with head hash and record count.
    - Flipping 1 byte, deleting 1 line, or reordering 2 lines fails naming the exact seq and segment_epoch.
    - Anchor export writes valid signed checkpoint verified against historical chain head.
    """
    from okham.audit.segment_store import Ed25519Signer, SegmentStore
    from okham.audit.verifier import export_anchor_checkpoint, verify_audit_dir

    signer = Ed25519Signer.generate_ephemeral(key_id="k-1")
    store = SegmentStore(audit_dir=tmp_path, signer=signer)
    store.append({"task_id": "t-1", "event_type": "step.succeeded", "summary_prose": "one"})
    store.append({"task_id": "t-1", "event_type": "plan.done", "summary_prose": "two"})

    ok_res = verify_audit_dir(tmp_path, public_keys={"k-1": signer.public_key})
    assert ok_res["status"] == "VERIFIED"
    anchor = export_anchor_checkpoint(ok_res, signer=signer)
    assert anchor["head_hash"] == ok_res["head_hash"]

    seg_file = next(tmp_path.glob("audit.seg.*.jsonl"))
    lines = seg_file.read_text(encoding="utf-8").splitlines()
    seg_file.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")
    tamper_res = verify_audit_dir(tmp_path, public_keys={"k-1": signer.public_key})
    assert tamper_res["status"] != "VERIFIED"
    assert "seq" in tamper_res and "segment_epoch" in tamper_res


def test_st_aud_10(tmp_path: Path) -> None:
    """ST-AUD.10 — Build credential-separated audit-queryd read/export daemon.

    TRD: FR-AUD-007, FR-CORE-001, NFR-OBS-001
    Acceptance criteria:
    - Ingest-only credential cannot invoke read/export methods on audit.sock.
    - audit.export --format=markdown produces clean human-readable report linking raw handles and detached verification proof.
    - Zero edit, truncate, or delete RPCs exist.
    """
    from okham.audit.query_daemon import AuditQueryDaemon

    daemon = AuditQueryDaemon(socket_path=tmp_path / "audit.sock", audit_dir=tmp_path)
    assert {"audit.edit", "audit.truncate", "audit.delete"}.isdisjoint(set(daemon.supported_methods))

    denied = daemon.rpc("audit.query", {}, caller_role="audit_ingest_only")
    assert denied["ok"] is False
    md = daemon.rpc("audit.export", {"format": "markdown"}, caller_role="human_reader")
    assert md["ok"] is True
    assert "proof" in md


def test_st_aud_11(tmp_path: Path) -> None:
    """ST-AUD.11 — Implement audit and audit-admin CLI clients.

    TRD: FR-AUD-002, FR-AUD-003, FR-AUD-006, FR-AUD-007, FR-DAT-001
    Acceptance criteria:
    - Every subcommand matches DESIGN.md §3.8.2 and passes databus validate in JSON mode.
    - audit tail --prose displays crisp human-readable summaries with evidence links.
    - audit-admin rotate-key starts new key_id cleanly while audit verify still validates older segments.
    """
    from okham.audit.cli import run_audit_admin_cli, run_audit_cli

    rot = run_audit_admin_cli(["rotate-key"], key_dir=tmp_path)
    assert rot.exit_code == 0
    ver = run_audit_cli(["verify"], socket_path=tmp_path / "audit.sock")
    assert ver.schema == "databus.record.v1"


def test_st_aud_12() -> None:
    """ST-AUD.12 — Add redaction corpus, tamper-fuzz, and rollback-isolation suite.

    TRD: NFR-SEC-005, NFR-SEC-006, FR-AUD-003, FR-AUD-005
    Acceptance criteria:
    - Redaction corpus passes >= 99% known patterns, 100% secret-tainted fields, 0 plaintext leaks, and audit verify remains VERIFIED.
    - Tamper fuzzer detects 100% of single-bit edits, deletions, and line swaps.
    - Restoring a pre-step rollback snapshot leaves post-snapshot audit records untouched.
    """
    from okham.audit.corpus import run_audit_hardening_suite

    report = run_audit_hardening_suite()
    assert report["corpus_fixture_count"] >= 50
    assert report["pattern_detection_rate"] >= 0.99
    assert report["secret_taint_redaction_rate"] == 1.0
    assert report["plaintext_leaks"] == 0
    assert report["tamper_detection_rate"] == 1.0
    assert report["post_rollback_audit_intact"] is True


def test_st_aud_13() -> None:
    """ST-AUD.13 — Build 24-hour control-plane idle footprint soak harness.

    TRD: NFR-RES-003
    Acceptance criteria:
    - Emits structured JSONL RSS/CPU report sampled from cgroup stats (memory.current, cpu.stat).
    - Reference 24-hour run stays <= 512 MiB RSS and < 2% of 1 CPU core.
    - Short --duration=60s smoke mode executes cleanly in CI.
    """
    from okham.audit.soak import run_idle_footprint_soak

    rep = run_idle_footprint_soak(duration_s=1)
    assert rep["combined_rss_mib"] <= 512.0
    assert rep["idle_cpu_pct"] < 2.0


def test_st_aud_14() -> None:
    """ST-AUD.14 — Package okham-audit .deb and logrotate disable drop-in.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Installs cleanly on stock Debian stable and passes okhamctl doctor --only=audit.
    - Active segment logrotate exclusion prevents truncation.
    - apt-get purge removes units and runtime files while leaving historical audit logs intact per admin policy.
    """
    from okham.audit.packaging import verify_audit_deb_package

    res = verify_audit_deb_package()
    assert res.package_name == "okham-audit"
    assert res.logrotate_truncation_blocked is True
    assert res.preserves_historical_logs_on_purge is True
    assert res.dpkg_verify_clean is True
