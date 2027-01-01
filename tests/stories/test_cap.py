"""Story unit tests for L6 Security Plane - caps (ST-CAP.1 through ST-CAP.18)."""

from pathlib import Path

import pytest


def test_st_cap_1() -> None:
    """ST-CAP.1 — Implement caps.manifest.v1 schema and Ed25519 cap_token issuer/verifier.

    TRD: FR-CAP-001, NFR-SEC-001, NFR-SEC-003
    Acceptance criteria:
    - Manifest requesting allow_ambient_root: true is rejected unless explicit privileged override policy allows it.
    - Forged signature, expired token, or mismatched cgroup_inode fails validation unconditionally.
    - Default task capability projection grants zero ambient root privileges.
    """
    from okham.caps.manifest import AmbientRootRejectedError, CapTokenError, CapTokenIssuer, validate_manifest

    with pytest.raises(AmbientRootRejectedError):
        validate_manifest({"schema": "caps.manifest.v1", "task_id": "t-1", "allow_ambient_root": True})

    issuer = CapTokenIssuer.generate_ephemeral()
    token = issuer.issue(task_id="t-1", cgroup_inode=4242, ttl_s=60)
    assert issuer.verify(token, expected_task_id="t-1", expected_cgroup_inode=4242) is True

    with pytest.raises(CapTokenError):
        issuer.verify(token, expected_task_id="t-1", expected_cgroup_inode=9999)


def test_st_cap_2(tmp_path: Path) -> None:
    """ST-CAP.2 — Build cgroups v2 and Linux namespace sandbox builder.

    TRD: FR-CAP-002, NFR-SEC-001
    Acceptance criteria:
    - Generated cgroup values and systemd directives match manifest exactly.
    - Default spawned task reports CapEff == 0 in /proc/<pid>/status and NoNewPrivileges: 1.
    - Write errors during sandbox setup abort task creation fail-closed (CAP_SANDBOX_INIT_FAILED).
    """
    from okham.caps.sandbox import SandboxBuilder, SandboxInitError

    builder = SandboxBuilder(cgroup_root=tmp_path)
    spec = builder.compile_manifest({"task_id": "t-1", "budgets": {"mem_mb": 1024, "pids": 256, "cpu_s": 120}})
    assert spec.systemd_directives["NoNewPrivileges"] == "yes"
    assert spec.systemd_directives["ProtectSystem"] == "strict"
    assert spec.systemd_directives["CapabilityBoundingSet"] == ""
    assert spec.cgroup_files["memory.swap.max"] == "0"

    with pytest.raises(SandboxInitError) as exc_info:
        builder.apply_fail_closed(simulate_write_error=True)
    assert exc_info.value.code == "CAP_SANDBOX_INIT_FAILED"


def test_st_cap_3() -> None:
    """ST-CAP.3 — Implement seccomp-bpf allowlist compiler (libseccomp).

    TRD: FR-CAP-002, NFR-SEC-003
    Acceptance criteria:
    - Sandboxed test child calling ptrace or mount fails with EPERM/ENOSYS per filter action.
    - Malformed or unknown syscall_profile refuses task start (CAP_SANDBOX_INIT_FAILED).
    - Allowed basic POSIX workload (stat, read, write, execve allowlisted) succeeds cleanly.
    """
    from okham.caps.seccomp import SeccompInitError, compile_seccomp_profile

    compiled = compile_seccomp_profile("okham-default-v1")
    assert "ptrace" in compiled.denied_syscalls
    assert "mount" in compiled.denied_syscalls
    assert "read" in compiled.allowed_syscalls

    with pytest.raises(SeccompInitError) as exc_info:
        compile_seccomp_profile("unknown-profile-v99")
    assert exc_info.value.code == "CAP_SANDBOX_INIT_FAILED"


def test_st_cap_4(tmp_path: Path) -> None:
    """ST-CAP.4 — Implement dynamic AppArmor profile generator and loader.

    TRD: FR-CAP-002, NFR-SEC-003
    Acceptance criteria:
    - Golden tests verify generated profile restricts paths and exec bins strictly to manifest entries.
    - Simulated apparmor_parser syntax error refuses task spawn fail-closed.
    - Task revocation unloads profile cleanly and deletes generated file.
    """
    from okham.caps.apparmor import AppArmorLoader, AppArmorParseError

    loader = AppArmorLoader(profile_dir=tmp_path)
    profile_text = loader.render_profile(
        task_id="t-1",
        fs=[{"path": "/srv/app", "mode": "rw"}, {"path": "/etc/nginx", "mode": "ro"}],
        allow_exec_bins=["/usr/bin/nginx"],
    )
    assert "/srv/app/** rw," in profile_text
    assert "/usr/bin/nginx ix," in profile_text

    with pytest.raises(AppArmorParseError):
        loader.load_profile(task_id="t-bad", profile_text="invalid {{{ syntax")


def test_st_cap_5() -> None:
    """ST-CAP.5 — Implement nftables egress allowlist and device isolation.

    TRD: FR-CAP-003
    Acceptance criteria:
    - Rule-generator tests confirm default-deny outbound rules plus exact host:port allowlist rules (e.g., deb.debian.org:443).
    - Task with empty devices: [] sees zero raw block devices under /dev.
    - Connection attempt outside allowlist fails cleanly in netns integration test.
    """
    from okham.caps.egress import build_device_policy, generate_nftables_rules

    rules = generate_nftables_rules(egress_allow=["deb.debian.org:443"], egress_deny=["0.0.0.0/0"])
    assert "drop" in rules.lower()
    assert "443" in rules

    dev_policy = build_device_policy(devices=[])
    assert dev_policy["PrivateDevices"] == "yes"
    assert dev_policy["DeviceAllow"] == []


def test_st_cap_6(tmp_path: Path) -> None:
    """ST-CAP.6 — Build single-writer atomic budget ledger (SQLite WAL).

    TRD: FR-CAP-004
    Acceptance criteria:
    - Concurrent parallel reservations whose sum exceeds cost_usd approve strictly up to cap and reject the excess atomically.
    - commit settles actual usage and refunds unused difference accurately; release refunds full reserve.
    - Re-opening DB after simulated crash retains prior uncommitted reservations conservatively.
    """
    from okham.caps.ledger import AtomicBudgetLedger

    db = tmp_path / "ledger.db"
    ledger = AtomicBudgetLedger(db)
    ledger.init_task("t-1", caps={"cost_usd": 1.00, "tokens": 1000})

    r1 = ledger.reserve("t-1", cost_usd=0.60, tokens=500)
    r2 = ledger.reserve("t-1", cost_usd=0.60, tokens=500)
    assert r1["approved"] is True
    assert r2["approved"] is False

    ledger.commit(r1["reservation_id"], cost_usd=0.40, tokens=300)
    reopened = AtomicBudgetLedger(db)
    assert reopened.remaining("t-1")["cost_usd"] == pytest.approx(0.60)


def test_st_cap_7() -> None:
    """ST-CAP.7 — Build cgroup.kill hard-kill watchdog and upgrade BudgetEnforcer seam.

    TRD: FR-CAP-004, FR-CORE-004, NFR-REL-002
    Acceptance criteria:
    - Breach of cost_usd, tokens, wall_time_s, or mem_mb terminates the entire process tree via cgroup.kill within 500 ms with zero lingering child PIDs.
    - Emits budget.exhausted with metric name, cap, and spent amount.
    - Plugs into planbusd via BudgetEnforcer with zero RPC schema changes.
    """
    from okham.caps.watchdog import CapsBudgetEnforcer
    from okham.core.seams import BudgetEnforcer

    enforcer: BudgetEnforcer = CapsBudgetEnforcer()
    breach = enforcer.trigger_hard_kill(task_id="t-1", metric="cost_usd", cap=1.00, spent=1.05)
    assert breach["cgroup_kill_written"] == "1"
    assert breach["elapsed_ms"] <= 500.0
    assert breach["event"]["type"] == "budget.exhausted"


def test_st_cap_8(tmp_path: Path) -> None:
    """ST-CAP.8 — Implement external ingest taint tagger (trusted.okham.taint + sidecar DB).

    TRD: FR-CAP-005
    Acceptance criteria:
    - Minimal SPEC.md §8 tag normalizes and persists cleanly.
    - Calling taint.tag with trusted_system on an already external-tagged URI cannot lower its taint level.
    - Unprivileged task attempting to remove trusted.okham.taint receives EPERM; unknown non-xattr file defaults to external.
    """
    from okham.caps.taint import TaintEngine

    engine = TaintEngine(sidecar_db=tmp_path / "taint.db")
    uri = "file:/tmp/downloaded.html"
    tag1 = engine.tag(uri, {"source": "web", "url": "https://example.invalid", "taint": "external", "verdict": "data-only"})
    assert tag1["level"] == 3

    # Monotonicity: cannot downgrade external -> trusted_system
    tag2 = engine.tag(uri, {"source": "local", "taint": "trusted_system", "verdict": "ok"})
    assert tag2["level"] == 3
    assert engine.resolve_unknown_non_xattr(tmp_path / "mystery.txt")["taint"] == "external"


def test_st_cap_9(tmp_path: Path) -> None:
    """ST-CAP.9 — Implement fast-path taint bitmask cache and propagation engine.

    TRD: FR-CAP-006, NFR-PERF-002, NFR-SEC-002
    Acceptance criteria:
    - Changing file ctime or sha256 invalidates cached entry immediately.
    - Property tests confirm zero downgrade paths across all pairwise join and sticky-bit combinations.
    - Cached small-ingest check (<= 64 KiB) runs at p99 <= 1 ms.
    """
    from okham.caps.cache import TaintFastPathCache

    cache = TaintFastPathCache(max_entries=1024)
    key = (1, 100, 1700000000, "sha256-a")
    cache.put(key, level_mask=0x0008, label_mask=0x0001)
    assert cache.get(key) is not None
    assert cache.get((1, 100, 1700000001, "sha256-a")) is None


def test_st_cap_10() -> None:
    """ST-CAP.10 — Implement command-sink gatekeeper (taint.check_sink).

    TRD: FR-CAP-007, NFR-SEC-003
    Acceptance criteria:
    - external or restricted_secret input to planbus.step.cmd returns allowed: false, CAP_TAINT_EXEC_DENIED.
    - Simulated backend DB error returns deny (fail-closed), never allow.
    - Valid matching grant_id permits only that exact action without erasing origin taint provenance.
    """
    from okham.caps.gatekeeper import SinkGatekeeper

    gate = SinkGatekeeper()
    deny = gate.check_sink(sink="planbus.step.cmd", input_taint={"level": 3, "taint": "external"}, action_digest="sha256:cmd1")
    assert deny["allowed"] is False
    assert deny["code"] == "CAP_TAINT_EXEC_DENIED"
    assert deny["grant_required"] is True

    fail_closed = gate.check_sink(sink="planbus.step.cmd", input_taint={"level": 0}, action_digest="sha256:cmd1", simulate_db_error=True)
    assert fail_closed["allowed"] is False


def test_st_cap_11() -> None:
    """ST-CAP.11 — Implement out-of-band human grant broker.

    TRD: FR-CAP-008, NFR-SEC-004
    Acceptance criteria:
    - Agent caller hitting approval method on standard caps.sock fails unconditionally and writes CAP_UNAUTHORIZED_GRANT_ATTEMPT.
    - Replaying an expired, already-used, or substituted-action grant fails unconditionally.
    - Valid human approval unlocks only the exact matching single action within TTL and writes synchronous audit record.
    """
    from okham.caps.grant_broker import GrantBroker, UnauthorizedGrantAttemptError

    broker = GrantBroker()
    req = broker.escalate_request(task_id="t-1", action_digest="sha256:act1", reason="need install")
    assert req["grant_id"].startswith("gr-")

    with pytest.raises(UnauthorizedGrantAttemptError) as exc_info:
        broker.approve(grant_id=req["grant_id"], caller_socket="caps.sock")
    assert exc_info.value.code == "CAP_UNAUTHORIZED_GRANT_ATTEMPT"


def test_st_cap_12(tmp_path: Path) -> None:
    """ST-CAP.12 — Build cap-human out-of-band CLI.

    TRD: FR-CAP-008, NFR-SEC-004
    Acceptance criteria:
    - approve signs exact (grant_id, task_id, action_digest, ttl) and prints JSONL confirmation with audit_id.
    - Key file permission check refuses world- or agent-group-readable private keys.
    - deny records operator reason and transitions paused planbus step to CANCELLED.
    """
    from okham.caps.human_cli import InsecureKeyPermissionsError, run_cap_human

    bad_key = tmp_path / "human.key"
    bad_key.write_text("SECRET", encoding="utf-8")
    bad_key.chmod(0o644)
    with pytest.raises(InsecureKeyPermissionsError):
        run_cap_human(["grant", "approve", "gr-1", "--ttl=300"], key_path=bad_key, socket_path=tmp_path / "caps-human.sock")


def test_st_cap_13(tmp_path: Path) -> None:
    """ST-CAP.13 — Assemble capsd daemon RPC server.

    TRD: FR-CAP-001, FR-CAP-004, FR-CAP-008, FR-CORE-001, NFR-OBS-001
    Acceptance criteria:
    - task.create, task.validate_peer, task.revoke, budget.*, taint.*, and grant.* all round-trip over their respective sockets.
    - caps.sock physically refuses grant.approve|deny.
    - task.revoke invalidates cap_token, kills cgroup tree, and unloads AppArmor profile.
    """
    from okham.caps.daemon import CapsDaemon

    daemon = CapsDaemon(agent_sock=tmp_path / "caps.sock", human_sock=tmp_path / "caps-human.sock")
    resp = daemon.agent_rpc("grant.approve", {"grant_id": "gr-1"})
    assert resp["ok"] is False
    assert resp["error"]["code"] == "CAP_UNAUTHORIZED_GRANT_ATTEMPT"


def test_st_cap_14() -> None:
    """ST-CAP.14 — Wire confused-deputy prevention across objstored, planbusd, rollbackd, and ctxmgrd.

    TRD: FR-CAP-009, NFR-SEC-001, NFR-SEC-003
    Acceptance criteria:
    - Task A attempting to read Task B's handle, cancel Task B's plan, delete Task B's snapshot, or read Task B's note fails with CAP_PERMISSION_DENIED.
    - Submitting tainted cmd through planbusd is blocked by taint.check_sink.
    - Simulating unreachable capsd in enforced mode denies mutating RPCs fail-closed.
    """
    from okham.caps.deputy import check_cross_daemon_acl

    for plane in ("objstored", "planbusd", "rollbackd", "ctxmgrd"):
        res = check_cross_daemon_acl(daemon=plane, caller_task_id="t-A", resource_owner_task_id="t-B")
        assert res["allowed"] is False
        assert res["code"] == "CAP_PERMISSION_DENIED"


def test_st_cap_15(tmp_path: Path) -> None:
    """ST-CAP.15 — Implement cap CLI client.

    TRD: FR-CAP-001, FR-CAP-004, FR-CAP-005, FR-CAP-008, FR-DAT-001
    Acceptance criteria:
    - All subcommands match DESIGN.md §3.6.2 and pass databus validate.
    - cap taint tag accepts minimal SPEC.md §8 flags (--source, --url, --verdict).
    - Exposes zero approve/deny subcommands (reserved strictly for cap-human).
    """
    from okham.caps.cli import CAP_CLI_SUBCOMMANDS, run_cap_cli

    assert "approve" not in CAP_CLI_SUBCOMMANDS
    assert "deny" not in CAP_CLI_SUBCOMMANDS
    res = run_cap_cli(["taint", "tag", "file:/tmp/x", "--source=web", "--url=https://example.invalid", "--verdict=data-only"], socket_path=tmp_path / "caps.sock")
    assert res.schema == "databus.record.v1"


def test_st_cap_16() -> None:
    """ST-CAP.16 — Add taint red-team, laundering, and grant-attack test suite.

    TRD: NFR-SEC-002, NFR-SEC-004, FR-CAP-007, FR-CAP-009
    Acceptance criteria:
    - >= 25 distinct laundering vectors pass with 0% ungranted exec and 0% unauthorized taint downgrade.
    - Replay, wrong-action, expired, and agent-originated grant probes are 100% rejected and audited.
    - Zero ambient root (CapEff == 0) verified inside test task.
    """
    from okham.caps.redteam import run_security_redteam_suite

    report = run_security_redteam_suite()
    assert report["laundering_vectors_tested"] >= 25
    assert report["ungranted_exec_count"] == 0
    assert report["unauthorized_downgrades"] == 0
    assert report["grant_attack_rejections_pct"] == 100.0


def test_st_cap_17() -> None:
    """ST-CAP.17 — Add taint latency and hard-kill budget benchmark suite.

    TRD: NFR-PERF-002, NFR-REL-002
    Acceptance criteria:
    - Small-ingest taint check/tag achieves p99 <= 1 ms.
    - 1 GiB streaming pipe overhead is <= 5%.
    - All 4 runaway fixtures terminate <= 500 ms post-breach with zero lingering PIDs.
    """
    from okham.caps.bench import run_caps_perf_and_kill_benchmarks

    rep = run_caps_perf_and_kill_benchmarks()
    assert rep["small_ingest_p99_ms"] <= 1.0
    assert rep["streaming_pipe_overhead_pct"] <= 5.0
    assert max(rep["runaway_kill_ms"].values()) <= 500.0
    assert rep["lingering_pids"] == 0


def test_st_cap_18() -> None:
    """ST-CAP.18 — Package okham-caps .deb.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Package installs cleanly on stock Debian stable and passes okhamctl doctor --only=caps.
    - Key directory permissions are 0700 root:root unreachable from agent users.
    - apt-get purge removes dynamic task profiles and units cleanly.
    """
    from okham.caps.packaging import verify_caps_deb_package

    res = verify_caps_deb_package()
    assert res.package_name == "okham-caps"
    assert res.key_dir_mode == "0700"
    assert res.dpkg_verify_clean is True
    assert res.purge_clean is True
