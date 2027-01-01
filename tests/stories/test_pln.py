"""Story unit tests for L3 Interaction Plane - planbus (ST-PLN.1 through ST-PLN.17)."""

from pathlib import Path

import pytest


def test_st_pln_1() -> None:
    """ST-PLN.1 — Define planbus.plan.v1 schema and minimal-spec parser.

    TRD: FR-PLN-001, FR-CORE-002
    Acceptance criteria:
    - Exact JSON example from SPEC.md §8 parses and validates with zero required extra fields.
    - Full extended plan from DESIGN.md §3.3.3 parses cleanly.
    - Missing steps, negative budgets, or unknown impact_class fail with structured validation error.
    """
    from okham.planbus.schema import PlanValidationError, parse_plan

    minimal_spec = {
        "plan_id": "p-123",
        "steps": [
            {
                "cmd": "apt-get install nginx",
                "budget": {"time_s": 120, "mem_mb": 512, "cost_usd": 0},
                "checks": ["systemctl is-active nginx"],
            }
        ],
        "notify": ["step.failed", "plan.done"],
        "speculative": False,
    }
    plan = parse_plan(minimal_spec)
    assert plan.schema == "planbus.plan.v1"
    assert plan.plan_id == "p-123"
    assert len(plan.steps) == 1

    for bad in (
        {"plan_id": "p-1"},
        {"plan_id": "p-1", "steps": [{"cmd": "echo", "budget": {"time_s": -1}, "checks": []}]},
        {"plan_id": "p-1", "steps": [{"cmd": "echo", "budget": {"time_s": 1}, "impact_class": "bogus", "checks": []}]},
    ):
        with pytest.raises(PlanValidationError):
            parse_plan(bad)


def test_st_pln_2() -> None:
    """ST-PLN.2 — Implement step dependency DAG compiler and cycle detector.

    TRD: FR-PLN-002
    Acceptance criteria:
    - Sequential plan compiles in declared array order.
    - Diamond DAG produces valid topological layers identifying parallelizable ready steps.
    - Cycle and dangling-reference fixtures return PLAN_INVALID_DAG.
    """
    from okham.planbus.dag import DagCompilationError, compile_step_dag

    diamond = [
        {"step_id": "s-1", "depends_on": []},
        {"step_id": "s-2", "depends_on": ["s-1"]},
        {"step_id": "s-3", "depends_on": ["s-1"]},
        {"step_id": "s-4", "depends_on": ["s-2", "s-3"]},
    ]
    layers = compile_step_dag(diamond)
    assert layers == [["s-1"], ["s-2", "s-3"], ["s-4"]]

    cycle = [
        {"step_id": "s-1", "depends_on": ["s-2"]},
        {"step_id": "s-2", "depends_on": ["s-1"]},
    ]
    with pytest.raises(DagCompilationError) as exc_info:
        compile_step_dag(cycle)
    assert exc_info.value.code == "PLAN_INVALID_DAG"


def test_st_pln_3() -> None:
    """ST-PLN.3 — Implement submit-time success-check linter.

    TRD: FR-PLN-005, NFR-REL-004
    Acceptance criteria:
    - Lint unit suite catches 100% of trivial fixtures (true, :, empty, constant echo ok, whitespace).
    - Real checks (systemctl is-active nginx, typed objstore_sql/http/json_assert) pass lint cleanly.
    - Strict policy rejects impact_class: system_package with checks: [true].
    """
    from okham.planbus.lint import StrictCheckPolicyError, lint_step_checks

    for vacuous in ([], ["true"], [":"], ["/bin/true"], ["echo ok"], ["   "]):
        warnings = lint_step_checks(vacuous, impact_class="user_tmp", strict=False)
        assert len(warnings) >= 1

    assert lint_step_checks(["systemctl is-active nginx"], impact_class="system_package", strict=True) == []
    assert lint_step_checks([{"type": "objstore_sql", "sql": "SELECT 1", "expect": ">= 1"}], impact_class="system_package", strict=True) == []

    with pytest.raises(StrictCheckPolicyError):
        lint_step_checks(["true"], impact_class="system_package", strict=True)


def test_st_pln_4(tmp_path: Path) -> None:
    """ST-PLN.4 — Build plan and step SQLite WAL state store.

    TRD: FR-PLN-008
    Acceptance criteria:
    - Invalid state transitions (e.g., SUCCEEDED -> RUNNING) return a typed error.
    - Restarting store handle over same WAL file recovers all in-flight plans and step refs intact.
    - Schema supports querying all RUNNING/CHECKING/WAITING_GRANT steps for boot reconciliation.
    """
    from okham.planbus.store import InvalidStateTransitionError, PlanStateStore

    db_path = tmp_path / "state.db"
    store = PlanStateStore(db_path)
    store.create_plan("p-123", state="SUBMITTED")
    for st in ("VALIDATING", "RUNNING", "CHECKING", "STEP_DONE", "SUCCEEDED"):
        store.transition_plan("p-123", st)

    with pytest.raises(InvalidStateTransitionError):
        store.transition_plan("p-123", "RUNNING")

    store.create_plan("p-live", state="RUNNING")
    reopened = PlanStateStore(db_path)
    inflight = reopened.query_inflight_plans()
    assert any(p["plan_id"] == "p-live" for p in inflight)


def test_st_pln_5(tmp_path: Path) -> None:
    """ST-PLN.5 — Implement interim Phase 2 overlayfs CloneBackend.

    TRD: FR-CORE-004, FR-PLN-007
    Acceptance criteria:
    - Mutations inside a preview clone never modify the underlying lowerdir.
    - diff reports added/modified/deleted upperdir paths accurately.
    - destroy unmounts cleanly and removes upper/work dirs leaving zero leaks; reports degraded: true.
    """
    from okham.core.seams import CloneBackend
    from okham.planbus.overlay_clone import OverlayfsCloneBackend

    lower = tmp_path / "lower"
    lower.mkdir()
    (lower / "keep.txt").write_text("orig", encoding="utf-8")

    backend: CloneBackend = OverlayfsCloneBackend(lower_dir=lower, work_root=tmp_path / "work")
    assert backend.degraded is True
    clone = backend.create(base="live", count=1, net_mode="none", ttl_s=60, task_id="t-1")[0]
    backend.exec(clone.clone_id, argv=["sh", "-c", "echo changed > keep.txt; echo new > add.txt"], env={}, budget={"time_s": 5})
    diff = backend.diff("live", clone.clone_id)
    assert "add.txt" in diff["added"]
    assert "keep.txt" in diff["modified"]
    assert (lower / "keep.txt").read_text(encoding="utf-8") == "orig"

    backend.destroy(clone.clone_id)
    assert list((tmp_path / "work").iterdir()) == []


def test_st_pln_6() -> None:
    """ST-PLN.6 — Implement interim Phase 2 systemd/cgroups v2 BudgetEnforcer.

    TRD: FR-CORE-004, FR-PLN-004, NFR-REL-002
    Acceptance criteria:
    - Generated unit properties match exact budget numbers (MemoryMax = mem_mb * 1024^2, CPUQuota = cpu_quota_pct%).
    - Unit hitting RuntimeMaxSec or MemoryMax maps to budget.exhausted, never warn-only.
    - Swap is disabled (MemorySwapMax=0) to enforce hard memory ceilings.
    """
    from okham.core.seams import BudgetEnforcer
    from okham.planbus.budget import SystemdBudgetEnforcer

    enforcer: BudgetEnforcer = SystemdBudgetEnforcer()
    props = enforcer.to_systemd_properties({"time_s": 120, "mem_mb": 512, "cpu_quota_pct": 200, "pids": 256})
    assert props["MemoryMax"] == 512 * 1024 * 1024
    assert props["MemorySwapMax"] == 0
    assert props["CPUQuota"] == "200%"
    assert props["RuntimeMaxSec"] == 120
    assert props["TasksMax"] == 256
    assert enforcer.classify_kill_outcome(oom_killed=True, timed_out=False) == "budget.exhausted"


def test_st_pln_7() -> None:
    """ST-PLN.7 — Build systemd transient unit step runner.

    TRD: FR-PLN-003, FR-PLN-004
    Acceptance criteria:
    - Multi-step mock/live plan runs autonomously step 1 -> step 2 without agent polling.
    - Exceeding time_s or mem_mb terminates the unit cgroup and returns budget.exhausted.
    - Step databus summary and handle URI are captured onto the step record.
    """
    from okham.planbus.runner import MockSystemdRunner, TransientStepRunner

    systemd = MockSystemdRunner()
    runner = TransientStepRunner(systemd=systemd)
    res = runner.run_step(
        task_id="t-1",
        plan_id="p-123",
        step_id="s-01",
        cmd="echo ok",
        budget={"time_s": 10, "mem_mb": 64},
    )
    assert res.unit_name.endswith(".scope")
    assert "okham.slice/okham-t1.slice" in res.slice_path
    assert res.databus_summary is not None


def test_st_pln_8() -> None:
    """ST-PLN.8 — Implement dpkg/apt lock-queue coordinator.

    TRD: FR-PLN-003
    Acceptance criteria:
    - Two concurrent simulated apt-get plans execute strictly sequentially with zero overlap.
    - Non-package steps continue running concurrently without waiting on the dpkg queue.
    - Timeout waiting for lock returns PLAN_RESOURCE_BUSY.
    """
    from okham.planbus.lock_queue import PackageLockCoordinator, ResourceBusyError

    coord = PackageLockCoordinator(wait_timeout_ms=50)
    assert coord.requires_package_lock("apt-get install nginx", impact_class="system_package") is True
    assert coord.requires_package_lock("systemctl status nginx", impact_class="read_only") is False

    with coord.acquire("p-1"):
        with pytest.raises(ResourceBusyError) as exc_info:
            with coord.acquire("p-2"):
                pass
        assert exc_info.value.code == "PLAN_RESOURCE_BUSY"


def test_st_pln_9() -> None:
    """ST-PLN.9 — Build typed success-check harness with dedicated timeout.

    TRD: FR-PLN-005, NFR-REL-004
    Acceptance criteria:
    - Unit tests cover all 6 check types (pass and fail cases).
    - Hung check (sleep 60 with check_timeout_s: 2) is killed at timeout and classified as failed.
    - Failing check triggers rollback hook when rollback_on_fail: true.
    """
    from okham.planbus.checks import SUPPORTED_CHECK_TYPES, CheckHarness

    assert set(SUPPORTED_CHECK_TYPES) == {
        "shell", "objstore_sql", "systemd_active", "http", "json_assert", "file_exists_hash"
    }
    harness = CheckHarness()
    hung = harness.evaluate({"type": "shell", "cmd": "sleep 60"}, timeout_s=0.1)
    assert hung.passed is False
    assert hung.timed_out is True
    assert hung.event_type == "step.check.failed"


def test_st_pln_10(tmp_path: Path) -> None:
    """ST-PLN.10 — Implement dry-run simulation orchestrator.

    TRD: FR-PLN-002
    Acceptance criteria:
    - plan.dry_run leaves checksums of target host paths unchanged.
    - Response includes step_diffs[], check_lint[], and est_cost.
    - dry_run_first: true pauses in AWAITING_CONFIRM before live commit when confirmation policy is active.
    """
    from okham.planbus.dry_run import DryRunOrchestrator

    target = tmp_path / "conf"
    target.write_text("v1", encoding="utf-8")
    orch = DryRunOrchestrator()
    report = orch.simulate({"plan_id": "p-123", "steps": [{"cmd": f"echo v2 > {target}", "budget": {"time_s": 5}, "checks": ["true"]}]})
    assert target.read_text(encoding="utf-8") == "v1"
    assert {"step_diffs", "check_lint", "est_cost"}.issubset(report.keys())


def test_st_pln_11(tmp_path: Path) -> None:
    """ST-PLN.11 — Build push event bus and durable since_seq replay stream.

    TRD: FR-PLN-006, NFR-PERF-003
    Acceptance criteria:
    - Subscribed client receives only event types matching its notify filter without issuing plan.get polls.
    - Reconnecting client with since_seq receives every missed event in monotonic order (or explicit EVENTS_GAP).
    - Ring overflow falls back seamlessly to durable SQLite event table.
    """
    from okham.planbus.events import ALL_EVENT_TYPES, PushEventBus

    assert len(ALL_EVENT_TYPES) == 18
    bus = PushEventBus(db_path=tmp_path / "events.db", ring_capacity=2)
    s1 = bus.publish("p-123", "step.started", summary="started")
    s2 = bus.publish("p-123", "step.failed", summary="failed")
    s3 = bus.publish("p-123", "plan.done", summary="done")
    assert s1 < s2 < s3

    replayed = bus.replay(plan_id="p-123", notify=["step.failed", "plan.done"], since_seq=s1)
    assert [e["type"] for e in replayed.events] == ["step.failed", "plan.done"]
    assert all(e["schema"] == "planbus.event.v1" for e in replayed.events)


def test_st_pln_12() -> None:
    """ST-PLN.12 — Implement speculative pre-execution scheduler and circuit breaker.

    TRD: FR-PLN-007, NFR-RES-002
    Acceptance criteria:
    - Candidate with confidence: 0.40 is skipped; 0.82 runs in an isolated clone emitting speculative.ready.
    - Hit promotes clone without re-running step; miss destroys clone immediately and records speculative.miss.
    - 10 consecutive misses trip the circuit breaker and cap total speculative spend <= 20% of parent budget.
    """
    from okham.planbus.speculate import SpeculativeScheduler

    sched = SpeculativeScheduler(min_confidence=0.75, budget_fraction=0.20)
    decision = sched.evaluate_candidates(
        parent_remaining_budget=100.0,
        candidates=[{"branch_id": "B1", "confidence": 0.82}, {"branch_id": "B2", "confidence": 0.40}],
    )
    assert [c["branch_id"] for c in decision.accepted] == ["B1"]
    assert decision.reserved_budget <= 20.0

    for _ in range(10):
        sched.record_outcome(hit=False)
    assert sched.circuit_breaker_open is True


def test_st_pln_13(tmp_path: Path) -> None:
    """ST-PLN.13 — Implement cancel, WAITING_GRANT pause/resume, and crash reconciler.

    TRD: FR-PLN-008, NFR-REL-001
    Acceptance criteria:
    - plan.cancel terminates active step unit tree and reaps all speculative clones cleanly.
    - Step paused in WAITING_GRANT resumes only on matching grant_id and cancels on denial/expiry.
    - Simulated crash mid-step reconciles against mock/live systemd unit state on restart with zero double execution.
    """
    from okham.planbus.recovery import GrantMismatchError, PlanController
    from okham.planbus.store import PlanStateStore

    store = PlanStateStore(tmp_path / "state.db")
    ctrl = PlanController(store=store)
    ctrl.pause_for_grant("p-1", "s-01", expected_grant_id="gr-1")
    with pytest.raises(GrantMismatchError):
        ctrl.resume_after_grant("p-1", "s-01", grant_id="gr-wrong")
    assert ctrl.resume_after_grant("p-1", "s-01", grant_id="gr-1")["state"] == "RUNNING"

    reconciled = ctrl.reconcile_after_restart(live_units_state={"p-1-s-01.scope": "completed_ok"})
    assert reconciled["double_executed"] == 0


def test_st_pln_14(tmp_path: Path) -> None:
    """ST-PLN.14 — Assemble planbusd RPC daemon and provenance hook.

    TRD: FR-PLN-001, FR-CORE-001, FR-CORE-004, FR-OBJ-003, NFR-OBS-001
    Acceptance criteria:
    - Exact SPEC.md §8 p-123 plan submits and runs end-to-end with zero extra fields.
    - Provenance edge recorded for completed step linking plan_id, step_id, and cmd.
    - Swapping mock/production CloneBackend/BudgetEnforcer/AuditSink requires zero RPC changes.
    """
    from okham.core.seams import InMemoryAuditSink, InMemoryBudgetEnforcer, InMemoryCloneBackend
    from okham.planbus.daemon import PlanbusDaemon

    daemon = PlanbusDaemon(
        socket_path=tmp_path / "planbus.sock",
        clone_backend=InMemoryCloneBackend(),
        budget_enforcer=InMemoryBudgetEnforcer(),
        audit_sink=InMemoryAuditSink(),
    )
    res = daemon.rpc(
        "plan.submit",
        {
            "plan_id": "p-123",
            "steps": [{"cmd": "apt-get install nginx", "budget": {"time_s": 120, "mem_mb": 512, "cost_usd": 0}, "checks": ["systemctl is-active nginx"]}],
            "notify": ["step.failed", "plan.done"],
            "speculative": False,
        },
    )
    assert res["plan_id"] == "p-123"
    assert daemon.rpc("health", {})["schema"].startswith("core.health.v")


def test_st_pln_15(tmp_path: Path) -> None:
    """ST-PLN.15 — Implement plan CLI client.

    TRD: FR-PLN-001, FR-PLN-002, FR-PLN-006, FR-DAT-001
    Acceptance criteria:
    - plan submit plan.json --watch prints push events live without polling plan.get.
    - plan dry-run outputs structured diff report and check lint warnings.
    - Subcommand outputs pass databus validate.
    """
    from okham.planbus.cli import run_plan_cli

    plan_file = tmp_path / "plan.json"
    plan_file.write_text('{"plan_id":"p-123","steps":[]}', encoding="utf-8")
    res = run_plan_cli(["dry-run", str(plan_file)], socket_path=tmp_path / "planbus.sock")
    assert res.schema == "databus.record.v1"


def test_st_pln_16() -> None:
    """ST-PLN.16 — Add Phase 2 latency, round-trip, chaos, and breaker benchmarks.

    TRD: NFR-PERF-003, NFR-CTX-002, NFR-REL-001, NFR-RES-002
    Acceptance criteria:
    - Event latency benchmark asserts median <= 50 ms and p99 <= 200 ms.
    - 5-step provisioning test counts <= 2 round trips vs baseline >= 10.
    - SIGKILL chaos test and 0%-hit speculative workload both pass cleanly.
    """
    from okham.planbus.bench import run_phase2_benchmarks

    rep = run_phase2_benchmarks(event_count=1000)
    assert rep["event_latency_ms"]["median"] <= 50.0
    assert rep["event_latency_ms"]["p99"] <= 200.0
    assert rep["round_trips_5_step"] <= 2
    assert rep["sigkill_recovery_ok"] is True
    assert rep["speculative_waste_fraction"] <= 0.20


def test_st_pln_17() -> None:
    """ST-PLN.17 — Package okham-planbus .deb and okham.slice drop-in.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Package installs cleanly, starts planbusd, and passes okhamctl doctor --only=planbus.
    - D-Bus policy restricts StartTransientUnit delegation to okham.slice.
    - apt-get purge leaves zero orphaned units or slices.
    """
    from okham.planbus.packaging import verify_planbus_deb_package

    res = verify_planbus_deb_package()
    assert res.package_name == "okham-planbus"
    assert res.dbus_delegation_scoped_to == "okham.slice"
    assert res.purge_clean is True
