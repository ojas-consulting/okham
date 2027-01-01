"""Story unit tests for L7 Compatibility Plane - compat (ST-CMP.1 through ST-CMP.11)."""

from pathlib import Path

import pytest


def test_st_cmp_1(monkeypatch: pytest.MonkeyPatch) -> None:
    """ST-CMP.1 — Create task-scoped shim directory and recursion sentinel.

    TRD: FR-CMP-001, NFR-CMP-001
    Acceptance criteria:
    - Invoking a shim with OKHAM_SHIM_DEPTH=1 execs the canonical /usr/bin/<cmd> directly without looping.
    - Layout test asserts no path targets /bin or /usr/bin and zero dpkg-divert calls exist.
    - PATH overlay script activates only inside agent task environments and opted-in shells.
    """
    from okham.compat.shim import SHIM_BIN_DIR, resolve_shim_exec, verify_no_system_overwrites

    assert SHIM_BIN_DIR == "/usr/local/okham/bin"
    monkeypatch.setenv("OKHAM_SHIM_DEPTH", "1")
    target = resolve_shim_exec("ls")
    assert target == "/usr/bin/ls"

    audit = verify_no_system_overwrites()
    assert audit.touches_bin_or_usr_bin is False
    assert audit.uses_dpkg_divert is False


def test_st_cmp_2() -> None:
    """ST-CMP.2 — Author /etc/okham/compat/registry.json and compat.entry.v1 schema.

    TRD: FR-CMP-002
    Acceptance criteria:
    - Registry validates cleanly against compat.entry.v1 schema.
    - Every entry uses valid semantic_status in {identical, structured_default, dry_run_default, renamed_alias}.
    - Matches core surface mapping in DESIGN.md §3.7.3.
    """
    from okham.compat.registry import VALID_SEMANTIC_STATUSES, load_registry, validate_registry

    assert VALID_SEMANTIC_STATUSES == {"identical", "structured_default", "dry_run_default", "renamed_alias"}
    entries = load_registry()
    assert validate_registry(entries).valid is True
    names = {e["name"] for e in entries}
    assert {"obj", "ls", "stat", "ps", "ss", "df", "find", "apt-get", "dpkg", "systemctl", "journalctl", "rm", "mv"}.issubset(names)


def test_st_cmp_3(tmp_path: Path) -> None:
    """ST-CMP.3 — Build compat CLI (list, describe, check).

    TRD: FR-CMP-002
    Acceptance criteria:
    - compat check exits 0 on stock Debian stable when all shims match registry entries.
    - Adding an unregistered shim or broken legacy_path causes compat check to fail listing the exact mismatch.
    - list --status=structured_default filters accurately.
    """
    from okham.compat.cli import compat_check, compat_describe, compat_list

    listed = compat_list(status="structured_default")
    assert all(item["semantic_status"] == "structured_default" for item in listed)
    assert compat_describe("rm")["semantic_status"] == "dry_run_default"

    (tmp_path / "unregistered_cmd").write_text("#!/bin/sh\n", encoding="utf-8")
    check_res = compat_check(shim_dir=tmp_path)
    assert check_res.exit_code != 0
    assert "unregistered_cmd" in check_res.mismatches


def test_st_cmp_4(monkeypatch: pytest.MonkeyPatch) -> None:
    """ST-CMP.4 — Implement mode-switching shim helper preserving legacy POSIX pipes.

    TRD: FR-CMP-003, NFR-CMP-002
    Acceptance criteria:
    - Standalone invocation in OKHAM_MODE=agent emits JSONL valid against databus.short.v1, and databus.record.v1
      with OKHAM_OUTPUT=full (ADR-43).
    - Piped invocation (cmd | awk ...) without structured flag emits raw POSIX text.
    - OKHAM_COMPAT=passthrough and --json override behavior cleanly while preserving exit codes.
    """
    from okham.compat.mode import decide_output_mode

    monkeypatch.setenv("OKHAM_MODE", "agent")
    monkeypatch.delenv("OKHAM_COMPAT", raising=False)
    monkeypatch.delenv("OKHAM_STRUCTURED_PIPE", raising=False)

    assert decide_output_mode(stdout_is_pipe=False, cli_args=[]) == "jsonl"
    assert decide_output_mode(stdout_is_pipe=True, cli_args=[]) == "text"
    assert decide_output_mode(stdout_is_pipe=True, cli_args=["--json"]) == "jsonl"

    monkeypatch.setenv("OKHAM_COMPAT", "passthrough")
    assert decide_output_mode(stdout_is_pipe=False, cli_args=[]) == "passthrough"


def test_st_cmp_5() -> None:
    """ST-CMP.5 — Install thin L7 shims for core Debian commands.

    TRD: FR-CMP-001, FR-CMP-003, NFR-CMP-002
    Acceptance criteria:
    - Every shim passes OKHAM_SHIM_DEPTH anti-recursion check.
    - apt-get/dpkg shims always leave maintainer scripts seeing untouched system PATH.
    - All 10 shims pass exit-code parity checks against /usr/bin/* binaries.
    """
    from okham.compat.shims import CORE_SHIMS, verify_shim_set

    expected = {"ls", "stat", "ps", "ss", "df", "find", "apt-get", "dpkg", "systemctl", "journalctl"}
    assert set(CORE_SHIMS) == expected
    report = verify_shim_set()
    assert report.exit_code_parity_count == 10
    assert report.maintainer_script_path_clean is True


def test_st_cmp_6() -> None:
    """ST-CMP.6 — Add human interactive shell escape hatch profile script.

    TRD: FR-CMP-006
    Acceptance criteria:
    - Simulated interactive SSH/login shell sets OKHAM_MODE=human without prepending /usr/local/okham/bin.
    - Script passes sh -n and shellcheck (when installed) with zero warnings.
    - Test verifies passthrough mode performs zero cgroup/namespace/audit bypass changes.
    """
    from okham.compat.profile import evaluate_profile_script

    human_env = evaluate_profile_script(is_interactive_tty=True, existing_path="/usr/bin:/bin")
    assert human_env["OKHAM_MODE"] == "human"
    assert "/usr/local/okham/bin" not in human_env["PATH"]
    assert human_env["bypasses_caps_or_audit"] is False


def test_st_cmp_7(tmp_path: Path) -> None:
    """ST-CMP.7 — Add renamed-command legacy alias advisory emitter.

    TRD: FR-CMP-004
    Acceptance criteria:
    - Calling a renamed alias 3 times in one task emits exactly 1 compat.alias_used advisory record.
    - Different task_id gets its own advisory once.
    - Advisory carries old_name, replaced_by, and kind: advisory.
    """
    from okham.compat.aliases import AliasTracker

    tracker = AliasTracker(state_dir=tmp_path)
    advisories_t1 = [tracker.invoke_alias(task_id="t-1", old_name="less", replaced_by="obj") for _ in range(3)]
    emitted_t1 = [a for a in advisories_t1 if a is not None]
    assert len(emitted_t1) == 1
    assert emitted_t1[0]["kind"] == "advisory"
    assert emitted_t1[0]["data"]["old_name"] == "less"
    assert emitted_t1[0]["data"]["replaced_by"] == "obj"

    adv_t2 = tracker.invoke_alias(task_id="t-2", old_name="less", replaced_by="obj")
    assert adv_t2 is not None


def test_st_cmp_8() -> None:
    """ST-CMP.8 — Build python3-okham SDK core wrappers (obj, plan, ctx) and .deb package.

    TRD: FR-CMP-005, NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - Idiomatic <= 15-line Python sample matching DESIGN.md §3.7.2 runs query, plan submit, and context search against mock/live UDS sockets.
    - Parameterized SQL arguments serialize safely without string interpolation.
    - RPC errors raise typed Python exceptions carrying code, retryable, and hint.
    - python3-okham .deb installs/upgrades/purges cleanly on stock Debian stable without modifying /bin or /usr/bin.
    """
    import okham
    from okham.compat.packaging import verify_python_sdk_deb_package

    rows = okham.obj.query("SELECT path, size FROM files WHERE name = ?", ("nginx.conf",))
    assert isinstance(rows, list)
    plan_res = okham.plan.submit({"plan_id": "p-123", "steps": [{"cmd": "apt-get install nginx", "budget": {"time_s": 120, "mem_mb": 512, "cost_usd": 0}, "checks": ["systemctl is-active nginx"]}]})
    assert plan_res["plan_id"] == "p-123"
    notes = okham.ctx.search("nginx port config")
    assert isinstance(notes, list)

    pkg = verify_python_sdk_deb_package()
    assert pkg.package_name == "python3-okham"
    assert pkg.touches_usr_bin is False


def test_st_cmp_9() -> None:
    """ST-CMP.9 — Extend python3-okham with okham.caps.taint helper.

    TRD: FR-CMP-005
    Acceptance criteria:
    - Unit tests against mock caps.sock cover get, tag, check_sink, and escalate.
    - Attempting unauthorized grant approval via SDK is rejected cleanly with CAP_UNAUTHORIZED_GRANT_ATTEMPT.
    - Matches DESIGN.md §3.6.2 semantics.
    """
    import okham
    from okham.exceptions import OkhamRpcError

    tagged = okham.caps.taint.tag("file:/tmp/ext.txt", source="web", url="https://example.invalid", verdict="data-only")
    assert tagged["schema"] == "caps.taint.v1"
    assert tagged["taint"] == "external"

    verdict = okham.caps.taint.check_sink(sink="planbus.step.cmd", input_taint=tagged)
    assert verdict["allowed"] is False

    with pytest.raises(OkhamRpcError) as exc_info:
        okham.caps.taint.approve_grant("gr-fake")
    assert exc_info.value.code == "CAP_UNAUTHORIZED_GRANT_ATTEMPT"


def test_st_cmp_10() -> None:
    """ST-CMP.10 — Add 20-script POSIX pipeline and exit-code equivalence suite.

    TRD: FR-CMP-003, NFR-CMP-002
    Acceptance criteria:
    - All 20 classic POSIX pipeline tests produce identical output under agent shell vs stock Debian /usr/bin.
    - Exit-code contract suite passes 20/20 comparisons.
    - Test runs cleanly as non-root.
    """
    from okham.compat.pipelines import run_posix_equivalence_suite

    report = run_posix_equivalence_suite()
    assert report.pipeline_count == 20
    assert report.pipeline_passes == 20
    assert report.exit_code_passes == 20
    assert report.required_root is False


def test_st_cmp_11() -> None:
    """ST-CMP.11 — Package okham-compat .deb.

    TRD: NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - compat check exits 0 immediately after .deb installation.
    - dpkg --verify reports zero modified coreutils binaries.
    - apt-get purge removes shims, registry, and profile script cleanly.
    """
    from okham.compat.packaging import verify_compat_deb_package

    res = verify_compat_deb_package()
    assert res.package_name == "okham-compat"
    assert res.compat_check_exit_code == 0
    assert res.dpkg_verify_clean is True
    assert res.purge_clean is True
