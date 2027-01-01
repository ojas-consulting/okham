"""Representative full-stack system/E2E test for disposable Debian container or VM."""

from __future__ import annotations

import json
import subprocess
import uuid
import warnings
from pathlib import Path
from typing import Any

import pytest


PLANES = {"objstore", "planbus", "rollback", "ctxmgr", "caps", "audit-ingest", "audit"}


def without_undo() -> str | None:
    """The file system of /, if it is one that nothing can be undone on."""
    found = subprocess.run(
        ["findmnt", "-no", "FSTYPE", "/"], check=True, capture_output=True, text=True, timeout=30
    )
    kind = found.stdout.strip()
    return None if kind in ("btrfs", "zfs") else kind


@pytest.mark.system
def test_e2e_plan_install_and_audit_cycle(
    system_env: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Verify full-stack DESIGN.md §4.1 Scenario A on a disposable Debian Okham host.

    Gated behind OKHAM_SYSTEM_TESTS=1 (skipped automatically otherwise).
    """
    assert system_env["platform"].startswith("linux")

    doctor = subprocess.run(
        ["okhamctl", "doctor"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    reports = [json.loads(line) for line in doctor.stdout.splitlines()]
    required = {report["plane"]: report["status"] for report in reports if report["required"]}
    kind = without_undo()
    assert set(required) == PLANES, doctor.stdout + doctor.stderr
    if kind:
        # Everything but the undo has to be there, and nobody may promise one.
        warnings.warn(f"undo not available on {kind}: all the rest was tested", stacklevel=1)
        assert required.pop("rollback") == "unreachable", doctor.stdout
        assert set(required.values()) == {"healthy"}, doctor.stdout
    else:
        assert doctor.returncode == 0, doctor.stdout + doctor.stderr

    # A name of its own, so that this can run twice on one machine.
    plan_id = f"p-e2e-{uuid.uuid4().hex}"
    plan_file = tmp_path / "smoke-plan.json"
    plan_file.write_text(
        json.dumps(
            {
                "plan_id": plan_id,
                "steps": [
                    {
                        "cmd": "true",
                        "budget": {"time_s": 30, "mem_mb": 128, "cost_usd": 0},
                        "checks": ["test -d /run/okham"],
                    }
                ],
                "notify": ["step.failed", "plan.done"],
                "speculative": False,
            }
        ),
        encoding="utf-8",
    )
    submit = subprocess.run(
        ["plan", "submit", str(plan_file), "--execute"],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert submit.returncode == 0, submit.stderr

    verify = subprocess.run(
        ["audit", "verify"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert verify.returncode == 0, verify.stderr

    written = subprocess.run(
        ["audit", "search", f"--plan={plan_id}"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert written.returncode == 0, written.stderr
    assert '"step.succeeded"' in written.stdout and '"plan.done"' in written.stdout, written.stdout


@pytest.mark.system
def test_without_undo_a_plan_that_asks_for_it_is_told(system_env: dict[str, Any]) -> None:
    """On ext4 what a failed step changed stays, and the answer says so."""
    kind = without_undo()
    if not kind:
        pytest.skip("/ is on btrfs or ZFS: ST-RLB.17 tests the undo there")
    left = Path(f"/srv/okham-e2e-{uuid.uuid4().hex}")
    plan = {"steps": [{"cmd": f"touch {left}; false", "rollback_on_fail": True}]}
    try:
        submit = subprocess.run(
            ["plan", "submit", "-", "--execute"],
            input=json.dumps(plan),
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert submit.returncode != 0, submit.stdout
        assert left.exists()
        assert "stays changed" in submit.stdout + submit.stderr, submit.stdout + submit.stderr
    finally:
        left.unlink(missing_ok=True)
