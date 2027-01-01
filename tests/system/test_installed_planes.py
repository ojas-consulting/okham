"""What a full install can do with the daemons that exist so far.

test_e2e_debian_stack.py is the test of the whole stack and needs all of them. This one
grows into it: it uses the installed programs and units, as an agent would.
Install with `sh scripts/packages.sh install DIR`. Needs root.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

GUIDE = Path("/usr/share/okham/agent-guide.md")
REFERENCE = Path("/usr/share/okham/agent-reference.md")


def run(*command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=False, capture_output=True, text=True, timeout=60)


def answer(*command: str) -> dict[str, Any]:
    """The last record that a command prints."""
    done = run(*command)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.splitlines()[-1])


@pytest.fixture(autouse=True)
def installed(system_env: dict[str, Any]) -> None:
    if os.geteuid() != 0:
        pytest.skip("needs root: objstored and cap answer nobody else outside of a task")


@pytest.fixture
def work_dir() -> Iterator[Path]:
    """No task may have anything below /tmp, so this is where services keep their files."""
    path = Path(tempfile.mkdtemp(prefix="okham-", dir="/srv"))
    path.chmod(0o755)
    yield path
    shutil.rmtree(path)


def test_the_built_daemons_are_well() -> None:
    planes = ("objstore", "caps", "planbus", "ctxmgr", "audit", "audit-ingest")
    doctor = run("okhamctl", "doctor", *(f"--only={plane}" for plane in planes))
    assert doctor.returncode == 0, doctor.stdout + doctor.stderr


def test_every_example_in_the_agent_reference_works() -> None:
    lines = REFERENCE.read_text(encoding="utf-8").split("Examples:\n")[1].splitlines()
    # Some have a remark in parentheses after the command.
    examples = [re.sub(r" \([^()\"]*\)$", "", line.removeprefix("- ")) for line in lines]
    assert len(examples) >= 5
    for example in examples:
        done = run(*shlex.split(example))
        assert done.returncode == 0, f"{example}: {done.stdout}{done.stderr}"


def test_files_in_tmp_are_seen_and_gaps_are_named() -> None:
    for folder in ("/tmp", "/var/tmp"):
        with tempfile.TemporaryDirectory(prefix="okham-", dir=folder) as name:
            os.chmod(name, 0o755)
            (Path(name) / "file").write_text("x", encoding="utf-8")
            found = answer("obj", f"SELECT name, size FROM files WHERE dir = '{name}'")
            assert found["rows"] == [["file", 1]], folder
            assert "denied_paths" not in found.get("meta", {}), folder
            # Only root may look into this one.
            os.chmod(name, 0o700)
            closed = answer("obj", f"SELECT name FROM files WHERE dir = '{name}'")
            assert closed["rows"] == []
            assert closed["meta"]["denied_paths"] == [name]
    devices = answer("obj", "SELECT count(*) AS n FROM files WHERE dir = '/dev'")
    assert "/dev" in devices["meta"]["denied_paths"]
    folders = answer("obj", "SELECT pid, cwd FROM processes WHERE pid = 1")
    assert folders["meta"]["unreadable_columns"][0]["column"] == "processes.cwd"
    assert "readlink /proc/PID/cwd" in json.dumps(folders)


def test_the_query_in_a_refusal_works() -> None:
    refused = run("obj", "SELECT path FROM files WHERE name LIKE '%os-relea%'")
    error = json.loads(refused.stdout.splitlines()[-1])["error"]
    assert error["code"] == "OBJ_QUERY_UNBOUNDED"
    query = error["hint"][error["hint"].index("SELECT") :]
    paths = [row[0] for row in answer("obj", query, "--timeout=60")["rows"]]
    assert "/etc/os-release" in paths, paths


def test_long_output_is_stored_and_can_be_asked() -> None:
    summary = answer("databus", "wrap", "--", "seq", "50000")
    assert summary["exit"] == 0
    assert summary["stored"] == 50000
    query = "SELECT count(*) FROM _handle WHERE line LIKE '%999'"
    assert answer("obj", "handle", "query", summary["handle"], query)["rows"] == [[50]]


def test_a_task_gets_what_its_manifest_names_and_no_more(work_dir: Path) -> None:
    for name in ("mine", "other"):
        (work_dir / name).mkdir()
        (work_dir / name / "file").write_text("x", encoding="utf-8")
    manifest = work_dir / "task.json"
    capabilities = {"ipc_scopes": ["objstore:ro"], "fs": [{"path": str(work_dir / "mine"), "mode": "ro"}]}
    manifest.write_text(
        json.dumps(
            {"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z", "capabilities": capabilities}
        ),
        encoding="utf-8",
    )
    options = []
    if not Path("/sys/kernel/security/apparmor").exists():
        options.append("--without-apparmor")
    if "memory" not in Path("/sys/fs/cgroup/cgroup.controllers").read_text(encoding="utf-8").split():
        options.append("--without-limits")
    script = f"""
        head -n 1 {GUIDE} >&2
        obj "SELECT name FROM files WHERE path = '{work_dir}/mine/file'"
        obj "SELECT name FROM files WHERE path = '{work_dir}/other/file'"
        OKHAM_CAP_TOKEN= obj "SELECT count(*) FROM packages"
    """
    done = run("cap", "task", "run", f"--manifest={manifest}", *options, "--", "sh", "-c", script)
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert len(answers) == 3, done.stdout + done.stderr
    assert answers[0]["rows"] == [["file"]]
    assert answers[1]["error"]["code"] == "CAP_PERMISSION_DENIED"
    assert answers[2]["ok"] is False, "a task without its token gets nothing"
    assert "Okham" in done.stderr, "the task cannot read the guide"


@pytest.mark.parametrize(("check", "state"), [("test -d /run/okham", "succeeded"), ("false", "failed")])
def test_a_plan_succeeds_only_if_its_check_does(tmp_path: Path, check: str, state: str) -> None:
    plan = {
        # A plan_id can be used only once.
        "plan_id": f"p-installed-{uuid.uuid4().hex}",
        "steps": [{"cmd": "true", "budget": {"time_s": 30, "mem_mb": 128}, "checks": [check]}],
    }
    file = tmp_path / "plan.json"
    file.write_text(json.dumps(plan), encoding="utf-8")
    done = run("plan", "submit", str(file), "--execute")
    assert json.loads(done.stdout.splitlines()[-1])["state"] == state, done.stdout + done.stderr
    assert (done.returncode == 0) == (state == "succeeded")
