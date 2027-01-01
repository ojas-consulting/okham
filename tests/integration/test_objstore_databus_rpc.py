"""objstored, databus and obj together, over a socket of their own (DESIGN.md §2.4.1)."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest


@pytest.fixture
def objstored(
    programs: Callable[[str], str], okham_run_dir: Path, plane_sockets: dict[str, str]
) -> Iterator[Path]:
    """The socket of a running objstored."""
    socket = okham_run_dir / plane_sockets["objstore"]
    state = okham_run_dir / "objstore-state"
    daemon = subprocess.Popen([programs("objstored"), f"--socket={socket}", f"--state-dir={state}"])
    try:
        deadline = time.monotonic() + 10
        while not socket.exists():
            assert daemon.poll() is None and time.monotonic() < deadline, "objstored did not start"
            time.sleep(0.01)
        yield socket
    finally:
        daemon.kill()
        daemon.wait()


@pytest.mark.integration
def test_objstore_databus_handle_spill_over_uds(
    objstored: Path, programs: Callable[[str], str], okham_env: dict[str, str]
) -> None:
    """Output over the limit becomes a handle that holds every line and can be asked."""

    def last_record(*command: str) -> dict[str, Any]:
        done = subprocess.run(command, check=False, capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stdout + done.stderr
        shown = len(done.stdout.encode())
        assert shown <= 2 * int(okham_env["OKHAM_MAX_INLINE_BYTES"]), f"{shown} bytes shown"
        return json.loads(done.stdout.splitlines()[-1])

    wrap = [programs("databus"), "wrap", f"--objstore={objstored}", "--"]
    summary = last_record(*wrap, "seq", "-f", "line-%05g", "0", "4999")
    assert summary["exit"] == 0
    assert summary["handle"].startswith("objstore://q/")
    assert summary["stored"] == 5000

    obj = ["env", f"OKHAM_OBJSTORE_SOCKET={objstored}", programs("obj")]
    found = "SELECT count(*), max(line) FROM _handle WHERE line LIKE 'line-%'"
    assert last_record(*obj, "handle", "query", summary["handle"], found)["rows"] == [[5000, "line-04999"]]
