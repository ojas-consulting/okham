"""Everything is named okham (ADR-103). scripts/old-name-allowed.txt has the few exceptions."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_old_name_does_not_come_back() -> None:
    script = ROOT / "scripts" / "rename-to-okham.py"
    done = subprocess.run([sys.executable, script, "--check"], capture_output=True, text=True)
    assert done.returncode == 0, f"still the old name:\n{done.stdout}{done.stderr}"
