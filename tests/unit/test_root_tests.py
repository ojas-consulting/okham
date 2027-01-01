"""testbed/root.sh has to know every test that needs root: nothing else runs them."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_no_test_that_needs_root_is_forgotten() -> None:
    script = (ROOT / "testbed" / "root.sh").read_text(encoding="utf-8")
    listed = set(re.findall(r"^(?:any|pools|undo) (\S+) (\S+)$", script, re.MULTILINE))
    needs = set()
    for file in ROOT.glob("crates/*/tests/*.rs"):
        reasons = re.findall(r'#\[ignore = "([^"]*)"\]', file.read_text(encoding="utf-8"))
        if any("root" in reason or "btrfs" in reason for reason in reasons):
            needs.add((file.parents[1].name, file.stem))
    assert needs, "the pattern finds nothing"
    assert listed == needs
