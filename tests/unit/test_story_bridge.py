"""The bridge from pytest to the Rust tests of a story (tests/stories/conftest.py)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("bridge", ROOT / "tests" / "stories" / "conftest.py")
assert _spec is not None and _spec.loader is not None
bridge = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = bridge
_spec.loader.exec_module(bridge)


def test_a_rust_test_can_say_that_it_did_not_test_anything() -> None:
    # `cargo test --quiet` prints a dot for each test, without a new line.
    output = "running 3 tests\n.SKIPPED: no pools: this is not root\n.SKIPPED: no pools: this is not root\n.\n"
    assert bridge.skipped(output) == "no pools: this is not root"
    assert bridge.skipped("running 1 test\n.\ntest result: ok. 0 SKIPPED\n") is None


def test_the_story_is_skipped_then_and_not_passed(tmp_path: Path, monkeypatch, request) -> None:
    fake = tmp_path / "cargo"
    fake.write_text("#!/bin/sh\necho 'SKIPPED: there is no zpool' >&2\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setattr(bridge, "_cargo", lambda: str(fake))
    item = request.node
    item.stash[bridge._RUST_FILE] = ROOT / "crates" / "okham-rollback" / "tests" / "st_rlb_17.rs"
    try:
        with pytest.raises(pytest.skip.Exception, match="there is no zpool"):
            bridge.pytest_pyfunc_call(item)
        # A failure stays one, whatever else was skipped.
        fake.write_text("#!/bin/sh\necho 'SKIPPED: there is no zpool' >&2\nexit 101\n", encoding="utf-8")
        with pytest.raises(pytest.fail.Exception):
            bridge.pytest_pyfunc_call(item)
    finally:
        del item.stash[bridge._RUST_FILE]


def test_the_test_of_a_story_can_be_in_another_crate() -> None:
    # What cannot be undone is known to planbusd, although it is a story of the rollback plane.
    found = bridge.rust_story_file("ST-RLB.14")
    assert found == ROOT / "crates" / "okham-planbus" / "tests" / "st_rlb_14.rs"
    assert bridge.rust_story_file("ST-RLB.99").parent.parent.name == "okham-rollback"


def test_a_dropped_story_is_not_one_that_waits() -> None:
    assert bridge.dropped() == {"ST-CAP.6", "ST-CAP.7"}
