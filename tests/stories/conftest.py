"""Story gate: each ST-* story passes only if its Rust story test passes.

Agent-Native Debian is implemented in Rust, so a story's acceptance test is a
Rust integration test, one file per story:

    ST-CORE.2a  ->  crates/okham-core/tests/st_core_2a.rs
    ST-OBJ.3    ->  crates/okham-objstore/tests/st_obj_3.rs

For every ``test_st_*`` function in this directory:

* Rust story file missing  -> SKIPPED "not started" (the Python body, which
  sketches the acceptance criteria, is not run), or "dropped" if STORIES.md says so.
* Rust story file present  -> ``cargo test -p <crate> --test <file>
  -- --include-ignored`` runs instead of the Python body, and the pytest
  result is that command's result. ``--include-ignored`` makes ``#[ignore]``d
  known-gap tests count here even though plain ``cargo test`` skips them.
* It says ``SKIPPED: reason``         -> SKIPPED with that reason. Tests that need root and
  special tools do so on other machines, and fail there with OKHAM_SYSTEM_TESTS=1.
* Story listed in ``known_gaps.json`` -> XFAIL(strict) with that reason, so
  the gap stays visible and flips to a failure once it is fixed.

There is no blanket "any error is an expected failure" any more: a story with
a Rust test that fails to build or fails an assertion fails the suite.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import pytest

STORIES_DIR = Path(__file__).resolve().parent
REPO_ROOT = STORIES_DIR.parent.parent

# Plane code in the story id -> Rust crate that owns its story tests.
PLANE_CRATES: dict[str, str] = {
    "CORE": "okham-core",
    "OBJ": "okham-objstore",
    "DAT": "okham-databus",
    "PLN": "okham-planbus",
    "RLB": "okham-rollback",
    "CTX": "okham-ctxmgr",
    "CAP": "okham-caps",
    "CMP": "okham-compat",
    "AUD": "okham-audit",
}

_TEST_NAME = re.compile(r"^test_st_([a-z]+)_(\d+[a-z]?)$")

# Why a story was skipped although there is a test for it.
MISSING = "not tested on this machine"
DROPPED = "dropped"

# Generous: the first story in a session also compiles the crate's tests.
CARGO_TIMEOUT_S = int(os.environ.get("OKHAM_STORY_TIMEOUT", "900"))


def story_id_for(test_name: str) -> str | None:
    """``test_st_core_2a`` -> ``ST-CORE.2a``."""
    match = _TEST_NAME.match(test_name)
    if not match:
        return None
    return f"ST-{match.group(1).upper()}.{match.group(2)}"


def rust_story_file(story_id: str) -> Path | None:
    """Where the Rust story test for ``story_id`` lives (whether or not it exists)."""
    plane, number = story_id[len("ST-") :].split(".", 1)
    crate = PLANE_CRATES.get(plane)
    if crate is None:
        return None
    name = f"st_{plane.lower()}_{number}.rs"
    own = REPO_ROOT / "crates" / crate / "tests" / name
    # A story can be about what another plane does with this one.
    return own if own.is_file() else next(REPO_ROOT.glob(f"crates/*/tests/{name}"), own)


@lru_cache(maxsize=1)
def dropped() -> set[str]:
    """Stories that STORIES.md gives up in the first words below the heading."""
    text = (REPO_ROOT / "STORIES.md").read_text(encoding="utf-8")
    return set(re.findall(r"^### (ST-[A-Z]+\.\d+[a-z]?) .*\n\*\(Dropped", text, re.MULTILINE))


@lru_cache(maxsize=1)
def known_gaps() -> dict[str, str]:
    data = json.loads((STORIES_DIR / "known_gaps.json").read_text(encoding="utf-8"))
    return {key: value for key, value in data.items() if key.startswith("ST-")}


def _is_story_item(item: pytest.Item) -> bool:
    try:
        Path(item.path).resolve().relative_to(STORIES_DIR)
    except ValueError:
        return False
    return isinstance(item, pytest.Function) and story_id_for(item.originalname) is not None


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    gaps = known_gaps()
    for item in items:
        if not _is_story_item(item):
            continue
        story = story_id_for(item.originalname)
        assert story is not None
        rust_file = rust_story_file(story)
        item.user_properties.append(("story", story))
        if rust_file is None or not rust_file.is_file():
            if story in dropped():
                item.add_marker(pytest.mark.skip(reason=f"{story} {DROPPED} (STORIES.md says why)"))
                continue
            where = rust_file.relative_to(REPO_ROOT) if rust_file else "an unmapped crate"
            item.add_marker(pytest.mark.skip(reason=f"{story} not started (no {where})"))
            continue
        if not sys.platform.startswith("linux"):
            # Several stories (UDS transport, SO_PEERCRED, cgroups) are
            # Linux-only and compile to nothing elsewhere, so a pass on another
            # OS would prove nothing.
            item.add_marker(pytest.mark.skip(reason=f"{story} runs on Linux only: use testbed/run.ps1 or testbed/run.sh"))
            continue
        item.stash[_RUST_FILE] = rust_file
        if story in gaps:
            item.add_marker(pytest.mark.xfail(reason=f"{story} known gap: {gaps[story]}", strict=True))


_RUST_FILE = pytest.StashKey[Path]()


def _cargo() -> str:
    cargo = shutil.which("cargo")
    if cargo is None:
        # Not a skip: a story with Rust tests is unverified without cargo, and
        # silently skipping it is how the old suite passed with nothing tested.
        pytest.fail("cargo is not on PATH, so Rust story tests cannot run (see testbed/)", pytrace=False)
    return cargo


def skipped(output: str) -> str | None:
    """What a Rust test says that this machine lacks. For the test harness of Rust it has passed."""
    match = re.search(r"SKIPPED: (.+)", output)
    return match.group(1) if match else None


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    rust_file = pyfuncitem.stash.get(_RUST_FILE, None)
    if rust_file is None:
        return None  # not a story test with Rust behind it: run normally
    crate = rust_file.parent.parent.name
    command = [
        _cargo(),
        "test",
        "--quiet",
        "--package",
        crate,
        "--test",
        rust_file.stem,
        "--",
        "--include-ignored",
    ]
    try:
        result = subprocess.run(
            command,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=CARGO_TIMEOUT_S,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"{' '.join(command[1:])} timed out after {CARGO_TIMEOUT_S}s", pytrace=False)
    if result.returncode != 0:
        output = (result.stdout + result.stderr).strip().splitlines()
        tail = "\n".join(output[-60:])
        pytest.fail(
            f"Rust story test failed: {' '.join(['cargo', *command[1:]])}\n{tail}",
            pytrace=False,
        )
    why = skipped(result.stdout + result.stderr)
    if why is not None:
        pytest.skip(f"{MISSING}: {why}")
    return True


_OUTCOMES: dict[str, str] = {}


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    story = dict(report.user_properties).get("story")
    if story is None:
        return
    if report.when == "call" or (report.when == "setup" and report.skipped):
        if hasattr(report, "wasxfail"):
            outcome = "known gap" if report.skipped else "fixed? (XPASS)"
        elif report.skipped:
            why = str(report.longrepr)
            reasons = {"Linux only": "linux only", MISSING: MISSING, f" {DROPPED} (": DROPPED}
            outcome = next((name for part, name in reasons.items() if part in why), "not started")
        else:
            outcome = report.outcome
        _OUTCOMES[story] = outcome
    elif report.failed:
        _OUTCOMES[story] = "failed"


def pytest_terminal_summary(terminalreporter) -> None:  # type: ignore[no-untyped-def]
    if not _OUTCOMES:
        return
    counts: dict[str, list[str]] = {}
    for story, outcome in _OUTCOMES.items():
        counts.setdefault(outcome, []).append(story)
    order = ["passed", "failed", "fixed? (XPASS)", "known gap", "linux only", MISSING, DROPPED, "not started"]
    parts = [f"{len(counts[o])} {o}" for o in order if o in counts]
    terminalreporter.write_sep("-", f"stories: {', '.join(parts)} (of {len(_OUTCOMES)})")
    for outcome in ("failed", "fixed? (XPASS)", "known gap"):
        if outcome in counts:
            terminalreporter.write_line(f"  {outcome}: {', '.join(sorted(counts[outcome]))}")
