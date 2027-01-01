"""Shared pytest fixtures, layer auto-marking, and skip/deselect logic for Agent-Native Debian."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

TESTS_ROOT = Path(__file__).resolve().parent
REPO_ROOT = TESTS_ROOT.parent

# Make src/ importable automatically once implementation modules are added.
_SRC_DIR = REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

LAYER_DIRS: dict[str, str] = {
    "unit": "unit",
    "integration": "integration",
    "stories": "story",
    "system": "system",
}

STORY_FILE_PLANE_MAP: dict[str, str] = {
    "test_core.py": "core",
    "test_dat.py": "databus",
    "test_obj.py": "objstore",
    "test_cmp.py": "compat",
    "test_pln.py": "planbus",
    "test_rlb.py": "rollback",
    "test_ctx.py": "ctxmgr",
    "test_cap.py": "caps",
    "test_aud.py": "audit",
}

PLANE_SOCKETS: dict[str, str] = {
    "objstore": "objstore.sock",
    "databus": "databus.sock",
    "planbus": "planbus.sock",
    "rollback": "rollback.sock",
    "ctxmgr": "ctxmgr.sock",
    "caps": "caps.sock",
    "audit_ingest": "audit-ingest.sock",
    "audit": "audit.sock",
}

CANONICAL_ID_PREFIXES: dict[str, str] = {
    "task": "t-",
    "plan": "p-",
    "step": "s-",
    "handle": "objstore://q/",
    "snapshot": "snap-",
    "clone": "clone-",
    "context": "ctx-",
    "kv_lease": "kvl-",
    "grant": "gr-",
    "event": "ev-",
    "audit": "au-",
}


def _truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _system_tests_enabled(config: pytest.Config) -> bool:
    return bool(config.getoption("--run-system") or _truthy_env("OKHAM_SYSTEM_TESTS"))


def _cli_passed_markexpr(config: pytest.Config) -> bool:
    return any(arg == "-m" or arg.startswith("-m") for arg in config.invocation_params.args)


def _cli_targets_system_path(config: pytest.Config) -> bool:
    for arg in config.invocation_params.args:
        if arg.startswith("-"):
            continue
        norm = arg.replace("\\", "/").rstrip("/")
        if norm == "tests/system" or norm.startswith("tests/system/") or norm.endswith("/tests/system"):
            return True
    return False


def _detect_layer_and_plane(path: Path) -> tuple[str | None, str | None]:
    try:
        rel = path.resolve().relative_to(TESTS_ROOT)
    except ValueError:
        return None, None
    if not rel.parts:
        return None, None
    top_dir = rel.parts[0]
    layer = LAYER_DIRS.get(top_dir)
    plane = STORY_FILE_PLANE_MAP.get(path.name) if top_dir == "stories" else None
    return layer, plane


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("okham", "Agent-Native Debian test pyramid options")
    group.addoption(
        "--run-system",
        action="store_true",
        default=False,
        help="Opt in to running system/E2E tests (equivalent to OKHAM_SYSTEM_TESTS=1).",
    )
    group.addoption(
        "--skip-integration",
        action="store_true",
        default=False,
        help="Deselect integration layer tests.",
    )
    group.addoption(
        "--skip-stories",
        action="store_true",
        default=False,
        help="Deselect story/contract layer tests under tests/stories/.",
    )


def pytest_configure(config: pytest.Config) -> None:
    # Keep pyproject.toml's default `-m "not system"` unless the caller explicitly
    # supplied -m, opted into system tests, or directly targeted tests/system/.
    if (
        not _cli_passed_markexpr(config)
        and getattr(config.option, "markexpr", "") == "not system"
        and (_system_tests_enabled(config) or _cli_targets_system_path(config))
    ):
        config.option.markexpr = ""


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Auto-apply layer & per-plane markers before -m deselection and apply layer gates."""
    skip_integration = bool(config.getoption("--skip-integration") or _truthy_env("OKHAM_SKIP_INTEGRATION"))
    skip_stories = bool(config.getoption("--skip-stories") or _truthy_env("OKHAM_SKIP_STORIES"))
    allow_system = _system_tests_enabled(config)

    system_skip_mark = pytest.mark.skip(
        reason="System/E2E tests require OKHAM_SYSTEM_TESTS=1 (or --run-system) on a disposable Debian container or VM"
    )

    kept: list[pytest.Item] = []
    deselected: list[pytest.Item] = []

    for item in items:
        layer, plane = _detect_layer_and_plane(item.path)
        if layer and item.get_closest_marker(layer) is None:
            item.add_marker(getattr(pytest.mark, layer))
        if plane and item.get_closest_marker(plane) is None:
            item.add_marker(getattr(pytest.mark, plane))

        has_integration = item.get_closest_marker("integration") is not None
        has_story = item.get_closest_marker("story") is not None
        has_system = item.get_closest_marker("system") is not None

        if skip_integration and has_integration:
            deselected.append(item)
            continue
        if skip_stories and has_story:
            deselected.append(item)
            continue

        if has_system and not allow_system:
            item.add_marker(system_skip_mark)

        kept.append(item)

    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Absolute path to the Agent-Native Debian repository root."""
    return REPO_ROOT


@pytest.fixture(scope="session")
def plane_sockets() -> dict[str, str]:
    """Canonical daemon UDS socket filenames per DESIGN.md §2.4.1."""
    return dict(PLANE_SOCKETS)


@pytest.fixture(scope="session")
def canonical_id_prefixes() -> dict[str, str]:
    """Canonical entity ID prefixes per DESIGN.md §2.4.2."""
    return dict(CANONICAL_ID_PREFIXES)


@pytest.fixture
def okham_run_dir(tmp_path: Path) -> Path:
    """Isolated runtime directory mirroring /run/okham/ for local tests."""
    run_dir = tmp_path / "run" / "okham"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


@pytest.fixture
def okham_env(monkeypatch: pytest.MonkeyPatch, okham_run_dir: Path) -> dict[str, str]:
    """Deterministic L2 databus environment contract per DESIGN.md §3.2.2."""
    env_vars = {
        "OKHAM_MODE": "agent",
        "OKHAM_OUTPUT": "jsonl",
        "OKHAM_NO_TTY": "1",
        "OKHAM_MAX_INLINE_BYTES": "16384",
        "OKHAM_RUN_DIR": str(okham_run_dir),
        "NO_COLOR": "1",
        "TERM": "dumb",
        "PAGER": "cat",
        "SYSTEMD_PAGER": "cat",
        "GIT_PAGER": "cat",
        "DEBIAN_FRONTEND": "noninteractive",
    }
    for key, value in env_vars.items():
        monkeypatch.setenv(key, value)
    return env_vars


@pytest.fixture(scope="session")
def programs() -> Callable[[str], str]:
    """Build the workspace once, and give the path of a program in it."""
    if not sys.platform.startswith("linux"):
        pytest.skip("okham's programs run on Linux only: use testbed/run.ps1 or testbed/run.sh")
    cargo = shutil.which("cargo")
    if cargo is None:
        # Not a skip: without cargo nothing here is verified.
        pytest.fail("cargo is not on PATH, so the programs cannot be built (see testbed/)", pytrace=False)
    build = [cargo, "build", "--quiet", "--locked", "--bins"]
    done = subprocess.run(build, cwd=REPO_ROOT, check=False, capture_output=True, text=True)
    if done.returncode != 0:
        pytest.fail(f"cargo build failed:\n{done.stderr}", pytrace=False)
    target = Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target"))

    def program(name: str) -> str:
        path = target / "debug" / name
        assert path.exists(), f"{path} was not built"
        return str(path)

    return program


@pytest.fixture
def system_env(request: pytest.FixtureRequest) -> dict[str, Any]:
    """Guard and inspect full-stack disposable Debian container/VM environment."""
    if not _system_tests_enabled(request.config):
        pytest.skip("System/E2E tests require OKHAM_SYSTEM_TESTS=1 against a disposable Debian container or VM")
    if not sys.platform.startswith("linux"):
        pytest.skip(f"System/E2E tests require a disposable Debian Linux environment (current platform: {sys.platform})")
    run_dir = Path(os.environ.get("OKHAM_RUN_DIR", "/run/okham"))
    if shutil.which("okhamctl") is None or not run_dir.exists():
        pytest.skip("Disposable Debian Okham stack is not provisioned yet (missing okhamctl or /run/okham)")
    return {
        "platform": sys.platform,
        "run_dir": run_dir,
        "os_release": Path("/etc/os-release").read_text(encoding="utf-8") if Path("/etc/os-release").exists() else "",
    }
