"""`okham-features` (testbed/features.py): what is built, what is planned, how to try it."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("features", ROOT / "testbed" / "features.py")
assert _spec is not None and _spec.loader is not None
features = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = features  # dataclasses look their module up
_spec.loader.exec_module(features)

STORIES = """\
# Stories
## Summary & Ordering
### Not a story
## 1. Foundations (`CORE`)
### ST-CORE.1 — Lay the `first` stone
It holds up the rest.
- **Effort:** S
- **Acceptance criteria:**
  - [ ] It does not move.

### ST-CORE.2a — Lay another
Second stone.
## 2. L6 — Security Plane (`CAP`)
### ST-CAP.1 — Guard the stones
Nobody takes one.
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "STORIES.md").write_text(STORIES, encoding="utf-8")
    tests = tmp_path / "crates" / "okham-core" / "tests"
    tests.mkdir(parents=True)
    (tests / "st_core_1.rs").write_text("", encoding="utf-8")
    return tmp_path


def run(repo: Path, capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str]:
    code = features.main(list(args), repo)
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def test_overview_lists_what_is_built_and_counts_the_rest(repo, capsys) -> None:
    code, out = run(repo, capsys)
    assert code == 0
    assert "1 of 3" in out
    assert "ST-CORE.1 " in out and "Lay the first stone" in out
    assert "ST-CORE.2a" not in out, "planned stories need --all"
    assert "Security Plane" in out and "0 of 1" in out


def test_all_marks_every_story(repo, capsys) -> None:
    _, out = run(repo, capsys, "--all")
    listed = [line.split() for line in out.splitlines() if line.startswith("  ")]
    marks = {words[1]: words[0] for words in listed if words[1].startswith("ST-")}
    assert marks == {"ST-CORE.1": "built", "ST-CORE.2a": "planned", "ST-CAP.1": "planned"}


def test_one_story_is_explained_with_the_way_to_try_it(repo, capsys) -> None:
    code, out = run(repo, capsys, "st-core.1")
    assert code == 0
    assert "It holds up the rest." in out and "It does not move." in out
    assert "cargo test -p okham-core --test st_core_1" in out
    assert "Second stone" not in out


def test_a_planned_story_cannot_be_tried(repo, capsys) -> None:
    code, out = run(repo, capsys, "ST-CAP.1", "--try")
    assert code == 1
    assert "not built yet" in out


def test_any_other_word_searches_titles_and_text(repo, capsys) -> None:
    code, out = run(repo, capsys, "NOBODY")
    assert code == 0 and "ST-CAP.1" in out and "ST-CORE" not in out
    code, out = run(repo, capsys, "unicorn")
    assert code == 1 and "unicorn" in out


def test_the_real_stories_are_all_found() -> None:
    stories = features.load(ROOT)
    assert len(stories) == 145
    by_id = {story.id: story for story in stories}
    assert len(by_id) == 145
    assert by_id["ST-CORE.6"].test is not None
    assert all(story.title and story.body and story.plane for story in stories)


def test_a_dropped_story_is_not_called_planned() -> None:
    states = {story.id: story.state for story in features.load(ROOT)}
    assert [name for name, state in states.items() if state == "dropped"] == ["ST-CAP.6", "ST-CAP.7"]
    assert states["ST-RLB.14"] == "built"
