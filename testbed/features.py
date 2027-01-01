#!/usr/bin/env python3
"""okham-features: find out what okham can do, and try it.

usage: okham-features              what is built, and how much is planned
       okham-features --all        every story, built or planned
       okham-features WORD         search, e.g. okham-features taint
       okham-features ST-CORE.6    what one feature does
       okham-features ST-CORE.6 --try    run its test and watch it work

The list is read from STORIES.md. A story counts as built when its test exists:
crates/<crate>/tests/st_<plane>_<n>.rs, the same rule tests/stories/ uses.
"""

from __future__ import annotations

import re
import signal
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PLANE = re.compile(r"^## \d+\. (.+) \(`[A-Z]+`\)$")
_STORY = re.compile(r"^### (ST-[A-Z]+\.\d+[a-z]?) — (.+)$")


@dataclass(frozen=True)
class Story:
    id: str
    title: str
    plane: str
    body: str
    test: Path | None  # the Rust story test, once there is one

    @property
    def state(self) -> str:
        return "built" if self.test else "dropped" if self.body.startswith("*(Dropped") else "planned"


def load(root: Path) -> list[Story]:
    stories: list[Story] = []
    plane, current, body = "", None, []

    def finish() -> None:
        if current:
            name = current[1][len("ST-") :].lower().replace(".", "_")
            test = next(root.glob(f"crates/*/tests/st_{name}.rs"), None)
            text = "\n".join(body).strip()
            stories.append(Story(current[1], current[2].replace("`", ""), plane, text, test))

    for line in (root / "STORIES.md").read_text(encoding="utf-8").splitlines():
        if line.startswith(("## ", "### ")):
            finish()
            current, body = _STORY.match(line), []
            if heading := _PLANE.match(line):
                plane = heading[1]
        else:
            body.append(line)
    finish()
    return stories


def show(stories: list[Story]) -> None:
    for story in stories:
        print(f"  {story.state:8}{story.id:12}{story.title}")


def overview(stories: list[Story], everything: bool) -> None:
    built = sum(1 for story in stories if story.test)
    print(f"okham: {built} of {len(stories)} stories built")
    for plane in dict.fromkeys(story.plane for story in stories):
        mine = [story for story in stories if story.plane == plane]
        done = [story for story in mine if story.test]
        listed = mine if everything else done
        print(f"\n{plane}: {len(done)} of {len(mine)}" if listed else f"{plane}: 0 of {len(mine)}")
        show(listed)
        if listed:
            print()
    print("\nMore: okham-features ST-CORE.6 (one feature), okham-features taint (search),")
    print("      okham-features --all (planned ones too)")


def main(args: list[str], root: Path = ROOT) -> int:
    if "-h" in args or "--help" in args:
        print((__doc__ or "").strip())
        return 0
    words = [arg for arg in args if not arg.startswith("-")]
    stories = load(root)
    if not words:
        overview(stories, "--all" in args)
        return 0

    query = " ".join(words)
    story = next((s for s in stories if s.id.lower() == query.lower()), None)
    if story is None:
        found = [s for s in stories if query.lower() in f"{s.id} {s.title}\n{s.body}".lower()]
        show(found)
        if not found:
            print(f"okham-features: nothing about {query!r}", file=sys.stderr)
        return 0 if found else 1

    print(f"{story.id}: {story.title}\n{story.plane}\n\n{story.body}\n")
    if story.test is None:
        print("This one was dropped." if story.state == "dropped" else "This one is planned, not built yet.")
        return 1 if "--try" in args else 0
    command = ["cargo", "test", "-p", story.test.parts[-3], "--test", story.test.stem]
    if "--try" in args:
        print("$", " ".join(command), flush=True)
        return subprocess.run(command, cwd=root, check=False).returncode
    print(f"Built. See it work: okham-features {story.id} --try")
    print(f"        which runs: {' '.join(command)}")
    print(f"     read the test: {story.test.relative_to(root)}")
    return 0


if __name__ == "__main__":
    if hasattr(signal, "SIGPIPE"):  # so that `okham-features --all | head` ends quietly
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main(sys.argv[1:]))
