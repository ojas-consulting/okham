#!/usr/bin/env python3
"""Gives everything in this checkout the name okham instead of agentos (ADR-103, RENAME.md).

    scripts/rename-to-okham.py           rename files and what is in them, then format
    scripts/rename-to-okham.py --check   only name what still has the old name; 1 if there is any

It can run again at any time, also on a branch from before the rename:

    git merge-base --is-ancestor BRANCH-WITH-THE-SCRIPT HEAD || git checkout THAT -- scripts/
    scripts/rename-to-okham.py && git commit -am 'rename agentos to okham'

After that the branch merges as if it had always had the new name. scripts/old-name-allowed.txt
says where the old name stays, and why.
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWED = "scripts/old-name-allowed.txt"
OLD = re.compile("agentos", re.IGNORECASE)
# How each spelling is written now. A new one stops the script: a person has to say.
NEW = {
    "agentos": "okham",
    "AGENTOS": "OKHAM",
    "AgentOs": "Okham",
    "AgentOS": "Okham",
    "agentOS": "okham",
}


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True).stdout


def allowed():
    """(path, lines): in the files that `path` matches, the lines that `lines` matches stay."""
    rules = []
    for line in (ROOT / ALLOWED).read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            path, lines = line.split(" ", 1)
            rules.append((re.compile(path), re.compile(lines)))
    return rules


def stays(rules, path, line):
    return any(where.fullmatch(path) and what.search(line) for where, what in rules)


def files():
    # Also what is new and not yet in git, but nothing that git ignores.
    names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").decode()
    return sorted({name for name in names.split("\0") if name and (ROOT / name).is_file()})


def text_of(path):
    try:
        return (ROOT / path).read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return None


def renamed(text):
    return OLD.sub(lambda found: NEW[found.group()], text)


def left(rules):
    """Every place with the old name that no rule allows."""
    for path in files():
        if OLD.search(path) and not stays(rules, path, path):
            yield f"{path}: the name of the file"
        for number, line in enumerate((text_of(path) or "").split("\n"), 1):
            if OLD.search(line) and not stays(rules, path, line):
                yield f"{path}:{number}: {line.strip()[:120]}"


def rename(rules):
    for path in files():
        text = text_of(path)
        if text is not None and OLD.search(text):
            lines = text.split("\n")
            new = "\n".join(line if stays(rules, path, line) else renamed(line) for line in lines)
            if new != text:
                (ROOT / path).write_bytes(new.encode("utf-8"))
        to = path if stays(rules, path, path) else renamed(path)
        if to != path:
            if (ROOT / to).exists():
                sys.exit(f"{path}: there is a {to} already")
            (ROOT / to).parent.mkdir(parents=True, exist_ok=True)
            git("mv", path, to)
    # Names in another order: of the crates in Cargo.lock, and of imports.
    for command in (["cargo", "update", "--workspace", "--offline"], ["cargo", "fmt", "--all"]):
        subprocess.run(command, cwd=ROOT, check=True)


def main():
    rules = allowed()
    if sys.argv[1:] == []:
        rename(rules)
    elif sys.argv[1:] != ["--check"]:
        sys.exit(__doc__)
    found = list(left(rules))
    for place in found:
        print(place)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
