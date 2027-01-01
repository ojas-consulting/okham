#!/usr/bin/env python3
"""Classic shell pipelines with the familiar commands of okham and without (ST-CMP.10).

    python3 posix.py [--shims=DIR] [--times=N]

DIR is /usr/local/okham/bin by default, so this also tests an installed package. Every
script runs as an agent runs it: `sh -c SCRIPT` and `bash -c SCRIPT`, and this program reads
the output. What a pipe, a file or a variable gets has to be the same, byte for byte, with
the same exit code. Needs no root and only Debian's python3. N repeats everything.
"""

import os
import subprocess
import sys
import tempfile

# The last command of each is none of ours, or its records would come out. That is so on
# purpose, and `control` checks it. What xargs runs is part of the pipeline and gives text.
PIPELINES = [
    "ls | wc -l",
    "ls > ../list; wc -l < ../list; rm ../list",
    "ls -l | awk 'NR > 1 { sum += $5 } END { print sum }'",
    "ls -la | grep '^d' | awk '{ print $NF }'",
    "ls -lt | sed -n '2,4p'",
    r"ls *.txt | sed 's/\.txt$/.bak/'",
    'for f in $(ls *.log); do echo "[$f]"; done',
    'ls | while read -r f; do printf "%s\\n" "${#f}"; done',
    'n=$(ls -A empty | wc -l); if [ "$n" -eq 0 ]; then echo empty; else echo "$n files"; fi',
    r"find . -type f | sort | xargs -d '\n' wc -c | tail -1",
    "find . -name '*.log' -print0 | xargs -0 grep -l ERROR | sort",
    "find . -type f -exec ls -l {} + | awk '{ print $5, $9 }' | sort -n",
    "grep -rn ERROR . | cut -d: -f1 | sort | uniq -c | sort -rn",
    "ps aux | awk 'NR == 1 { print $1, $2, $11 }'",
    "ps -eo pid,comm | awk '$1 == 1 { print $2 }'",
    "ls *.sh *.txt | xargs -d '\\n' -n 1 stat -c '%n %s'",
    "ps -o comm= -p $$ | sed 's/^/this is /'",
    "df -P / | awk 'NR == 2 { print $1, $6 }'",
    "stat -c '%a %s %n' *.sh | sort -k 2 -n",
    "ls missing *.sh 2>&1 | sed 's/^ls: //'",
]

# Here the commands may also stand alone, so only the exit code counts.
EXIT_CODES = [
    ("ls b.txt", 0),
    ("ls missing", 2),
    ("ls --no-such-option", 2),
    ("find . -name b.txt", 0),
    ("find missing", 1),
    ("ps -p 999999999", 1),
    ("stat missing", 1),
    ("df missing", 1),
    ("dpkg -s no-such-package", 1),
    ("dpkg --no-such-option", 2),
    ("apt-get no-such-command", 100),
    ("ps -ef | grep -q '[n]o-such-daemon'", 1),
    ("if ls missing; then exit 7; else exit 8; fi", 8),
    ("ls missing || find missing && exit 5", 1),
    ("timeout 0.3 find . -maxdepth 0 -exec sleep 9 ';'", 124),
    ("timeout -s KILL 0.3 find . -maxdepth 0 -exec sleep 9 ';'", 137),
    ("find . -maxdepth 0 -exec sh -c 'kill -9 $PPID' ';'", 137),
    ("ls | ./b.txt", 126),
    ("ls | no-such-command", 127),
    ("bash -c 'set -o pipefail; find / -xdev 2>/dev/null | head -1 >/dev/null'", 141),
]


def tree(top):
    """The same files every time."""
    os.makedirs(f"{top}/logs/old")
    os.makedirs(f"{top}/empty")
    files = {
        "a file.txt": "one\n",
        "b.txt": "two\n" * 3,
        "ü.txt": "three\n",
        "app.log": "INFO\nERROR a\n",
        "web.log": "INFO\n",
        "logs/db.log": "ERROR b\nERROR c\n",
        "logs/old/db.log": "ERROR d\n",
        "run.sh": "#!/bin/sh\n",
        "long script.sh": "#!/bin/sh\necho hello\n",
        ".hidden": "x",
    }
    for number, (name, text) in enumerate(files.items()):
        path = f"{top}/{name}"
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)
        os.chmod(path, 0o755 if name == "run.sh" else 0o644)
        os.utime(path, (1_750_000_000 + number * 60,) * 2)
    os.symlink("b.txt", f"{top}/link")


def run(shell, script, top, path):
    env = {
        "PATH": path,
        "HOME": top,
        "LC_ALL": "C.UTF-8",
        "OKHAM_MODE": "agent",
        "OKHAM_OBJSTORE_SOCKET": "/nonexistent.sock",
    }
    done = subprocess.run(
        [shell, "-c", script], cwd=top, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60
    )
    # bash becomes the last command, and a signal then ends bash. A shell calls that 128 + 9.
    code = done.returncode if done.returncode >= 0 else 128 - done.returncode
    return code, done.stdout, done.stderr


def main():
    shims, times = "/usr/local/okham/bin", 1
    for arg in sys.argv[1:]:
        name, _, value = arg.partition("=")
        if name == "--shims":
            shims = value
        elif name == "--times":
            times = int(value)
        else:
            sys.exit(__doc__)
    plain = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ours = f"{shims}:{plain}"
    wrong = {}
    with tempfile.TemporaryDirectory() as work:
        top = f"{work}/tree"
        tree(top)
        # Without this, the suite would also pass where nothing of okham is in PATH.
        control = run("sh", "ls", top, ours)[1]
        if not control.startswith(b'{"lines":['):
            sys.exit(f"posix: `ls` gives no records, so {shims} is not in use: {control[:200]!r}")
        for _ in range(times):
            for shell in ("sh", "bash"):
                for script in PIPELINES:
                    one, two = run(shell, script, top, plain), run(shell, script, top, ours)
                    if one != two:
                        wrong[script] = f"{shell}: {one} is now {two}"
                    elif not one[1]:
                        wrong[script] = f"{shell}: prints nothing, so it tests nothing"
                for script, code in EXIT_CODES:
                    one, two = run(shell, script, top, plain)[0], run(shell, script, top, ours)[0]
                    if (one, two) != (code, code):
                        wrong[script] = f"{shell}: {code} was expected, {one} without and {two} with"
    for script, what in wrong.items():
        print(f"posix: {script}\n    {what}", file=sys.stderr)
    pipelines = sum(script not in wrong for script in PIPELINES)
    codes = sum(script not in wrong for script, _ in EXIT_CODES)
    print(f"posix: {pipelines}/{len(PIPELINES)} pipelines, {codes}/{len(EXIT_CODES)} exit codes, uid {os.getuid()}")
    sys.exit(1 if wrong else 0)


main()
