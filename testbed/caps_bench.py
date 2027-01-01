"""What the security plane costs, and how fast it stops what runs away (ST-CAP.17).

Needs root, the installed packages and a kernel that can limit memory and processes. The runaway
programs run in sandboxes with small limits:

    sudo python3 testbed/caps_bench.py

One line of JSON for each promise. Exit code 1 if one is not kept. A loop that uses up tokens is
not here, because there are no budgets for tokens (ST-CAP.7 is dropped).
"""

import glob
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

TOP = f"/srv/caps-bench-{int(time.time()):x}"
QUIET = [(os.POSIX_SPAWN_OPEN, 1, "/dev/null", os.O_WRONLY, 0)]
# A user of its own, because refusals are counted for each user.
OWNER = f"uid:{100000 + os.getpid()}"
bad = 0


def promise(name, value, limit, unit, **more):
    global bad
    kept = value <= limit
    bad += not kept
    line = {"promise": name, "value": round(value, 3), "limit": limit, "unit": unit, "kept": kept}
    print(json.dumps(line | more), flush=True)


def timed(calls):
    """p50 and p99 in milliseconds."""
    times = []
    for call in calls:
        start = time.perf_counter()
        call()
        times.append(1000 * (time.perf_counter() - start))
    times.sort()
    return times[len(times) // 2], times[len(times) * 99 // 100]


def spawn(*argv):
    pid = os.posix_spawn(argv[0], argv, os.environ, file_actions=QUIET)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    assert code == 0, (argv, code)


def check(cmd, allowed):
    """Ask `capsd`, as `planbusd` does before a step."""
    params = {"sink": "planbus.step.cmd", "owner": OWNER, "inputs": [], "action": {"cmd": cmd}}
    line = {"jsonrpc": "2.0", "id": 1, "method": "taint.check_sink", "params": params}
    with socket.socket(socket.AF_UNIX) as s:
        s.connect("/run/okham/caps.sock")
        s.sendall(json.dumps(line).encode() + b"\n")
        answer = json.loads(s.makefile().readline())
    assert answer["result"].get("allowed", False) == allowed, answer


def small():
    cap = shutil.which("cap")
    # The first 120 refusals of a user in a minute are written to the disk one by one. Those are
    # not on the fast path, as the step then waits for a person.
    p50, p99 = timed([lambda: check(f"sh {TOP}/label", False)] * 120)
    line = {"refused and written down": 120, "p50_ms": round(p50, 3), "p99_ms": round(p99, 3)}
    print(json.dumps(line), flush=True)
    for size in (1, 4096, 65536):
        files = [f"{TOP}/{size}-{n}" for n in range(1000)]
        for name in files:
            with open(name, "wb") as file:
                file.write(os.urandom(size))
        # The start of the program is in this, and a line in the audit log that has to be on the
        # disk first. What the tag itself takes is in the test st_cap_17.
        tag = lambda name: lambda: spawn(cap, "taint", "tag", name, "--source=web")
        get = lambda name: lambda: spawn(cap, "taint", "get", name)
        times = {"tag": timed([tag(name) for name in files]), "get": timed([get(name) for name in files])}
        print(json.dumps({"program": "cap taint", "bytes": size} | {
            f"{name}_{p}_ms": round(ms, 3) for name, both in times.items()
            for p, ms in zip(("p50", "p99"), both)}), flush=True)
        # Without the disk still busy with all of that.
        os.sync()
        look = lambda name: lambda: check(f"sh {name}", False)
        p50, p99 = timed([look(name) for name in files])
        promise(f"check {size} bytes with a tag, p99", p99, 1, "ms", p50=round(p50, 3))
    p50, p99 = timed([lambda: check("apt-get install -y nginx", True)] * 1000)
    promise("check an ordinary command, p99", p99, 1, "ms", p50=round(p50, 3))


def pipe():
    """1 GiB through three stages, plain and with a label that goes ahead of it."""
    zero = "head -c 1073741824 /dev/zero"
    plain = f"{zero} | cat | wc -c"
    both, label = "OKHAM_TAINT_FD=3 OKHAM_TAINT_OUT_FD=4", "databus wrap --stream --"
    labelled = (f"rm -f a b; mkfifo a b; {both} {label} {zero} 3<label 4>a | "
                f"{both} {label} cat 3<a 4>b | OKHAM_TAINT_FD=3 databus wrap --stdin -- wc -c 3<b")
    times = {plain: [], labelled: []}
    # In turns, so that both see the same noise of the machine.
    for _ in range(8):
        for line, seen in times.items():
            start = time.perf_counter()
            done = subprocess.run(["sh", "-c", line], cwd=TOP, capture_output=True, text=True)
            seen.append(time.perf_counter() - start)
            assert "1073741824" in done.stdout, done
    a, b = min(times[plain]), min(times[labelled])
    promise("1 GiB through a pipe with labels", 100 * (b / a - 1), 5, "%",
            plain_s=round(a, 3), labelled_s=round(b, 3))


def groups():
    return set(glob.glob("/sys/fs/cgroup/okham.slice/okham-t*.slice"))


def runaway(name, budgets, script, breach):
    """How long after the limit nothing of it is left. `breach` finds the moment."""
    manifest = {"schema": "caps.manifest.v1", "expires_at": "2999-01-01T00:00:00Z", "budgets": budgets}
    with open(f"{TOP}/task.json", "w") as file:
        json.dump(manifest, file)
    before = groups()
    seen = {}

    def watch():
        while "stop" not in seen:
            for group in groups() - before:
                seen.setdefault("group", group)
                breach(group, seen)
            if "group" in seen and not os.path.exists(seen["group"]):
                seen["gone"] = time.monotonic()
                return
            time.sleep(0.001)

    watcher = threading.Thread(target=watch)
    watcher.start()
    seen["start"] = time.monotonic()
    argv = ["cap", "task", "run", f"--manifest={TOP}/task.json", "--", "bash", "-c", script]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    end = time.monotonic()
    watcher.join(2)
    seen["stop"] = True
    at = seen.get("breach") or seen["start"] + budgets["wall_time_s"]
    left = subprocess.run(["pgrep", "-f", MARK], capture_output=True, text=True).stdout.split()
    gone = "gone" in seen and not left and "CAP_BUDGET_EXHAUSTED" in done.stderr
    late = 1000 * (max(end, seen.get("gone", end)) - at)
    promise(f"{name}: all of it is gone", late if gone else float("inf"), 500, "ms",
            left=len(left), exit=done.returncode, most_processes=seen.get("most"))


# In the arguments of everything that a runaway starts.
MARK = "9870123"


def runaways():
    def nothing(group, seen):
        pass

    def killed(group, seen):
        # The kernel counts it at the moment when the limit is reached.
        try:
            with open(f"{group}/memory.events") as file:
                if "breach" not in seen and any(l.startswith("oom ") and l != "oom 0\n" for l in file):
                    seen["breach"] = time.monotonic()
        except OSError:
            pass

    def counted(group, seen):
        try:
            with open(f"{group}/pids.current") as file:
                seen["most"] = max(seen.get("most", 0), int(file.read()))
        except OSError:
            pass

    child = f"trap '' TERM INT HUP; setsid sleep {MARK} & "
    # Counted from before the start of the sandbox, so its start is in the number as well.
    runaway("processor", {"wall_time_s": 2, "pids": 50}, child + "while :; do :; done", nothing)
    runaway("memory", {"mem_mb": 64, "wall_time_s": 30},
            child + "x=$(head -c 500M /dev/zero | tr '\\0' x); sleep 20", killed)
    runaway("fork bomb", {"pids": 40, "wall_time_s": 2},
            f"f() {{ setsid sleep {MARK} & f | f & }}; f; sleep {MARK}", counted)


def main():
    if os.geteuid() != 0:
        sys.exit("run it as root")
    os.mkdir(TOP, 0o755)
    with open(f"{TOP}/label", "w") as file:
        file.write('{"source":"web","level":"external"}\n')
    os.setxattr(f"{TOP}/label", "security.okham.taint", b"unreadable, so external")
    try:
        small()
        pipe()
        runaways()
    finally:
        shutil.rmtree(TOP, ignore_errors=True)
    print(json.dumps({"not_kept": bad}))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
