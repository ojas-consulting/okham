"""What planbus promises, measured on a real Debian system (ST-PLN.16).

Needs root and a running planbusd.service. It installs nginx and removes it again, and it
kills planbusd many times, so run it on a machine that may break:

    sudo python3 testbed/planbus_bench.py

One line of JSON for each promise. Exit code 1 if one is not kept.
"""

import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time

SOCKET = "/run/okham/planbus/planbus.sock"
RUN = f"{int(time.time()):x}"

# Each step with the check that somebody would make after it, and how to undo all of it.
SCENARIOS = {
    "a web site": (
        [
            ("apt-get install -y nginx", "systemctl is-active nginx"),
            ("mkdir -p /srv/bench && echo hello >/srv/bench/index.html", "cat /srv/bench/index.html"),
            (
                "printf 'server { listen 8099; root /srv/bench; }\\n' >/etc/nginx/conf.d/bench.conf",
                "nginx -t",
            ),
            ("systemctl reload nginx", "curl -fsS http://localhost:8099/"),
            ("systemctl enable nginx", "systemctl is-enabled nginx"),
        ],
        "apt-get purge -y nginx nginx-common; rm -rf /srv/bench /etc/nginx",
    ),
    "a job every day": (
        [
            ("useradd --system --create-home bench-job", "id bench-job"),
            (
                "printf '#!/bin/sh\\ndate >>/home/bench-job/log\\n' >/usr/local/bin/bench-job"
                " && chmod 755 /usr/local/bin/bench-job",
                "/bin/sh -n /usr/local/bin/bench-job",
            ),
            (
                "printf '[Service]\\nType=oneshot\\nUser=bench-job\\nExecStart=/usr/local/bin/bench-job\\n'"
                " >/etc/systemd/system/bench-job.service",
                "systemd-analyze verify /etc/systemd/system/bench-job.service",
            ),
            (
                "printf '[Timer]\\nOnCalendar=daily\\n[Install]\\nWantedBy=timers.target\\n'"
                " >/etc/systemd/system/bench-job.timer && systemctl daemon-reload",
                "systemctl cat bench-job.timer",
            ),
            (
                "systemctl enable --now bench-job.timer && systemctl start bench-job.service",
                "systemctl is-active bench-job.timer && test -s /home/bench-job/log",
            ),
        ],
        "systemctl disable --now bench-job.timer; rm -f /etc/systemd/system/bench-job.* "
        "/usr/local/bin/bench-job; systemctl daemon-reload; userdel --remove bench-job",
    ),
    "a changed setting": (
        [
            ("cp /etc/systemd/journald.conf /root/journald.conf.bench", "ls -l /root/journald.conf.bench"),
            ("mkdir -p /etc/systemd/journald.conf.d", "ls -d /etc/systemd/journald.conf.d"),
            (
                "printf '[Journal]\\nSystemMaxUse=200M\\n' >/etc/systemd/journald.conf.d/bench.conf",
                "cat /etc/systemd/journald.conf.d/bench.conf",
            ),
            ("systemctl restart systemd-journald", "systemctl is-active systemd-journald"),
            ("logger -t bench it still works; journalctl --sync", "journalctl -q -t bench -n 1"),
        ],
        "rm -f /etc/systemd/journald.conf.d/bench.conf /root/journald.conf.bench; "
        "systemctl restart systemd-journald",
    ),
}


def connect(wait=0.0):
    """A connection to planbusd, which may be away for `wait` seconds."""
    end = time.monotonic() + wait
    while True:
        peer = socket.socket(socket.AF_UNIX)
        try:
            peer.connect(SOCKET)
            return peer
        except OSError:
            peer.close()
            if time.monotonic() > end:
                raise
            time.sleep(0.01)


def send(peer, method, params):
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    peer.sendall((json.dumps(request) + "\n").encode())
    return peer.makefile()


def call(method, params, wait=0.0):
    with connect(wait) as peer:
        return json.loads(send(peer, method, params).readline())["result"]


def submit(plan, wait_s=100):
    return call("plan.submit", {"plan": plan, "wait_s": wait_s})


def shell(line):
    done = subprocess.run(["bash", "-c", line], capture_output=True, text=True, check=False)
    return done.returncode, done.stdout + done.stderr


def leftovers():
    return shell("systemctl list-units --all --plain --no-legend 'okhamplan-*' | wc -l")[1].strip()


def latency(count=1000, each=50):
    """NFR-PERF-003: from the last thing that a step does to its event."""
    with tempfile.NamedTemporaryFile("r") as ends, connect() as peer:
        arrived = []

        def listen(lines):
            for line in lines:
                arrived.append(time.time())
                if len(arrived) == count or "result" in json.loads(line):
                    return

        lines = send(peer, "plan.events.subscribe", {"events": ["step.succeeded"], "wait_s": 600})
        listener = threading.Thread(target=listen, args=(lines,))
        listener.start()
        time.sleep(0.2)
        step = {"cmd": f"exec date +%s.%N >>{ends.name}"}
        for _ in range(count // each):
            assert submit({"steps": [step] * each})["state"] == "succeeded"
        listener.join(10)
        ended = [float(line) for line in ends.read().split()]
    late = sorted((at - end) * 1000 for at, end in zip(arrived, ended))
    median, p99 = late[len(late) // 2], late[len(late) * 99 // 100]
    return len(late) == count and median <= 50 and p99 <= 200, {
        "events": len(late),
        "median_ms": round(median, 1),
        "p99_ms": round(p99, 1),
        "max_ms": round(late[-1], 1),
    }


def round_trips():
    """NFR-CTX-002: the same work in single calls and as one plan."""
    result = {}
    good = True
    for name, (steps, undo) in SCENARIOS.items():
        shell(undo)
        calls, size, start = 0, 0, time.monotonic()
        for line in [line for step in steps for line in step]:
            code, output = shell(line)
            good = good and code == 0
            calls, size = calls + 1, size + len(line) + len(output)
        alone = time.monotonic() - start
        shell(undo)
        plan = json.dumps({"steps": [{"cmd": cmd, "checks": [check]} for cmd, check in steps]})
        start = time.monotonic()
        done = subprocess.run(["plan", "submit", "-"], input=plan, capture_output=True, text=True, check=False)
        together = time.monotonic() - start
        good = good and done.returncode == 0 and calls >= 10
        shell(undo)
        result[name] = {
            "calls": [calls, 1],
            "bytes": [size, len(plan) + len(done.stdout)],
            "seconds": [round(alone, 2), round(together, 2)],
        }
    return good, {"order": "without planbus, with it", **result}


def chaos(rounds=20):
    """NFR-REL-001: killed at any moment. systemd gives up after 5 starts in 10 s, so slowly."""
    back, wrong, interrupted = [], [], 0
    with tempfile.TemporaryDirectory() as place:
        for n in range(rounds):
            log = f"{place}/{n}"
            steps = [{"cmd": f"echo {i} >>{log}; sleep 0.05", "checks": ["test -e /"]} for i in range(1, 6)]
            name = f"p-chaos-{RUN}-{n}"
            submit({"plan_id": name, "steps": steps}, 0)
            time.sleep(random.uniform(0, 0.6))
            shell("systemctl kill --signal=KILL --kill-whom=main planbusd.service")
            killed = time.monotonic()
            time.sleep(0.02)
            report = call("plan.get", {"plan_id": name, "wait_s": 10}, wait=20)
            back.append(time.monotonic() - killed)
            time.sleep(0.2)
            ran = open(log).read().split() if os.path.exists(log) else []
            twice = ran != [str(i) for i in range(1, len(ran) + 1)]
            if report["state"] == "succeeded":
                false = len(ran) != 5
            else:
                interrupted += 1
                failed = int(report["steps"][-1]["step_id"][2:])
                false = len(ran) not in (failed - 1, failed)
            if twice or false or leftovers() != "0":
                wrong.append({"ran": ran, "summary": report["summary"], "units": leftovers()})
            time.sleep(max(0.0, 2.2 - back[-1]))
    return not wrong and max(back) <= 5 and interrupted > 0, {
        "kills": rounds,
        "interrupted": interrupted,
        "max_seconds_to_answer": round(max(back), 2),
        "wrong": wrong,
    }


def waste(plans=14, time_s=10):
    """NFR-RES-002: guesses that are never right."""
    spent, tried = 0.0, 0
    candidate = {"confidence": 0.99, "steps": [{"cmd": "sleep 60"}]}
    for n in range(plans):
        plan = {
            "plan_id": f"p-waste-{RUN}-{n}",
            "speculative": True,
            "steps": [{"cmd": "true", "budget": {"time_s": time_s}}],
            "candidates": [{"branch_id": "wrong", **candidate}],
        }
        with connect() as peer:
            lines = send(peer, "plan.events.subscribe", {"events": ["speculative.miss"], "wait_s": 5})
            time.sleep(0.05)
            submit(plan)
            start = time.monotonic()
            if "result" not in json.loads(lines.readline()):
                tried += 1
                spent += time.monotonic() - start
    share = spent / (plans * time_s)
    return share <= 0.2 and tried <= 10, {"plans": plans, "tried": tried, "share": round(share, 3)}


def main():
    if os.geteuid() != 0 or shell("systemctl is-active planbusd.service")[0] != 0:
        print("This needs root and a running planbusd.service.", file=sys.stderr)
        return 2
    if os.path.exists("/etc/nginx") or shell("id bench-job")[0] == 0:
        print("There is an nginx or a user bench-job already. Both would be removed.", file=sys.stderr)
        return 2
    good = True
    for promise in (latency, round_trips, chaos, waste):
        kept, numbers = promise()
        good = good and kept
        print(json.dumps({"promise": promise.__name__, "kept": kept, **numbers}), flush=True)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
