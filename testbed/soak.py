"""What all okham daemons together use while nothing happens (ST-AUD.13, NFR-RES-003).

Runs on a machine where all of it is installed, and needs no root:

    python3 testbed/soak.py --duration=60s
    python3 testbed/soak.py --duration=24h --interval=60s >soak.jsonl

One line of JSON for each look at the control groups of the daemons, and at the end one that
says whether it was within the limits: 512 MiB of memory at every moment, and 2% of one
processor over the whole time. Exit code 1 if not, or if a daemon was missing or was started
again.

`rss_bytes` is what the processes hold themselves (`anon` and `file_mapped` of memory.stat), and
is what counts. `memory_bytes` is memory.current: it also has files that the kernel keeps in
memory as long as nobody else needs the room. Leave the machine alone while this runs.
"""

import json
import os
import sys
import time

DAEMONS = (
    "objstored",
    "planbusd",
    "rollbackd",
    "ctxmgrd",
    "capsd",
    "audit-bridge",
    "audit-ingestd",
    "audit-queryd",
)
MAX_RSS_MIB = 512
MAX_CPU_PERCENT = 2.0
MIB = 1 << 20
UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600}


def seconds(text):
    for unit, factor in UNITS.items():
        number = text.removesuffix(unit)
        if number != text and number.replace(".", "", 1).isdigit():
            return float(number) * factor
    raise SystemExit(f"soak.py: {text!r} is no time such as 60s, 90m or 24h")


def read(path):
    with open(path, encoding="ascii") as file:
        return file.read()


def pairs(path):
    return {name: int(value) for name, value in (line.split() for line in read(path).splitlines())}


def look(cgroups):
    """The numbers of each daemon that is there."""
    found = {}
    for daemon in DAEMONS:
        group = os.path.join(cgroups, daemon + ".service")
        try:
            memory = pairs(os.path.join(group, "memory.stat"))
            found[daemon] = {
                "rss_bytes": memory["anon"] + memory["file_mapped"],
                "memory_bytes": int(read(os.path.join(group, "memory.current"))),
                "cpu_usec": pairs(os.path.join(group, "cpu.stat"))["usage_usec"],
            }
        except (FileNotFoundError, OSError):
            pass  # It is named in the summary.
    return found


def size(directory):
    try:
        return sum(entry.stat().st_size for entry in os.scandir(directory) if entry.is_file())
    except OSError:
        return None


def growth(samples, value):
    """Between the means of the first and the last quarter, so that one peak is no trend."""
    values = [value(sample) for sample in samples]
    values = [number for number in values if number is not None]
    quarter = max(1, len(values) // 4)
    if len(values) < 2:
        return 0.0
    return (sum(values[-quarter:]) - sum(values[:quarter])) / quarter / MIB


def summary(samples, started_again):
    first, last = samples[0], samples[-1]
    duration = last["elapsed_s"] - first["elapsed_s"]
    missing = [d for d in DAEMONS if any(d not in sample["daemons"] for sample in samples)]
    used = sum(sample["used_usec"] for sample in samples[1:])
    cpu = used / 1e6 / duration * 100 if duration else 0.0
    rss = [sample["rss_bytes"] / MIB for sample in samples]
    problems = [f"{daemon} is not there" for daemon in missing]
    problems += [f"{daemon} was started again" for daemon in sorted(started_again)]
    if max(rss) > MAX_RSS_MIB:
        problems.append(f"{max(rss):.1f} MiB are more than {MAX_RSS_MIB} MiB")
    if cpu >= MAX_CPU_PERCENT:
        problems.append(f"{cpu:.2f}% of a processor are not less than {MAX_CPU_PERCENT:.0f}%")

    def of(daemon):
        return lambda sample: sample["daemons"].get(daemon, {}).get("rss_bytes")

    result = {
        "schema": "audit.soak_summary.v1",
        "ok": not problems,
        "problems": problems,
        "duration_s": round(duration, 1),
        "samples": len(samples),
        "max_rss_mib": round(max(rss), 1),
        "mean_rss_mib": round(sum(rss) / len(rss), 1),
        "max_memory_mib": round(max(sample["memory_bytes"] for sample in samples) / MIB, 1),
        "cpu_percent": round(cpu, 3),
        "rss_growth_mib": round(growth(samples, lambda sample: sample["rss_bytes"]), 2),
        "growth_mib": {daemon: round(growth(samples, of(daemon)), 2) for daemon in DAEMONS},
    }
    if first["log_bytes"] is not None and last["log_bytes"] is not None and duration:
        per_day = (last["log_bytes"] - first["log_bytes"]) / duration * 86400
        result["log_mb_per_day"] = round(per_day / 1e6, 3)
    return result


def main():
    options = {
        "--duration": "60s",
        "--interval": None,
        "--cgroups": "/sys/fs/cgroup/system.slice",
        "--log": "/var/log/okham/audit",
    }
    for arg in sys.argv[1:]:
        name, _, value = arg.partition("=")
        if name not in options or not value:
            raise SystemExit(__doc__)
        options[name] = value
    duration = seconds(options["--duration"])
    # Some 1,400 lines in a day.
    interval = seconds(options["--interval"] or ("60s" if duration > 7200 else "5s"))
    if interval <= 0:
        raise SystemExit("soak.py: --interval has to be more than nothing")
    start = time.monotonic()
    samples, before, started_again = [], {}, set()
    while True:
        elapsed = time.monotonic() - start
        daemons = look(options["--cgroups"])
        used = 0
        for daemon, now in daemons.items():
            then = before.get(daemon, now["cpu_usec"])
            # A new process begins at zero.
            if now["cpu_usec"] < then:
                started_again.add(daemon)
                then = 0
            used += now["cpu_usec"] - then
            before[daemon] = now["cpu_usec"]
        sample = {
            "schema": "audit.soak.v1",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "elapsed_s": round(elapsed, 3),
            "rss_bytes": sum(daemon["rss_bytes"] for daemon in daemons.values()),
            "memory_bytes": sum(daemon["memory_bytes"] for daemon in daemons.values()),
            "used_usec": used,
            "log_bytes": size(options["--log"]),
            "daemons": daemons,
        }
        samples.append(sample)
        print(json.dumps(sample), flush=True)
        left = duration - (time.monotonic() - start)
        if left <= 0:
            break
        time.sleep(min(interval, left))
    result = summary(samples, started_again)
    print(json.dumps(result), flush=True)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
