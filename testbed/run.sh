#!/bin/sh
# Build the Debian stable testbed image and run the full gate in it.
# The repo is mounted read-only. A first container downloads the crates that
# Cargo.lock names, by checksum; the one that runs the gate has no network.
#
# Usage: sh testbed/run.sh [--system] [extra pytest args]
#        sh testbed/run.sh --shell    open a Debian shell with okham installed in it.
#            The container stays: the same command brings you back to it.
#            Start over with: docker rm -f okham-box
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
ENGINE=${CONTAINER_ENGINE:-$(command -v docker || command -v podman || true)}
if [ -z "$ENGINE" ]; then
    echo "run.sh: need docker or podman (or set CONTAINER_ENGINE)" >&2
    exit 1
fi
IMAGE=${OKHAM_TESTBED_IMAGE:-okham-testbed:debian-stable}

"$ENGINE" build -t "$IMAGE" -f "$ROOT/testbed/Dockerfile" "$ROOT/testbed"
"$ENGINE" volume create okham-testbed-target >/dev/null
"$ENGINE" volume create okham-testbed-cargo >/dev/null
if [ "${1:-}" = "--shell" ]; then
    BOX=okham-box
    running() { [ -n "$("$ENGINE" ps -q --filter "name=^$BOX\$")" ]; }
    # start COMMAND...: a container that stays, with COMMAND as its first process.
    # systemd needs SYS_ADMIN for its control groups. This is not --privileged: the
    # container still has no access to devices.
    start() {
        "$ENGINE" run -d --name "$BOX" --hostname okham --user root \
            --cap-add SYS_ADMIN --security-opt apparmor=unconfined --cgroupns private \
            --tmpfs /run --tmpfs /run/lock --stop-signal SIGRTMIN+3 \
            -v "$ROOT:/work:ro" \
            -v okham-testbed-cargo:/home/tester/.cargo \
            -v okham-testbed-target:/target \
            --entrypoint sh "$IMAGE" -c "$1" >/dev/null
    }
    if [ -n "$("$ENGINE" ps -aq --filter "name=^$BOX\$")" ]; then
        "$ENGINE" start "$BOX" >/dev/null
    else
        start 'mount -o remount,rw /sys/fs/cgroup; exec /sbin/init'
    fi
    sleep 3
    if ! running; then
        echo "run.sh: systemd does not start in this container, continuing without it" >&2
        "$ENGINE" rm "$BOX" >/dev/null
        start 'exec sleep infinity'
    fi
    code=0
    "$ENGINE" exec -it "$BOX" sh /work/testbed/explore.sh || code=$?
    "$ENGINE" stop -t 5 "$BOX" >/dev/null
    exit "$code"
fi
"$ENGINE" run --rm --entrypoint cargo \
    -v "$ROOT:/work:ro" \
    -v okham-testbed-cargo:/home/tester/.cargo \
    "$IMAGE" fetch --locked
exec "$ENGINE" run --rm --network none -e CARGO_NET_OFFLINE=true \
    -v "$ROOT:/work:ro" \
    -v okham-testbed-cargo:/home/tester/.cargo \
    -v okham-testbed-target:/target \
    "$IMAGE" "$@"
