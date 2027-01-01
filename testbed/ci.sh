#!/bin/sh
# One entry point for the whole gate, run inside the testbed (container, WSL
# Debian distro, or VM):
#   1. scripts/check.sh   fmt, clippy, build, doc, cargo test (warnings = errors)
#   2. pytest             unit + integration + story layers (story = Rust story tests)
#   3. testbed/root.sh    only with --system / OKHAM_SYSTEM_TESTS=1: the sandbox, plans and
#                         undo as root, on pools of btrfs and ZFS in files. Needs systemd, and
#                         root or sudo without a password. Use a machine that may break.
#   4. pytest -m system   only with --system / OKHAM_SYSTEM_TESTS=1: installs the packages and
#                         tests them. Purge them before the next time.
#
# Usage: sh testbed/ci.sh [--system] [extra pytest args]
set -eu
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

SYSTEM=0
if [ "${1:-}" = "--system" ]; then
    SYSTEM=1
    shift
fi
[ "${OKHAM_SYSTEM_TESTS:-}" = "1" ] && SYSTEM=1

# Keep build output out of the repository unless the caller chose otherwise.
: "${CARGO_TARGET_DIR:=${TMPDIR:-/tmp}/okham-target}"
export CARGO_TARGET_DIR

echo "== testbed: environment =="
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    echo "os:      ${PRETTY_NAME:-unknown}"
fi
echo "kernel:  $(uname -sr)"
echo "rustc:   $(rustc --version 2>/dev/null || echo missing)"
echo "cargo:   $(cargo --version 2>/dev/null || echo missing)"
echo "python:  $(python3 --version 2>/dev/null || echo missing)"
echo "pytest:  $(python3 -m pytest --version 2>&1 | head -n1 || echo missing)"
echo "target:  $CARGO_TARGET_DIR"
case "${ID:-}" in
    debian) ;;
    *) echo "note: not Debian; results do not prove the stock-Debian-stable criterion" ;;
esac

echo
echo "== testbed: rust gate (scripts/check.sh) =="
# CI=1: fmt and Clippy must run here, not be skipped when missing.
CI=1 sh scripts/check.sh

echo
echo "== testbed: pytest (unit, integration, story) =="
# -p no:cacheprovider: the repo may be mounted read-only.
python3 -m pytest -p no:cacheprovider -q -rx "$@"

if [ "$SYSTEM" = "1" ]; then
    echo
    echo "== testbed: as root (testbed/root.sh) =="
    if [ ! -d /run/systemd/system ]; then
        echo "testbed: these tests need systemd as the first process" >&2
        exit 1
    fi
    # Built by this user. Only the finished tests run as root. 3 is "some could not run here", and
    # they are named: no machine has both ext4 and btrfs at /.
    AS_ROOT=
    if [ "$(id -u)" != 0 ]; then
        sudo -n true 2>/dev/null || {
            echo "testbed: these tests need root, or sudo without a password" >&2
            exit 1
        }
        AS_ROOT="sudo -n"
    fi
    BUILT=$(mktemp -d /var/tmp/okham-root-tests.XXXXXX)
    chmod 755 "$BUILT"
    sh testbed/root.sh build "$BUILT/tests"
    code=0
    $AS_ROOT sh testbed/root.sh run "$BUILT/tests" || code=$?
    [ "$code" = 0 ] || [ "$code" = 3 ] || exit "$code"

    echo
    echo "== testbed: install the packages =="
    sh scripts/packages.sh build "$BUILT/debs"
    $AS_ROOT sh scripts/packages.sh install "$BUILT/debs"
    # Only there where / is on btrfs or ZFS.
    VOLUMES=/usr/share/okham/rollback/setup-volumes
    [ ! -x "$VOLUMES" ] || $AS_ROOT "$VOLUMES" --apply

    echo
    echo "== testbed: pytest (system) =="
    $AS_ROOT env PYTHONDONTWRITEBYTECODE=1 OKHAM_SYSTEM_TESTS=1 \
        python3 -m pytest -p no:cacheprovider -q -rxs -m system "$@"
fi

echo
if [ "$SYSTEM" = "1" ]; then
    echo "testbed: OK"
else
    echo "testbed: OK, without the sandbox and system tests (--system runs them)"
fi
