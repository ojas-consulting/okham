#!/bin/sh
# The tests that need root, systemd and real btrfs and ZFS pools. The ordinary checks leave them
# out, so this is a step of its own before a larger merge (testbed/README.md).
#
#   sh testbed/root.sh build DIR   build them into DIR, as an ordinary user
#   sh testbed/root.sh run DIR     run them, as root, on a Debian VM that may break
#
# DIR can be copied to another machine in between: only `build` needs Rust. `run` takes some
# twenty minutes. The pools are files in /var/tmp. The packages of okham must not be installed.
# Exit code 0 only if every test ran and was good. 1 if one failed, or if btrfs-progs or ZFS is
# missing. 3 if all was good but some need btrfs or ZFS at /, and this machine has something else.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

# What it needs, the crate and the test. `any`: every Debian with systemd and AppArmor. `pools`:
# btrfs-progs and ZFS. `undo`: / on btrfs or ZFS. tests/unit/test_root_tests.py finds one that is
# missing here.
TESTS='
any okham-caps live_sandbox
any okham-caps live_taint
any okham-objstore live_permissions
any okham-planbus live_systemd
any okham-planbus live_clones
any okham-rollback live_dry_run
any okham-rollback live_overlay
pools okham-rollback live_btrfs
pools okham-rollback live_zfs
pools okham-rollback live_scopes
pools okham-rollback live_undo
pools okham-rollback st_rlb_17
pools okham-rollback st_rlb_18
pools okham-rollback st_rlb_19
undo okham-rollback live_copies
undo okham-rollback live_gc
undo okham-rollback live_race
'

fail() {
    echo "root tests: $*" >&2
    exit 1
}

build() {
    mkdir -p "$(dirname "$1")"
    mkdir "$1" || fail "build wants to make $1 itself"
    mkdir "$1/tests" "$1/programs"
    out=$(CDPATH='' cd -- "$1" && pwd)
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
    cd "$ROOT"
    cargo build --quiet --bins
    echo "$TESTS" | while read -r _ crate name; do
        [ -n "$name" ] || continue
        # The line is: Executable tests/NAME.rs (PATH)
        file=$(cargo test --no-run -p "$crate" --test "$name" 2>&1 |
            sed -n 's/^ *Executable .*(\(.*\))$/\1/p')
        [ -n "$file" ] || fail "$name was not built"
        cp "$file" "$out/tests/$name"
    done
    for file in "$CARGO_TARGET_DIR"/debug/*; do
        [ ! -f "$file" ] || [ ! -x "$file" ] || cp "$file" "$out/programs/"
    done
    cp -r share "$out/share"
    # The tests look for the programs where they were built.
    echo "$CARGO_TARGET_DIR/debug" >"$out/built-in"
    git describe --always --dirty >"$out/commit" 2>/dev/null || echo unknown >"$out/commit"
    echo "root tests: built $(find "$out/tests" -type f | wc -l) files of $(cat "$out/commit")"
}

# Whether this machine has what a group of tests needs, or else what is missing.
missing() {
    kind=$(findmnt -no FSTYPE /)
    case $1 in
        pools)
            command -v mkfs.btrfs >/dev/null || echo "btrfs-progs is not installed"
            command -v zpool >/dev/null && modprobe zfs 2>/dev/null || echo "there is no ZFS"
            ;;
        undo)
            case $kind in
                btrfs | zfs) ;;
                *) echo "/ is on $kind, and these need btrfs or ZFS there" ;;
            esac
            ;;
    esac
}

run() {
    [ "$(id -u)" = 0 ] || fail "run needs root"
    [ -d /run/systemd/system ] || fail "run needs systemd"
    here=$(CDPATH='' cd -- "$1" && pwd)
    # The tests start daemons of their own at the same sockets, and `cap` starts nothing if an
    # installed audit log does not answer.
    [ ! -e /usr/libexec/okham ] || fail "the packages are installed here. Purge them first"
    link=$(cat "$here/built-in")
    if [ -L "$link" ] || [ ! -e "$link" ]; then
        mkdir -p "$(dirname "$link")"
        ln -sfn "$here/programs" "$link"
    fi
    export OKHAM_SYSTEM_TESTS=1 OKHAM_PROGRAM="$link/planbusd" OKHAM_ROLLBACKD="$link/rollbackd" \
        OKHAM_SETUP_VOLUMES="$here/share/rollback/setup-volumes"
    # What a test makes first would be closed to daemons that are installed later.
    install -d -m 0755 /var/lib/okham /var/log/okham
    mkdir -p "$here/logs"
    echo "root tests of $(cat "$here/commit") on $(findmnt -no FSTYPE /), $(uname -r)"
    good=0 bad=0 left=0
    while read -r needs _ name; do
        [ -n "$name" ] || continue
        file=$here/tests/$name
        count=$("$file" --ignored --list 2>/dev/null | grep -c ': test$' || true)
        why=$(missing "$needs" | paste -sd ',')
        if [ -n "$why" ]; then
            if [ "$needs" = undo ]; then
                left=$((left + count))
            else
                bad=$((bad + count))
            fi
            printf '%-18s NOT RUN  %3s tests: %s\n' "$name" "$count" "$why"
            continue
        fi
        log=$here/logs/$name.log
        since=$(date +%s)
        code=0
        # From /, because a test must not depend on where it is started.
        (cd / && timeout 1800 "$file" --ignored --test-threads=1) >"$log" 2>&1 </dev/null || code=$?
        ok=$(grep -c '^test .* ok$\|^ok$' "$log" || true)
        took=$(($(date +%s) - since))
        if [ "$code" = 0 ] && [ "$ok" = "$count" ] && ! grep -q SKIPPED "$log"; then
            good=$((good + count))
            printf '%-18s ok       %3s tests, %s s\n' "$name" "$count" "$took"
        else
            bad=$((bad + count - ok))
            [ "$ok" -lt "$count" ] || bad=$((bad + 1))
            good=$((good + ok))
            printf '%-18s FAILED   %3s of %s tests good, exit code %s, %s s: %s\n' \
                "$name" "$ok" "$count" "$code" "$took" "$log"
            sed -n '/^failures:$/,$p' "$log" | grep '^    ' | sort -u
        fi
    done <<EOF
$TESTS
EOF
    [ "$bad" = 0 ] || {
        echo "root tests: FAILED. $good good, $bad failed or without what they need, $left need btrfs or ZFS at /"
        return 1
    }
    [ "$left" = 0 ] || {
        echo "root tests: all $good that can run here are good. $left need btrfs or ZFS at /: run them there too"
        return 3
    }
    echo "root tests: OK, all $good"
}

case ${1:-} in
    build | run)
        [ $# = 2 ] || fail "usage: root.sh build|run DIR"
        "$1" "$2"
        ;;
    *) fail "usage: root.sh build|run DIR" ;;
esac
