#!/bin/sh
# Debian packages of everything that is built so far (ST-CORE.12).
#
#   sh scripts/packages.sh build DIR     build them into DIR, as an ordinary user
#   sh scripts/packages.sh install DIR   install or upgrade them, as root
#   sh scripts/packages.sh check DIR     lint, install, upgrade and purge them, as root.
#                                        It changes the machine: use one that may break.
#
# Needs Debian stable with the packages of testbed/setup-debian.sh. "check" can test the
# daemons only where systemd runs, and says so if it does not.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

fail() {
    echo "packages: $*" >&2
    exit 1
}

usage() {
    fail "usage: packages.sh build|install|check DIR"
}

build() {
    export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
    mkdir -p "$1"
    out=$(CDPATH='' cd -- "$1" && pwd)
    # A copy, because dpkg-buildpackage writes next to the source and the checkout can be
    # read-only. It stays where it is, so that the next build is quick.
    copy=${CARGO_TARGET_DIR:-$ROOT/target}/packages/okham
    mkdir -p "$copy"
    find "$copy" -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +
    tar -C "$ROOT" --exclude=./target --exclude=./.git -cf - . | tar -C "$copy" -xf -
    (
        cd "$copy"
        cargo fetch --quiet --locked
        rm -f ../*.deb
        # Sources on a Windows drive have no useful modes. dpkg wants this one.
        chmod -R u=rwX,go=rX debian
        chmod +x debian/rules
        DEB_BUILD_OPTIONS="noautodbgsym ${DEB_BUILD_OPTIONS:-}" \
            dpkg-buildpackage --build=binary --no-sign
    )
    rm -f "$out"/okham-*.deb "$out"/python3-okham_*.deb
    cp "$copy"/../okham-*.deb "$copy"/../python3-okham_*.deb "$out/"
}

as_root() {
    [ "$(id -u)" = 0 ] || fail "$1 needs root"
}

# An installation by hand in /usr/local and /etc comes before the packages.
no_old_installation() {
    for old in /usr/local/libexec/okham /usr/local/lib/systemd/system/objstored.service \
        /etc/systemd/system/objstored.service.d/local.conf \
        /etc/systemd/system/capsd.service.d/local.conf; do
        [ ! -e "$old" ] || fail "$old is from an installation without packages. Remove that first."
    done
}

# What / is on. Only one of the two packages for undo can be installed.
kind() {
    findmnt -no FSTYPE /
}

# With a full path: apt takes a file only by a name with a slash.
debs() {
    for deb in "$1"/okham-*.deb "$1"/python3-okham_*.deb; do
        case $(basename "$deb") in
            "okham-rollback-$WITHOUT"_*) ;;
            okham-rollback-*) [ "$WITHOUT" = both ] || realpath -- "$deb" ;;
            *) realpath -- "$deb" ;;
        esac
    done
}

# Whether undo can work here. If not, rollbackd does not run, and that is no failure.
can_undo() {
    /usr/libexec/okham/rollbackd --check 2>/dev/null
}

# install_packages DIR [OPTIONS...]
# A file in /etc that the administrator changed stays, and dpkg does not stop to ask.
install_packages() {
    from=$1
    shift
    # shellcheck disable=SC2046
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --reinstall \
        -o APT::Sandbox::User=root -o Dpkg::Options::=--force-confold "$@" $(debs "$from")
}

running() {
    [ -d /run/systemd/system ]
}

# Everything in Debian's own directories, by content.
debian_files() {
    find /usr/bin /usr/sbin -type f -exec sha256sum {} + | sort -k 2
    find /usr/bin /usr/sbin -type l -printf '%p -> %l\n' | sort
    # dpkg removes a directory that is empty after a purge, also one that was there before.
    find /usr/local -type d -printf '%p %m %u:%g\n' | sort
}

well() {
    getent passwd okham-obj >/dev/null || fail "$1: the users are missing"
    # Every adapter, with the schemas in /usr/share/okham.
    sh "$ROOT/crates/okham-databus/tests/golden.sh" /usr/local/bin/databus ||
        fail "$1: an adapter gives other records"
    /usr/local/bin/compat check || fail "$1: the shims are not as registered"
    python3 "$ROOT/crates/okham-compat/tests/posix.py" ||
        fail "$1: a pipeline is different with the shims"
    # As root, who would leave compiled files behind if the package had none.
    (cd / && python3 -c 'import okham') || fail "$1: Python does not find okham"
    # Where the key of a person is.
    [ "$(stat -c '%a %U:%G' /etc/okham/caps/human)" = '700 root:root' ] ||
        fail "$1: others get to the key of a person"
    running || return 0
    (cd / && python3 -c 'import okham
assert okham.obj.query("SELECT 1 + ?", (1,)) == [(2,)]
assert okham.plan.submit({"steps": [{"cmd": "true"}]})["state"] == "succeeded"
okham.ctx.search("check")') || fail "$1: a daemon does not answer Python"
    for daemon in objstored capsd planbusd ctxmgrd audit-bridge audit-ingestd audit-queryd; do
        systemctl is-active --quiet "$daemon" || fail "$1: $daemon does not run"
        systemctl is-enabled --quiet "$daemon" || fail "$1: $daemon does not start at boot"
    done
    /usr/local/bin/okhamctl doctor --only=objstore --only=caps --only=planbus --only=ctxmgr || fail "$1: not healthy"
    /usr/local/bin/okhamctl doctor --only=audit --only=audit-ingest ||
        fail "$1: the audit log is not healthy"
    /usr/local/bin/audit verify >/dev/null || fail "$1: the audit log is not as it was written"
    if can_undo; then
        /usr/local/bin/okhamctl doctor --only=rollback || fail "$1: rollbackd is not healthy"
        /usr/local/bin/rb status || fail "$1: no undo"
    else
        [ "$(systemctl show -p ActiveState --value rollbackd)" = inactive ] ||
            fail "$1: rollbackd is not just left out where it cannot work"
        journalctl -b -u rollbackd -o cat --no-pager | grep -q '^rollbackd: ' ||
            fail "$1: rollbackd does not say why it does not run"
    fi
    for part in rollbackd rollbackd-recover; do
        systemctl is-enabled --quiet "$part" || fail "$1: $part does not start at boot"
    done
}

audit_log=/var/log/okham/audit

# logrotate leaves the audit log alone, also with a rule of the administrator for all logs.
not_rotated() {
    command -v logrotate >/dev/null 2>&1 || {
        echo "packages: logrotate is not installed, so its rule was not tested"
        return 0
    }
    mkdir "$work/rotate"
    cp /etc/logrotate.d/okham-audit "$work/rotate/"
    echo "$audit_log/*.jsonl { size 1
        copytruncate
        }" >"$work/rotate/zz-all"
    chmod 0644 "$work/rotate"/*
    # Once with our rule, and once without it.
    for state in with without; do
        [ $state = with ] || rm "$work/rotate/okham-audit"
        logrotate -s "$work/$state" "$work/rotate" >"$work/said" 2>&1 || true
        # It names the other rule as wrong and leaves it out.
        [ $state = without ] || grep -q 'zz-all.*duplicate' "$work/said" ||
            fail "logrotate: $(cat "$work/said")"
        [ -z "$(find $audit_log -name '*.jsonl.*')" ] || fail "logrotate took the audit log"
        /usr/local/bin/audit verify >/dev/null || fail "logrotate broke the audit log"
    done
    # Also when it is forced to, where files cannot be made append-only.
    mkdir "$work/forced" "$work/forced/log"
    echo kept >"$work/forced/log/audit.seg.1.jsonl"
    sed "s|$audit_log|$work/forced/log|" /etc/logrotate.d/okham-audit >"$work/forced/rule"
    ! logrotate --force -s "$work/state" "$work/forced/rule" >"$work/said" 2>&1 ||
        fail "logrotate --force had nothing against the audit log"
    [ "$(cat "$work/forced/log/audit.seg.1.jsonl")" = kept ] || fail "logrotate --force took the audit log"
}

# Wait for another planbusd than the one with this process id, and until it answers.
renewed() {
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ "$(systemctl show -p MainPID --value planbusd)" = "$1" ] ||
            ! /usr/local/bin/okhamctl doctor --only=planbus >/dev/null || return 0
        sleep 1
    done
    return 1
}

# A plan whose step fails leaves a file as it was.
undoes() {
    echo before >/etc/okham-undo.conf
    printf '{"steps":[{"cmd":"echo after >/etc/okham-undo.conf; exit 1","rollback_on_fail":true}]}' |
        /usr/local/bin/plan submit --wait=60 - >"$work/undone" || true
    grep -qx before /etc/okham-undo.conf || fail "$1: not undone: $(cat "$work/undone")"
    rm /etc/okham-undo.conf
}

# A task that sleeps for so many seconds, where this machine can keep one in its sandbox.
start_task() {
    [ -e /sys/kernel/security/apparmor/profiles ] || return 0
    echo '{"schema":"caps.manifest.v1","expires_at":"2999-01-01T00:00:00Z"}' >"$work/task.json"
    /usr/local/bin/cap task create --manifest="$work/task.json" -- sleep "$1" >/dev/null ||
        fail "no task starts"
    # The answer comes when the sandbox is ready, a moment before the command starts.
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        ! pgrep -f "^sleep $1" >/dev/null || break
        sleep 0.2
    done
    pgrep -f "^sleep $1" >/dev/null || fail "the task does not run"
    grep -q '^okham' /sys/kernel/security/apparmor/profiles || fail "the task has no profile"
}

check() {
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    names=$(for deb in $(debs "$1"); do dpkg-deb -f "$deb" Package; done)
    for name in $names; do
        ! dpkg -s "$name" >/dev/null 2>&1 || fail "$name is installed already. Purge it first."
    done

    echo "== packages: lint =="
    if command -v lintian >/dev/null 2>&1; then
        lintian --allow-root --fail-on=error,warning "$1"/okham-*.deb "$1"/python3-okham_*.deb
    else
        [ -z "${CI:-}" ] || fail "lintian is not installed; CI runs need it"
        echo "packages: lintian is not installed, skipping"
    fi

    echo "== packages: install =="
    debian_files >"$work/before"
    dpkg --verify >"$work/verify-before" || true
    # Only these packages, so that every difference comes from them.
    install_packages "$1" --no-install-recommends
    well install
    if running && can_undo; then
        undoes install
        kept=$(/usr/local/bin/rb snap create --pin | grep -o 'snap-[0-9A-Z]*' | head -n 1)
    fi
    # dpkg can be told to leave out documentation, and container images do that.
    # shellcheck disable=SC2086
    changed=$(dpkg --verify $names | grep -v ' /usr/share/\(doc\|lintian\)/' || true)
    [ -z "$changed" ] || fail "the installed files are not those of the packages: $changed"

    echo "== packages: upgrade =="
    running && start_task 7776
    running && /usr/local/bin/databus wrap -- seq 100000 >"$work/spilled"
    if running; then
        echo 'port 1' >/etc/okham-check.conf
        # After a restart ctxmgrd does not trust a note that is hardly younger than its file.
        sleep 1
        /usr/local/bin/ctx note put --source=/etc/okham-check.conf 'the check has port 1'
        /usr/local/bin/ctx note put 'the check runs on Debian'
    fi
    # An administrator changes the configuration, and the new packages bring another one.
    config=/etc/okham/objstored.conf
    sed -i 's/^OBJSTORED_OPTIONS=.*/OBJSTORED_OPTIONS="--handle-ttl=7200"/' "$config"
    cp "$config" "$work/config"
    mkdir "$work/new"
    for deb in "$1"/okham-*.deb "$1"/python3-okham_*.deb; do
        dpkg-deb -R "$deb" "$work/tree"
        old=$(dpkg-deb -f "$deb" Version)
        sed -i "s/^Version: .*/Version: $old+upgrade/; s/(= $old)/(= $old+upgrade)/g" \
            "$work/tree/DEBIAN/control"
        [ ! -e "$work/tree$config" ] || echo '# New.' >>"$work/tree$config"
        dpkg-deb --root-owner-group -b "$work/tree" "$work/new/$(basename "$deb")" >/dev/null
        rm -rf "$work/tree"
    done
    key=/run/okham/caps/token.key
    running && sha256sum "$key" >"$work/key"
    if running; then
        # As an agent would do it: planbusd starts what replaces planbusd.
        old=$(systemctl show -p MainPID --value planbusd)
        /usr/local/bin/plan submit --wait=600 \
            --step="sh '$ROOT/scripts/packages.sh' install '$work/new'" --step='echo and on' \
            >"$work/plan" || fail "upgrade by a plan: $(cat "$work/plan")"
        renewed "$old" || fail "upgrade: the old planbusd still runs"
        /usr/local/bin/plan status | grep -q '"state":"succeeded"' ||
            fail "upgrade: the plan is not in the new planbusd"
    else
        install_packages "$work/new" --no-install-recommends
    fi
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -q -o APT::Sandbox::User=root
    well upgrade
    cmp "$config" "$work/config" || fail "upgrade: the changed configuration is gone"
    if running; then
        pgrep -af 'objstored .*--handle-ttl=7200' >/dev/null ||
            fail "upgrade: objstored does not follow its configuration"
    fi
    if running && can_undo; then
        undoes upgrade
        /usr/local/bin/rb snap diff "$kept" >/dev/null || fail "upgrade: a kept state is gone"
    fi
    if running; then
        [ ! -e "$work/task.json" ] || pgrep -f '^sleep 7776' >/dev/null ||
            fail "upgrade: a running task ended"
        sha256sum --quiet -c "$work/key" || fail "upgrade: running tasks lost their tokens"
        handle=$(sed -n 's/.*"handle":"\([^"]*\)".*/\1/p' "$work/spilled")
        [ -n "$handle" ] || fail "upgrade: long output did not become a handle"
        /usr/local/bin/obj handle query "$handle" "SELECT count(*) FROM _handle" |
            grep -q '100000' || fail "upgrade: stored output is gone"
        /usr/local/bin/ctx search check >"$work/notes"
        grep -q 'port 1' "$work/notes" && grep -q 'on Debian' "$work/notes" ||
            fail "upgrade: notes are gone: $(cat "$work/notes")"
        echo 'port 2' >/etc/okham-check.conf
        ! /usr/local/bin/ctx search check | grep 'port 1' || fail "upgrade: an outdated note is shown"
        rm /etc/okham-check.conf
    fi

    # The other package takes over, and what is left of the first is purged: nothing is lost.
    if [ "$WITHOUT" != both ]; then
        this=btrfs
        [ "$WITHOUT" = zfs ] || this=zfs
        echo '# Mine.' >>/etc/okham/rollbackd.conf
        for pair in "$WITHOUT $this" "$this $WITHOUT"; do
            DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
                -o APT::Sandbox::User=root -o Dpkg::Options::=--force-confold \
                "$(realpath "$work/new/okham-rollback-${pair% *}"_*.deb)"
            dpkg --purge "okham-rollback-${pair#* }"
            well "switch to okham-rollback-${pair% *}"
            grep -qx '# Mine.' /etc/okham/rollbackd.conf || fail "switch: the configuration is gone"
        done
        if running && can_undo; then
            undoes switch
            /usr/local/bin/rb snap diff "$kept" >/dev/null || fail "switch: a kept state is gone"
        fi
    fi

    # needrestart runs this after an upgrade of a library, also when a plan did that.
    if running; then
        old=$(systemctl show -p MainPID --value planbusd)
        /usr/local/bin/plan submit --wait=60 --step='echo and on' \
            --step=/etc/needrestart/restart.d/planbusd.service --step='sleep 3' >"$work/plan" ||
            fail "restart in a plan: $(cat "$work/plan")"
        renewed "$old" || fail "restart after a plan: the old planbusd still runs"
    fi

    # A plan leaves nothing behind either, also one that still runs.
    if running; then
        /usr/local/bin/plan submit --step=true --check=true --wait=60 >"$work/plan" ||
            fail "a plan: $(cat "$work/plan")"
        /usr/local/bin/plan submit --step='sleep 7777' --wait=0 >"$work/plan" ||
            fail "a long plan: $(cat "$work/plan")"
        sleep 1
        pgrep -f 'sleep 7777' >/dev/null || fail "the plan does not run"
    fi

    if running; then
        not_rotated
        systemctl stop audit-bridge audit-ingestd
        sha256sum $audit_log/*.jsonl >"$work/log"
    fi

    echo "== packages: purge =="
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get purge -y -q $names
    left=$(find / -xdev \( -path /proc -o -path /sys -o -path "$ROOT" -o -path "$work" \
        -o -path /var/log/okham -o -path "$(realpath "$1")" \) -prune \
        -o \( -name 'okham*' -o -name 'python3-okham*' -o -name 'objstored*' -o -name 'capsd*' -o -name 'planbusd*' \
        -o -name 'rollbackd*' -o -name 'ctxmgrd*' -o -name 'audit-bridge*' -o -name 'audit-ingestd*' -o -name 'audit-queryd*' -o -path /usr/local/bin/audit -o -name audit-admin \) -print |
        grep -v -e "^${CARGO_TARGET_DIR:-$ROOT/target}/" || true)
    # A volume that the machine's owner made stays, but empty.
    own=/var/lib/okham/rollback
    if mountpoint -q $own; then
        [ -z "$(find $own -mindepth 1)" ] || fail "purge left states in $own"
        left=$(echo "$left" | grep -vx /var/lib/okham || true)
    fi
    [ -z "$left" ] || fail "purge left behind: $left"
    if running; then
        left=$(systemctl list-units --all --plain --no-legend 'okham*' 'objstored*' 'capsd*' \
            'planbusd*' 'rollbackd*' 'ctxmgrd*' 'audit-bridge*' 'audit-ingestd*' 'audit-queryd*' '*okham*' |
            grep -v -e '^var-lib-okham-rollback.mount ' -e '^var-log-okham-audit.mount ' || true)
        [ -z "$left" ] || fail "purge left units behind: $left"
        ! pgrep -f 'sleep 7777' || fail "purge left a step running"
        ! pgrep -f '^sleep 7776' || fail "purge left a task running"
        ! grep '^okham' /sys/kernel/security/apparmor/profiles 2>/dev/null ||
            fail "purge left the profile of a task in the kernel"
        ! pgrep -x 'objstored|capsd|planbusd|rollbackd|ctxmgrd|audit-bridge|audit-ingestd|audit-queryd' || fail "purge left a daemon running"
        [ ! -e /run/okham ] || fail "purge left /run/okham behind"
    fi
    left=$({ btrfs subvolume list / || zfs list -H -t all -o name; } 2>/dev/null |
        grep -E 'snap-[0-9A-Z]{26}|clone-[0-9A-Z]{26}|@okham' || true)
    [ -z "$left" ] || fail "purge left states of the system behind: $left"
    debian_files | diff "$work/before" - || fail "files of Debian changed"
    { dpkg --verify || true; } | diff "$work/verify-before" - || fail "dpkg --verify changed"

    if running; then
        sha256sum --quiet -c "$work/log" || fail "purge changed the audit log"
    fi

    running || echo "packages: without systemd, so the daemons were not tested"
    echo "packages: OK"
}

[ $# = 2 ] || usage
if [ "$1" != build ]; then
    set -- "$1" "$2" "$2"/okham-*.deb
    [ -e "$3" ] || fail "no packages in $2. Build them first."
fi
case $1:$(kind) in
    *:btrfs) WITHOUT=zfs ;;
    *:zfs) WITHOUT=btrfs ;;
    # It has to install, and to go again, where it cannot work.
    check:*) WITHOUT=zfs ;;
    *)
        # An upgrade keeps the one that is there.
        WITHOUT=both
        ! dpkg -s okham-rollback-btrfs >/dev/null 2>&1 || WITHOUT=zfs
        ! dpkg -s okham-rollback-zfs >/dev/null 2>&1 || WITHOUT=btrfs
        ;;
esac
case $1 in
    build) build "$2" ;;
    install)
        as_root install
        no_old_installation
        install_packages "$2"
        ;;
    check)
        as_root check
        no_old_installation
        check "$2"
        ;;
    *) usage ;;
esac
