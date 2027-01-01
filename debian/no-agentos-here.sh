#!/bin/sh
set -e
# debian/rules makes this the preinst of every package (ADR-103). Until 0.1.0 they had the name
# agentos. There is no upgrade from those, and both together would share commands, units and
# undo points. So nothing is installed beside them or beside what they left.
if [ "$1" = install ]; then
    # shellcheck disable=SC2016 # dpkg-query reads the variables
    found=$(dpkg-query -W -f '${db:Status-Status} ${Package}\n' 'agentos-*' python3-agentos 2>/dev/null |
        sed -n 's/^not-installed .*//; s/^[^ ]* \(..*\)/the package \1/p' || true)
    for dir in /etc/agentos /var/lib/agentos /var/log/agentos /run/agentos /usr/local/agentos \
        /usr/libexec/agentos /usr/share/agentos; do
        [ ! -e "$dir" ] || found="$found
$dir"
    done
    if [ -n "$found" ]; then
        cat >&2 <<END
Okham was not installed, and nothing of the older system was changed.
This machine has the older agentos, or data of it:
$(echo "$found" | sed '/^$/d; s/^/  /')
There is no upgrade from agentos to okham. Leave this machine as it is, and install okham on a
new one. Do not purge the older packages to make room: that deletes notes, plans, keys and all
undo points.
END
        exit 1
    fi
fi
#DEBHELPER#
