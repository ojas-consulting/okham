# Puts the shims of okham first in PATH (ST-CMP.1). A shell reads this with `.`.
#
# It does nothing outside of an agent task, unless the shell asks for the shims with
# OKHAM_SHIMS=1. It also does nothing if somebody other than root could have put the
# directory there: each part of the path has to be a real directory of root that nobody
# else can write to.
# shellcheck shell=sh
if [ "${OKHAM_SHIMS:-}" = 1 ] ||
    { [ "${OKHAM_MODE:-}" = agent ] && [ -n "${OKHAM_TASK_ID:-}" ]; }; then
    okham_shims=/usr/local/okham/bin
    for okham_dir in /usr /usr/local /usr/local/okham /usr/local/okham/bin; do
        case "$(/bin/stat -c '%u %A' "$okham_dir" 2>/dev/null)" in
            '0 d'????-??-?) ;;
            *) okham_shims= ;;
        esac
    done
    case ":$PATH:" in
        *":$okham_shims:"*) ;;
        *) [ -z "$okham_shims" ] || PATH="$okham_shims${PATH:+:$PATH}" ;;
    esac
    unset okham_shims okham_dir
fi
