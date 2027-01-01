# Who logs in, a person or an agent (ST-CMP.6)? This is /etc/profile.d/okham-compat.sh.
#
# A person at a terminal gets OKHAM_MODE=human: the commands, colours, pagers and PATH
# of Debian, and no records. Who sets OKHAM_MODE before stays what they are.
#
# This is only about the format. OKHAM_COMPAT=passthrough, OKHAM_MODE=human and
# /usr/bin/ls instead of ls show the text of a command, and change nothing about the
# sandbox that a task runs in or about what the audit log says.
# shellcheck shell=sh
if [ -z "${OKHAM_MODE:-}" ] && [ -t 0 ] && [ -t 1 ]; then
    case $- in
        *i*)
            OKHAM_MODE=human
            export OKHAM_MODE
            ;;
    esac
fi

# /etc/profile has just set PATH anew. An agent task, or a shell with OKHAM_SHIMS=1,
# gets the shims back.
if [ -r /usr/local/okham/path.sh ]; then
    # shellcheck source=/dev/null
    . /usr/local/okham/path.sh
fi
