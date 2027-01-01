#!/bin/sh
# Runs every adapter on recorded output of the real programs, and compares the records with
# those in golden/ (ST-DAT.17). Every line also has to be valid.
#
#   sh golden.sh PROGRAM            PROGRAM is a `databus`, for example the installed one
#   sh golden.sh PROGRAM --update   writes golden/ anew. Read the difference before you
#                                   commit it: whoever reads the records sees it too.
#
# PROGRAM takes its schemas from where it always does, or from OKHAM_SCHEMA_DIR.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
databus=${1:?usage: golden.sh PROGRAM [--update]}
update=${2:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset OKHAM_MODE OKHAM_OUTPUT
export LC_ALL=C TZ=UTC
passed=0
failed=0

# valid NAME FILE: every line, and what is in it against the schema that it names.
valid() {
    "$databus" validate --schema=databus.short.v1 <"$2" >"$work/said" &&
        grep -q "\"valid_lines\":$(wc -l <"$2")}" "$work/said" || {
        echo "golden: $1: $(cat "$work/said")" >&2
        return 1
    }
}

# valid_full NAME FILE: the same for the form with every field.
valid_full() {
    sort -u "$2" | sed -n 's/^{"ok":[a-z]*,"schema":"\([^"]*\)".*/\1/p' | sort -u >"$work/schemas"
    known=0
    while read -r schema; do
        grep "^{\"ok\":[a-z]*,\"schema\":\"$schema\"" "$2" >"$work/lines"
        known=$((known + $(wc -l <"$work/lines")))
        "$databus" validate --schema="$schema" <"$work/lines" >"$work/said" || {
            echo "golden: $1: $(cat "$work/said")" >&2
            return 1
        }
    done <"$work/schemas"
    [ "$known" -gt 0 ] && [ "$known" = "$(wc -l <"$2")" ] || {
        echo "golden: $1: only $known lines name a schema" >&2
        return 1
    }
}

count() {
    if "$@"; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
}

same() {
    # Only these differ from run to run. A time in the data has to stay the same.
    sed -e 's/"trace_id":"[^"]*"}}$/"trace_id":0}}/' "$work/out" >"$work/golden"
    [ -z "$update" ] || cp "$work/golden" "$here/golden/$1.jsonl"
    diff -u "$here/golden/$1.jsonl" "$work/golden" >&2 && valid "$1" "$work/out"
}

# golden NAME FIXTURE COMMAND...: the program of the command only prints the fixture.
golden() {
    name=$1
    fixture=$here/fixtures/$2
    shift 2
    rm -rf "$work/bin"
    mkdir "$work/bin"
    case $1 in
        apt-get)
            cat >"$work/bin/$1" <<END
#!/bin/sh
for a; do case \$a in APT::Status-Fd=*) cat '$fixture' >"/proc/self/fd/\${a#*=}" ;; esac; done
END
            ;;
        *) printf "#!/bin/sh\ncat '%s'\n" "$fixture" >"$work/bin/$1" ;;
    esac
    chmod +x "$work/bin/$1"
    PATH=$work/bin:$PATH "$databus" wrap -- "$@" >"$work/out" || true
    PATH=$work/bin:$PATH "$databus" wrap --output=full -- "$@" >"$work/full" || true
    count same "$name"
    count valid_full "$name" "$work/full"
}

# real COMMAND...: the program itself. What it finds differs, but has to be valid.
real() {
    "$databus" wrap -- "$@" >"$work/out" || true
    "$databus" wrap --output=full -- "$@" >"$work/full" || true
    count valid "$*" "$work/out"
    count valid_full "$*" "$work/full"
}

golden apt-install apt-status.txt apt-get install -y socat
golden apt-error apt-status-error.txt apt-get install -y socat
golden df df-bytes.txt df
golden df-unknown df-unknown.txt df
golden findmnt findmnt.json findmnt
golden ip-addr ip-addr.json ip addr
golden journalctl journal.jsonl journalctl -n 5
golden lsblk lsblk.json lsblk
golden ss ss-all.txt ss -tuxpa
golden ss-forged ss-forged.txt ss -tp
golden systemctl-list systemctl-units.json systemctl list-units --failed
golden systemctl-show systemctl-show.txt systemctl show nginx

# These have no fixture: they read a directory that is always the same.
mkdir "$work/tree"
printf 'one\ntwo\n' >"$work/tree/a file"
printf 'two\n' >"$work/tree/b"
cd "$work/tree"
for command in 'find . -type f -name b' 'grep -rn two b' 'ls'; do
    # shellcheck disable=SC2086
    "$databus" wrap -- $command >"$work/out" || true
    count same "${command%% *}"
done
cd /

real ls -la /usr
real find /etc -maxdepth 1
real ps aux
real df
real findmnt
real grep -n root /etc/passwd

echo "golden: $passed passed, $failed failed"
[ "$failed" = 0 ]
