#!/bin/sh
# Runs as root inside the testbed container for `run.sh --shell` / `run.ps1 -Shell`:
# build okham from /work, install and start it like a local installation, open a shell.
#
# Everything goes under /usr/local and /etc, never /bin or /usr/bin (README, layout
# policy).
set -eu
LIB=/usr/local/lib
EXEC=/usr/local/libexec/okham
SOCKET=/run/okham/objstore/objstore.sock
CAPS=/run/okham/caps/caps.sock
PLANS=/run/okham/planbus/planbus.sock

echo "Building okham (the first time takes a while) ..."
# The gate shares these two volumes and runs as `tester`, so build as `tester` too.
if su tester -c 'cd /work && cargo fetch --quiet --locked && cargo build --quiet --locked'; then
    for program in okhamctl databus obj cap plan; do
        install -D -m 0755 "$CARGO_TARGET_DIR/debug/$program" "/usr/local/bin/$program"
    done
    for daemon in objstored capsd planbusd; do
        install -D -m 0755 "$CARGO_TARGET_DIR/debug/$daemon" "$EXEC/$daemon"
    done
    # The units are replaced as a whole, so that one deleted in /work goes away here.
    rm -rf "$LIB/systemd/system"
    install -d -m 0755 "$LIB/systemd/system" "$LIB/sysusers.d" "$LIB/tmpfiles.d"
    install -m 0644 /work/systemd/* /work/testbed/demo/*.service "$LIB/systemd/system/"
    install -m 0644 /work/sysusers.d/* "$LIB/sysusers.d/"
    install -m 0644 /work/tmpfiles.d/* "$LIB/tmpfiles.d/"
    systemd-sysusers okham.conf
    systemd-tmpfiles --create okham.conf
    # The units name the place where the Debian packages will put them.
    install -d /etc/systemd/system/objstored.service.d /etc/systemd/system/capsd.service.d \
        /etc/systemd/system/planbusd.service.d
    printf '[Service]\nExecStart=\nExecStart=%s --socket=%s --audit-log=%s\n' \
        "$EXEC/objstored" "$SOCKET" /var/log/okham/objstore/audit.jsonl \
        >/etc/systemd/system/objstored.service.d/local.conf
    printf '[Service]\nExecStart=\nExecStart=%s --socket=%s --allow-user=okham-obj --audit-log=%s\n' \
        "$EXEC/capsd" "$CAPS" /var/log/okham/caps/audit.jsonl \
        >/etc/systemd/system/capsd.service.d/local.conf
    printf '[Service]\nExecStart=\nExecStart=%s --socket=%s --audit-log=%s\n' \
        "$EXEC/planbusd" "$PLANS" /var/log/okham/planbus/audit.jsonl \
        >/etc/systemd/system/planbusd.service.d/local.conf
else
    echo "explore: okham did not build (see above); opening the shell anyway" >&2
fi

if [ -d /run/systemd/system ]; then
    INIT="systemd is running: services and the journal are real."
    systemctl daemon-reload
    systemctl restart capsd || systemctl status --no-pager capsd || true
    systemctl restart objstored || systemctl status --no-pager objstored || true
    systemctl restart planbusd || systemctl status --no-pager planbusd || true
    systemctl restart okham-demo 2>/dev/null || true
else
    INIT="systemd did not start here, so systemd_units and logs cannot be asked."
    pkill -x objstored 2>/dev/null || true
    install -d "${SOCKET%/*}"
    "$EXEC/objstored" "--socket=$SOCKET" >/var/log/objstored.log 2>&1 &
fi

# As `tester`, like the gate: the tests are written for an ordinary user.
cat >/usr/local/bin/okham-features <<'EOF'
#!/bin/sh
exec runuser -u tester -- env HOME=/home/tester CARGO_HOME=/home/tester/.cargo \
    CARGO_TARGET_DIR=/target python3 /work/testbed/features.py "$@"
EOF
chmod 0755 /usr/local/bin/okham-features

# shellcheck disable=SC1091
. /etc/os-release
cat <<EOF

okham on ${PRETTY_NAME:-unknown}, built from /work (your checkout, read-only)
$INIT

  obj "SELECT unit, result FROM systemd_units WHERE active_state = 'failed'"
  obj "SELECT name, rss_bytes FROM processes ORDER BY rss_bytes DESC LIMIT 5"
  obj schema                        what else can be asked
  databus wrap -- df                a command as records instead of text
  plan submit --step='CMD' --check='CMD'   steps with checks, in one call
  okham-features                    every feature, and how to try each one

More to try: testbed/README.md. "exit" leaves, the same command brings you back.

EOF

# What you build as root must not end up in the volumes that `tester` needs.
export CARGO_HOME=/root/.cargo CARGO_TARGET_DIR=/root/target
cd /root
exec bash
