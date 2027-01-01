#!/bin/sh
# Prepare an existing Debian stable machine (a WSL Debian distro or a VM) as a
# testbed: install the same packages the Dockerfile uses. Run once, as root or as
# a user with sudo. Afterwards: sh testbed/ci.sh
set -eu
# shellcheck disable=SC1091
. /etc/os-release
if [ "${ID:-}" != "debian" ]; then
    echo "setup-debian: this is ${PRETTY_NAME:-not Debian}; the testbed must be Debian stable" >&2
    exit 1
fi
SUDO=sudo
[ "$(id -u)" = 0 ] && SUDO=
$SUDO apt-get update
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates git \
    cargo rustc rustfmt rust-clippy \
    libsqlite3-dev pkg-config jc \
    build-essential debhelper lintian \
    python3 python3-pytest python3-hypothesis \
    systemd procps iproute2
echo "setup-debian: done. Run: sh testbed/ci.sh"
