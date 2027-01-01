# Agent-Native Debian testbed: stock Debian stable with Debian's own Rust and
# Python packages, so "builds and tests on stock Debian stable" (ST-CORE.1,
# NFR-CMP-001) is checked against the real thing, not a rustup toolchain.
FROM debian:stable-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates git \
      cargo rustc rustfmt rust-clippy \
      libsqlite3-dev pkg-config jc \
      build-essential debhelper lintian \
      python3 python3-pytest python3-hypothesis \
      systemd systemd-sysv dbus procps iproute2 \
 && rm -rf /var/lib/apt/lists/*

# Tests must not need root (the project forbids ambient root).
# The two directories become volumes. Docker gives a new volume the owner of the
# directory it covers, so they have to exist and belong to the tester.
RUN useradd --create-home --uid 1000 tester \
 && install -d -o tester -g tester /target /home/tester/.cargo
USER tester

# The repository is mounted read-only at /work; build output goes to /target
# so the host's own target/ (e.g. a Windows build) is never touched.
ENV CARGO_TARGET_DIR=/target \
    CARGO_HOME=/home/tester/.cargo \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /work
ENTRYPOINT ["sh", "/work/testbed/ci.sh"]
