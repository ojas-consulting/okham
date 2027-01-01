#!/bin/sh
# Minimal test/lint runner for the okham Rust workspace (ST-CORE.1).
#
# This is the CI check target: format lint -> lint -> build -> docs -> tests.
# Warnings are errors at every step (the ST-CORE.2a-2e criteria require zero).
# rustfmt and Clippy may be missing on a minimal host: the steps that need them
# are then skipped and named in the last line. With CI set, a missing one fails
# the run instead, because a lint nobody ran must not look like a pass.
# It exits 0 on stock Debian stable using Debian's own rustc/cargo packages,
# with no nightly toolchain and no custom kernel headers.
#
# LAYOUT POLICY: this script only invokes cargo inside the workspace tree.
# It never writes to, replaces, diverts, or deletes anything under /bin or
# /usr/bin.

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! command -v cargo >/dev/null 2>&1; then
    echo "check: cargo not found on PATH; install Debian's 'cargo' package" >&2
    exit 1
fi

SKIPPED=""
# skip NAME PACKAGE: record that NAME is not installed, or stop if this is a CI run.
skip() {
    if [ -n "${CI:-}" ]; then
        echo "check: $1 not found on PATH; CI runs need it (Debian package: $2)" >&2
        exit 1
    fi
    echo "check: $1 not installed, skipping"
    SKIPPED="$SKIPPED $1"
}

echo "== check: format lint (cargo fmt) =="
if command -v rustfmt >/dev/null 2>&1; then
    cargo fmt --all -- --check
else
    skip rustfmt rustfmt
fi

echo "== check: lint (cargo clippy) =="
if command -v cargo-clippy >/dev/null 2>&1; then
    cargo clippy --all --all-targets -- -D warnings
else
    skip clippy rust-clippy
fi

echo "== check: build (cargo build) =="
RUSTFLAGS="${RUSTFLAGS:-} -D warnings" cargo build --all

echo "== check: docs (cargo doc) =="
RUSTDOCFLAGS="${RUSTDOCFLAGS:-} -D warnings" cargo doc --all --no-deps --quiet

echo "== check: tests (cargo test: unit, story, doc) =="
# Known-gap story tests are #[ignore]d here; tests/stories runs them with
# --include-ignored and reports them against tests/stories/known_gaps.json.
RUSTFLAGS="${RUSTFLAGS:-} -D warnings" cargo test --all

if [ -n "$SKIPPED" ]; then
    echo "check: OK, but skipped (not installed):$SKIPPED"
else
    echo "check: OK"
fi
