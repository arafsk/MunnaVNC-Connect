#!/usr/bin/env bash
# Run the M1 coverage-guided fuzz smoke test.
#
# Requires a nightly toolchain and cargo-fuzz:
#   rustup toolchain install nightly --profile minimal
#   cargo install cargo-fuzz --locked
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root/fuzz"

seconds="${FUZZ_SECONDS:-300}"
run() {
  printf '+ cargo +nightly fuzz run %s -- -max_total_time=%s\n' "$1" "$seconds"
  cargo +nightly fuzz run "$1" -- -max_total_time="$seconds"
}

run frame_decode
run handshake

echo "fuzz smoke: PASSED"
