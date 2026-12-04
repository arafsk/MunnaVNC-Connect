#!/usr/bin/env bash
# Local and CI gate for the M1 workspace.
#
# Set REQUIRE_TOOLS=1 in CI so a missing cargo-deny/cargo-audit fails the job
# instead of being reported as a skip.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

run() {
  printf '+ %s\n' "$*"
  "$@"
}

run cargo fmt --all -- --check
run cargo clippy --workspace --all-targets --all-features -- \
  -D warnings -D clippy::disallowed_methods
run cargo test --workspace
run cargo build --locked

if command -v cargo-deny >/dev/null 2>&1; then
  run cargo deny check advisories bans licenses sources
elif [ "${REQUIRE_TOOLS:-0}" = "1" ]; then
  echo "FAIL cargo-deny is required but not installed" >&2
  exit 1
else
  echo "SKIP cargo-deny is not installed"
fi

if command -v cargo-audit >/dev/null 2>&1; then
  run cargo audit --deny warnings
elif [ "${REQUIRE_TOOLS:-0}" = "1" ]; then
  echo "FAIL cargo-audit is required but not installed" >&2
  exit 1
else
  echo "SKIP cargo-audit is not installed"
fi

# Static guard against a verification bypass. A custom verifier that only
# checks a pin is acceptable; these patterns are not.
if grep -RInE \
  --include='*.rs' \
  'NoCertificateVerification|ServerCertVerified::assertion|danger_accept_invalid_certs|ClientConfig::dangerous' \
  crates apps; then
  echo "FAIL TLS verification bypass pattern found" >&2
  exit 1
fi
echo "ok   no TLS verification bypass pattern"

run bash scripts/check-phase0-docs.sh
echo "CI check: PASSED"
