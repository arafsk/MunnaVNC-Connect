# Test strategy

- Status: Proposed
- Date: 2026-12-04
- Related: `security/ACCEPTANCE_CRITERIA_PHASE1.md`, ADR 0002–0010

## Current baseline

The repository is planning-only at the time of writing: no `Cargo.toml`, no
product code, and no product tests have been run. Local tooling may lack
`rustfmt`, `clippy`, `cargo-nextest`, `cargo-fuzz`, `cargo-deny`,
`cargo-audit`, `xvfb`, and `weston`. Any command in this document that
requires those tools is a **post-bootstrap** command, not evidence that it
has passed.

Phase 0 validation is limited to documentation checks, repository hygiene,
and the checks in `scripts/check-phase0-docs.sh`.

## 1. Test pyramid

```
                 manual lab / platform matrix        (few, scheduled)
              E2E process tests (host+viewer+relay)   (~10%)
           integration + protocol conformance         (~20%)
        property tests + fuzz + security matrix       (cross-cutting)
                    unit tests                        (~70%)
```

Property, fuzz, and security tests are cross-cutting layers, not a separate
stage.

### Phase 0 checks

| ID | Check | Tool |
|---|---|---|
| P0-01 | Required docs and ADRs exist | `scripts/check-phase0-docs.sh` |
| P0-02 | Every ADR has status/date/context/decision/consequences | same |
| P0-03 | ADR index lists every ADR | same |
| P0-04 | No private key material or obvious secrets committed | same + `gitleaks` |
| P0-05 | Threat-model protections map to test IDs | review of this document |
| P0-06 | License allowlist documented | ADR 0008 |
| P0-07 | CI workflows are syntactically valid and actions pinned | `actionlint` + review |
| P0-08 | Toolchain pinned and builds reproducible | `rust-toolchain.toml`, `cargo build --locked` |

## 2. Test levels and boundaries

- **Unit** — codec, handshake, consent state machine, authorization matrix,
  path normalisation, geometry, rate limiter, error mapping.
- **Property** — arbitrary bytes never panic; encode/decode round-trip;
  state-machine invariants; geometry round-trip; path normalisation
  idempotence.
- **Integration** — in-process host/viewer over real `rustls` and real
  loopback sockets; relay forwarding; fake capture/input backends.
- **Conformance** — golden vectors, version and capability negotiation,
  stable error codes, host/viewer interop.
- **Fuzz** — framing, handshake, portal replies, paths, clipboard MIME,
  config.
- **E2E** — real host/viewer/relay binaries under Xvfb, a mock portal, and
  controlled network impairment.
- **Security** — negative tests for every control; authorization matrix; TLS
  validation; relay opacity; brute force; traversal; permission defaults.
- **Performance** — latency, throughput, CPU, RSS, reconnect storms; nightly
  or dedicated runner.

### Determinism rules

- Inject `Clock` and `Rng`; never sleep for expiry, consent timeout, or rate
  limits. Use `tokio::time::pause/advance` or a mock clock.
- Bind test servers to port `0`; never rely on fixed ports.
- Use `tempfile::TempDir`; never write to the repository or home directory.
- Fix proptest/fuzz seeds in CI; record failing seeds as regression tests.
- No retries to mask flakes. Quarantine with an issue; security tests are
  never retried.
- Run global-state and leak tests serially.

### Coverage targets

- ≥80% line coverage overall.
- ≥90% line coverage for protocol, identity, path handling, and permission
  checks.
- ≥75% function coverage.
- Mutation score ≥60% on security-critical crates (nightly); surviving
  mutants reviewed.
- Fuzz: 5 minutes per target per PR; 24 hours per target nightly; zero
  crashes, OOMs, or timeouts.

## 3. Required test groups

The IDs below are normative for Phase 1. Each maps to at least one
acceptance criterion in `security/ACCEPTANCE_CRITERIA_PHASE1.md`.

### Protocol (PROTO-01..12)

- Round-trip every message with golden vectors.
- Payload exactly max, max+1, and `u32::MAX` declared length; reject before
  allocation.
- Bad magic, version, type, flags, zero/truncated length.
- Byte-at-a-time and coalesced frames decode identically.
- Fuzz arbitrary bytes; no panic, bounded memory.
- Invalid UTF-8, enum discriminants, varints, counts, geometry.
- Replayed sequence numbers and AEAD nonces.
- Unknown optional vs critical extensions.
- Version negotiation and downgrade.
- Host/viewer codec conformance and stable error codes.
- Slowloris and backpressure.
- Ciphertext bit flip, truncated tag, reordered frames.

### Authentication (AUTH-01..12)

- Valid challenge/token/device certificate.
- Wrong credential; generic failure, no oracle.
- Expired and not-yet-valid tokens using a mock clock.
- Replay to a new connection and within a connection.
- Wrong audience, issuer, scope, device ID, key ID.
- Revoked device and rotated key.
- `alg=none`, algorithm confusion, malformed JWS/PASETO.
- Clock skew boundary.
- Concurrent one-time token use.
- Secrets absent from logs and `Debug`.
- Brute-force sequence.

### Consent (CONSENT-01..09)

- Consent required before frames or input.
- Deny and timeout auto-deny.
- Replay approval for another session or peer.
- View-only vs control.
- Revoke mid-session stops input.
- Spoofed/HTML/bidi/control-character display strings are sanitised.
- No UI available fails closed.
- Unattended enrollment requires local opt-in.

### Authorization (AUTHZ-01..10)

- Full role × operation matrix, default deny.
- View-only token sends input → dropped host-side.
- Clipboard and file access without permission → denied per direction.
- Monitor switch, terminate, permission change require privilege.
- Downscope cannot regain scope.
- Forged relay authorization message → rejected.
- Every privileged operation audited.
- Unknown operation denied.
- Session A cannot control session B.

### TLS (TLS-01..12)

- Valid chain, TLS 1.3, matching identity.
- TLS 1.2 rejected.
- Unknown CA and self-signed without pin rejected.
- Expired/not-yet-valid certificate.
- Hostname/SAN mismatch.
- mTLS missing/expired/wrong CA.
- ALPN mismatch.
- Configuration cannot disable verification.
- Static guard for `dangerous()`, custom verifiers, `accept_invalid_certs`.
- Relay terminates outer TLS but not the session TLS.
- Test-only verifier is `cfg(test)`/feature-gated and absent from release.
- Pinned SPKI mismatch fails before any data.

### Relay opacity (RELAY-01..08)

- Canary payload absent from relay bytes and logs.
- Curious relay cannot decode forwarded bytes.
- Tamper/reorder/duplicate → AEAD/sequence failure.
- Injected control frame rejected.
- Oversized frame rejected with bounded memory.
- No session key configuration exists.
- Restart/reconnect has no plaintext fallback.

### Capture and input (CAP-01..11, INPUT-01..05)

- Backend unavailable/denied → clear error, no fallback.
- Portal dialog dismissed/timeout → fail closed.
- Invalid restore token → re-prompt once, then fail.
- PipeWire stream ends → terminate/cleanup.
- Missing `DISPLAY`/X extension → error, no crash.
- Unsupported frame format → negotiate or error.
- Slow backend → drop frames, bounded memory.
- No injection without a portal grant.
- Wayland injection only through portal/libei, never `uinput` or XTEST.
- Out-of-range coordinates, negative scroll, absurd keysyms, 1 MiB key
  payload → rejected, session survives.
- Input while locked → refused and logged.

### File transfer (FILE-01..13)

- Normal transfer, checksum, safe permissions.
- `../`, encoded traversal, mixed separators.
- Absolute path and Windows drive/UNC.
- Symlink, hardlink, device, FIFO, TOCTOU swap.
- NUL, invalid UTF-8, bidi, normalisation.
- Declared/actual oversize, sparse file, overflow.
- Disk full, partial write, cancellation.
- Overwrite without consent.
- Resume token replay.
- Archive extraction rejected.
- Name length and reserved names.
- Permission denied.

### Clipboard (CLIP-01..10)

- Off by default.
- Read/write require per-direction consent.
- View-only has no clipboard access.
- MIME allowlist; oversize/rate limits.
- Canary absent from relay and logs.
- Revoke mid-session stops sync.
- Disconnect clears state.
- Malicious content not executed.
- X11 vs Wayland behavior documented and tested.

### Cleanup (CLEAN-01..12)

- Clean and abrupt disconnect release sockets, capture, portals, temp files.
- 1,000 connect/disconnect cycles: fd delta ≤2, thread delta 0, bounded RSS.
- Mock portal records `Close`; no lingering PipeWire/EIS fd.
- Consent dialog closed on disconnect.
- Interrupted transfer removes temp file.
- Reconnect/resume single-use.
- Relay restart uses backoff, no busy loop.
- Dropped handshake leaves no orphan task.
- SIGTERM flushes audit and exits correctly.
- `EMFILE` handled gracefully.

### Multi-monitor (MON-01..11)

- Side-by-side, negative origins, DPI, rotation.
- Gaps, overlap, zero size, duplicate IDs.
- Hotplug during session.
- Stable IDs across reconnect.
- Full desktop vs per-monitor bounds.
- Letterboxing and edge clicks.
- Coordinate overflow.
- Property test for arbitrary layouts.

### Rate limiting (RL-01..11)

- Per IP/device/account thresholds and backoff.
- Independent dimensions.
- Lockout expiry with mock clock.
- Spoofed forwarding headers ignored.
- IPv6/NAT behavior.
- Success resets only that principal.
- Concurrent brute force bounded.
- File/clipboard/relay floods limited.
- Window boundary at exactly `window` and `window ± 1 ms`.
- Audit events present.
- No user/device enumeration via text or timing.

### Performance (PERF-01..08, nightly)

- 1080p30 p95 ≤150 ms, p99 ≤250 ms (placeholder; record a baseline).
- 4K30 no backlog.
- CPU <25% of one core per 1080p30; RSS bounded.
- 100 reconnects/s no fd/thread growth.
- File transfer within 80% of local baseline.
- Relay linear throughput and bounded memory.
- 30–60 minute soak.
- Codec instruction-count regression <10% or justified.

## 4. Headless CI vs lab

### Headless CI can test

- Codec, auth, consent, authorization, path, clipboard policy, rate limit, and
  cleanup logic with fakes and real loopback sockets.
- Real TLS with `rcgen` and `rustls`.
- Relay opacity with a recording forwarder and canaries.
- X11 under Xvfb with Composite, RANDR, and XTEST.
- Wayland under Weston headless plus a mock portal.
- Process-level E2E with real binaries and a mock consent UI.
- Network impairment via `toxiproxy` or a dedicated `tc netem` job.
- Cross-compilation checks.

### Requires hardware or a lab

- Real GNOME/KDE portal dialogs and restore tokens.
- Real PipeWire capture, DMA-BUF/GPU formats, hardware encoders.
- Real libei/EIS injection and permission behavior.
- Physical multi-monitor, mixed DPI, rotation, hotplug, suspend/resume.
- Real X11 desktops with GPU/compositor effects.
- Windows/macOS behavior (Phase 4; compile-only before that).
- Long soak and 4K/high-refresh performance.
- Mobile and web (out of Phase 1).

### Xvfb harness

```bash
Xvfb :99 -screen 0 1920x1080x24 -screen 1 1280x1024x24 \
  +extension Composite +extension RANDR +extension XTEST -nolisten tcp &
XVFB_PID=$!
trap 'kill $XVFB_PID' EXIT
export DISPLAY=:99
for i in $(seq 1 50); do xdpyinfo -display :99 >/dev/null 2>&1 && break; sleep 0.1; done

cargo nextest run -p munnavnc-platform-linux --features x11,test-util \
  --test x11_integration
```

Do not run invasive capture/input tests against a developer’s live
`DISPLAY=:0.0`.

### Wayland headless + mock portal

```bash
cargo build -p munnavnc-test-portal

dbus-run-session -- bash -eu -o pipefail -c '
  export XDG_RUNTIME_DIR=$(mktemp -d)
  export WAYLAND_DISPLAY=wayland-munna

  weston --backend=headless-backend.so --socket=wayland-munna \
    --width=1920 --height=1080 &

  target/debug/munnavnc-test-portal --scenario allow \
    --ready-file "$XDG_RUNTIME_DIR/portal.ready" &
  portal=$!
  trap "kill $portal" EXIT

  for i in $(seq 1 50); do
    [ -f "$XDG_RUNTIME_DIR/portal.ready" ] && break
    sleep 0.1
  done

  cargo nextest run -p munnavnc-platform-linux \
    --features wayland,test-util --test portal_screencast
'
```

Mock portal scenarios: `allow`, `deny`, `timeout`, `cancel`, `malformed`,
`old-version`, `restore-token-valid`, `restore-token-invalid`. Run portal
tests serially (one bus name per session bus) and add real-portal contract
tests in the lab.

### PipeWire

Normal CI uses a `FrameSource` trait fake with deterministic frames, EOF,
errors, and slow/backpressure behavior. Nightly/lab uses real PipeWire:

```bash
export PIPEWIRE_RUNTIME_DIR="$XDG_RUNTIME_DIR"
pipewire &
wireplumber &
gst-launch-1.0 -q videotestsrc is-live=true \
  ! video/x-raw,width=640,height=480,framerate=30/1 \
  ! pipewiresink &
pw-cli ls Node
```

## 5. Tooling and CI

### Toolchain

```bash
rustup toolchain install stable --profile minimal \
  --component rustfmt,clippy,llvm-tools-preview
rustup toolchain install nightly --profile minimal \
  --component miri,llvm-tools-preview
```

Pin exact versions in the CI image; do not use floating `latest`.

### Core gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- \
  -D warnings -D clippy::disallowed_methods
cargo nextest run --workspace --features test-util --profile ci --no-fail-fast
cargo test --workspace --features test-util --doc
cargo deny check advisories bans licenses sources
cargo audit --deny warnings
gitleaks detect --source . --redact --exit-code 1
```

`clippy.toml`:

```toml
disallowed-methods = [
  { path = "rustls::ClientConfig::dangerous", reason = "TLS verification must never be disabled" },
  { path = "rustls::ServerConfig::dangerous", reason = "TLS verification must never be disabled" },
]
```

Static TLS-bypass guard:

```bash
if grep -RInE 'dangerous\(\)|set_certificate_verifier|accept_invalid_certs|verify_hostname[[:space:]]*=[[:space:]]*false' \
  crates --include='*.rs' --exclude-dir=test-support; then
  echo "Forbidden TLS verification bypass in production code"; exit 1
fi
```

### Property, fuzz, coverage, mutation

```bash
PROPTEST_CASES=2000 cargo nextest run -p munnavnc-protocol -E 'test(prop_)'

cargo +nightly fuzz build
cargo +nightly fuzz run frame_decode -- -max_total_time=300 -rss_limit_mb=2048
cargo +nightly fuzz run handshake -- -max_total_time=300
cargo +nightly fuzz run portal_response -- -max_total_time=300
cargo +nightly fuzz run transfer_path -- -max_total_time=300
cargo +nightly fuzz run clipboard_mime -- -max_total_time=300

cargo llvm-cov nextest --workspace --features test-util --no-report
cargo llvm-cov report --lcov --output-path target/coverage/lcov.info \
  --fail-under-lines 80 --fail-under-functions 75

cargo mutants --workspace --in-diff origin/main --timeout 300
```

### CI job matrix

| Job | Trigger | Gate |
|---|---|---|
| `fmt` | PR | `cargo fmt --check` |
| `clippy` | PR | `-D warnings` |
| `unit` | PR | nextest + doc tests |
| `security-static` | PR | deny, audit, TLS grep, gitleaks |
| `integration-x11` | PR/main | Xvfb tests |
| `integration-wayland-mock` | PR/main | mock portal tests |
| `fuzz-smoke` | main/nightly | 5 min per target |
| `coverage` | main | thresholds + artifact |
| `cross-check` | main | aarch64/Windows/macOS `cargo check` |
| `nightly-fuzz` | nightly | 24 h per target |
| `nightly-mutants` | nightly | mutation score |
| `nightly-perf` | nightly | benchmarks + soak |
| `lab-wayland` | scheduled | real GNOME/KDE portal |
| `lab-hardware` | scheduled | multi-monitor/HiDPI |

Actions are pinned by commit SHA. Release jobs use `--locked` and a pinned
toolchain.

## 6. Security definition of done

A control is done only when:

- it maps to at least one positive and one negative automated test;
- its bypass attempts are tested (replay, wrong scope, malformed, forged
  relay message, traversal, oversize, revocation, timeout);
- no test is silently skipped; ignored tests have a lab reason and a
  scheduled run;
- every network/parser boundary has a fuzz target and a committed corpus;
- TLS verification cannot be disabled by config, env, CLI, feature, or
  test-only code in release;
- relay opacity and tamper detection are proven;
- secrets are absent from logs, errors, panics, and artifacts;
- path safety uses `openat2`/`O_NOFOLLOW`/dirfd and is tested;
- the authorization matrix covers every privileged operation, default deny;
- rate limiting is time-controlled and tested;
- no unmitigated high/critical advisory, and license inventory is current;
- security-reviewer signs off.

Tests must never weaken production security to pass.
