# M1 status: secure loopback view-only skeleton

- Status: Implemented and locally validated, with the gaps listed below
- Date: 2026-12-04
- Scope: Phase 1 milestone M1 only
- Related: `docs/PHASE0_PLAN.md` §6, ADR 0002–0010

## What exists

| Area | Implementation |
|---|---|
| Workspace | Rust 2024 workspace, pinned toolchain, `Cargo.lock`, `deny.toml`, `clippy.toml`, nextest profile |
| Protocol | Bounded `MVNC` framing, session handshake, signed consent record, RFB profile message codecs, limits |
| Identity | Ed25519 device keys, fingerprints, self-signed certificates that carry the device key, pinned mutual TLS 1.3 |
| Session | Explicit state machine, view-only capability negotiation, consent verification, framed transport |
| Host core | Phase 1 policy and a hash-chained audit log |
| Platform traits | Capture and input interfaces, `DeniedInput`; no real backend |
| Viewer core | Bounds-checked 32 bpp framebuffer |
| Testkit | Deterministic test pattern, test identities, reproducible demo identities |
| Fuzzing | `fuzz/` targets for frame decoding and handshake decoding; 5-minute smoke runs passed |
| Apps | `hostd` and `viewer` loopback demo over pinned TLS |

## Acceptance evidence

| Criterion | Status | Evidence |
|---|---|---|
| Two endpoints connect over loopback with pinned keys and `view` only | Pass | `loopback_tls_session_streams_a_frame_and_denies_input`; two-process demo run |
| Wrong or unknown peer key rejected before application messages | Pass | `wrong_pinned_host_certificate_aborts_before_handshake`; `unknown_viewer_certificate_is_rejected_by_the_host` |
| `input` denied host-side | Pass | `negotiate_phase1` tests; host and viewer reject any `input` bit |
| 1080p test pattern for 60 seconds with bounded memory | Pass | Release run: 1920x1080, 1800 frames, 14.93 GB, 60 s wall time, peak RSS 29,856 kB (`hostd`) / 30,008 kB (`viewer`). |
| Malformed frames never panic | Pass | Unit tests plus `crates/munnavnc-protocol/tests/malformed_smoke.rs`: 60,000 deterministic pseudo-random inputs. |
| Fuzz smoke runs 5 minutes per target | Pass | `frame_decode`: 70,859,190 runs, 301 s, no crash. `handshake`: 61,826,357 runs, 301 s, no crash. |
| fmt, clippy, tests, deny, audit pass | Pass locally | `./scripts/ci-check.sh` with `REQUIRE_TOOLS=1`: fmt, clippy, 94 tests, `cargo deny`, `cargo audit`, `build --locked`, docs gate. `.github/workflows/ci.yml` exists but has not run on GitHub yet. |
| No production TLS verification bypass | Pass | Pinned root store only; `clippy::disallowed_methods` guards `ClientConfig::dangerous`; static grep found no bypass pattern |
| TLS ALPN and device-key binding | Pass | `require_session_alpn` rejects a session without `munnavnc-session/1`; the certificate carries the `DeviceKey` public key (`certificate_carries_the_device_public_key`) |
| Clean disconnect and resource release | Pass | The TLS integration test ends cleanly; the demo viewer exits on EOF |

## Commands actually run

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- \
  -D warnings -D clippy::disallowed_methods
cargo test --workspace
cargo deny check advisories bans licenses sources
cargo audit --deny warnings
cargo build --locked
cargo build --release -p hostd -p viewer
bash scripts/check-phase0-docs.sh
FUZZ_SECONDS=300 ./scripts/fuzz-smoke.sh
```

Observed on 2026-12-04:

- formatting check passed;
- clippy passed with no warnings;
- 96 tests passed (89 unit tests, 3 TLS integration tests, 4 malformed-input
  smoke tests);
- `cargo deny check advisories bans licenses sources` passed (`advisories ok,
  bans ok, licenses ok, sources ok`) with duplicate-version warnings;
- `cargo audit --deny warnings` scanned 141 dependencies and found no
  vulnerabilities;
- `cargo build --locked` passed;
- the docs gate printed `Phase 0 docs check: PASSED`;
- the two-process demo negotiated `capabilities=0x00000001` and delivered
  60 frames at 320x240;
- the debug 1080p run delivered 1800 frames (14,929,920,000 bytes) in 269 s
  with peak RSS of 33,144 kB (`hostd`) and 33,260 kB (`viewer`);
- the release 1080p run delivered 1800 frames in 60 s (real time at 30 fps)
  with peak RSS of 29,856 kB (`hostd`) and 30,008 kB (`viewer`);
- the fuzz smoke passed: `frame_decode` completed 70,859,190 runs in 301 s;
  `handshake` completed 61,826,357 runs in 301 s; neither found a crash.

Timing note: the demo paces itself with a 33 ms ticker, but every frame is a
full raw framebuffer and writes block. The unoptimized debug build took 269 s
for the same 1800 frames; the release build kept real time at 61 s. There is
still no frame-drop or bandwidth-adaptation logic, and the session is loopback
only, so this says nothing yet about LAN throughput.

## Deliberate limitations

- No real X11 or Wayland capture.
- No real input injection. The host policy and viewer both refuse `input`.
- No consent UI. The demo uses `ConsentDecision::Approved`; the signed record
  and verification path are real.
- The demo seed deterministically derives test keys. This is not a production
  identity or pairing flow.
- No LAN listener, relay, discovery, clipboard, file transfer, or
  multi-monitor.
- The CI workflow has not been executed on GitHub.
- Fuzz coverage is still small (49 edges for framing, 220 for handshake) and
  the runs are smoke tests, not long campaigns. There is no RFB-message fuzz
  target yet.
- No SBOM or signed release yet.
- The audit log is in-memory only.

## Next tasks

1. Add an RFB-message fuzz target and grow the fuzz corpus with seed inputs.
2. Run a longer fuzz campaign before any LAN exposure.
3. Implement the M2 X11 capture backend under Xvfb with a real consent gate.
4. Add a persisted audit sink and a key-store abstraction.
5. Decide D11 (name/trademark) and D12 (packaging identity) before public
   release or portal integration tests.
