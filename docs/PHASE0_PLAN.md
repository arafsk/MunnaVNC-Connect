# Phase 0 plan and decision record

- Status: Approved 2026-12-04
- Date: 2026-12-04
- Author: MunnaVNC technical planner
- Scope: Phase 0 planning record; Phase 1 implementation is in progress

## 1. Purpose

Phase 0 must leave the project with enough written decisions to start Phase 1
without inventing security-critical architecture while coding. This document
summarizes the recommended architecture, lists the decisions that require
approval, records the Phase 0 checklist, defines the first implementation
milestone, and gives the exact validation commands.

Phase 0 started from commit `8f44415`, which was planning-only. The Phase 1
workspace now exists under `crates/` and `apps/`; M1 evidence is in §9 and
`docs/M1_STATUS.md`. No test result in this document is claimed as passing
unless it was actually run.

## 2. Work performed

- Read `AGENTS.md`, `README.md`, `docs/REQUIREMENTS.md`, `docs/ROADMAP.md`,
  `security/THREAT_MODEL.md`, and ADR 0001.
- Ran architecture, security, and test reviews as separate workstreams.
- Verified primary sources for the Wayland portals, libei/EIS, RFB 3.8, and
  the Rust crates proposed for Phase 1.
- Checked upstream licenses for TigerVNC, noVNC, FreeRDP, Apache Guacamole,
  RustDesk, Sunshine, and GNOME Remote Desktop.
- Drafted ADRs 0002–0010, a protocol draft, a logging schema, a test strategy,
  threat-model amendments, security limitations, and Phase 1 acceptance
  criteria.
- Produced a prioritized GitHub issue breakdown in
  `docs/github-issues-phase0.md`.
- Added `scripts/check-phase0-docs.sh` so the documentation gate is
  reproducible.

## 3. Recommended architecture

```
┌──────────────────────────── Viewer ────────────────────────────┐
│ egui/wgpu shell │ framebuffer renderer │ input capture/mapping │
└───────────────▲───────────────────────────────▲────────────────┘
                │  session: TLS 1.3, pinned keys, consent transcript
┌───────────────┴──────────── Host (per-user) ───┴────────────────┐
│ consent gate │ authorization │ rate limit │ audit │ kill switch │
│ capture trait │ input trait │ session state machine             │
│  X11 best-effort │ Wayland portal + PipeWire │ fake backends    │
└───────────────▲───────────────────────────────▲────────────────┘
                │                               │
        OS compositor / portal / X server   OS keyring

Phase 3 only:
  coordination (metadata/routing)  →  relay (opaque bytes)  →  coturn (TURN)
```

Key properties:

- **Rust workspace**, one lockfile, pinned toolchain, `#![forbid(unsafe_code)]`
  in protocol/session/identity/host-core.
- **Host runs as the logged-in user**, never root, never setuid, no
  system-wide capture service.
- **Wayland is portal-first**: ScreenCast + PipeWire for capture,
  RemoteDesktop for input. Compositor-private protocols and `uinput` are
  forbidden.
- **X11 is best-effort compatibility mode**: XShm/XComposite + XTEST, marked
  `untrusted_local_session=true`, no unattended access.
- **End-to-end TLS 1.3** between viewer and host with pinned Ed25519 device
  keys and channel binding. A future relay forwards opaque bytes and never
  terminates the session.
- **MunnaVNC RFB Profile 1** reuses RFB 3.8 message semantics for framebuffer
  and input but removes RFB security negotiation and VNC Authentication.
  Stock VNC clients are not supported.
- **Host-local authorization**: pairing plus a local consent decision. A
  coordination service can assert routing/freshness only.
- **Phase 1 is attended-only**. Unattended access, clipboard, file transfer,
  multi-monitor, and the relay are later phases.

## 4. Decisions requiring approval

Each decision is `Proposed`. Approval means changing the ADR status to
`Accepted` and recording the decision in the table below. Until then, no
implementation should depend on it.

| ID | Decision | Recommendation | Main alternative | Risk if wrong | ADR |
|---|---|---|---|---|---|
| D1 | Primary language and workspace | Rust 2024, single workspace, egui/wgpu UI behind a `Shell` trait | C++/Qt (memory-unsafe, LGPLv3); Go (weak desktop UI) | Rewriting core crates late | 0002 |
| D2 | Linux capture/input policy | Wayland portal-first; X11 best-effort, no unattended | X11-only (cannot meet consent); DRM capture (privileged) | False security claims, bypassable consent | 0003 |
| D3 | Session security and transport | End-to-end TLS 1.3, pinned Ed25519, TLS exporter binding, relay is L4/opaque | Terminating relay; WebRTC from day one | Relay sees plaintext; rewrite for E2EE | 0004 |
| D4 | Wire protocol | RFB 3.8 message profile inside the session; no RFB auth, no stock VNC interop | Stock RFB with TLS; new protocol; WebRTC data | Downgrade/auth bugs; proprietary protocol | 0005 |
| D5 | Identity, pairing, consent | Per-device Ed25519, SAS pairing code, host-local consent, typed confirmation | Password; TOFU; service-issued authorization | Account takeover or consent phishing | 0006 |
| D6 | Relay and coordination trust | Split control/data planes; relay cannot parse content; host-local authorization | Terminating relay; relay as authorization service | Fleet-wide compromise | 0007 |
| D7 | License and dependency policy | Apache-2.0-compatible allowlist; deny GPL/AGPL in binaries; MPL isolated | Allow all OSI licenses | Relicensing or removal late | 0008 |
| D8 | Updates in Phase 1 | No auto-updater; signed checksums; design signed updates for later | Unsigned/HTTPS updater | Fleet-wide RCE | 0009 |
| D9 | Phase 1 scope | Attended-only; view-only default; unattended deferred to Phase 2 | Unattended in Phase 1 | Unattended access without enough key-lifecycle testing | 0006 |
| D10 | Data channels | Clipboard and file transfer stay out of Phase 1; strict Phase 2 design | Ship clipboard/file in MVP | Exfiltration and malware ingress | 0010 |
| D11 | Product name and “VNC” claims | Legal review before public release; use descriptive fair use only | Keep name without review | Trademark risk | — |
| D12 | Packaging and portal app identity | Decide before portal integration tests; Flatpak-first is the likely fit | Distro packages first | Portal consent/persistence keyed to wrong identity | — |
| D13 | Threat-model amendments | Apply the proposed assets, actors, boundaries, and assumptions | Keep the current model | Unmodelled threats and false claims | — |

Additional approval needed:

- `security/ACCEPTANCE_CRITERIA_PHASE1.md` as the Phase 1 gate.
- The GitHub issue breakdown in `docs/github-issues-phase0.md`.
- Editing `README.md` to link the security limitations and mark Phase 1 as a
  prototype.

## 5. Phase 0 checklist

| Item | Status | Evidence |
|---|---|---|
| Required docs read | Done | This document, §2 |
| Architecture options researched | Done | ADRs 0002–0010 |
| Primary sources verified | Done | Portal, RFB, crate, and license notes |
| ADRs drafted and accepted | Done | `architecture/adr/` |
| Dependency and license review | Done | ADR 0008 |
| Threat-model gaps identified | Done | `security/THREAT_MODEL_AMENDMENTS.md` |
| Security acceptance criteria | Done | `security/ACCEPTANCE_CRITERIA_PHASE1.md` |
| Test strategy | Done | `docs/TEST_STRATEGY.md` |
| Protocol and logging drafts | Done | `docs/PROTOCOL.md`, `docs/LOGGING.md` |
| GitHub issue breakdown | Done | `docs/github-issues-phase0.md` |
| Documentation gate script | Done | `scripts/check-phase0-docs.sh` |
| Maintainer approval of ADRs | Done | Approved 2026-12-04 |
| Apply threat-model amendments | Done | `security/THREAT_MODEL.md` |
| Update README limitations | Done | `README.md` |
| Mark ADRs Accepted | Done | `architecture/adr/` |
| Bootstrap workspace and tests | Done | `Cargo.toml`, `crates/`, `apps/`, `docs/M1_STATUS.md` |
| CI workflow with pinned actions | Done (not yet executed on GitHub) | `.github/workflows/ci.yml`; actions pinned by commit SHA |

## 6. First implementation milestone (M1)

**M1: Secure loopback view-only skeleton.** No real screen capture, no real
input injection, no real desktop, no LAN listener.

Why this first: it exercises the riskiest code (protocol codec, pinned TLS,
capability negotiation, bounded framing) without yet touching a user’s
desktop. It gives the security and test workstreams something concrete to
review before capture or input exists.

### In scope

- Cargo workspace with the crates from ADR 0002.
- `rust-toolchain.toml`, `Cargo.lock`, `deny.toml`, `clippy.toml`,
  `.config/nextest.toml`.
- CI skeleton: fmt, clippy, unit tests, `cargo deny`, `cargo audit`, docs
  gate.
- `munnavnc-protocol`: handshake messages, RFB profile messages, limits,
  error codes, golden vectors.
- Fuzz targets for frame decode and handshake decode (smoke in CI).
- `munnavnc-identity`: Ed25519 key generation, fingerprint, pinned TLS
  verifier, in-memory test key store.
- `munnavnc-session`: state machine, capability negotiation, transcript and
  consent-record verification.
- `munnavnc-testkit`: fake capture source, fake input sink, test certificates.
- `hostd` and `viewer` binaries that connect over loopback only, negotiate
  `view` (no `input`), stream a deterministic test pattern, and render it.
- Audit events for session start/end and capability denial.

### Out of scope

- Real X11 or Wayland capture.
- Real input injection.
- Consent UI beyond a test harness.
- LAN binding, discovery, relay, NAT traversal.
- Clipboard, file transfer, multi-monitor.
- Unattended access.
- Packaging and auto-update.

### Acceptance criteria

1. Two processes connect over `127.0.0.1:0`, authenticate with pinned test
   keys, and negotiate `view` only.
2. A wrong or unknown peer key is rejected before any application message.
3. `input` is denied host-side; the viewer cannot enable it by message.
4. A deterministic 1080p test pattern streams for 60 seconds with bounded
   memory and no unbounded queue.
5. Malformed frames and handshake bytes never panic; fuzz smoke runs 5
   minutes per target.
6. `cargo fmt --check`, `clippy -D warnings`, `cargo test`, `cargo deny`, and
   `cargo audit` pass in CI.
7. No production code contains a TLS verification bypass; the static check
   passes.
8. The session ends cleanly on disconnect and releases all resources.

### Follow-on milestones

- **M2:** X11 capture under Xvfb, view-only, with a real consent prompt and
  audit log. No real input.
- **M3:** Wayland portal capture + consent in a disposable VM, view-only.
- **M4:** Attended input on X11 and Wayland, with lock/logout teardown and
  the kill switch, after all Phase 1 security gates.
- **M5:** Phase 1 hardening, performance baseline, packaging skeleton.

## 7. Dependencies and sequencing

1. Approve D1–D7 and D9, D13 (architecture and security baseline).
2. Approve D8 and D11/D12 before packaging or public release work.
3. Bootstrap workspace and CI (issues E1-01..E1-04).
4. Protocol codec and test vectors before host/viewer integration.
5. Identity and TLS pinning before any capture or input.
6. Consent state machine before any real desktop session.
7. Capture before input; view-only before control.
8. Relay work only after ADR 0007 and Phase 1 exit.
9. Clipboard/file work only after ADR 0010 and Phase 2 planning.

## 8. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| ADRs remain unapproved and implementation starts anyway | Rework, unsafe defaults | Treat `Proposed` as a hard block; issue labels `status/blocked` |
| RFB profile is mistaken for stock VNC | Interop and trademark confusion | Name it “MunnaVNC RFB Profile 1”; publish non-interop statement; legal review |
| Portal fragmentation (GNOME/KDE/wlroots) | “Works on my desktop” bugs | Capability probing, support matrix, fail closed, lab tests |
| TLS pinning implemented with a no-op verifier | Complete authentication bypass | Single identity module, CI grep, `clippy::disallowed_methods`, negative tests |
| X11 consent treated as a security boundary | False security claim | `untrusted_local_session=true`, no unattended, docs and UI warning |
| Scope creep (clipboard/files/multi-monitor) | Delays and new attack surface | Phase 2 ADR 0010; deny capability bits in Phase 1 |
| Missing local test tools | CI claims without evidence | Pin toolchain and CI image; report actual results only |
| Supply-chain compromise | Fleet-wide compromise | ADR 0008 gates, lockfile, SBOM, signed releases, SHA-pinned actions |
| Unattended access before key lifecycle is tested | Persistent compromise | Defer to Phase 2, portal tokens treated as secrets |
| Performance expectations from commercial tools | Poor perceived quality | Set 1080p30 LAN target; benchmark early; media path later |

## 9. Validation commands

### Phase 0 (runnable now)

```bash
bash scripts/check-phase0-docs.sh
git diff --check
git status --short
find architecture/adr -maxdepth 1 -name '0*.md' | sort
grep -RIn -- '^- Status:' architecture/adr
```

Expected:

- `scripts/check-phase0-docs.sh` prints `Phase 0 docs check: PASSED`.
- `git diff --check` prints nothing.
- `git status --short` shows the planning files plus the Phase 1 workspace.
- Ten ADR files, all `Status: Accepted`.
- The approval record in §10 matches the ADR statuses.

### Post-bootstrap (Phase 1; runnable)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- \
  -D warnings -D clippy::disallowed_methods
cargo nextest run --workspace --features test-util --profile ci --no-fail-fast
cargo test --workspace --features test-util --doc
cargo deny check advisories bans licenses sources
cargo audit --deny warnings
cargo build --locked
cargo +nightly fuzz run frame_decode -- -max_total_time=300
cargo +nightly fuzz run handshake -- -max_total_time=300
```

These are post-bootstrap commands. Do not report them as passing until the
workspace and tools exist and the commands have actually been run.

### M1 evidence (run 2026-12-04)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- \
  -D warnings -D clippy::disallowed_methods
cargo test --workspace
cargo deny check advisories bans licenses sources
cargo audit --deny warnings
cargo build --locked
bash scripts/check-phase0-docs.sh
FUZZ_SECONDS=300 ./scripts/fuzz-smoke.sh
```

Result: formatting and clippy passed; 96 tests passed; `cargo deny` reported
`advisories ok, bans ok, licenses ok, sources ok`; `cargo audit` scanned 141
dependencies with no vulnerabilities; `build --locked` and the docs gate passed.
The fuzz smoke passed: `frame_decode` ran 70,859,190 times in 301 s and
`handshake` ran 61,826,357 times in 301 s, with no crashes. `cargo-nextest` was
not run. See `docs/M1_STATUS.md`.

## 10. Approval record

Approved by the maintainer on 2026-12-04. ADRs 0001–0010 are marked
`Accepted`. D11 (name/trademark) and D12 (packaging) still require their
own decisions before public release and packaging.

Phase 1 implementation has started. The first milestone is the M1 secure
loopback view-only skeleton described in §6.
