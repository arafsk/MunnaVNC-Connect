# Phase 1 security acceptance criteria

- Status: Proposed gate
- Date: 2026-12-04
- Applies to: any build that captures a real desktop or accepts remote input
- Owner: security-reviewer

No remote-input demo, and no screen-sharing demo on a real user's desktop,
until every gate below is satisfied and evidenced. A gate is satisfied only
with a linked artifact (ADR, test report, CI run, or review sign-off), not
with a verbal claim.

## Entry criteria (Phase 0 exit)

| ID | Criterion | Evidence |
|---|---|---|
| AC-00 | ADRs 0002–0006 and 0008 reviewed and accepted; 0007/0009/0010 accepted before their phases | ADR status + index |
| AC-01 | Threat-model amendments applied; the five open questions closed | `security/THREAT_MODEL.md` diff |
| AC-02 | Security limitations published and linked from `README.md` | `security/SECURITY_LIMITATIONS.md` |
| AC-03 | Dependency license allowlist and CI gates defined | ADR 0008, `deny.toml` |
| AC-04 | Test strategy and event schema defined | `docs/TEST_STRATEGY.md`, `docs/LOGGING.md` |

## Phase 1 gates

### AC-10 Mutual authentication

- Exactly one identity module implements certificate verification.
- Viewer pins host key; host pins viewer key.
- No code path accepts an unverified certificate.
- `rustls::client::danger`, `dangerous()`, and custom no-op verifiers are
  forbidden outside `munnavnc-identity`; CI grep and
  `clippy::disallowed_methods` fail the build.
- Evidence: TLS negative-test group (TLS-01..12), CI static check.

### AC-11 End-to-end session security

- Session layer is TLS 1.3 between viewer and host, with channel binding.
- Capabilities, consent records, and monitor sets are bound to the transcript.
- The relay (when introduced) has no dependency on protocol/codec crates and
  cannot parse content.
- Evidence: ADR 0004, dependency tree check, relay canary tests
  (RELAY-01..08).

### AC-12 Consent is explicit and host-enforced

- Attended flow requires typing a confirmation code, not a single click.
- Prompt shows viewer fingerprint, capability checklist, monitors, and source
  address; `view` is preselected, `input` is not.
- No default accept button, no remembered consent, no auto-accept.
- A coordination-service token cannot authorize a session or suppress a
  prompt.
- Every prompt and decision is audit-logged.
- Evidence: consent tests (CONSENT-01..09), authorization tests
  (AUTHZ-01..10), audit sample.

### AC-13 X11 limitation enforced

- Host reports `untrusted_local_session=true`.
- Unattended access is refused on X11.
- The UI and docs state the limitation.
- Demos use a disposable user or VM.
- Evidence: config test, UI snapshot, `SECURITY_LIMITATIONS.md`.

### AC-14 Wayland is portal-mediated only

- Capture uses `org.freedesktop.portal.ScreenCast` + PipeWire.
- Input uses `org.freedesktop.portal.RemoteDesktop` (and EIS/libei when
  adopted).
- Compositor-private protocols, `uinput`, and XWayland capture are forbidden
  and rejected in review.
- Evidence: ADR 0003, static allowlist check, portal mock tests, lab sign-off.

### AC-15 Least privilege

- `view` and `input` are separate grants.
- View-only drops the injection capability on the host side.
- Portal `SelectDevices` and `SelectSources` request the minimum.
- The input-vs-capture scope difference is disclosed in consent.
- Evidence: AUTHZ-02, CAP-02, consent snapshot.

### AC-16 Session lifecycle and kill switch

- Lock, logout, VT switch, user switch, suspend, portal close, and PipeWire
  stream end terminate the session within 1 second.
- A new session requires new consent; there is no auto-resume.
- The global kill switch tears down capture and input within 1 second.
- Evidence: lifecycle tests, measured latency, audit events.

### AC-17 Secrets and local hardening

- Keys are in the OS keyring, or a `0600` file in a `0700` directory with a
  documented residual risk.
- Secrets are zeroized; `Debug` is redacted; no secrets in argv, environment,
  logs, or crash reports.
- `PR_SET_DUMPABLE=0`; core dumps disabled.
- Portal `restore_token` is classified as a secret and deleted on revocation.
- Evidence: secret-hygiene tests, runtime inspection, CI grep.

### AC-18 Revocation and rotation

- Local revocation takes effect at session start and within 5 seconds
  mid-session.
- Revocation deletes persisted portal grants and emits an audit event.
- Rotation is signed by the old key and locally confirmed; old key expires
  after the overlap window.
- Evidence: AUTH-08, revocation tests, audit sample.

### AC-19 Replay and downgrade resistance

- Single-use nonces; channel-bound tokens; no 0-RTT; no cross-identity
  resumption; TLS 1.3 minimum.
- Capability and consent transcripts are bound; a MITM cannot strip
  `view-only` or add `input`.
- Evidence: TLS-01..12, PROTO-07/09/12, downgrade test.

### AC-20 Network default-deny

- Default config listens on loopback only, or not at all.
- LAN mode is an explicit per-interface opt-in with a visible indicator.
- mDNS is off by default; no UPnP/NAT-PMP/PCP; no automatic firewall changes.
- Evidence: `ss -lntu` test, config test.

### AC-21 Denial-of-service baseline

- Handshake timeout, pre-auth connection caps, backoff, frame/message caps,
  capture backpressure with frame dropping, consent-prompt throttling, and
  enrollment attempt caps.
- Limits are configurable only by the local user, never by the peer.
- Evidence: RL-01..11, CAP-10, CLEAN-12.

### AC-22 Audit log

- Append-only `0600` file in a `0700` directory with sequence number and
  hash/HMAC chain.
- Required event set present; no content, secrets, or full paths.
- Retention and rotation defined; tamper-evidence verified on startup.
- Evidence: `docs/LOGGING.md`, log tests, tamper test.

### AC-23 CI and supply chain

- `cargo fmt --check`, `clippy -D warnings`, `cargo audit`, `cargo deny`,
  locked builds, pinned toolchain, fuzz smoke per PR, SBOM per release.
- Actions pinned by commit SHA; new dependencies and `build.rs` reviewed by
  two people.
- Evidence: CI configuration and a green run.

### AC-24 Negative-test suite

- The negative tests in `docs/TEST_STRATEGY.md` are mandatory in CI.
- A demo with an empty negative-authz/consent suite is not reviewable.
- Evidence: CI report.

### AC-25 Known limitations published

- `README.md` and `security/SECURITY_LIMITATIONS.md` state what is not
  protected: X11 local attacker, no updater, no NAT traversal, no clipboard,
  no file transfer, no audio, no stock VNC interop.
- No document describes Phase 1 as production-secure.
- Evidence: docs review.

## Review sign-off

| Role | Name | Date | Decision |
|---|---|---|---|
| Architecture | | | |
| Security | | | |
| Test | | | |
| Release | | | |

A “conditional” sign-off must list the conditions and an expiry date.
