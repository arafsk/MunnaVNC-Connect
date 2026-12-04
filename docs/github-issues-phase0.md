# GitHub issue breakdown (Phase 0 → Phase 1)

- Status: Proposed backlog
- Date: 2026-12-04
- Related: `docs/PHASE0_PLAN.md`, `security/ACCEPTANCE_CRITERIA_PHASE1.md`

Issues are listed in dependency order. Do not start an issue whose
dependencies are open. Every implementation issue must reference an accepted
ADR; an issue that depends on a `Proposed` ADR is blocked.

## Labels

`area/architecture`, `area/security`, `area/protocol`, `area/platform`,
`area/testing`, `area/docs`, `area/ci`, `area/packaging`, `area/relay`

`type/decision`, `type/feature`, `type/spike`, `type/test`, `type/docs`

`priority/p0` (blocks Phase 1), `priority/p1` (Phase 1 required),
`priority/p2` (later phase)

`status/blocked`, `status/needs-review`, `status/ready`

## Milestone P0 — decisions and governance

| ID | Title | Priority | Depends on | Acceptance criteria | Reviewers |
|---|---|---|---|---|---|
| P0-01 | Approve ADR 0002 (Rust workspace) | p0 | — | ADR status `Accepted`; index updated; no open objections | architect, release-reviewer |
| P0-02 | Approve ADR 0003 (Linux capture/input) | p0 | — | Accepted; support matrix and X11 limitation confirmed | architect, security-reviewer |
| P0-03 | Approve ADR 0004 (session security/E2EE) | p0 | — | Accepted; pinned TLS, relay opacity, transcript binding confirmed | security-reviewer, architect |
| P0-04 | Approve ADR 0005 (RFB profile) | p0 | P0-03 | Accepted; non-interop and no-legacy-auth statement confirmed | architect, security-reviewer |
| P0-05 | Approve ADR 0006 (identity/consent) | p0 | — | Accepted; pairing, host-local authorization, unattended deferral confirmed | security-reviewer, architect |
| P0-06 | Approve ADR 0008 (license/supply chain) | p0 | — | Accepted; allowlist and CI gates confirmed | release-reviewer, security-reviewer |
| P0-07 | Approve ADR 0007 (relay trust boundary) | p1 | P0-03 | Accepted before any relay code | security-reviewer, architect |
| P0-08 | Approve ADR 0009 (updates/release integrity) | p1 | — | Accepted before packaging | release-reviewer |
| P0-09 | Approve ADR 0010 (data channels) | p1 | P0-05 | Accepted before clipboard/file work | security-reviewer, tester |
| P0-10 | Apply threat-model amendments | p0 | P0-01..P0-06 | Assets, actors, boundaries, assumptions, non-goals in `security/THREAT_MODEL.md`; five open questions closed | security-reviewer |
| P0-11 | Publish security limitations and link from README | p0 | P0-02, P0-03, P0-05 | `security/SECURITY_LIMITATIONS.md` linked; README says Phase 1 is a prototype | security-reviewer, architect |
| P0-12 | Legal review of “VNC” name and compatibility claims | p1 | — | Written guidance; naming/claims updated; no RealVNC implication | maintainers |
| P0-13 | Decide packaging and portal app identity | p1 | P0-03 | ADR or decision note: Flatpak vs distro vs both; app ID and portal identity fixed | architect, release-reviewer |
| P0-14 | Add the Phase 0 docs gate to CI | p0 | P0-10, P0-11 | `scripts/check-phase0-docs.sh` runs on PR and fails on broken ADR/index/secret checks | tester |

## Milestone M1 — secure loopback view-only skeleton

| ID | Title | Priority | Depends on | Acceptance criteria | Reviewers |
|---|---|---|---|---|---|
| E1-01 | Bootstrap Cargo workspace and toolchain | p0 | P0-01, P0-06 | Crates from ADR 0002 exist; `rust-toolchain.toml`; `Cargo.lock`; `cargo build --workspace --locked` passes; core crates `forbid(unsafe_code)` | implementer |
| E1-02 | CI skeleton (fmt, clippy, test, deny, audit) | p0 | E1-01, P0-06 | CI runs all gates; actions SHA-pinned; a deliberate lint/deny failure fails the job | tester, release-reviewer |
| E1-03 | Dependency policy configs and license inventory | p0 | E1-01 | `deny.toml`, `clippy.toml`, nextest config; `cargo deny check` passes; license inventory generated | release-reviewer |
| E1-04 | Test-support crate: fakes, test PKI, portal mock | p0 | E1-01 | Deterministic fake capture/input; `rcgen` test keys; portal mock skeleton; no production dependency on testkit | tester |
| E1-05 | Protocol codec and golden vectors | p0 | E1-01, P0-04 | All handshake/RFB messages encode/decode; max+1 rejected before allocation; vectors reviewed | tester, architect |
| E1-06 | Fuzz targets for frame and handshake decoders | p0 | E1-05 | Targets compile; 5-minute smoke run clean; corpus committed | tester |
| E1-07 | Identity module and pinned TLS verifier | p0 | E1-01, P0-03, P0-05 | Exact key accepted; wrong key/expired/unknown rejected; no `dangerous()`; unit tests | security-reviewer |
| E1-08 | Session handshake and capability negotiation | p0 | E1-05, E1-07 | Transcript and exporter binding match; downgrade rejected; consent-record signature verified | security-reviewer, tester |
| E1-09 | Host loopback view-only session | p0 | E1-04, E1-08 | Binds `127.0.0.1:0`; `view` only; input capability denied; audit start/end | implementer |
| E1-10 | Viewer loopback renderer | p0 | E1-04, E1-08 | Renders deterministic 1080p pattern; 60 s bounded memory; clean disconnect | implementer |
| E1-11 | Audit log skeleton | p0 | E1-09 | JSONL with seq/hash chain; tamper detected on startup; no secrets/content | security-reviewer |
| E1-12 | M1 negative-test suite | p0 | E1-07..E1-11 | Wrong key, input denied, malformed frame, replay, and oversized frame tests pass and are mandatory in CI | tester, security-reviewer |

## Milestone M2 — X11 view-only

| ID | Title | Priority | Depends on | Acceptance criteria | Reviewers |
|---|---|---|---|---|---|
| E2-01 | X11 capture backend (XShm/XComposite/XDamage/RandR) | p1 | E1-04, P0-02 | Captures Xvfb frames; damage-driven; no full-screen polling when idle; extension-missing error | architect, tester |
| E2-02 | Consent prompt UI and state machine | p1 | E1-09, P0-05 | Typed code, no default accept, fingerprint + capability checklist, all monitors, timeout deny | security-reviewer, implementer |
| E2-03 | X11 integration tests under Xvfb | p1 | E2-01, E2-02 | View-only session, consent deny/timeout, lock teardown, no input injection | tester |
| E2-04 | Lock/logout/VT/user-switch teardown | p1 | E2-01 | Session ends ≤1 s; capture stops; audit event; no auto-resume | security-reviewer, tester |

## Milestone M3 — Wayland view-only

| ID | Title | Priority | Depends on | Acceptance criteria | Reviewers |
|---|---|---|---|---|---|
| E3-01 | Portal mock and contract scenarios | p1 | E1-04 | allow/deny/timeout/cancel/malformed/old-version/restore-token scenarios; `Close` asserted | tester |
| E3-02 | ScreenCast v4+ capture backend | p1 | E3-01, P0-02 | Session/SelectSources/Start/OpenPipeWireRemote; consumes only returned stream; fail closed | architect, tester |
| E3-03 | Wayland headless integration tests | p1 | E3-02 | Weston headless + mock portal; view-only; portal revoke ends session | tester |
| E3-04 | Real GNOME/KDE portal lab sign-off | p1 | E3-03 | Attended view-only session on real GNOME and KDE; consent dialog attributable; revoke works | security-reviewer, maintainers |

## Milestone M4 — attended input

| ID | Title | Priority | Depends on | Acceptance criteria | Reviewers |
|---|---|---|---|---|---|
| E4-01 | Input trait and fake input sink | p1 | E2-02 | Events gated by capability; fake records events for tests; no injection in view-only | tester |
| E4-02 | X11 XTEST backend | p1 | E4-01 | Input only after consent; lock detection stops injection; rate limits | security-reviewer |
| E4-03 | Wayland RemoteDesktop Notify backend | p1 | E3-04, E4-01 | Input only after portal grant; no `uinput`/XTEST; fail closed | security-reviewer |
| E4-04 | EIS/libei backend (follow-up) | p2 | E4-03 | Portal `ConnectToEIS`; region/keymap handling; no D-Bus Notify after EIS | architect, tester |
| E4-05 | Input security and malformed-event tests | p1 | E4-02, E4-03 | Out-of-range coordinates, absurd keysyms, 1 MiB payload, input while locked all rejected safely | tester |
| E4-06 | Kill switch and session indicator | p1 | E4-01 | Global hotkey + tray disconnect; capture/input down ≤1 s; persistent banner | security-reviewer |

## Later phases

| ID | Title | Priority | Depends on | Acceptance criteria |
|---|---|---|---|---|
| E5-01 | Phase 2 clipboard (text/plain only) | p2 | P0-09 | Off by default; per-direction consent; 256 KiB cap; no lock-screen sync; no content logs |
| E5-02 | Phase 2 single-file transfer | p2 | P0-09 | Per-transfer consent; `openat2`/`O_NOFOLLOW`; quotas; no archives; no auto-open |
| E5-03 | Multi-monitor | p2 | E4-06 | Monitor selection, binding, hotplug, coordinate mapping; input scope disclosed |
| E5-04 | Packaging (Flatpak/distro) | p2 | P0-13, P0-08 | Reproducible package; portal app ID; no auto-start unattended |
| E5-05 | Signed update design and implementation | p2 | P0-08 | Offline signing, rollback protection, TLS + signature, independent channel |
| E6-01 | Coordination service (metadata only) | p2 | P0-07 | Registration/routing/assertions; no content; host-local auth preserved |
| E6-02 | Opaque relay forwarder | p2 | E6-01 | No protocol/codec dependency; canary tests; quotas; no plaintext |
| E6-03 | TURN integration (coturn) | p2 | E6-02 | Short-lived credentials; rate limits; self-host docs |
| E6-04 | NAT traversal and failure tests | p2 | E6-03 | ICE/relay failure recovery; no plaintext fallback; reconnect backoff |

## Dependency graph (critical path)

```
P0-01..P0-06
   └─ P0-10, P0-11, P0-14
        └─ E1-01
             ├─ E1-02, E1-03, E1-04
             ├─ E1-05 → E1-06
             └─ E1-07 → E1-08
                  ├─ E1-09 → E1-11 → E1-12
                  └─ E1-10
                       └─ E2-01 → E2-03 → E2-04
                            └─ E2-02
                                 └─ E4-01 → E4-02/E4-03 → E4-05 → E4-06
                       └─ E3-01 → E3-02 → E3-03 → E3-04
```

## Issue-writing rules

- Every issue has one deliverable and one testable acceptance list.
- Security-relevant issues require a security-reviewer approval before merge.
- An issue may not weaken TLS, consent, authorization, or path validation to
  make a test pass.
- Link the ADR and the acceptance criterion (AC-xx) in the issue body.
- A `priority/p0` issue cannot be closed with a “follow-up” for a missing
  negative test.
