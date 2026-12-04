# Proposed amendments to `security/THREAT_MODEL.md`

- Status: Proposed
- Date: 2026-12-04
- Source: security review of the Phase 0 architecture
- Action: review, then apply the accepted parts to `security/THREAT_MODEL.md`

This document does not modify the existing threat model. It records additions
that the current model is missing. Until applied, the original file remains
the normative document.

## 1. Additional assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | The host user's account authority | Remote input is equivalent to the user's keyboard at a shell. |
| A2 | Integrity of the consent decision and consent surface | Spoofed or clickjacked consent defeats the design. |
| A3 | Portal capability handles: PipeWire node fds, EIS sessions, `restore_token`s | These are long-lived grants; a leaked token is unattended access. |
| A4 | Long-lived device private keys | More valuable than session keys; require rotation and revocation. |
| A5 | Authorization state: enrollment records, local policy | Compromise grants fleet access if authorization moves off-host. |
| A6 | Session metadata: who, when, from where, duration, monitors | Personal and support-sensitive data. |
| A7 | Audit-log integrity key / hash chain | Without it logs are not evidence in abuse disputes. |
| A8 | Update signing key and release pipeline | The most common full-compromise vector for remote-access tools. |
| A9 | Host availability: CPU, bandwidth, relay quota | Capture and encode are unbounded work without backpressure. |
| A10 | Other applications' pixels: password managers, notifications, DRM, lock screen | Shared screens contain third-party secrets. |
| A11 | Local session identity: logind session, seat, VT | Needed to decide who consents and when to stop streaming. |

## 2. Additional actors

- Malicious local process in the same user session (same UID, X11 access).
- Other local user or physical attacker (unlocked screen, VT switch, root).
- Support scammer / social engineer. Cryptography does not solve this; the
  consent model and user education must.
- Malicious or compromised viewer or host endpoint. The host is also
  untrusted by the viewer (crafted frames, strings, dimensions).
- Malicious relay operator or insider with log access.
- Coordination-service attacker or account takeover.
- On-path LAN attacker (ARP/DNS spoofing, rogue DHCP, rogue mDNS).
- Compromised dependency, build, CI account, or release artifact.
- Modified client that ignores consent UI. The protocol must never let the
  client decide whether consent was given.

## 3. Additional trust boundaries

1. Viewer ↔ relay ↔ host: what the relay can see (content vs metadata), and
   whether it is ever in the authorization path.
2. Host process ↔ compositor/portal (D-Bus, PipeWire, libei): the portal and
   compositor are trusted by the host, and the host is untrusted to them.
3. Host process ↔ kernel input subsystem: injection is effectively
   root-equivalent for the session.
4. Untrusted X clients ↔ host process: on X11 this boundary does not exist.
   Record it as an accepted limitation, not an implied protection.
5. User session ↔ system services (logind, lock state, user switching).
6. Network zones: loopback / LAN / relay / internet, with default-deny per
   zone.
7. Enrollment/out-of-band channel (pairing code, fingerprint comparison).
8. Update channel vs session channel: separate trust paths.
9. Admin/config file ↔ runtime policy: an unprivileged user must not be able
   to flip the host into unattended mode.

## 4. Security assumption register

| ID | Assumption | Consequence if false |
|---|---|---|
| SA1 | The compositor and `xdg-desktop-portal` correctly enforce their consent UI | Capture/input consent can be bypassed |
| SA2 | The OS keyring protects secret material at rest | Device keys and portal tokens may be stolen |
| SA3 | TLS 1.3 and the pinned Ed25519 keys are not broken | Session confidentiality and authentication fail |
| SA4 | The local user's session is not already fully compromised | No remote-access tool can protect a compromised account |
| SA5 | X11 sessions are only best-effort and are never used for unattended access | A false security claim and a bypassable consent boundary |
| SA6 | The relay forwards bytes and does not terminate the session TLS | The relay sees plaintext |
| SA7 | Dependencies and CI are reviewed and pinned | Supply-chain compromise |

Assumptions SA1, SA4, and SA5 must also appear in user-facing limitations.

## 5. Additional required protections

The existing list should be extended with:

- update integrity and rollback protection;
- local attacker / same-session isolation, or an explicit accepted risk;
- anti-phishing resistance of consent;
- revocation timeliness;
- availability and denial-of-service resistance;
- data minimisation and log privacy;
- secure defaults;
- vulnerability disclosure and incident response.

## 6. Closure of the five open questions

| Open question | Resolved by | Summary |
|---|---|---|
| Session transport and encryption | ADR 0004 | End-to-end TLS 1.3 between viewer and host; relay is an oblivious forwarder; capabilities bound to the transcript |
| Device identity and key rotation | ADR 0006 | Per-device Ed25519 keys, SAS pairing, host-local enrollment, rotation and revocation |
| Unattended enrollment, approval, revocation | ADR 0006 | Opt-in per viewer, local confirmation, portal persistence only on Wayland, no greeter in Phase 1 |
| Relay trust boundaries and E2EE | ADR 0004, ADR 0007 | Control plane and data plane split; relay cannot parse content; authorization stays host-local |
| Linux capture/input permission boundaries | ADR 0003 | Portal-first on Wayland; X11 best-effort with `untrusted_local_session=true`; no privileged capture |

## 7. Non-goals for Phase 1

- Audio and microphone capture.
- Session recording.
- Public internet exposure and production NAT traversal.
- Browser, mobile, Windows, and macOS clients.
- Unattended access at the greeter or login screen.
- Enterprise console, RBAC, and SSO.
- Clipboard and file transfer (designed in ADR 0010, implemented in Phase 2).
- Stock VNC interoperability.

## 8. Privacy notes

- Session metadata is personal data. Define retention (default 30 days),
  access control, and redaction before any hosted service exists.
- Audit logs must never contain screen content, clipboard content, file
  contents, keys, tokens, or full paths outside a chosen transfer root.
- Relay logs are limited to routing and volume metadata.
