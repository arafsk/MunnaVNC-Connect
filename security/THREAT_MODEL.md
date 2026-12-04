# MunnaVNC Threat Model

- Status: Approved 2026-12-04
- Applies to: Phase 1 Linux LAN MVP
- Related: ADR 0001–0010, `security/ACCEPTANCE_CRITERIA_PHASE1.md`

## Scope

Phase 1 is a Linux host and Linux viewer on a trusted LAN, with attended
sessions and view-only as the default. There is no relay, no public-internet
exposure, no unattended access, no clipboard, no file transfer, and no mobile
or browser client.

## Assets

- The host user's account authority and local session.
- Integrity of the consent decision and the consent surface.
- Device private keys and session encryption keys.
- Screen contents and input events.
- Other applications' pixels, including password managers, notifications,
  DRM/restricted surfaces, and the lock screen.
- Transferred files and clipboard contents (Phase 2).
- Portal capability handles: PipeWire node fds, EIS sessions, `restore_token`s,
  and persisted grants.
- Authorization state: enrollment records, local policy, and grants.
- Session metadata: who connected, when, from where, duration, and monitors.
- Audit-log integrity key and hash chain.
- Update signing key and release pipeline (Phase 2+).
- Availability of the host, CPU, bandwidth, and relay quota.
- Device configuration and local session identity (logind session, seat, VT).

## Threat actors

- Network eavesdroppers and on-path LAN attackers (ARP/DNS spoofing, rogue
  DHCP, rogue mDNS).
- Malicious or compromised viewers, hosts, and clients. The host is also
  untrusted by the viewer.
- Unauthorized users and stolen credentials.
- Malicious local processes in the same user session, including same-UID
  processes with X11 access.
- Other local users or a physical attacker (unlocked screen, VT switch, root).
- Support scammers and social engineers. Cryptography does not solve this;
  consent design and user education must.
- Malicious relay operators or insiders with log access.
- Coordination-service attackers or account takeover.
- Malicious files and malformed protocol messages.
- Compromised dependencies, build infrastructure, CI accounts, or release
  artifacts.
- Modified clients that ignore consent UI. The protocol must never let a
  client decide whether consent was given.

## Trust boundaries

1. Viewer ↔ relay ↔ host: the relay sees metadata and ciphertext only, and is
   never in the authorization path.
2. Host process ↔ compositor/portal: the portal and compositor are trusted by
   the host; the host is untrusted to them.
3. Host process ↔ kernel input subsystem: injection is effectively
   root-equivalent for the session.
4. Untrusted X clients ↔ host process: on X11 this boundary does not exist.
5. User session ↔ system services (logind, lock state, user switching).
6. Network zones: loopback, LAN, relay, internet; default deny per zone.
7. Enrollment/out-of-band channel: pairing code and fingerprint comparison.
8. Update channel vs session channel: separate trust paths.
9. Admin/config ↔ runtime policy: an unprivileged user must not be able to
   flip the host into unattended mode.

## Security assumptions

| ID | Assumption | Consequence if false |
|---|---|---|
| SA1 | The compositor and `xdg-desktop-portal` enforce their consent UI | Capture/input consent can be bypassed |
| SA2 | The OS keyring protects secret material at rest | Device keys and portal tokens may be stolen |
| SA3 | TLS 1.3 and pinned Ed25519 keys are not broken | Confidentiality and authentication fail |
| SA4 | The local user's session is not already fully compromised | No remote-access tool can protect a compromised account |
| SA5 | X11 is best-effort and never used for unattended access | A false security claim and bypassable consent |
| SA6 | The relay forwards bytes and never terminates session TLS | The relay sees plaintext |
| SA7 | Dependencies and CI are reviewed and pinned | Supply-chain compromise |

## Required protections

- Strong peer authentication with pinned device keys.
- Encrypted end-to-end session transport and authenticated key exchange.
- Explicit consent for attended sessions, with a host-local decision.
- Least-privilege permissions, view-only by default.
- Rate limiting and brute-force protection.
- Input validation and safe file handling.
- Secure secret storage and zeroization.
- Auditable security events with tamper evidence.
- Dependency and supply-chain review.
- Update integrity and rollback protection (before auto-update ships).
- Local-attacker isolation, or an explicit accepted risk.
- Anti-phishing resistance of consent.
- Timely revocation.
- Availability and denial-of-service resistance.
- Data minimisation and log privacy.
- Secure defaults.
- Vulnerability disclosure and incident response.

## Resolved decisions

| Open question | Decision |
|---|---|
| Session transport and encryption | ADR 0004: end-to-end TLS 1.3; relay is an oblivious forwarder |
| Device identity and key rotation | ADR 0006: Ed25519 device keys, SAS pairing, rotation and revocation |
| Unattended enrollment and revocation | ADR 0006: opt-in, local confirmation, no X11, Phase 2 |
| Relay trust boundary and E2EE | ADR 0004 and ADR 0007 |
| Linux capture and input permissions | ADR 0003: portal-first Wayland, X11 best-effort |

## Non-goals for Phase 1

- Audio and microphone capture.
- Session recording.
- Public internet exposure and production NAT traversal.
- Browser, mobile, Windows, and macOS clients.
- Unattended access and greeter/login-screen access.
- Enterprise console, RBAC, and SSO.
- Clipboard and file transfer.
- Stock VNC interoperability.

## Known limitations

See `security/SECURITY_LIMITATIONS.md`. Do not describe the system as
production-secure until the open questions are implemented and tested.
