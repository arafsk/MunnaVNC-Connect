# MunnaVNC security limitations

- Status: Draft for Phase 1
- Date: 2026-12-04

This document states what MunnaVNC does **not** protect against in the first
implementation. It must be kept consistent with `security/THREAT_MODEL.md`
and the ADRs. Do not describe the Phase 1 build as production-secure.

## X11 sessions are not a security boundary

On X11, any process in the same user session that can open the display can:

- read any window or the root window;
- synthesize keyboard and pointer events with XTEST;
- draw a window over the consent prompt or draw a fake prompt;
- read the host process memory when it runs under the same UID.

Consequences:

- The host reports `untrusted_local_session=true` in the UI and audit log.
- Unattended access is refused on X11.
- X11 consent is best-effort. It protects against a remote attacker who does
  not already control the local session; it does not protect against local
  malware.
- Demos involving remote input should use a dedicated user or VM, not a real
  desktop with personal data.
- Do not claim X11 attended sessions are secure.

## Wayland support is portal- and compositor-dependent

- GNOME and KDE expose `RemoteDesktop`; `xdg-desktop-portal-wlr` does not, so
  wlroots compositors are view-only in Phase 1.
- Portal versions differ. The host probes capabilities and fails closed
  rather than falling back to compositor-private protocols.
- A malicious or broken portal is outside the threat model. Portal replies are
  still parsed as untrusted input.
- Persisted portal grants (`restore_token`) are only used for explicitly
  enrolled unattended viewers on Wayland.

## No update channel in Phase 1

- Phase 1 ships without an automatic updater. Users must update manually.
- Release artifacts are checksummed and signed; see ADR 0009.
- Packaging must not auto-enable unattended access on first install.

## No relay, NAT traversal, or public exposure in Phase 1

- Phase 1 is a direct LAN connection. There is no relay, STUN, TURN, or
  coordination service.
- The host listens only on loopback by default. LAN mode is an explicit,
  per-interface opt-in.
- UPnP/NAT-PMP/PCP and automatic firewall pinholes are not implemented.
- mDNS/DNS-SD discovery is off by default.

## No greeter / login-screen access

- Phase 1 ships attended sessions only. If unattended access is enabled in
  Phase 2, it means “after the user has logged in”.
- Capturing the greeter or injecting input there requires a privileged broker
  with a separate threat model. It is out of scope.

## No clipboard or file transfer in Phase 1

- Both features are designed in ADR 0010 and implemented in Phase 2.
- They are off by default and require per-session, per-direction consent.

## No stock VNC interoperability

- MunnaVNC RFB Profile 1 omits RFB security negotiation and legacy VNC
  authentication.
- TigerVNC, RealVNC, noVNC, and macOS Screen Sharing cannot connect.
- This is intentional. Do not add a “compatibility mode” without an ADR and a
  security review.

## Local audit logs are tamper-evident, not tamper-proof

- Logs use a sequence number and a hash/HMAC chain, stored `0600` in a `0700`
  directory.
- A same-UID attacker can still delete or rewrite the files. The hash chain
  detects modification or truncation, but does not prevent it.
- Shipping logs to an operator-controlled endpoint is future work.

## Key storage fallback

- The preferred store is the OS keyring via Secret Service.
- If no keyring is available, keys are stored in a `0600` file inside a `0700`
  directory. This is weaker; the UI must say so.
- Keys are zeroized and the process is non-dumpable, but a same-UID attacker
  with ptrace access may still read process memory on some systems.

## Denial of service is bounded, not eliminated

- Handshake timeouts, connection caps, frame-size caps, frame dropping, and
  quotas limit resource use.
- A network attacker can still consume bandwidth and CPU. There is no
  anti-DDoS guarantee for a self-hosted relay.

## Not protected in Phase 1

- A compromised local user account or root.
- A compromised OS, compositor, portal, kernel, or keyring.
- Hardware compromise, evil-maid attacks, or physical access.
- Traffic analysis of encrypted sessions.
- A malicious peer that exploits a zero-day in a decoder; decoders are
  fuzzed and bounded but not proven correct.
- Coercion of the local user.
- Supply-chain compromise before the first signed release.
