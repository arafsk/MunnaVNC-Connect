# ADR 0004: Session security, transport, and end-to-end encryption

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0001, ADR 0003, ADR 0005, ADR 0006, ADR 0007

## Context

The threat model requires strong peer authentication, an authenticated key
exchange, encrypted transport, and explicit consent. It also requires that a
self-hosted relay must not be able to read screen content, input, clipboard, or
files. The earlier design notes left the transport undecided between an
RFB-style TCP session and an application protocol over WebRTC. That ambiguity
is the largest Phase 1 risk: a design that terminates TLS at a relay cannot be
retrofitted into an end-to-end design without rewriting framing, capability
negotiation, and consent binding.

The project also refuses to invent a proprietary transport when a standard
fits. TLS 1.3 is a standard, audited, memory-safe-implementable transport with
forward secrecy, channel binding, and mature Rust support (`rustls`).

## Decision

### Two layers, one session

MunnaVNC distinguishes two layers:

1. **Hop layer** — protects one network hop. Phase 1 has no relay, so there is
   no separate hop layer. Phase 3 may add an outer TLS connection from viewer
   to relay, and/or TURN/QUIC forwarding, for routing and access control.
2. **Session layer** — an end-to-end TLS 1.3 connection between viewer and
   host. It is established *through* any relay, which forwards opaque bytes.
   The relay never holds a session key, never terminates this connection, and
   never sees plaintext.

Phase 1 uses the session layer directly over TCP on the LAN. Phase 3 carries
the same session layer inside a relay tunnel (TLS-in-TLS over TCP, or an
opaque datagram/tunnel mapping for QUIC/WebRTC). No application message is
ever sent on the hop layer.

A future media profile (RTP/DTLS-SRTP) is allowed only if it preserves the
same property: media encryption terminates at the viewer and host, and any
relay is an oblivious forwarder. That is a separate ADR.

### Handshake

1. TCP connect (Phase 1) or relay tunnel (Phase 3).
2. TLS 1.3 handshake with:
   - ALPN `munnavnc-session/1`; any other ALPN is rejected.
   - Mutual authentication using per-device Ed25519 keys (ADR 0006).
   - Certificates are self-signed and contain the device public key. The peer
     is authenticated by **SPKI pinning**: the verifier requires the exact
     enrolled key, verifies the certificate signature and the TLS
     `CertificateVerify`, and rejects everything else.
   - TLS 1.3 minimum and maximum. TLS 1.2 and below are disabled.
   - Groups: X25519 and X25519MLKEM768 when the dependency supports it.
     Cipher suites: `TLS_AES_256_GCM_SHA384`,
     `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`.
   - No TLS 0-RTT. No session resumption in Phase 1. If resumption is enabled
     later, it must be keyed to the pinned peer identity and must never cross
     an identity or enrollment change.
   - Static device keys authenticate the handshake only. Traffic keys come
     from the ephemeral TLS key exchange; static keys never derive traffic
     keys directly.
3. Both sides export 32 bytes with the RFC 5705/9266 exporter label
   `EXPORTER-MunnaVNC-session-v1`. This value is the **channel binding** and is
   mixed into the application handshake transcript.
4. Application `Hello` exchanges protocol version, capability bitmask,
   session nonce (32 random bytes, single use), and a transcript hash over the
   exporter value, both nonces, and the canonical capability encoding.
5. The host verifies that the viewer key is locally enrolled and that the
   requested capabilities are a subset of the enrollment grant. The viewer
   verifies the host key fingerprint out of band (pairing record or cached
   pin).
6. Attended sessions require a local consent decision (ADR 0006). The host
   signs a consent record:
   `{session_id, viewer_key, host_key, capabilities, monitors, expiry,
   transcript_hash}`. The viewer verifies the signature and the transcript
   hash before sending input.
7. Only after steps 5–6 does either side send framebuffer, input, clipboard,
   or file messages.

### Why TLS rather than Noise or a custom protocol

TLS 1.3 already provides an authenticated ephemeral ECDHE key exchange,
forward secrecy, transcript authentication, and channel binding, with a
well-reviewed Rust implementation. Noise would also fit, but adds a second
crypto stack to review and does not improve the relay property. A custom
protocol is forbidden by `AGENTS.md`.

### Authorization invariant

The only authority that can grant control of a host is the host itself, using
its local enrollment database and local consent decision. A coordination
service may issue a **routing/freshness assertion** (session id, relay
endpoint, expiry, nonce), but the host treats it as untrusted input. A token
alone never starts a session, never suppresses consent, and never widens a
capability grant.

### Session lifecycle

`Idle → Connecting → Authenticating → AwaitingConsent → Active → Closing`.

The session ends, with capture and input torn down, on:

- viewer or host disconnect, protocol error, or keepalive timeout;
- consent revocation, device revocation, or enrollment removal;
- screen lock, logout, VT switch, user switch, or suspend (ADR 0003);
- portal `Session.Closed` or PipeWire stream end;
- a failed re-validation of the pinned peer key.

A reconnect is a new session and requires a new consent decision. There is no
auto-resume.

### Denial-of-service baseline

- The TLS handshake must complete within 5 seconds; incomplete handshakes are
  closed and their slots released.
- Pre-authentication connections are capped globally and per source address,
  with bounded read buffers.
- Application messages and framebuffer updates use the limits in ADR 0005;
  oversized lengths are rejected before allocation.
- Capture uses backpressure and frame dropping, never an unbounded queue.
- These limits are configurable only by the local user, never by the peer.

### Relay opacity as a structural property

- `munnavnc-relay` must not depend on `munnavnc-protocol`,
  `munnavnc-host-core`, `munnavnc-session`, or any codec/capture crate. It can
  forward and count bytes; it cannot parse them.
- The relay has no API that accepts a session key, a consent record, or a
  capability list.
- A recording relay test sends a canary payload and asserts the canary never
  appears in relay memory-mapped buffers or logs (best-effort; the primary
  guarantee is design and dependency shape).

## Alternatives considered

### TLS terminated at the relay

Simplest for a hosted service, but the relay would see plaintext screen,
input, clipboard, and files. This violates the threat model and makes the
self-hosted relay a high-value target. Rejected.

### WebRTC from Phase 1

Best NAT traversal and browser path, but requires signalling, ICE, DTLS,
SCTP, codec, and congestion-control design before a first session works. It
also needs an application protocol for input and consent that WebRTC does not
provide. Deferred to Phase 3+ with the same E2EE invariant.

### Noise `XX`/`IK`

Viable and smaller than TLS, but adds a bespoke crypto stack, a second
certificate/identity model, and more review surface. Rejected for the MVP.

### Plain TCP with application-level encryption

Would require designing framing, rekeying, replay protection, and congestion
handling. That is a proprietary transport and is rejected by `AGENTS.md`.

## Trade-offs

- TLS-in-TLS through a relay adds ~1 RTT and some overhead, but keeps the
  trust model honest.
- Pinned self-signed certificates are not WebPKI. Users must pair devices;
  there is no public CA fallback. That is intentional.
- Disabling resumption costs a full handshake per session. Acceptable on a
  LAN; revisit with identity-bound tickets later.
- WebRTC/QUIC integration will need careful mapping so the inner session
  still terminates at the host.

## Consequences

- The viewer and host share one crypto/identity module; there is exactly one
  place where certificate verification is implemented.
- The relay can be written in any language later, because its contract is
  bytes and routing metadata, not application messages.
- Consent, capabilities, and monitors are bound to the TLS transcript, so a
  man-in-the-middle cannot strip view-only or add input.
- Tests must cover pinning, downgrade, replay, export binding, and relay
  opacity before any remote-input demo.
