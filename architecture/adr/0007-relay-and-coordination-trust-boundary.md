# ADR 0007: Relay and coordination trust boundary

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0004, ADR 0006

## Context

`docs/REQUIREMENTS.md` requires self-hostable coordination and relay services,
while `security/THREAT_MODEL.md` requires end-to-end encryption and warns that
a relay that terminates TLS would see screen content, input, clipboard, and
files. A relay is also the easiest place to accidentally centralize
authorization, which would turn it into a fleet-wide single point of
compromise.

Phase 1 is a LAN MVP with no relay. The trust boundary still has to be fixed
now, because it determines the session layer, the token format, and the
dependency graph.

## Decision

### Split control plane and data plane

- **Coordination service (`munnavnc-coord`)** — control plane only. It may
  hold device registration, presence, routing identifiers, short-lived
  session assertions, and operator metadata. It never receives screen
  content, input events, clipboard content, file content, or session keys.
- **Relay (`munnavnc-relay`)** — data plane only. It forwards opaque bytes
  between viewer and host, or issues TURN credentials for a self-hosted
  `coturn`. It never terminates the session-layer TLS from ADR 0004 and never
  parses application messages.
- **TURN** — use `coturn` (BSD-3-Clause) rather than implementing TURN.
  TURN relays encrypted packets and sees only addresses, ports, timing, and
  volumes.

### Authorization stays host-local

The coordination service may assert only:

```
{ session_id, host_routing_id, relay_endpoint, issued_at, expires_at, nonce }
```

The host treats this as untrusted input. A valid assertion does not start a
session, does not suppress consent, and does not widen capabilities. The host
still requires an enrollment record and, for attended sessions, a local
consent decision (ADR 0006).

### Relay contract

The relay exposes:

- `Register(host_routing_id, assertion)` and `Connect(session_id, assertion)`;
- byte-stream forwarding with per-session quotas;
- connection accounting and rate limiting;
- structured metadata logs (no content).

Host and viewer authenticate to the relay with a separate short-lived relay
credential. That credential authorizes relay use only; it is not a session
identity and cannot authorize host control. The relay never sees the device
private keys.

It does not expose APIs for keys, capabilities, consent records, monitor
lists, or file metadata.

### Structural opacity

- `munnavnc-relay` must not depend on `munnavnc-protocol`,
  `munnavnc-session`, `munnavnc-host-core`, `munnavnc-viewer-core`, or any
  codec/capture crate.
- The relay's tests include a recording forwarder and canary payloads. The
  canary must never appear in relay buffers or logs.
- The relay binary is built without the protocol crate in its dependency
  tree, and CI checks this with `cargo tree`.

### Metadata minimisation

The relay may see: routing IDs, connection times, durations, byte counts,
source addresses as seen by the relay, and session identifiers. It must not
require device names, user names, capabilities, or monitor counts. Retention
defaults to 30 days for operational metadata and is configurable by the
self-hoster. Logs are access-controlled and never include payloads.

### Rate limiting and abuse

- Per-source connection and handshake limits.
- Per-session bandwidth and total-byte quotas.
- TURN credentials are short-lived and HMAC-based (RFC 8489 long-term
  credential mechanism).
- The relay refuses to forward a session whose assertion is expired or whose
  nonce was already used.
- Denial-of-service behavior is fail-closed: drop the session, keep the
  service responsive.

### Phase 1

No relay and no coordination service are shipped in Phase 1. The direct
session layer is used. This ADR exists so that Phase 3 cannot silently change
the trust model.

## Alternatives considered

### TLS-terminating relay

Simplest to operate and to inspect for abuse, but it sees plaintext and
becomes the highest-value target. Rejected.

### Relay as authorization service

Would let an account takeover or a compromised service control every enrolled
host. Rejected; authorization is host-local.

### Third-party TURN only

Not self-hostable and adds a third-party metadata holder. Rejected as the
default; may be an option for users who choose it.

### VPN-only connectivity

Secure but poor UX and outside the product scope. Not a substitute for a
relay.

## Trade-offs

- L4 relay cannot filter malicious content or inspect protocol abuse. It can
  only enforce size, rate, and connection limits. That is the price of E2EE.
- Operating TURN has bandwidth cost and requires public reachability.
- TLS-in-TLS adds overhead and makes relay debugging harder.
- Metadata still leaks to the relay; minimisation and retention policy are
  required, not optional.

## Consequences

- The relay can be small, auditable, and written in a memory-safe language.
- The coordination service is not in the content path and can be restarted
  without breaking active sessions (relay may still drop them).
- Tests must prove opacity and that a forged assertion cannot authorize a
  session.
- Self-hosters can run coordination, relay, and TURN independently.
