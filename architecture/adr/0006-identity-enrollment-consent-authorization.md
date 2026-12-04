# ADR 0006: Device identity, enrollment, consent, and authorization

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0003, ADR 0004, ADR 0007

## Context

The threat model requires strong peer authentication, explicit consent for
attended sessions, least privilege, and revocable unattended access. It does
not define a mechanism. Without one, the likely implementation is a
password, a self-signed certificate accepted on first use, or a coordination
service token that authorizes every host. All three would defeat the
project's security requirements.

Two consents are easy to conflate and must not be:

- the **operating-system portal grant** that lets the host read the screen and
  inject input (Wayland), or the equivalent user decision on X11;
- the **MunnaVNC session consent** that lets a specific remote viewer control
  this host for a specific session with a specific capability set.

A portal grant is not remote-session authorization. A remote-session approval
is not permission to capture the screen. Both are required where applicable.

## Decision

### Device identity

- Every host installation and every viewer installation generates an Ed25519
  keypair on first run.
- The public key is the device identity. There is no account, no email, and no
  public CA in Phase 1.
- Fingerprint format: `ed25519:` followed by lowercase, unpadded RFC 4648
  base32 of SHA-256 over the 32-byte public key. Example length is 52
  characters after the prefix. The fingerprint is displayed with spaces every
  four characters for human comparison.
- Private keys are stored in the OS keyring through the Secret Service
  (`org.freedesktop.Secret`) using `oo7` or an equivalent maintained crate.
  If no keyring is available, the fallback is a `0600` file inside a `0700`
  directory owned by the user, with the residual risk documented in the UI and
  `security/SECURITY_LIMITATIONS.md`.
- Secret types use a `Secret<T>` newtype with redacted `Debug`, no `Serialize`,
  and `zeroize` on drop. Key material never appears in argv, environment
  variables, logs, panic messages, or crash reports.
- The host calls `prctl(PR_SET_DUMPABLE, 0)` and sets `RLIMIT_CORE` to zero
  before loading keys.

### Enrollment (pairing)

Pairing is out-of-band and human-verified. The flow is a short authentication
string (SAS) comparison, not a shared password:

1. The host opens “Pair a device” and displays its fingerprint and a
   120-second countdown. The host warns that pairing must only be started by
   the local user.
2. The viewer connects to the host over the session transport (ADR 0004) and
   exchanges public keys and 32-byte nonces.
3. Both sides compute
   `code = base32(SHA-256("munnavnc-pair-v1" || host_pub || viewer_pub ||
   host_nonce || viewer_nonce))[0..8]`.
   That is 40 bits, displayed as `XXXX-XXXX`.
4. The host displays the code on its own trusted surface. The user reads it
   and types it into the viewer.
5. The viewer verifies the typed code against its locally computed value and
   sends an HMAC over the pairing transcript. The host verifies it and stores
   the enrollment record.
6. Both sides display the peer fingerprint for optional comparison and log the
   enrollment event.

Rules:

- At most 5 attempts per code; after that the code is invalidated.
- Code TTL is 120 seconds. Expired codes are rejected and logged.
- A code is single-use and bound to the two public keys and nonces.
- Pairing never uses a link, QR code, email, or token delivered inside a
  remote session.
- The host never enrolls a viewer that merely presents a coordination-service
  token.

### Enrollment record

The host stores, per viewer:

```
viewer_key, label, capabilities, unattended, created_at,
last_used_at, expires_at (optional), revoked (bool)
```

The record is stored in the user's config directory with mode `0600` and
integrity-protected with an HMAC key held in the OS keyring. A record that
fails integrity verification is treated as absent, and the failure is logged.

The viewer stores the host key plus a user-visible label and the fingerprint
confirmed at pairing. A changed host key is a hard error, not a prompt to
accept.

### Session authorization

- Authorization is **host-local**. The host decides whether a viewer may
  connect, and with which capabilities, by consulting its enrollment record.
- A coordination service may issue a routing/freshness assertion only:
  session id, relay endpoint, expiry, nonce. The host validates it as
  untrusted input and still requires a local enrollment record or a local
  consent decision.
- Tokens are audience-bound to one host key and channel-bound to the session
  transcript (ADR 0004). They are single-use and short-lived (minutes).
- A token from the coordination service for a non-enrolled key is refused
  before any prompt, capture, or input.

### Consent for attended sessions

The host shows a modal prompt on every monitor. It contains:

- the viewer fingerprint as the primary identity, and the viewer-supplied
  label as secondary, clearly marked “unverified name”;
- the source address;
- the selected source (monitor or window) and a capability checklist with
  `view` preselected and `input` unchecked;
- an explicit statement when input is seat-wide and not restricted to the
  shared monitor;
- a random 6-character confirmation code that the user must type to accept
  (not a click and not Enter);
- a “Deny” action and no default or auto-focused accept button.

Additional rules:

- Timeout is 60 seconds, after which the request is denied.
- No “remember this device” and no “don't ask again” in the attended flow.
- Prompts are rate-limited per viewer key and per source address: at most 3
  in 5 minutes, then a 15-minute cooldown with automatic denial. Every prompt
  and decision is logged.
- All peer-supplied strings are NFKC-normalised, stripped of control and bidi
  characters, truncated to 64 bytes, and rendered as plain text. No HTML,
  markup, or terminal escape interpretation.
- Changing the grant after approval (for example view-only to input) requires
  a new prompt. A session cannot silently widen its capabilities.
- A persistent, non-hideable banner is shown for the whole session, with a
  global disconnect hotkey and a tray “Disconnect now” action that tears down
  capture and input within one second.
- On X11 the prompt is explicitly labelled as not a security boundary against
  other local processes (ADR 0003).

### Unattended access

Phase 1 ships attended sessions only. This section defines the contract that
must be implemented and tested before unattended access is exposed in Phase 2.

- Unattended access is opt-in per viewer and off by default.
- Enabling it requires a host-local confirmation (typing the host account
  password through the OS authentication agent, or an equivalent
  physical-presence check) and is refused entirely on X11.
- On Wayland, persisted portal grants use `persist_mode` and `restore_token`
  only for an explicitly enrolled unattended viewer. Tokens are single-use,
  rotated on every session, treated as secrets, and deleted on revocation.
- The UI and audit log show when unattended access is enabled and for which
  viewer fingerprints.
- The greeter/login screen is out of scope for Phase 1. Unattended means
  “after the user has logged in”.

### Rotation, revocation, and recovery

- Rotation: a new key is signed by the old key **and** confirmed locally on
  the host. The old key remains valid only for rotation messages for 24 hours,
  then is rejected for all sessions.
- Revocation: “revoke this device” and “revoke all devices” are available from
  the host UI and tray. Revocation is checked at session start and at least
  every 5 seconds during a session. Revocation terminates an active session
  within 5 seconds, deletes any persisted portal token for that viewer, and
  emits an audit event.
- Revoking all devices also clears all persisted portal grants and requires a
  fresh portal interaction for the next session.
- Recovery is local: a lost viewer key requires re-pairing. There is no
  “email a recovery link” flow, because that would turn the account system
  into a single point of compromise.
- Enrollment, rotation, revocation, and failed attempts are audited
  (`docs/LOGGING.md`).

## Alternatives considered

### Password or VNC Authentication

Passwords are phishable, reused, and brute-forceable; VNC Authentication uses
DES and is explicitly weak in RFC 6143. Rejected.

### Public-CA client certificates

Requires an account or enterprise PKI, adds a CA trust dependency, and does
not solve enrollment. Rejected for Phase 1; could be an enterprise option
later.

### Trust on first use without a code

One click and the key is pinned. This is exactly the consent-phishing and
MITM path the threat model warns about. Rejected.

### Coordination-service-issued authorization tokens

Makes the service a fleet-wide single point of compromise and lets an account
takeover control every host. Rejected; the service may only assert routing
and freshness.

### WebAuthn/passkeys for viewer identity

Useful later, but adds platform authenticator dependencies and does not
replace device pinning for unattended hosts. Deferred.

## Trade-offs

- Pairing requires the user to read and type a code. That is intentional
  friction for a remote-control capability.
- Self-signed pinned certificates are not WebPKI; users must understand
  fingerprints.
- Recovery is manual and local. This is safer but less convenient.
- Rate limits can frustrate legitimate support users; the cooldown is visible
  and logged.

## Consequences

- There is no account system in Phase 1, and no server-side authorization
  decision.
- The host UI becomes a security-critical component: it displays identity,
  capabilities, and consent, and it owns the kill switch.
- Tests must cover pairing attempts, expired codes, replay, revoked keys,
  capability narrowing, prompt sanitisation, and revocation latency.
- A future enterprise SSO or account feature must not weaken the host-local
  authorization invariant.
