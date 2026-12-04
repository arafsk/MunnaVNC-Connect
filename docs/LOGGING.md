# Security event logging

- Status: Draft
- Date: 2026-12-04
- Related: ADR 0006, ADR 0007, `security/ACCEPTANCE_CRITERIA_PHASE1.md`

## Goals

- Make support-session abuse reconstructable.
- Record every authorization decision, consent decision, and capability
  change.
- Never store screen content, clipboard content, file contents, keys, or
  tokens.
- Make tampering or truncation detectable.

## Format

One JSON object per line (JSONL), UTF-8, append-only. Each record has:

| Field | Type | Notes |
|---|---|---|
| `seq` | u64 | Monotonic per host; gaps are a tamper signal |
| `time` | RFC 3339 UTC | Millisecond precision |
| `event` | string | From the list below |
| `severity` | `info` / `warn` / `error` | |
| `session_id` | string or null | Random, not derived from keys |
| `peer_fingerprint` | string or null | `ed25519:...` |
| `peer_label` | string or null | Sanitised, max 64 bytes |
| `source_addr` | string or null | Redactable by policy |
| `capabilities` | array of strings | Negotiated set |
| `monitors` | array of strings | Stable monitor IDs |
| `result` | `allow` / `deny` / `error` | |
| `detail` | object | Event-specific, no secrets |
| `prev_hash` | hex string | Hash of the previous record |
| `hmac` | hex string | HMAC over the canonical record with a local key |

The HMAC key is stored in the OS keyring. If it is unavailable, the host uses
a `0600` key file and logs a warning. A missing or invalid chain causes the
host to mark the log as unverified and emit a `log_integrity_failure` event.

## Required events

| Event | When | Required detail |
|---|---|---|
| `host_start` | Host starts | version, untrusted_local_session, keyring status |
| `enroll_started` | Pairing begins | host fingerprint, expiry |
| `enroll_succeeded` | Pairing completes | viewer fingerprint, label, capabilities |
| `enroll_rejected` | Bad/expired code | reason, attempts |
| `enroll_bruteforce` | Attempt cap hit | source, cooldown |
| `key_rotated` | Rotation | old/new fingerprint, signer |
| `device_revoked` | Revocation | fingerprint, active session id |
| `all_devices_revoked` | Revoke all | count |
| `consent_shown` | Prompt displayed | fingerprint, capabilities, monitors, source |
| `consent_accepted` | User accepts | same as shown, plus confirmation method |
| `consent_denied` | User denies or timeout | reason |
| `session_started` | Active | session id, capabilities, monitors, transport |
| `session_ended` | Closed | reason, duration, bytes |
| `capability_denied` | Peer requests more than granted | requested, granted |
| `input_granted` / `input_revoked` | Input changes | session id |
| `capture_started` / `capture_stopped` | Capture lifecycle | backend, monitors |
| `portal_grant_refused` | Portal denies | reason |
| `portal_grant_revoked` | Portal closes | reason |
| `lock_detected` | Lock/logout/VT switch | session id, action |
| `rate_limited` | Limit hit | dimension, value |
| `auth_failed` | Bad key/signature/token | reason, source |
| `token_rejected` | Bad/expired/replayed assertion | reason |
| `relay_connected` / `relay_disconnected` | Relay lifecycle | routing id, bytes |
| `log_integrity_failure` | Chain check fails | first bad seq |
| `config_changed` | Security-relevant config | key, old/new (no secrets) |

## Never log

- Screen pixels, thumbnails, or frame hashes that could identify content.
- Clipboard content or file contents.
- Private keys, session keys, tokens, `restore_token`s, pairing codes.
- Passwords or authentication secrets.
- Full file paths outside an approved transfer root.
- Peer-supplied text without sanitisation.

## Retention and access

- Default retention: 30 days for a self-hosted host; configurable.
- Files are `0600` in a `0700` directory, rotated by size and date.
- Only the local user (and an explicitly configured operator endpoint) can
  read them.
- A hosted service must publish its retention and access policy before
  launch.

## Tamper evidence

- Hash chain: `prev_hash = SHA-256(previous canonical record)`.
- HMAC: `HMAC-SHA-256(key, canonical record without hmac)`.
- On startup, verify the chain from the last known anchor. A break or a
  sequence gap marks the log unverified.
- A same-UID attacker can delete the whole log. This is a known limitation
  (`security/SECURITY_LIMITATIONS.md`); shipping logs off-host is future work.
