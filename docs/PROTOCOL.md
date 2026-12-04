# MunnaVNC protocol (draft)

- Status: M1 subset implemented; protocol review still required
- Date: 2026-12-04
- Related: ADR 0004, ADR 0005, ADR 0006
- Codec: `crates/munnavnc-protocol`

This document is the working specification for the Phase 1 session. It is
deliberately narrow: one viewer, one host, view-only or input, LAN only.

## 1. Layers

```
TCP (LAN) or relay tunnel (Phase 3)
└── TLS 1.3, ALPN "munnavnc-session/1", pinned Ed25519 device certs
    └── MunnaVNC session handshake (Hello, capabilities, consent record)
        └── MunnaVNC RFB Profile 1 (framebuffer, pointer, keyboard)
```

No application message is sent before the session handshake completes.
There is no RFB ProtocolVersion or SecurityTypes exchange.

### 1.1 Framing

Every post-TLS application message is framed. The 12-byte header is
big-endian:

```
u8[4] magic = "MVNC"
u16   version = 1
u8    kind: 1=handshake, 2=RFB profile, 3=control
u8    flags: must be 0
u32   payload length, at most 64 MiB
```

The length is validated before allocation or slicing. An unknown `kind`,
non-zero flags, or an oversized length is fatal. The M1 codec lives in
`crates/munnavnc-protocol/src/frame.rs`; the async reader/writer lives in
`crates/munnavnc-session/src/transport.rs`.

## 2. Session handshake

```
viewer                                         host
  |---- TCP connect ----------------------------->|
  |<--- TLS 1.3 handshake (mutual pinning) ----->|
  |---- Hello {version, nonce, caps, cb} ------->|
  |<--- HelloAck {version, nonce, caps, cb} -----|
  |<--- ConsentRecord (attended) or Grant -------|
  |---- Ready ---------------------------------->|
  |<--- ServerInit ------------------------------|
  |---- SetEncodings ---------------------------->|
  |---- FramebufferUpdateRequest ---------------->|
```

- `cb` is the TLS exporter value for label `EXPORTER-MunnaVNC-session-v1`.
- Both sides compute
  `transcript = SHA-256("munnavnc-session-v1" || cb || viewer_nonce ||
  host_nonce || canonical_caps)`.
- A mismatch is a fatal protocol error.
- The host signs the consent record with its device key. The viewer verifies
  the signature and that the record’s `transcript` equals its own.
- The viewer sends `Ready` only after verifying the record.

## 3. Capabilities

| Bit | Name | Phase 1 |
|---|---|---|
| 0 | `view` | Required |
| 1 | `input` | Optional, consent required |
| 2 | `clipboard_read` | Reserved, denied |
| 3 | `clipboard_write` | Reserved, denied |
| 4 | `file_send` | Reserved, denied |
| 5 | `file_receive` | Reserved, denied |
| 6 | `multi_monitor` | Reserved, denied |
| 7 | `audio` | Reserved, denied |

Bit 31 is the critical flag; bits 0–30 are capability identifiers. Unknown
capabilities are ignored only when the critical flag is clear. An unknown
critical capability aborts the session. The negotiated set is the
intersection of what the viewer requests, what the host supports, and what the
local enrollment grant allows.

## 4. Messages

All multi-byte integers are big-endian, matching RFB. The session handshake
uses the compact binary encoding defined in `munnavnc-protocol`.

### 4.1 Handshake messages

```
Hello        type=1, u16 version, u8[32] nonce, u32 caps, u8[32] channel_binding
HelloAck     type=2, u16 version, u8[32] nonce, u32 caps, u8[32] channel_binding
ConsentRecord type=3, u16 len, fixed binary body, u8[64] signature
Ready        type=4
Error        type=5, u8 code, u16 len, UTF-8 message
```

The consent record body is a fixed binary layout, not a self-describing
format:

```
u16 version
u8[32] session_id
u8[32] viewer_key
u8[32] host_key
u32 capabilities
u8 monitor_count
u32 monitor_ids[monitor_count]
u64 issued_at
u64 expires_at
u8[32] transcript_hash
```

`signature` is Ed25519 over `"munnavnc-consent-v1" || body`. All integers are
big-endian. A body whose length does not match `monitor_count` is rejected
before signature verification.

### 4.2 Framebuffer messages (RFB profile)

Client to server:

| Type | Message | Notes |
|---|---|---|
| 2 | `SetEncodings` | u16 count, then i32 encodings |
| 3 | `FramebufferUpdateRequest` | incremental flag, x, y, w, h |
| 4 | `KeyEvent` | down flag, keysym; input capability only |
| 5 | `PointerEvent` | button mask, x, y; input capability only |
| 6 | `ClientCutText` | disabled in Phase 1 |

Server to client:

| Type | Message | Notes |
|---|---|---|
| 0 | `FramebufferUpdate` | u16 rect count, then rects |
| 1 | `ServerInit` | u16 width, u16 height, u32 name length, UTF-8 name |
| 2 | `Bell` | rate-limited |
| 3 | `ServerCutText` | disabled in Phase 1 |
| 255 | `Error` | profile extension; closes the session |

`ServerInit` is sent immediately after `Ready`, before `SetEncodings`. The M1
pixel format is fixed: 32 bpp, depth 24, little-endian, red shift 16, green 8,
blue 0. A desktop name is at most 64 bytes and must not contain control
characters.

### 4.3 Encodings

| Number | Encoding | Phase 1 |
|---|---|---|
| 0 | Raw | Required |
| 1 | CopyRect | Required |
| 16 | ZRLE | Required |
| -239 | Cursor | Optional |
| -223 | DesktopSize | Required |
| -308 | ExtendedDesktopSize | Phase 2 |

Tight, JPEG, H.264, and private RealVNC/TigerVNC encodings are not used.

## 5. Pixel format

32 bpp, depth 24, true colour, little-endian. Red shift 16, green 8, blue 0.
No colour-map messages. The host chooses the format; the viewer does not
request a change in Phase 1.

## 6. Limits

| Limit | Value |
|---|---|
| Framebuffer pixels | 33,554,432 |
| Single rectangle pixels | 16,777,216 |
| Rectangles per update | 4,096 |
| ZRLE payload | 32 MiB |
| CutText payload (when enabled) | 256 KiB |
| Desktop name | 64 bytes, sanitised |
| Any message | 64 MiB hard cap, per-type caps above |
| Handshake message | 1 KiB |
| Consent body | 215 bytes |
| In-flight framebuffer requests | 1 per view |

Lengths are validated before allocation. A violation is `Error(protocol)`.

## 7. State machine

```
Idle
 └─ Connecting
     └─ Authenticating
         └─ AwaitingConsent (attended)
             └─ Active
                 └─ Closing
                     └─ Closed
```

Unattended sessions move from `Authenticating` to `Active` without
`AwaitingConsent`, but only when the host has an explicit, locally confirmed
unattended enrollment for that viewer.

Transitions to `Closing` on: disconnect, protocol error, consent denial or
revocation, device revocation, lock/logout/VT switch, portal close, PipeWire
stream end, keepalive timeout, or failed key re-validation.

## 8. Error codes

| Code | Name | Meaning |
|---|---|---|
| 0x01 | `protocol` | Malformed or out-of-order message |
| 0x02 | `unsupported` | Unsupported version, capability, or encoding |
| 0x03 | `unauthorized` | Peer key not enrolled or grant insufficient |
| 0x04 | `consent_denied` | Local user denied or timed out |
| 0x05 | `revoked` | Device or session revoked |
| 0x06 | `locked` | Host is locked or session is ending |
| 0x07 | `rate_limited` | Too many attempts or messages |
| 0x08 | `internal` | Host-side failure; no detail leaked |

Error text is sanitised, at most 512 bytes, and never contains secrets,
paths, or peer-controlled markup.

## 9. Versioning

- `version` is `1` for Phase 1.
- Unknown non-critical capabilities are ignored; unknown critical
  capabilities, message types, or encodings abort.
- A change to message numbers, limits, or the handshake is a version change.
- The profile is documented publicly; any private encoding number requires a
  public spec and IANA registration before use.

## 10. Test vectors

Golden vectors live in `crates/munnavnc-protocol/tests/vectors/` once the
workspace exists. They cover:

- handshake transcript and consent-record signature;
- each RFB message with boundary values;
- ZRLE and CopyRect rectangles;
- malformed lengths, unknown types, and error responses.

Vectors are reviewed like code; changing one requires a protocol version
note.
