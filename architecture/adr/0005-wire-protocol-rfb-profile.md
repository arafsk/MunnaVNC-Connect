# ADR 0005: Wire protocol — RFB 3.8 message profile

- Status: Accepted
- Date: 2026-12-04
- Deciders: MunnaVNC maintainers
- Related: ADR 0004, ADR 0006, ADR 0010

## Context

MunnaVNC needs a framebuffer-update and input-event protocol for Phase 1. The
options are to adopt an established protocol, to define a new one, or to use a
media stack (WebRTC) that does not itself define remote-desktop semantics.

RFB (RFC 6143) is the only widely implemented open protocol that already
defines framebuffer updates, pixel formats, pointer and keyboard events, and
cut text. Its weaknesses are also well known: RFC 6143 is Informational, the
classic VNC authentication uses DES and is cryptographically weak, the
ProtocolVersion/SecurityTypes negotiation is downgradeable, and TLS/VeNCrypt
extensions are not IETF standards.

Adopting stock RFB would therefore conflict with the project's authentication
and consent requirements. Inventing a fully new protocol would conflict with
the instruction to prefer established standards. This ADR takes the middle
path: reuse RFB's **message semantics** inside the authenticated session from
ADR 0004, and remove RFB's own security negotiation entirely.

## Decision

### Profile name and compatibility statement

The Phase 1 protocol is **MunnaVNC RFB Profile 1 (MRP/1)**. It is a strict
subset of RFB 3.8 messages carried inside the MunnaVNC session layer.

MRP/1 is **not** stock VNC and does not claim interoperability with TigerVNC,
RealVNC, noVNC, or macOS Screen Sharing. It deliberately omits:

- the `RFB 003.008` ProtocolVersion exchange;
- the SecurityTypes list and all RFB security types, including `None` (1) and
  `VNC Authentication` (2);
- VeNCrypt and all TLS-inside-RFB negotiation;
- the ServerInit/ClientInit messages in their RFB positions.

Authentication, encryption, and version negotiation happen in the session
layer (ADR 0004) before any RFB message is sent. A peer that sends an RFB
version string or a security-type list is treated as a protocol error.

### Message set for Phase 1

Client to server:

| Message | Type | Phase 1 use |
|---|---|---|
| `SetEncodings` | 2 | Advertise supported encodings; host selects the intersection |
| `FramebufferUpdateRequest` | 3 | Incremental and full updates, one outstanding request per view |
| `KeyEvent` | 4 | Keysym-based input, only with the `input` capability |
| `PointerEvent` | 5 | Absolute pointer position and buttons, only with `input` |
| `ClientCutText` | 6 | Disabled in Phase 1; reserved for ADR 0010 |

Server to client:

| Message | Type | Phase 1 use |
|---|---|---|
| `FramebufferUpdate` | 0 | Raw, CopyRect, ZRLE rectangles, cursor, desktop size |
| `SetColourMapEntries` | 1 | Not used (true colour only) |
| `Bell` | 2 | Optional, rate-limited |
| `ServerCutText` | 3 | Disabled in Phase 1; reserved for ADR 0010 |

Encodings:

- Raw (0), CopyRect (1), ZRLE (16), Cursor (-239), DesktopSize (-223).
- No Tight, no JPEG, no H.264, and no private RealVNC/TigerVNC encodings in
  Phase 1. Any later encoding needs a public specification and IANA
  registration before use.
- Unknown encodings are ignored; a client must still accept Raw.

### Pixel format

- 32 bits per pixel, depth 24, true colour, little-endian.
- Red shift 16, green shift 8, blue shift 0; no colour-map messages.
- The host chooses the format and sends it in the first framebuffer update
  metadata (profile `ServerInit` equivalent). The viewer must not request a
  format change in Phase 1.

### Handshake (profile-level)

After the session layer is active, the host sends a single `ServerInit`
message containing width, height, pixel format, desktop name length, and a
sanitised desktop name (max 64 bytes, no control or bidi characters). The
viewer sends `SetEncodings` and then `FramebufferUpdateRequest`.

Both sides enforce a maximum of one in-flight framebuffer request per view and
a bounded update queue. There is no unbounded buffering.

### Limits (normative defaults)

| Limit | Value |
|---|---|
| Maximum framebuffer width × height | 33,554,432 pixels (e.g. 7680×4320) |
| Maximum single rectangle area | 16,777,216 pixels |
| Maximum rectangles per update | 4,096 |
| Maximum ZRLE payload | 32 MiB |
| Maximum CutText payload (when enabled) | 256 KiB |
| Maximum desktop name | 64 bytes, UTF-8, sanitised |
| Maximum message size (any type) | 64 MiB, with per-type caps above |

Exceeding a limit is a typed protocol error, not a panic and not a partial
allocation. Length fields are validated before allocation.

### Errors

RFB has no error message. MRP/1 adds one profile message, `Error` (type 255),
sent before closing:

```
u8  255
u8  code
u16 message_length
u8  message[message_length]   // UTF-8, sanitised, max 512 bytes
```

Codes: `0x01 protocol`, `0x02 unsupported`, `0x03 unauthorized`,
`0x04 consent_denied`, `0x05 revoked`, `0x06 locked`, `0x07 rate_limited`,
`0x08 internal`. Error text never contains secrets, paths, or peer-controlled
markup.

### Capabilities

Capabilities are negotiated in the session layer, not in RFB messages:

`view`, `input`, `clipboard_read`, `clipboard_write`, `file_send`,
`file_receive`, `multi_monitor`, `audio` (reserved).

Phase 1 grants `view` and optionally `input`. Everything else is denied.
The host enforces the grant by not creating the corresponding handler, never
by hiding viewer UI.

## Alternatives considered

### Stock RFB 3.8 with TLS security type

Would allow third-party viewers, but inherits downgradeable security-type
negotiation and the legacy VNC authentication path. It also makes it easy to
ship an insecure compatibility mode. Rejected for Phase 1. A future explicit
interop adapter may implement RFB security type 18 behind a separate opt-in
ADR, with VNC Authentication still disabled.

### A new binary protocol

Gives exact control, but duplicates well-understood framebuffer and input
semantics and is a proprietary protocol. Rejected.

### WebRTC data channels with a new message schema

Deferred. The RFB message set can be carried over a reliable data channel
later if the transport ADR changes.

### RDP or SPICE

RDP server complexity on Linux is very high; SPICE is oriented to virtual
machines. Neither fits a Phase 1 Linux desktop host.

## Trade-offs

- No stock VNC interoperability. This is a deliberate security choice, not an
  accident. Documentation must say so.
- ZRLE is CPU-heavy at 4K. Phase 1 targets 1080p30 on a LAN; a media path is
  future work.
- A profile-specific `Error` message and handshake are small extensions that
  need their own spec and tests.
- CopyRect and ZRLE are more implementation work than Raw, but Raw alone is
  not usable at desktop resolutions on a LAN.

## Consequences

- `munnavnc-protocol` is a pure, fuzzable library with golden vectors and no
  I/O.
- The viewer and host can be tested without a display server.
- Interoperability claims are limited to “MunnaVNC RFB Profile 1”.
- Any change to message numbers or limits is a protocol version change.
