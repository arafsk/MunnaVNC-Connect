//! Protocol limits. These are normative defaults from ADR 0005.

/// Largest framed application message accepted by the codec.
pub const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

/// Largest framebuffer in pixels (for example 7680x4320).
pub const MAX_FRAMEBUFFER_PIXELS: u32 = 33_554_432;

/// Largest single rectangle in pixels.
pub const MAX_RECT_PIXELS: u32 = 16_777_216;

/// Largest number of rectangles in one update.
pub const MAX_RECTS: usize = 4_096;

/// Largest ZRLE payload accepted by the profile.
pub const MAX_ZRLE_LEN: usize = 32 * 1024 * 1024;

/// Largest cut-text payload accepted when the capability is enabled.
pub const MAX_CUT_TEXT_LEN: usize = 256 * 1024;

/// Largest desktop name in bytes.
pub const MAX_DESKTOP_NAME_LEN: usize = 64;

/// Largest number of encodings a client may advertise.
pub const MAX_ENCODINGS: usize = 64;

/// Largest number of monitors in a consent record.
pub const MAX_MONITORS: usize = 16;

/// Largest protocol error text in bytes.
pub const MAX_ERROR_TEXT_LEN: usize = 512;

/// Largest handshake message accepted by the session codec.
pub const MAX_HANDSHAKE_LEN: usize = 1024;

/// Largest consent-record body: base layout plus the monitor-ID array.
pub const MAX_CONSENT_BODY_LEN: usize = 2 + 32 + 32 + 32 + 4 + 1 + 8 + 8 + 32 + 4 * 16;

/// Protocol magic for framed messages.
pub const PROTOCOL_MAGIC: [u8; 4] = *b"MVNC";

/// Phase 1 protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Frame header length: magic, version, kind, flags, payload length.
pub const FRAME_HEADER_LEN: usize = 12;
