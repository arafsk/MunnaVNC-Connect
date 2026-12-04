//! Bounded framing for every post-TLS application message.
//!
//! Layout (12 bytes, big-endian):
//!
//! ```text
//! magic  u8[4]  "MVNC"
//! version u16   1
//! kind    u8    FrameKind
//! flags   u8    reserved, must be zero
//! length  u32   payload length, at most MAX_MESSAGE_LEN
//! ```

use crate::codec::{Reader, Writer};
use crate::error::ProtocolError;
use crate::limits::{FRAME_HEADER_LEN, MAX_MESSAGE_LEN, PROTOCOL_MAGIC, PROTOCOL_VERSION};

/// Which inner protocol a frame carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// Session handshake message (`Hello`, `HelloAck`, `ConsentRecord`, ...).
    Handshake = 1,
    /// RFB profile message (`SetEncodings`, `FramebufferUpdate`, ...).
    Rfb = 2,
    /// Reserved for future control messages such as keepalive.
    Control = 3,
}

impl TryFrom<u8> for FrameKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Handshake),
            2 => Ok(Self::Rfb),
            3 => Ok(Self::Control),
            other => Err(ProtocolError::UnknownMessageKind(other)),
        }
    }
}

/// A decoded frame borrowing its payload from the input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    pub kind: FrameKind,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    pub const fn new(kind: FrameKind, payload: &'a [u8]) -> Self {
        Self {
            kind,
            flags: 0,
            payload,
        }
    }
}

/// Parse one frame from the front of `input`.
///
/// Returns the frame and the number of bytes consumed. The caller may pass a
/// larger stream buffer; only one frame is consumed. A declared payload that
/// is larger than the input is an `UnexpectedEof`, never a partial frame.
pub fn decode_frame(input: &[u8]) -> Result<(Frame<'_>, usize), ProtocolError> {
    if input.len() < FRAME_HEADER_LEN {
        return Err(ProtocolError::UnexpectedEof);
    }

    let mut r = Reader::new(input);
    let magic: [u8; 4] = r.array()?;
    if magic != PROTOCOL_MAGIC {
        return Err(ProtocolError::InvalidMagic);
    }

    let version = r.u16()?;
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(version));
    }

    let kind = FrameKind::try_from(r.u8()?)?;
    let flags = r.u8()?;
    if flags != 0 {
        return Err(ProtocolError::Malformed("frame flags must be zero"));
    }

    let length = r.u32()? as usize;
    if length > MAX_MESSAGE_LEN {
        return Err(ProtocolError::MessageTooLarge {
            declared: length as u64,
            limit: MAX_MESSAGE_LEN,
        });
    }

    let payload = r.take(length)?;
    Ok((
        Frame {
            kind,
            flags,
            payload,
        },
        r.offset(),
    ))
}

/// Encode a frame. The caller is responsible for keeping `payload` within
/// `MAX_MESSAGE_LEN`; this helper refuses larger payloads rather than
/// silently truncating.
pub fn encode_frame(kind: FrameKind, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > MAX_MESSAGE_LEN {
        return Err(ProtocolError::MessageTooLarge {
            declared: payload.len() as u64,
            limit: MAX_MESSAGE_LEN,
        });
    }

    let mut w = Writer::with_capacity(FRAME_HEADER_LEN + payload.len());
    w.bytes(&PROTOCOL_MAGIC);
    w.u16(PROTOCOL_VERSION);
    w.u8(kind as u8);
    w.u8(0);
    w.u32(payload.len() as u32);
    w.bytes(payload);
    Ok(w.into_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let encoded = encode_frame(FrameKind::Handshake, &[1, 2, 3]).unwrap();
        let (frame, used) = decode_frame(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(frame.kind, FrameKind::Handshake);
        assert_eq!(frame.flags, 0);
        assert_eq!(frame.payload, &[1, 2, 3]);
    }

    #[test]
    fn empty_payload_is_valid() {
        let encoded = encode_frame(FrameKind::Control, &[]).unwrap();
        let (frame, used) = decode_frame(&encoded).unwrap();
        assert_eq!(used, FRAME_HEADER_LEN);
        assert!(frame.payload.is_empty());
    }

    #[test]
    fn trailing_bytes_are_left_for_the_next_frame() {
        let mut bytes = encode_frame(FrameKind::Rfb, &[9]).unwrap();
        bytes.extend_from_slice(&encode_frame(FrameKind::Control, &[7]).unwrap());
        let (first, used) = decode_frame(&bytes).unwrap();
        assert_eq!(first.payload, &[9]);
        let (second, _) = decode_frame(&bytes[used..]).unwrap();
        assert_eq!(second.kind, FrameKind::Control);
        assert_eq!(second.payload, &[7]);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = encode_frame(FrameKind::Rfb, &[]).unwrap();
        bytes[0] = b'X';
        assert_eq!(decode_frame(&bytes), Err(ProtocolError::InvalidMagic));
    }

    #[test]
    fn rejects_bad_version() {
        let mut bytes = encode_frame(FrameKind::Rfb, &[]).unwrap();
        bytes[4..6].copy_from_slice(&99_u16.to_be_bytes());
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn rejects_non_zero_flags() {
        let mut bytes = encode_frame(FrameKind::Rfb, &[]).unwrap();
        bytes[7] = 1;
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::Malformed("frame flags must be zero"))
        );
    }

    #[test]
    fn rejects_declared_length_over_limit_before_slicing() {
        let mut bytes = encode_frame(FrameKind::Rfb, &[]).unwrap();
        bytes[8..12].copy_from_slice(&(MAX_MESSAGE_LEN as u32 + 1).to_be_bytes());
        assert!(matches!(
            decode_frame(&bytes),
            Err(ProtocolError::MessageTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_truncated_payload() {
        let mut bytes = encode_frame(FrameKind::Rfb, &[1, 2, 3]).unwrap();
        bytes.pop();
        assert_eq!(decode_frame(&bytes), Err(ProtocolError::UnexpectedEof));
    }

    #[test]
    fn rejects_unknown_kind() {
        let mut bytes = encode_frame(FrameKind::Rfb, &[]).unwrap();
        bytes[6] = 200;
        assert_eq!(
            decode_frame(&bytes),
            Err(ProtocolError::UnknownMessageKind(200))
        );
    }
}
