//! MunnaVNC RFB Profile 1 message codec.
//!
//! This profile reuses RFB 3.8 message numbers and pixel layout for the
//! framebuffer plane but deliberately has no `ProtocolVersion` exchange, no
//! security-types negotiation, and no VNC authentication. It is not a stock
//! VNC dialect.

use crate::codec::{Reader, Writer};
use crate::error::ProtocolError;
use crate::limits::{
    MAX_CUT_TEXT_LEN, MAX_ENCODINGS, MAX_FRAMEBUFFER_PIXELS, MAX_MESSAGE_LEN, MAX_RECT_PIXELS,
    MAX_RECTS, MAX_ZRLE_LEN,
};
use crate::session_msg::ErrorCode;

pub const ENCODING_RAW: i32 = 0;
pub const ENCODING_COPY_RECT: i32 = 1;
pub const ENCODING_ZRLE: i32 = 16;
pub const ENCODING_CURSOR: i32 = -239;
pub const ENCODING_DESKTOP_SIZE: i32 = -223;
pub const ENCODING_EXTENDED_DESKTOP_SIZE: i32 = -308;

/// Encodings this implementation understands in Phase 1.
pub const SUPPORTED_ENCODINGS: [i32; 4] = [
    ENCODING_RAW,
    ENCODING_COPY_RECT,
    ENCODING_ZRLE,
    ENCODING_DESKTOP_SIZE,
];

/// A single framebuffer rectangle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rectangle {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub encoding: RectangleEncoding,
}

impl Rectangle {
    pub const fn pixel_count(&self) -> u32 {
        self.width as u32 * self.height as u32
    }

    fn validate_geometry(&self) -> Result<(), ProtocolError> {
        if self.width == 0 || self.height == 0 {
            return Err(ProtocolError::Malformed("zero-sized rectangle"));
        }
        if self.pixel_count() > MAX_RECT_PIXELS {
            return Err(ProtocolError::LimitExceeded("rectangle pixels"));
        }
        Ok(())
    }
}

/// Rectangle payload by encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RectangleEncoding {
    /// 32 bpp pixels, `width * height * 4` bytes.
    Raw(Vec<u8>),
    /// Copy pixels from another position in the same framebuffer.
    CopyRect { src_x: u16, src_y: u16 },
    /// ZRLE payload, including its self-describing header.
    Zrle(Vec<u8>),
    /// New desktop size; no additional payload.
    DesktopSize,
}

impl RectangleEncoding {
    pub const fn encoding_number(&self) -> i32 {
        match self {
            Self::Raw(_) => ENCODING_RAW,
            Self::CopyRect { .. } => ENCODING_COPY_RECT,
            Self::Zrle(_) => ENCODING_ZRLE,
            Self::DesktopSize => ENCODING_DESKTOP_SIZE,
        }
    }
}

/// `ServerInit` is the first profile message after `Ready`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInit {
    pub width: u16,
    pub height: u16,
    pub name: String,
}

/// Client to server messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMessage {
    SetEncodings {
        encodings: Vec<i32>,
    },
    FramebufferUpdateRequest {
        incremental: bool,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    },
    KeyEvent {
        down: bool,
        keysym: u32,
    },
    PointerEvent {
        mask: u8,
        x: u16,
        y: u16,
    },
    ClientCutText {
        text: Vec<u8>,
    },
}

/// Server to client messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    ServerInit(ServerInit),
    FramebufferUpdate { rects: Vec<Rectangle> },
    Bell,
    ServerCutText { text: Vec<u8> },
    Error { code: ErrorCode, message: String },
}

impl ClientMessage {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::SetEncodings { encodings } => {
                if encodings.len() > MAX_ENCODINGS || encodings.len() > u16::MAX as usize {
                    return Err(ProtocolError::LimitExceeded("encoding count"));
                }
                let mut w = Writer::with_capacity(3 + 4 * encodings.len());
                w.u8(2);
                w.u16(encodings.len() as u16);
                for encoding in encodings {
                    w.i32(*encoding);
                }
                Ok(w.into_vec())
            }
            Self::FramebufferUpdateRequest {
                incremental,
                x,
                y,
                width,
                height,
            } => {
                validate_request(*width, *height)?;
                let mut w = Writer::with_capacity(10);
                w.u8(3);
                w.bool(*incremental);
                w.u16(*x);
                w.u16(*y);
                w.u16(*width);
                w.u16(*height);
                Ok(w.into_vec())
            }
            Self::KeyEvent { down, keysym } => {
                let mut w = Writer::with_capacity(8);
                w.u8(4);
                w.bool(*down);
                w.zeros(2);
                w.u32(*keysym);
                Ok(w.into_vec())
            }
            Self::PointerEvent { mask, x, y } => {
                let mut w = Writer::with_capacity(6);
                w.u8(5);
                w.u8(*mask);
                w.u16(*x);
                w.u16(*y);
                Ok(w.into_vec())
            }
            Self::ClientCutText { text } => {
                if text.len() > MAX_CUT_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("cut text"));
                }
                let mut w = Writer::with_capacity(8 + text.len());
                w.u8(6);
                w.zeros(3);
                w.u32(text.len() as u32);
                w.bytes(text);
                Ok(w.into_vec())
            }
        }
    }

    pub fn decode(input: &[u8]) -> Result<(Self, usize), ProtocolError> {
        let mut r = Reader::new(input);
        let kind = r.u8()?;
        let message = match kind {
            2 => {
                let count = r.u16()? as usize;
                if count > MAX_ENCODINGS {
                    return Err(ProtocolError::LimitExceeded("encoding count"));
                }
                let mut encodings = Vec::with_capacity(count);
                for _ in 0..count {
                    encodings.push(r.i32()?);
                }
                Self::SetEncodings { encodings }
            }
            3 => {
                let incremental = r.bool()?;
                let x = r.u16()?;
                let y = r.u16()?;
                let width = r.u16()?;
                let height = r.u16()?;
                validate_request(width, height)?;
                Self::FramebufferUpdateRequest {
                    incremental,
                    x,
                    y,
                    width,
                    height,
                }
            }
            4 => {
                let down = r.bool()?;
                let _padding = r.take(2)?;
                Self::KeyEvent {
                    down,
                    keysym: r.u32()?,
                }
            }
            5 => Self::PointerEvent {
                mask: r.u8()?,
                x: r.u16()?,
                y: r.u16()?,
            },
            6 => {
                let _padding = r.take(3)?;
                let len = r.u32()? as usize;
                if len > MAX_CUT_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("cut text"));
                }
                Self::ClientCutText {
                    text: r.take(len)?.to_vec(),
                }
            }
            other => return Err(ProtocolError::UnknownMessageKind(other)),
        };
        Ok((message, r.offset()))
    }
}

impl ServerMessage {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::ServerInit(init) => {
                if init.name.len() > crate::limits::MAX_DESKTOP_NAME_LEN {
                    return Err(ProtocolError::LimitExceeded("desktop name"));
                }
                let mut w = Writer::with_capacity(1 + 4 + 4 + init.name.len());
                w.u8(1);
                w.u16(init.width);
                w.u16(init.height);
                w.u32(init.name.len() as u32);
                w.bytes(init.name.as_bytes());
                Ok(w.into_vec())
            }
            Self::FramebufferUpdate { rects } => {
                if rects.len() > MAX_RECTS || rects.len() > u16::MAX as usize {
                    return Err(ProtocolError::LimitExceeded("rectangle count"));
                }
                let mut w = Writer::with_capacity(4 + rects.len() * 12);
                w.u8(0);
                w.u8(0);
                w.u16(rects.len() as u16);
                for rect in rects {
                    rect.validate_geometry()?;
                    w.u16(rect.x);
                    w.u16(rect.y);
                    w.u16(rect.width);
                    w.u16(rect.height);
                    w.i32(rect.encoding.encoding_number());
                    match &rect.encoding {
                        RectangleEncoding::Raw(pixels) => {
                            let expected = rect.pixel_count() as usize * 4;
                            if pixels.len() != expected {
                                return Err(ProtocolError::Malformed(
                                    "raw rectangle length does not match geometry",
                                ));
                            }
                            w.bytes(pixels);
                        }
                        RectangleEncoding::CopyRect { src_x, src_y } => {
                            w.u16(*src_x);
                            w.u16(*src_y);
                        }
                        RectangleEncoding::Zrle(payload) => {
                            if payload.len() > MAX_ZRLE_LEN {
                                return Err(ProtocolError::LimitExceeded("ZRLE payload"));
                            }
                            w.u32(payload.len() as u32);
                            w.bytes(payload);
                        }
                        RectangleEncoding::DesktopSize => {}
                    }
                }
                if w.len() > MAX_MESSAGE_LEN {
                    return Err(ProtocolError::MessageTooLarge {
                        declared: w.len() as u64,
                        limit: MAX_MESSAGE_LEN,
                    });
                }
                Ok(w.into_vec())
            }
            Self::Bell => Ok(vec![2]),
            Self::ServerCutText { text } => {
                if text.len() > MAX_CUT_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("cut text"));
                }
                let mut w = Writer::with_capacity(8 + text.len());
                w.u8(3);
                w.zeros(3);
                w.u32(text.len() as u32);
                w.bytes(text);
                Ok(w.into_vec())
            }
            Self::Error { code, message } => {
                if message.len() > crate::limits::MAX_ERROR_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("error text"));
                }
                let mut w = Writer::with_capacity(4 + message.len());
                w.u8(255);
                w.u8(code.as_u8());
                w.u16(message.len() as u16);
                w.bytes(message.as_bytes());
                Ok(w.into_vec())
            }
        }
    }

    pub fn decode(input: &[u8]) -> Result<(Self, usize), ProtocolError> {
        let mut r = Reader::new(input);
        let kind = r.u8()?;
        let message = match kind {
            0 => {
                let _padding = r.u8()?;
                let count = r.u16()? as usize;
                if count > MAX_RECTS {
                    return Err(ProtocolError::LimitExceeded("rectangle count"));
                }
                let mut rects = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    rects.push(decode_rectangle(&mut r)?);
                }
                Self::FramebufferUpdate { rects }
            }
            1 => {
                let width = r.u16()?;
                let height = r.u16()?;
                let name_len = r.u32()? as usize;
                if name_len > crate::limits::MAX_DESKTOP_NAME_LEN {
                    return Err(ProtocolError::LimitExceeded("desktop name"));
                }
                let name_bytes = r.take(name_len)?;
                let name = std::str::from_utf8(name_bytes)
                    .map_err(|_| ProtocolError::InvalidUtf8)?
                    .to_owned();
                if name.chars().any(char::is_control) {
                    return Err(ProtocolError::Malformed(
                        "desktop name contains control characters",
                    ));
                }
                Self::ServerInit(ServerInit {
                    width,
                    height,
                    name,
                })
            }
            2 => Self::Bell,
            3 => {
                let _padding = r.take(3)?;
                let len = r.u32()? as usize;
                if len > MAX_CUT_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("cut text"));
                }
                Self::ServerCutText {
                    text: r.take(len)?.to_vec(),
                }
            }
            255 => {
                let code = ErrorCode::from_u8(r.u8()?)
                    .ok_or(ProtocolError::Malformed("unknown error code"))?;
                let len = r.u16()? as usize;
                if len > crate::limits::MAX_ERROR_TEXT_LEN {
                    return Err(ProtocolError::LimitExceeded("error text"));
                }
                let text = r.take(len)?;
                let message = std::str::from_utf8(text)
                    .map_err(|_| ProtocolError::InvalidUtf8)?
                    .to_owned();
                Self::Error { code, message }
            }
            other => return Err(ProtocolError::UnknownMessageKind(other)),
        };
        Ok((message, r.offset()))
    }
}

fn validate_request(width: u16, height: u16) -> Result<(), ProtocolError> {
    if width == 0 || height == 0 {
        return Err(ProtocolError::Malformed("zero-sized update request"));
    }
    let pixels = width as u32 * height as u32;
    if pixels > MAX_FRAMEBUFFER_PIXELS {
        return Err(ProtocolError::LimitExceeded("framebuffer pixels"));
    }
    Ok(())
}

fn decode_rectangle(r: &mut Reader<'_>) -> Result<Rectangle, ProtocolError> {
    let x = r.u16()?;
    let y = r.u16()?;
    let width = r.u16()?;
    let height = r.u16()?;
    let encoding = r.i32()?;

    let rect = Rectangle {
        x,
        y,
        width,
        height,
        encoding: match encoding {
            ENCODING_RAW => {
                let len = (width as usize)
                    .checked_mul(height as usize)
                    .and_then(|pixels| pixels.checked_mul(4))
                    .ok_or(ProtocolError::LimitExceeded("raw rectangle length"))?;
                RectangleEncoding::Raw(r.take(len)?.to_vec())
            }
            ENCODING_COPY_RECT => RectangleEncoding::CopyRect {
                src_x: r.u16()?,
                src_y: r.u16()?,
            },
            ENCODING_ZRLE => {
                let len = r.u32()? as usize;
                if len > MAX_ZRLE_LEN {
                    return Err(ProtocolError::LimitExceeded("ZRLE payload"));
                }
                RectangleEncoding::Zrle(r.take(len)?.to_vec())
            }
            ENCODING_DESKTOP_SIZE => RectangleEncoding::DesktopSize,
            other => return Err(ProtocolError::UnsupportedEncoding(other)),
        },
    };
    rect.validate_geometry()?;
    Ok(rect)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_encodings_round_trip() {
        let message = ClientMessage::SetEncodings {
            encodings: vec![ENCODING_RAW, ENCODING_ZRLE, ENCODING_COPY_RECT],
        };
        let bytes = message.encode().unwrap();
        let (decoded, used) = ClientMessage::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, message);
    }

    #[test]
    fn update_request_round_trip() {
        let message = ClientMessage::FramebufferUpdateRequest {
            incremental: true,
            x: 10,
            y: 20,
            width: 1920,
            height: 1080,
        };
        let bytes = message.encode().unwrap();
        let (decoded, _) = ClientMessage::decode(&bytes).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn key_and_pointer_round_trip() {
        let key = ClientMessage::KeyEvent {
            down: true,
            keysym: 0x61,
        };
        let (decoded, _) = ClientMessage::decode(&key.encode().unwrap()).unwrap();
        assert_eq!(decoded, key);

        let pointer = ClientMessage::PointerEvent {
            mask: 1,
            x: 5,
            y: 6,
        };
        let (decoded, _) = ClientMessage::decode(&pointer.encode().unwrap()).unwrap();
        assert_eq!(decoded, pointer);
    }

    #[test]
    fn raw_framebuffer_update_round_trip() {
        let message = ServerMessage::FramebufferUpdate {
            rects: vec![Rectangle {
                x: 0,
                y: 0,
                width: 2,
                height: 2,
                encoding: RectangleEncoding::Raw(vec![0x11; 16]),
            }],
        };
        let bytes = message.encode().unwrap();
        let (decoded, used) = ServerMessage::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, message);
    }

    #[test]
    fn copy_rect_desktop_size_and_zrle_round_trip() {
        let message = ServerMessage::FramebufferUpdate {
            rects: vec![
                Rectangle {
                    x: 1,
                    y: 2,
                    width: 3,
                    height: 4,
                    encoding: RectangleEncoding::CopyRect { src_x: 7, src_y: 8 },
                },
                Rectangle {
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                    encoding: RectangleEncoding::DesktopSize,
                },
                Rectangle {
                    x: 0,
                    y: 0,
                    width: 4,
                    height: 4,
                    encoding: RectangleEncoding::Zrle(vec![1, 2, 3]),
                },
            ],
        };
        let bytes = message.encode().unwrap();
        let (decoded, _) = ServerMessage::decode(&bytes).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn raw_rectangle_length_is_validated() {
        let message = ServerMessage::FramebufferUpdate {
            rects: vec![Rectangle {
                x: 0,
                y: 0,
                width: 2,
                height: 2,
                encoding: RectangleEncoding::Raw(vec![0; 15]),
            }],
        };
        assert_eq!(
            message.encode(),
            Err(ProtocolError::Malformed(
                "raw rectangle length does not match geometry"
            ))
        );
    }

    #[test]
    fn decode_rejects_truncated_raw_rectangle() {
        let bytes = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 1, 2, 3];
        assert_eq!(
            ServerMessage::decode(&bytes),
            Err(ProtocolError::UnexpectedEof)
        );
    }

    #[test]
    fn unknown_rectangle_encoding_is_rejected() {
        let bytes = vec![
            0, 0, 0, 1, // update, pad, one rect
            0, 0, 0, 0, // x,y
            0, 1, 0, 1, // w,h
            0, 0, 0, 99, // encoding
        ];
        assert_eq!(
            ServerMessage::decode(&bytes),
            Err(ProtocolError::UnsupportedEncoding(99))
        );
    }

    #[test]
    fn oversized_request_is_rejected() {
        let message = ClientMessage::FramebufferUpdateRequest {
            incremental: false,
            x: 0,
            y: 0,
            width: u16::MAX,
            height: u16::MAX,
        };
        assert_eq!(
            message.encode(),
            Err(ProtocolError::LimitExceeded("framebuffer pixels"))
        );
    }

    #[test]
    fn unknown_client_message_is_rejected() {
        assert_eq!(
            ClientMessage::decode(&[99]),
            Err(ProtocolError::UnknownMessageKind(99))
        );
    }

    #[test]
    fn server_init_sanitises_control_characters() {
        let mut bytes = vec![1, 0, 1, 0, 1, 0, 0, 0, 5];
        bytes.extend_from_slice(b"a\x00bcd");
        assert_eq!(
            ServerMessage::decode(&bytes),
            Err(ProtocolError::Malformed(
                "desktop name contains control characters"
            ))
        );
    }

    #[test]
    fn server_error_round_trip() {
        let message = ServerMessage::Error {
            code: ErrorCode::Unauthorized,
            message: "peer key is not enrolled".to_owned(),
        };
        let (decoded, _) = ServerMessage::decode(&message.encode().unwrap()).unwrap();
        assert_eq!(decoded, message);
    }
}
