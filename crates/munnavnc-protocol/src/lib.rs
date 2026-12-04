#![forbid(unsafe_code)]
//! Pure protocol types and codecs for MunnaVNC RFB Profile 1.
//!
//! This crate performs no I/O beyond explicit `Read`/`Write` helpers and
//! never depends on a display server or platform API.

pub mod capabilities;
pub mod codec;
pub mod error;
pub mod frame;
pub mod limits;
pub mod rfb;
pub mod session_msg;

pub use capabilities::Capabilities;
pub use error::ProtocolError;
pub use frame::{Frame, FrameKind, decode_frame, encode_frame};
pub use limits::*;
pub use rfb::{
    ClientMessage, Rectangle, RectangleEncoding, SUPPORTED_ENCODINGS, ServerInit, ServerMessage,
};
pub use session_msg::{
    ConsentRecord, EXPORTER_LABEL, ErrorCode, Hello, HelloAck, SessionMessage, compute_transcript,
};
