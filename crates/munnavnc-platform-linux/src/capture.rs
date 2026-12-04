//! Capture interface. Real backends are added in M2 and M3.

use thiserror::Error;

/// A captured framebuffer in the profile's 32 bpp pixel format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureFrame {
    pub width: u16,
    pub height: u16,
    /// Bytes per row. Must be at least `width * 4`.
    pub stride: usize,
    pub pixels: Vec<u8>,
}

impl CaptureFrame {
    pub fn new(width: u16, height: u16, pixels: Vec<u8>) -> Result<Self, CaptureError> {
        let stride = width as usize * 4;
        if width == 0 || height == 0 {
            return Err(CaptureError::InvalidGeometry);
        }
        if pixels.len() != stride * height as usize {
            return Err(CaptureError::InvalidBufferLength);
        }
        Ok(Self {
            width,
            height,
            stride,
            pixels,
        })
    }
}

/// Capture failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CaptureError {
    #[error("capture backend is not implemented in this milestone")]
    Unsupported,
    #[error("invalid capture geometry")]
    InvalidGeometry,
    #[error("capture buffer length does not match geometry")]
    InvalidBufferLength,
    #[error("capture permission was denied or withdrawn")]
    PermissionDenied,
    #[error("capture stream ended")]
    StreamEnded,
}

/// A source of framebuffer updates.
pub trait CaptureSource {
    fn next_frame(&mut self) -> Result<CaptureFrame, CaptureError>;
}
