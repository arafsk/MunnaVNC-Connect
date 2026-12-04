//! Bounds-checked 32 bpp framebuffer.

use munnavnc_protocol::MAX_FRAMEBUFFER_PIXELS;
use thiserror::Error;

/// Viewer framebuffer failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ViewerError {
    #[error("framebuffer geometry is invalid")]
    InvalidGeometry,
    #[error("framebuffer is larger than the profile limit")]
    TooLarge,
    #[error("rectangle is outside the framebuffer")]
    OutOfBounds,
    #[error("raw rectangle length does not match its geometry")]
    InvalidLength,
}

/// A 32 bpp, depth-24 framebuffer in the profile's pixel format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framebuffer {
    width: u16,
    height: u16,
    pixels: Vec<u8>,
}

impl Framebuffer {
    pub fn new(width: u16, height: u16) -> Result<Self, ViewerError> {
        if width == 0 || height == 0 {
            return Err(ViewerError::InvalidGeometry);
        }
        let pixel_count = width as u32 * height as u32;
        if pixel_count > MAX_FRAMEBUFFER_PIXELS {
            return Err(ViewerError::TooLarge);
        }
        let len = pixel_count as usize * 4;
        Ok(Self {
            width,
            height,
            pixels: vec![0_u8; len],
        })
    }

    pub const fn width(&self) -> u16 {
        self.width
    }

    pub const fn height(&self) -> u16 {
        self.height
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// Copy a raw rectangle into the framebuffer.
    pub fn apply_raw(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        data: &[u8],
    ) -> Result<(), ViewerError> {
        let expected = width as usize * height as usize * 4;
        if data.len() != expected {
            return Err(ViewerError::InvalidLength);
        }
        let end_x = x as u32 + width as u32;
        let end_y = y as u32 + height as u32;
        if end_x > self.width as u32 || end_y > self.height as u32 {
            return Err(ViewerError::OutOfBounds);
        }

        let row_bytes = width as usize * 4;
        for row in 0..height as usize {
            let src_start = row * row_bytes;
            let dst_start = ((y as usize + row) * self.width as usize + x as usize) * 4;
            self.pixels[dst_start..dst_start + row_bytes]
                .copy_from_slice(&data[src_start..src_start + row_bytes]);
        }
        Ok(())
    }

    /// Read one pixel as a little-endian RGB word.
    pub fn pixel(&self, x: u16, y: u16) -> Option<u32> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let offset = (y as usize * self.width as usize + x as usize) * 4;
        let bytes = [
            self.pixels[offset],
            self.pixels[offset + 1],
            self.pixels[offset + 2],
            self.pixels[offset + 3],
        ];
        Some(u32::from_le_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_rejects_zero_geometry() {
        assert_eq!(Framebuffer::new(0, 1), Err(ViewerError::InvalidGeometry));
        assert_eq!(Framebuffer::new(1, 0), Err(ViewerError::InvalidGeometry));
    }

    #[test]
    fn new_enforces_pixel_limit() {
        assert_eq!(
            Framebuffer::new(u16::MAX, u16::MAX),
            Err(ViewerError::TooLarge)
        );
    }

    #[test]
    fn apply_raw_copies_rows() {
        let mut fb = Framebuffer::new(4, 3).unwrap();
        let data = vec![0xab_u8; 2 * 2 * 4];
        fb.apply_raw(1, 1, 2, 2, &data).unwrap();
        assert_eq!(fb.pixel(1, 1), Some(0xabab_abab));
        assert_eq!(fb.pixel(3, 0), Some(0));
        assert_eq!(fb.pixel(2, 2), Some(0xabab_abab));
    }

    #[test]
    fn apply_raw_rejects_out_of_bounds() {
        let mut fb = Framebuffer::new(4, 4).unwrap();
        let data = vec![0_u8; 4 * 4];
        assert_eq!(
            fb.apply_raw(3, 3, 2, 2, &data),
            Err(ViewerError::OutOfBounds)
        );
    }

    #[test]
    fn apply_raw_rejects_wrong_length() {
        let mut fb = Framebuffer::new(4, 4).unwrap();
        assert_eq!(
            fb.apply_raw(0, 0, 2, 2, &[0_u8; 15]),
            Err(ViewerError::InvalidLength)
        );
    }

    #[test]
    fn pixel_returns_none_outside_framebuffer() {
        let fb = Framebuffer::new(2, 2).unwrap();
        assert_eq!(fb.pixel(2, 0), None);
        assert_eq!(fb.pixel(0, 2), None);
    }
}
