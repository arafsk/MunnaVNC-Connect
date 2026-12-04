//! Deterministic framebuffer source. No screen is read.

use munnavnc_platform_linux::{CaptureError, CaptureFrame, CaptureSource};

/// A valid 1080p test source used by the M1 loopback demo and tests.
pub struct TestPatternSource {
    width: u16,
    height: u16,
    sequence: u64,
}

impl TestPatternSource {
    pub fn new(width: u16, height: u16) -> Result<Self, CaptureError> {
        if width == 0 || height == 0 {
            return Err(CaptureError::InvalidGeometry);
        }
        Ok(Self {
            width,
            height,
            sequence: 0,
        })
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

impl CaptureSource for TestPatternSource {
    fn next_frame(&mut self) -> Result<CaptureFrame, CaptureError> {
        let pixels = test_pattern(self.width, self.height, self.sequence);
        let frame = CaptureFrame::new(self.width, self.height, pixels)?;
        self.sequence = self.sequence.saturating_add(1);
        Ok(frame)
    }
}

/// Build one deterministic frame. Pixel values are a function of position and
/// sequence so a viewer can detect tearing, stale frames, and dropped frames.
pub fn test_pattern(width: u16, height: u16, sequence: u64) -> Vec<u8> {
    let mut pixels = vec![0_u8; width as usize * height as usize * 4];
    let phase = sequence as u8;
    for y in 0..height {
        for x in 0..width {
            let offset = (y as usize * width as usize + x as usize) * 4;
            let r = ((x as u32 * 255) / width.max(1) as u32) as u8;
            let g = ((y as u32 * 255) / height.max(1) as u32) as u8;
            let b = phase.wrapping_add((x as u8).wrapping_add(y as u8));
            pixels[offset] = r;
            pixels[offset + 1] = g;
            pixels[offset + 2] = b;
            pixels[offset + 3] = 0xff;
        }
    }
    pixels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_is_deterministic() {
        assert_eq!(test_pattern(8, 8, 3), test_pattern(8, 8, 3));
        assert_ne!(test_pattern(8, 8, 3), test_pattern(8, 8, 4));
    }

    #[test]
    fn source_rejects_zero_geometry() {
        assert!(TestPatternSource::new(0, 10).is_err());
        assert!(TestPatternSource::new(10, 0).is_err());
    }

    #[test]
    fn source_advances_sequence() {
        let mut source = TestPatternSource::new(4, 4).unwrap();
        let first = source.next_frame().unwrap();
        let second = source.next_frame().unwrap();
        assert_eq!(first.pixels.len(), 4 * 4 * 4);
        assert_ne!(first.pixels, second.pixels);
        assert_eq!(source.sequence(), 2);
    }
}
