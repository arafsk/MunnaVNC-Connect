//! Deterministic malformed-input smoke test.
//!
//! This is not coverage-guided fuzzing. It throws pseudo-random byte streams at
//! the decoders to prove that malformed input returns an error instead of
//! panicking, and that a decoded frame never points outside its input buffer.
//! `cargo-fuzz` targets remain a follow-up task.

use munnavnc_protocol::{
    FRAME_HEADER_LEN, FrameKind, MAX_MESSAGE_LEN, PROTOCOL_MAGIC, PROTOCOL_VERSION, ProtocolError,
    SessionMessage, decode_frame, encode_frame,
};

/// Small deterministic xorshift generator, so the test needs no RNG crate and
/// failures are reproducible.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, buffer: &mut [u8]) {
        for chunk in buffer.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

#[test]
fn random_bytes_never_panic_in_the_frame_decoder() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut buffer = vec![0_u8; 4096];

    for _ in 0..20_000 {
        let length = rng.below(buffer.len() + 1);
        rng.fill(&mut buffer[..length]);
        let input = &buffer[..length];
        match decode_frame(input) {
            Ok((frame, used)) => {
                assert!(used <= input.len());
                assert!(used >= FRAME_HEADER_LEN);
                assert_eq!(frame.payload.len(), used - FRAME_HEADER_LEN);
                assert!(frame.payload.as_ptr() >= input.as_ptr());
            }
            Err(ProtocolError::UnexpectedEof) => {}
            Err(_) => {}
        }
    }
}

#[test]
fn near_valid_frames_never_panic_and_never_overrun() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    let mut buffer = vec![0_u8; 4096];

    for _ in 0..20_000 {
        let payload_len = rng.below(buffer.len().saturating_sub(FRAME_HEADER_LEN));
        buffer[..FRAME_HEADER_LEN].copy_from_slice(
            &encode_frame(FrameKind::Rfb, &[]).expect("header encodes")[..FRAME_HEADER_LEN],
        );
        // Occasionally corrupt a header field while keeping the rest random.
        match rng.below(4) {
            0 => buffer[0] ^= 0xff,
            1 => buffer[6] = rng.next_u64() as u8,
            2 => buffer[7] = rng.next_u64() as u8,
            _ => {}
        }
        let declared = if rng.below(4) == 0 {
            rng.next_u64() as u32
        } else {
            payload_len as u32
        };
        buffer[8..12].copy_from_slice(&declared.to_be_bytes());
        let total = FRAME_HEADER_LEN + payload_len;
        rng.fill(&mut buffer[FRAME_HEADER_LEN..total]);
        let input = &buffer[..total];

        if let Ok((frame, used)) = decode_frame(input) {
            assert!(used <= input.len());
            assert!(declared as usize <= MAX_MESSAGE_LEN);
            assert_eq!(frame.payload.len(), used - FRAME_HEADER_LEN);
            assert!(frame.payload.as_ptr() >= input.as_ptr());
        }
    }
}

#[test]
fn random_handshake_payloads_never_panic() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let mut buffer = vec![0_u8; 1024];

    for _ in 0..20_000 {
        let length = rng.below(buffer.len() + 1);
        rng.fill(&mut buffer[..length]);
        let input = &buffer[..length];
        if let Ok((_, used)) = SessionMessage::decode(input) {
            assert!(used <= input.len());
        }
    }
}

#[test]
fn well_formed_header_with_oversized_declaration_is_rejected() {
    let mut bytes = encode_frame(FrameKind::Rfb, &[]).expect("frame encodes");
    bytes[..4].copy_from_slice(&PROTOCOL_MAGIC);
    bytes[4..6].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    bytes[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        decode_frame(&bytes),
        Err(ProtocolError::MessageTooLarge { .. })
    ));
}
