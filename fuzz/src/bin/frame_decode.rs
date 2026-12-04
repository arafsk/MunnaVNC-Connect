#![no_main]

use libfuzzer_sys::fuzz_target;
use munnavnc_protocol::{FRAME_HEADER_LEN, decode_frame};

fuzz_target!(|data: &[u8]| {
    if let Ok((frame, used)) = decode_frame(data) {
        assert!(used <= data.len());
        assert!(used >= FRAME_HEADER_LEN);
        assert_eq!(frame.payload.len(), used - FRAME_HEADER_LEN);
        assert!(frame.payload.as_ptr() >= data.as_ptr());
    }
});
