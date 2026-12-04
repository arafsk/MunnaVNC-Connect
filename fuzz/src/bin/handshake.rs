#![no_main]

use libfuzzer_sys::fuzz_target;
use munnavnc_protocol::SessionMessage;

fuzz_target!(|data: &[u8]| {
    if let Ok((_, used)) = SessionMessage::decode(data) {
        assert!(used <= data.len());
    }
});
